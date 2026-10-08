from __future__ import annotations

import copy
import hashlib
import io
import unittest
import zipfile

from scripts.check_controlled_dependencies import MAX_METADATA_BYTES, MAX_WHEEL_BYTES, analyze_pins, parse_wheel_metadata, read_exact_dependency, select_linux_wheel


def metadata(version: str, *requirements: str) -> dict:
    return {"info": {"version": version, "requires_dist": list(requirements)}}


class ControlledDependencyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sglang = metadata("0.5.19", "torch==2.13.0", "torchaudio==2.11.0", "httpx")
        self.audio = metadata("2.11.0", "torch==2.11.0")

    def test_conflicting_exact_pins_block_runtime(self) -> None:
        result = analyze_pins(self.sglang, self.audio)
        self.assertEqual(result["status"], "PIN_CONFLICT")
        self.assertEqual(result["declared_pins"]["torchaudio_requires_torch"], "2.11.0")
        self.assertFalse(result["production_usable"])
        self.assertFalse(result["environment_modified"])

    def test_agreeing_pins_do_not_authorize_production(self) -> None:
        result = analyze_pins(self.sglang, metadata("2.11.0", "torch==2.13.0"))
        self.assertEqual(result["status"], "NO_DIRECT_CONFLICT")
        self.assertFalse(result["full_dependency_resolution"])
        self.assertFalse(result["production_usable"])
        self.assertFalse(result["inference_executed"])

    def test_wrong_release_metadata_blocks(self) -> None:
        self.sglang["info"]["version"] = "0.5.18"
        self.assertEqual(analyze_pins(self.sglang, self.audio)["status"], "BLOCKED")

    def test_wrong_audio_version_blocks(self) -> None:
        self.audio["info"]["version"] = "2.13.0"
        self.assertEqual(analyze_pins(self.sglang, self.audio)["status"], "BLOCKED")

    def test_missing_or_nonobject_metadata_blocks(self) -> None:
        for broken in ({}, {"info": None}, {"info": []}):
            with self.subTest(broken=broken):
                self.assertEqual(analyze_pins(broken, self.audio)["status"], "BLOCKED")

    def test_absent_torch_declaration_does_not_invent_a_conflict(self) -> None:
        self.audio["info"]["requires_dist"] = []
        result = analyze_pins(self.sglang, self.audio)
        self.assertEqual(result["status"], "UNDECLARED_TORCH_COMPATIBILITY")
        self.assertIsNone(result["declared_pins"]["torchaudio_requires_torch"])
        self.assertFalse(result["production_usable"])

    def test_duplicate_or_conditional_declarations_are_not_guessed(self) -> None:
        for requirements in (["torch==2.11.0", "torch==2.11.0"], ["torch==2.11.0; sys_platform == 'linux'"], ["torch>=2.11.0"], ["torch[audio]==2.11.0"]):
            with self.subTest(requirements=requirements):
                broken = copy.deepcopy(self.audio)
                broken["info"]["requires_dist"] = requirements
                self.assertEqual(analyze_pins(self.sglang, broken)["status"], "BLOCKED")

    def test_unrelated_prefix_is_not_a_torch_dependency(self) -> None:
        self.audio["info"]["requires_dist"].append("torchvision==0.26.0")
        self.assertEqual(read_exact_dependency(self.audio, "torch"), "2.11.0")

    def test_malformed_dependency_list_blocks(self) -> None:
        for requirements in (None, "torch==2.11.0", [None], [17]):
            with self.subTest(requirements=requirements):
                broken = copy.deepcopy(self.audio)
                broken["info"]["requires_dist"] = requirements
                self.assertEqual(analyze_pins(self.sglang, broken)["status"], "BLOCKED")

    def test_non_exact_version_is_not_guessed(self) -> None:
        for declaration in ("torch==2.13.0+cu130", "torch===2.13.0", "torch==2.13.*", "torch==2.13.0,!=2.13.0"):
            with self.subTest(declaration=declaration):
                with self.assertRaises(ValueError):
                    read_exact_dependency(metadata("2.11.0", declaration), "torch")


class WheelDependencyTests(unittest.TestCase):
    def setUp(self) -> None:
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as package:
            package.writestr("torchaudio-2.11.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: torchaudio\nVersion: 2.11.0\nRequires-Dist: torch==2.11.0\n\n")
        self.contents = archive.getvalue()
        self.wheel = {
            "filename": "torchaudio-2.11.0-cp312-cp312-manylinux_2_28_x86_64.whl",
            "url": "https://files.pythonhosted.org/packages/example/torchaudio.whl",
            "size": len(self.contents), "digests": {"sha256": hashlib.sha256(self.contents).hexdigest()},
            "yanked": False,
        }

    def test_metadata_is_read_without_extracting_or_executing_wheel(self) -> None:
        result = parse_wheel_metadata(self.contents, self.wheel, "torchaudio", "2.11.0")
        self.assertEqual(read_exact_dependency(result, "torch"), "2.11.0")
        self.assertEqual(select_linux_wheel({"urls": [self.wheel]}, "torchaudio", "2.11.0"), self.wheel)

    def test_modified_or_truncated_wheel_is_rejected(self) -> None:
        for contents in (self.contents[:-1], bytes([self.contents[0] ^ 1]) + self.contents[1:]):
            with self.subTest(length=len(contents)):
                with self.assertRaises(ValueError):
                    parse_wheel_metadata(contents, self.wheel, "torchaudio", "2.11.0")

    def test_wrong_package_or_version_is_rejected(self) -> None:
        for name, version in (("torch", "2.11.0"), ("torchaudio", "2.13.0")):
            with self.subTest(name=name, version=version):
                with self.assertRaises(ValueError):
                    parse_wheel_metadata(self.contents, self.wheel, name, version)

    def test_ambiguous_or_missing_wheel_is_rejected(self) -> None:
        for candidates in ([], [self.wheel, self.wheel]):
            with self.subTest(count=len(candidates)):
                with self.assertRaises(ValueError):
                    select_linux_wheel({"urls": candidates}, "torchaudio", "2.11.0")

    def test_foreign_credentialed_or_non_tls_host_is_rejected(self) -> None:
        for url in ("http://files.pythonhosted.org/file.whl", "https://example.org/file.whl", "https://user:secret@files.pythonhosted.org/file.whl", "https://files.pythonhosted.org/file.whl?token=secret"):
            with self.subTest(url=url):
                wheel = {**self.wheel, "url": url}
                with self.assertRaises(ValueError):
                    select_linux_wheel({"urls": [wheel]}, "torchaudio", "2.11.0")

    def test_yanked_oversized_or_missing_digest_is_rejected(self) -> None:
        for changes in ({"yanked": True}, {"size": MAX_WHEEL_BYTES + 1}, {"digests": {"sha256": "invalid"}}, {"size": True}):
            with self.subTest(changes=changes):
                with self.assertRaises(ValueError):
                    select_linux_wheel({"urls": [{**self.wheel, **changes}]}, "torchaudio", "2.11.0")

    def test_duplicate_or_oversized_metadata_is_rejected(self) -> None:
        for oversized in (False, True):
            archive = io.BytesIO()
            with zipfile.ZipFile(archive, "w") as package:
                package.writestr("torchaudio-2.11.0.dist-info/METADATA", b"a" * (MAX_METADATA_BYTES + 1) if oversized else b"Name: torchaudio\nVersion: 2.11.0\n")
                if not oversized:
                    package.writestr("other.dist-info/METADATA", "Name: torch\nVersion: 2.11.0\n")
            contents = archive.getvalue()
            wheel = {**self.wheel, "size": len(contents), "digests": {"sha256": hashlib.sha256(contents).hexdigest()}}
            with self.subTest(oversized=oversized):
                with self.assertRaises(ValueError):
                    parse_wheel_metadata(contents, wheel, "torchaudio", "2.11.0")


if __name__ == "__main__":
    unittest.main()
