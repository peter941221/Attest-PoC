from __future__ import annotations

import importlib.metadata as metadata
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.check_controlled_runtime import (
    CAPABILITY_FIELDS, MAX_SOURCE_BYTES, REQUIRED_PACKAGES, SOURCE_FILES,
    confirms_sandbox, inspect_runtime, inspect_sglang_sources, read_process_security,
)


class ControlledRuntimeTests(unittest.TestCase):
    def sandbox(self) -> dict[str, object]:
        return {
            "effective_uid": 997,
            "process_security": {**dict.fromkeys(CAPABILITY_FIELDS, "0000000000000000"), "NoNewPrivs": "1", "Seccomp": "2"},
            "socket_families": {
                "AF_UNIX": {"created": True, "errno": None},
                "AF_INET": {"created": False, "errno": 97},
                "AF_INET6": {"created": False, "errno": 97},
            },
            "writable_executable_mapping": {"created": False, "errno": 1},
        }

    def test_confirms_only_the_approved_isolation_controls(self) -> None:
        self.assertTrue(confirms_sandbox(self.sandbox()))
        for effective_uid in (0, False, None):
            report = self.sandbox()
            report["effective_uid"] = effective_uid
            self.assertFalse(confirms_sandbox(report))
        for field in CAPABILITY_FIELDS:
            report = self.sandbox()
            report["process_security"][field] = "0000000000000001"
            self.assertFalse(confirms_sandbox(report))
        for field, value in (("NoNewPrivs", "0"), ("Seccomp", "0")):
            report = self.sandbox()
            report["process_security"][field] = value
            self.assertFalse(confirms_sandbox(report))

    def test_rejects_internet_sockets_and_uncertain_failures(self) -> None:
        for family in ("AF_INET", "AF_INET6"):
            for result in ({"created": True, "errno": None}, {"created": False, "errno": 24}):
                report = self.sandbox()
                report["socket_families"][family] = result
                self.assertFalse(confirms_sandbox(report))
        report = self.sandbox()
        del report["socket_families"]["AF_UNIX"]
        self.assertFalse(confirms_sandbox(report))
        self.assertFalse(confirms_sandbox({}))

    def test_rejects_writable_executable_memory(self) -> None:
        report = self.sandbox()
        report["writable_executable_mapping"] = {"created": False, "errno": 13}
        self.assertTrue(confirms_sandbox(report))
        for result in ({"created": True, "errno": None}, {"created": False, "errno": 12}):
            report = self.sandbox()
            report["writable_executable_mapping"] = result
            self.assertFalse(confirms_sandbox(report))

    def test_process_inspection_never_exports_arbitrary_status_fields(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            status = Path(temporary) / "status"
            status.write_text("Name:	private-model-label\nCapEff:	0000000000000000\nNoNewPrivs:	1\nSeccomp:	2\n", encoding="ascii")
            self.assertEqual(read_process_security(status), {"CapEff": "0000000000000000", "NoNewPrivs": "1", "Seccomp": "2"})

    def test_source_inspection_records_hashes_and_actual_call_keywords(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source_text = {
                SOURCE_FILES[0]: "class ServerArgs:\n    port: int\n\ndef allocate():\n    return get_free_port()\n",
                SOURCE_FILES[1]: "uvicorn.run(app, host=host, port=port)\nuvicorn.run(app, **options)\n",
                SOURCE_FILES[2]: "family = socket.AF_INET\n",
                SOURCE_FILES[3]: "method = address.to_tcp()\n",
            }
            for relative, contents in source_text.items():
                source = root / relative
                source.parent.mkdir(parents=True, exist_ok=True)
                source.write_text(contents, encoding="utf-8")
            report = inspect_sglang_sources(root)
            self.assertEqual(report["errors"], [])
            self.assertFalse(report["server_declares_uds"])
            self.assertEqual(report["port_allocator_calls"], [5])
            self.assertEqual(report["uvicorn_calls"][0]["keywords"], ["host", "port"])
            self.assertEqual(report["uvicorn_calls"][1]["keywords"], [None])
            self.assertEqual(report["tcp_bootstrap_calls"], [1])
            self.assertTrue(all(item["sha256"].startswith("sha256:") for item in report["files"].values()))

    def test_missing_malformed_and_oversized_sources_are_explicit(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / SOURCE_FILES[0]
            source.parent.mkdir(parents=True)
            source.write_text("class:\n", encoding="utf-8")
            self.assertEqual(len(inspect_sglang_sources(root)["errors"]), 4)
            source.write_bytes(b" " * (MAX_SOURCE_BYTES + 1))
            self.assertEqual(inspect_sglang_sources(root)["errors"][0]["error_type"], "ValueError")

    def test_inventory_cannot_be_promoted_to_production_acceptance(self) -> None:
        with patch("scripts.check_controlled_runtime.metadata.version", side_effect=metadata.PackageNotFoundError):
            report = inspect_runtime()
        self.assertEqual(report["packages"], dict.fromkeys(REQUIRED_PACKAGES))
        self.assertEqual(report["status"], "BLOCKED")
        self.assertFalse(report["production_usable"])
        self.assertFalse(report["inference_executed"])
        self.assertIn("REQUIRED_PACKAGES_MISSING", report["blocking_reasons"])
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "config.json").write_text("{}", encoding="utf-8")
            (root / "model.safetensors").write_bytes(b"layout-only-not-a-model")
            with patch("scripts.check_controlled_runtime.metadata.version", return_value="pinned"), patch("scripts.check_controlled_runtime.inspect_sglang_sources", return_value={"files": {}, "errors": [], "uvicorn_calls": []}), patch("scripts.check_controlled_runtime.metadata.distribution"):
                report = inspect_runtime(root)
            self.assertTrue(report["model_layout_present"])
            self.assertEqual(report["status"], "BLOCKED")
            self.assertFalse(report["inference_executed"])
            self.assertIn("NATIVE_MODEL_EXECUTION_NOT_VALIDATED", report["blocking_reasons"])

    def test_cli_outputs_a_bounded_json_report_without_false_pass(self) -> None:
        result = subprocess.run([sys.executable, "scripts/check_controlled_runtime.py"], capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 2)
        report = json.loads(result.stdout)
        self.assertEqual(report["acceptance_level"], "prerequisites-only")
        self.assertFalse(report["production_usable"])
        self.assertNotIn("verified", result.stdout)


if __name__ == "__main__":
    unittest.main()
