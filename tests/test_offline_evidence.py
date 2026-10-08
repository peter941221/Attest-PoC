import copy
import tempfile
import unittest
import subprocess
import sys
import zipfile
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from inference_service.service import finish_sp1_exchange, prepare_sp1_input
from tests.observer_fixtures import complete_coverage
from zro_attest.audit_v5 import digest_audit_input, digest_coverage
from zro_attest.binding import RequestContext
from zro_attest.offline_evidence import build_evidence_pack, verify_evidence_pack, verify_release_files
from zro_attest.release_manifest import PRODUCTION_ARTIFACT_ROLES, build_release_manifest, file_digest, public_key_fingerprint, sign_manifest
from scripts.build_offline_verifier import build_verifier


class OfflineEvidenceTests(unittest.TestCase):
    def test_verifier_archive_is_reproducible_and_runs_without_project_import_path(self):
        with tempfile.TemporaryDirectory() as directory:
            first = Path(directory) / "first.pyz"
            second = Path(directory) / "second.pyz"
            self.assertEqual(build_verifier(first), build_verifier(second))
            with zipfile.ZipFile(first) as archive:
                names = archive.namelist()
                self.assertIn("zro_attest/offline_evidence.py", names)
                self.assertIn("proxy/verifier.py", names)
                self.assertNotIn("MEMORY.MD", names)
            process = subprocess.run([sys.executable, "-I", str(first), "--help"], cwd=directory, capture_output=True)
            self.assertEqual(process.returncode, 0, process.stderr)
            self.assertIn(b"--expected-public-key-fingerprint", process.stdout)

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.artifacts = {}
        for role in sorted(PRODUCTION_ARTIFACT_ROLES):
            artifact = Path(self.directory.name) / role
            artifact.write_bytes(role.encode())
            self.artifacts[role] = artifact
        key = Ed25519PrivateKey.generate()
        self.signing_key = key
        self.public_key = key.public_key().public_bytes_raw()
        self.fingerprint = public_key_fingerprint(self.public_key)
        self.manifest = build_release_manifest(source_revision="test-revision", files=self.artifacts, coverage_scope="linux-request-v1", release_id="test-only", source_tree_digest="sha256:" + "a" * 64, build_toolchain={"rust": "test", "clang": "test", "bpftool": "test"}, dependency_lockfiles=["collector-lockfile", "proof-lockfile"], artifact_roles={role: role for role in self.artifacts}, public_key_fingerprint=self.fingerprint, build_instructions=["test fixture, not a customer release"], known_limitations=["test verifier mocked; malicious host excluded"])
        self.signature = sign_manifest(self.manifest, key.private_bytes_raw())
        self.request = {"model": "test", "messages": [{"role": "user", "content": "customer-owned input"}], "stream": False}
        self.response = {"choices": [{"message": {"content": "customer-owned response"}}]}
        context = RequestContext.create(self.request)
        self.expected_nonce = context.nonce
        coverage = complete_coverage(context.commitment, self.response)
        coverage["collector_binary_digest"] = file_digest(self.artifacts["collector"])
        self.trusted = {"model_manifest_digest": "sha256:" + "a" * 64, "runtime_manifest_digest": "sha256:" + "b" * 64}
        value, _ = prepare_sp1_input(self.trusted["model_manifest_digest"], self.trusted["runtime_manifest_digest"], self.request, context.nonce, response_body=self.response, coverage=coverage, now=1000)
        bundle = {**value, "bundle_version": "0.5.0", "proof_id": "proof-" + value["session_id"], "proof_system": "sp1", "proof_system_version": "6.8.1", "proof_status": "ready", "guest_program_id": file_digest(self.artifacts["sp1-guest"]), "proof_bytes": "test-only"}
        _, _, bundle = finish_sp1_exchange(value, self.response, bundle, coverage=coverage)
        self.pack = build_evidence_pack(bundle, "test-only")

    def verify(self, pack=None, response=None):
        return verify_evidence_pack(self.pack if pack is None else pack, self.manifest, self.signature, self.public_key, self.fingerprint, self.artifacts, self.request, self.response if response is None else response, self.trusted, expected_nonce=self.expected_nonce, now=1001)

    @patch("proxy.verifier.verify_sp1")
    def test_signed_artifacts_bind_request_response_and_coverage(self, verifier):
        self.assertEqual(self.verify()["status"], "PASS")
        verifier.assert_called_once()
        self.assertEqual(verifier.call_args.kwargs["command"], [str(self.artifacts["sp1-host"])])
        self.assertNotIn("customer-owned", str(self.pack))

    @patch("proxy.verifier.verify_sp1")
    def test_v4_guard_is_pinned_to_its_signed_release_artifact(self, verifier):
        from tests.test_netlink_guard import guard_fixture
        artifact = Path(self.directory.name) / "netlink-guard-object"
        artifact.write_bytes(b"test-only guard object")
        self.artifacts["netlink-guard-object"] = artifact
        self.manifest["files"]["netlink-guard-object"] = file_digest(artifact)
        self.manifest["artifact_roles"]["netlink-guard-object"] = "netlink-guard-object"
        self.manifest["required_artifacts"] = sorted(self.artifacts)
        self.signature = sign_manifest(self.manifest, self.signing_key.private_bytes_raw())
        coverage = copy.deepcopy(self.pack["proof_bundle"]["coverage"])
        coverage.update(syscall_abi_version="linux-syscall-v4", netlink_guard=guard_fixture())
        coverage["netlink_guard"]["object_digest"] = file_digest(artifact)
        value, _ = prepare_sp1_input(self.trusted["model_manifest_digest"], self.trusted["runtime_manifest_digest"], self.request, self.expected_nonce, response_body=self.response, coverage=coverage, now=1000)
        bundle = {**self.pack["proof_bundle"], **value, "proof_id":"proof-" + value["session_id"]}
        _, _, bundle = finish_sp1_exchange(value, self.response, bundle, coverage=coverage)
        pack = build_evidence_pack(bundle, "test-only")
        self.assertEqual(self.verify(pack=pack)["status"], "PASS")
        verifier.assert_called_once()
        with self.assertRaisesRegex(ValueError, "every release artifact"):
            verify_evidence_pack(pack, self.manifest, self.signature, self.public_key, self.fingerprint, {name:path for name, path in self.artifacts.items() if name != "netlink-guard-object"}, self.request, self.response, self.trusted, expected_nonce=self.expected_nonce, now=1001)
        changed = copy.deepcopy(pack)
        changed["proof_bundle"]["coverage"]["netlink_guard"]["object_digest"] = "sha256:" + "0" * 64
        with self.assertRaises(ValueError):
            self.verify(pack=changed)

    def test_manifest_tampering_and_unpinned_key_are_rejected(self):
        changed = copy.deepcopy(self.manifest)
        changed["build_toolchain"]["clang"] = "substituted"
        with self.assertRaisesRegex(ValueError, "signature mismatch"):
            verify_release_files(changed, self.signature, self.public_key, self.fingerprint, self.artifacts)
        with self.assertRaisesRegex(ValueError, "customer-pinned"):
            verify_release_files(self.manifest, self.signature, self.public_key, "sha256:" + "0" * 64, self.artifacts)

    @patch("proxy.verifier.verify_sp1")
    def test_same_body_evidence_cannot_self_select_customer_nonce(self, verifier):
        with self.assertRaisesRegex(ValueError, "customer request challenge"):
            verify_evidence_pack(self.pack, self.manifest, self.signature, self.public_key, self.fingerprint, self.artifacts, self.request, self.response, self.trusted, expected_nonce="1" * 64, now=1001)
        verifier.assert_not_called()

    def test_every_artifact_is_checked_before_proof_execution(self):
        for role in ("collector", "bpf-co-re", "sp1-host", "offline-verifier"):
            with self.subTest(role=role):
                self.artifacts[role].write_bytes(b"substitution")
                with self.assertRaisesRegex(ValueError, "artifact digest mismatch"):
                    self.verify()
                self.artifacts[role].write_bytes(role.encode())
        with self.assertRaisesRegex(ValueError, "every release artifact"):
            verify_release_files(self.manifest, self.signature, self.public_key, self.fingerprint, {name: path for name, path in self.artifacts.items() if name != "bpf-co-re"})

    @patch("proxy.verifier.verify_sp1")
    def test_response_coverage_scope_loss_replay_and_diagnostic_fail_closed(self, verifier):
        with self.assertRaisesRegex(ValueError, "Response commitment mismatch"):
            self.verify(response={"choices": []})
        for field, value in (("sequence_gap_count", 1), ("dropped_events", 1), ("overflow_count", 1), ("dropped_reasons", ["sequence_replay"]), ("coverage_scope", ["unsupported"]), ("collector_binary_digest", "sha256:" + "0" * 64)):
            changed = copy.deepcopy(self.pack)
            bundle = changed["proof_bundle"]
            bundle["coverage"][field] = value
            bundle["coverage_commitment"] = digest_coverage(bundle["coverage"])
            bundle["audit_digest"] = digest_audit_input(bundle)
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.verify(changed)
        for mode in ("diagnostic", "post-audit", "verified"):
            changed = {**self.pack, "mode": mode}
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, "strict mode mismatch"):
                self.verify(changed)
        verifier.assert_not_called()

    def test_body_fields_and_guest_substitution_are_rejected(self):
        changed = copy.deepcopy(self.pack)
        changed["proof_bundle"]["arbitrary_data"] = "unapproved content"
        with self.assertRaisesRegex(ValueError, "unexpected proof bundle fields"):
            self.verify(changed)
        changed = copy.deepcopy(self.pack)
        changed["proof_bundle"]["coverage"]["response_body"] = self.response
        with self.assertRaisesRegex(ValueError, "must not contain"):
            self.verify(changed)
        changed = copy.deepcopy(self.pack)
        changed["proof_bundle"]["guest_program_id"] = "sha256:" + "0" * 64
        with self.assertRaisesRegex(ValueError, "guest identity"):
            self.verify(changed)
