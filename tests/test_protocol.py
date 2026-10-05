import copy
import unittest

from inference_service.service import build_mock_response, build_mock_exchange
from proxy.verifier import VerificationError, verify_attestation_bundle, verify_response_headers


class ProtocolTests(unittest.TestCase):
    def setUp(self):
        self.trusted = {"model_manifest_digest": "sha256:model", "runtime_manifest_digest": "sha256:runtime"}

    def test_valid_mock_response_is_accepted(self):
        headers, _ = build_mock_response("sha256:model", "sha256:runtime")
        verify_response_headers(headers, self.trusted)

    def test_valid_attestation_bundle_is_accepted(self):
        headers, _, bundle = build_mock_exchange("sha256:model", "sha256:runtime")
        verify_attestation_bundle(headers, bundle, self.trusted)

    def test_pending_proof_is_rejected(self):
        headers, _ = build_mock_response("sha256:model", "sha256:runtime")
        headers["X-Zro-Proof-Status"] = "pending"
        with self.assertRaisesRegex(VerificationError, "pending"):
            verify_response_headers(headers, self.trusted)

    def test_model_substitution_is_rejected(self):
        headers, _ = build_mock_response("sha256:attacker", "sha256:runtime")
        with self.assertRaisesRegex(VerificationError, "Model manifest"):
            verify_response_headers(headers, self.trusted)

    def test_missing_proof_metadata_is_rejected(self):
        headers, _ = build_mock_response("sha256:model", "sha256:runtime")
        del headers["X-Zro-Proof-Id"]
        with self.assertRaisesRegex(VerificationError, "Missing header"):
            verify_response_headers(headers, self.trusted)

    def test_audit_summary_substitution_is_rejected(self):
        headers, _, bundle = build_mock_exchange("sha256:model", "sha256:runtime")
        tampered = copy.deepcopy(bundle)
        tampered["audit_summary"]["persistent_disk_writes"] = 1
        with self.assertRaisesRegex(VerificationError, "Audit summary content|Persistent disk"):
            verify_attestation_bundle(headers, tampered, self.trusted)

    def test_proof_id_substitution_is_rejected(self):
        headers, _, bundle = build_mock_exchange("sha256:model", "sha256:runtime")
        tampered = copy.deepcopy(bundle)
        tampered["proof_id"] = "proof-attacker"
        with self.assertRaisesRegex(VerificationError, "Proof ID"):
            verify_attestation_bundle(headers, tampered, self.trusted)