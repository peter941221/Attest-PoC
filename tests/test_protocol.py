import unittest
from inference_service.service import build_mock_response
from proxy.verifier import VerificationError, verify_response_headers

class ProtocolTests(unittest.TestCase):
    def setUp(self):
        self.trusted = {"model_manifest_digest": "sha256:model", "runtime_manifest_digest": "sha256:runtime"}
    def test_valid_mock_response_is_accepted(self):
        headers, _ = build_mock_response("sha256:model", "sha256:runtime")
        verify_response_headers(headers, self.trusted)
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