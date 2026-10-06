import copy
import unittest

from inference_service.service import build_mock_exchange
from proxy.verifier import VerificationError, check_mock_exchange, verify_response_headers
from zro_attest.binding import RequestContext


class ProtocolTests(unittest.TestCase):
    def setUp(self):
        self.trusted = {"model_manifest_digest": "sha256:model", "runtime_manifest_digest": "sha256:runtime"}
        self.payload = {"model": "zro-poc", "messages": [{"role": "user", "content": "hello"}], "stream": False}
        self.context = RequestContext.create(self.payload, policy_version="0.3.0")

    def exchange(self, *, now=1000):
        return build_mock_exchange("sha256:model", "sha256:runtime", self.payload, self.context.nonce, now=now)

    def test_valid_mock_exchange_is_accepted_as_diagnostic_only(self):
        headers, _, bundle = self.exchange()
        check_mock_exchange(headers, bundle, self.trusted, self.context, now=1001)

    def test_mock_status_is_not_ready_proof(self):
        headers, _, bundle = self.exchange()
        headers["X-Zro-Proof-Status"] = "ready"
        with self.assertRaisesRegex(VerificationError, "mock status"):
            check_mock_exchange(headers, bundle, self.trusted, self.context, now=1001)

    def test_pending_is_rejected(self):
        headers, _, bundle = self.exchange()
        headers["X-Zro-Proof-Status"] = "pending"
        with self.assertRaisesRegex(VerificationError, "mock status"):
            check_mock_exchange(headers, bundle, self.trusted, self.context, now=1001)

    def test_nonce_replay_is_rejected(self):
        headers, _, bundle = self.exchange()
        other_context = RequestContext.create(self.payload, policy_version="0.3.0")
        with self.assertRaisesRegex(VerificationError, "nonce"):
            check_mock_exchange(headers, bundle, self.trusted, other_context, now=1001)

    def test_request_substitution_is_rejected(self):
        headers, _, bundle = self.exchange()
        other_payload = {"model": "zro-poc", "messages": [{"role": "user", "content": "different"}], "stream": False}
        other_context = RequestContext(self.context.nonce, "sha256:wrong", "0.3.0")
        self.assertNotEqual(other_payload, self.payload)
        with self.assertRaisesRegex(VerificationError, "request_commitment"):
            check_mock_exchange(headers, bundle, self.trusted, other_context, now=1001)

    def test_expired_exchange_is_rejected(self):
        headers, _, bundle = self.exchange(now=1000)
        with self.assertRaisesRegex(VerificationError, "Expired"):
            check_mock_exchange(headers, bundle, self.trusted, self.context, now=1060)

    def test_audit_tampering_is_rejected(self):
        headers, _, bundle = self.exchange()
        tampered = copy.deepcopy(bundle)
        tampered["audit_summary"]["persistent_disk_writes"] = 1
        with self.assertRaisesRegex(VerificationError, "Audit summary content"):
            check_mock_exchange(headers, tampered, self.trusted, self.context, now=1001)

    def test_model_substitution_is_rejected(self):
        headers, _, bundle = self.exchange()
        headers["X-Zro-Model-Manifest-Digest"] = "sha256:attacker"
        with self.assertRaisesRegex(VerificationError, "model_manifest_digest"):
            verify_response_headers(headers, self.trusted)
