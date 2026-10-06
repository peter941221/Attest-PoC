import copy
import sys
import unittest

from proxy.verifier import VerificationError, check_sp1_exchange
from zro_attest.binding import RequestContext
from zro_attest.canonical import response_commitment


class Sp1VerifierTests(unittest.TestCase):
    def setUp(self):
        self.payload = {"model": "zro-poc", "messages": [{"role": "user", "content": "hello"}], "stream": False}
        self.context = RequestContext.create(self.payload)
        self.body = {"choices": [{"message": {"content": "hello"}}]}
        self.trusted = {"model_manifest_digest": "sha256:model", "runtime_manifest_digest": "sha256:runtime"}
        self.bundle = {
            "bundle_version": "0.4.0",
            "proof_id": "proof-session-sp1",
            "proof_system": "sp1",
            "proof_system_version": "6.8.1",
            "proof_status": "ready",
            "proof_encoding": "base64-bincode",
            "proof_bytes": "proof",
            "public_values": "values",
            "guest_program_id": "sha256:guest",
            "audit_digest": "sha256:audit",
            "session_id": "session-sp1",
            "nonce": self.context.nonce,
            "request_commitment": self.context.commitment,
            "response_commitment": response_commitment(self.body),
            "policy_version": self.context.policy_version,
            "model_manifest_digest": "sha256:model",
            "runtime_manifest_digest": "sha256:runtime",
            "issued_at": 1000,
            "expires_at": 1060,
        }
        self.headers = {
            "X-Zro-Session-Id": "session-sp1",
            "X-Zro-Model-Manifest-Digest": "sha256:model",
            "X-Zro-Runtime-Manifest-Digest": "sha256:runtime",
            "X-Zro-Audit-Digest": "sha256:audit",
            "X-Zro-Proof-Id": "proof-session-sp1",
            "X-Zro-Proof-Uri": "/zro/attestation/proof-session-sp1",
            "X-Zro-Proof-System": "sp1",
            "X-Zro-Proof-Status": "ready",
            "X-Zro-Nonce": self.context.nonce,
            "X-Zro-Request-Commitment": self.context.commitment,
            "X-Zro-Policy-Version": self.context.policy_version,
        }
        self.verifier_command = [sys.executable, "-c", "print('{\"verified\": true, \"proof_id\": \"proof-session-sp1\"}')"]
        self.headers["X-Zro-Response-Commitment"] = response_commitment(self.body)

    def test_valid_bundle_calls_verifier_and_passes(self):
        check_sp1_exchange(self.headers, self.bundle, self.trusted, self.context, response_body=self.body, now=1001, verifier_command=self.verifier_command)

    def test_binding_tampering_is_rejected_before_verifier(self):
        tampered = copy.deepcopy(self.bundle)
        tampered["request_commitment"] = "sha256:wrong"
        with self.assertRaisesRegex(VerificationError, "request_commitment"):
            check_sp1_exchange(self.headers, tampered, self.trusted, self.context, response_body=self.body, now=1001, verifier_command=self.verifier_command)

    def test_verifier_failure_is_rejected(self):
        failing_command = [sys.executable, "-c", "import sys; print('invalid', file=sys.stderr); sys.exit(1)"]
        with self.assertRaisesRegex(VerificationError, "SP1 proof verification failed"):
            check_sp1_exchange(self.headers, self.bundle, self.trusted, self.context, response_body=self.body, now=1001, verifier_command=failing_command)


if __name__ == "__main__":
    unittest.main()
