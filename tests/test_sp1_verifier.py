import copy
import sys
import unittest

from proxy.verifier import VerificationError, check_sp1_exchange
from zro_attest.binding import RequestContext
from zro_attest.canonical import response_commitment
from zro_attest.audit_v5 import digest_audit_input
from inference_service.service import prepare_sp1_input, finish_sp1_exchange
from tests.observer_fixtures import complete_coverage


class Sp1VerifierTests(unittest.TestCase):
    def setUp(self):
        self.payload = {"model": "zro-poc", "messages": [{"role": "user", "content": "hello"}], "stream": False}
        self.context = RequestContext.create(self.payload)
        self.body = {"choices": [{"message": {"content": "hello"}}]}
        self.trusted = {"model_manifest_digest": "sha256:" + "a" * 64, "runtime_manifest_digest": "sha256:" + "b" * 64, "collector_binary_digest": "sha256:" + "0" * 64}
        coverage = complete_coverage(self.context.commitment, self.body)
        value, _ = prepare_sp1_input(self.trusted["model_manifest_digest"], self.trusted["runtime_manifest_digest"], self.payload, self.context.nonce, now=1000, response_body=self.body, coverage=coverage)
        value["session_id"] = "session-sp1"
        value["expires_at"] = 1060
        value["audit_digest"] = digest_audit_input(value)
        self.bundle = {**value, "bundle_version": "0.5.0", "proof_id": "proof-session-sp1", "proof_system": "sp1", "proof_system_version": "6.8.1", "proof_status": "ready", "proof_encoding": "base64-bincode", "proof_bytes": "proof", "public_values": "values", "guest_program_id": "sha256:guest"}
        self.headers, _, self.bundle = finish_sp1_exchange(value, self.body, self.bundle, coverage=coverage)
        self.verifier_command = [sys.executable, "-c", "print('{\"verified\": true, \"proof_id\": \"proof-session-sp1\"}')"]
        self.headers["X-Zro-Response-Commitment"] = response_commitment(self.body)

    def test_valid_bundle_calls_verifier_and_passes(self):
        check_sp1_exchange(self.headers, self.bundle, self.trusted, self.context, response_body=self.body, now=1001, verifier_command=self.verifier_command)

    def test_envelope_mutation_is_rejected_before_verifier(self):
        for field, replacement in (("worker_pid", 999), ("event_counts", {}), ("pending_mutations_at_end", 1), ("boundary_drain_complete", False), ("collector_binary_digest", "sha256:" + "9" * 64)):
            tampered = copy.deepcopy(self.bundle)
            tampered["coverage"][field] = replacement
            with self.subTest(field=field), self.assertRaisesRegex(VerificationError, "bound observation"):
                check_sp1_exchange(self.headers, tampered, self.trusted, self.context, response_body=self.body, now=1001, verifier_command=self.verifier_command)

    def test_missing_envelope_and_untrusted_collector_are_rejected(self):
        tampered = copy.deepcopy(self.bundle)
        tampered.pop("coverage")
        with self.assertRaisesRegex(VerificationError, "bound observation"):
            check_sp1_exchange(self.headers, tampered, self.trusted, self.context, response_body=self.body, now=1001, verifier_command=self.verifier_command)
        with self.assertRaisesRegex(VerificationError, "Collector binary digest"):
            check_sp1_exchange(self.headers, self.bundle, {**self.trusted, "collector_binary_digest": "sha256:" + "9" * 64}, self.context, response_body=self.body, now=1001, verifier_command=self.verifier_command)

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
