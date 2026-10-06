import os
import unittest
from unittest.mock import patch

from inference_service.audit import audit_overrides_from_env, create_session_audit
from inference_service.service import build_mock_exchange
from proxy.verifier import VerificationError, check_mock_exchange
from zro_attest.binding import RequestContext


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.trusted = {"model_manifest_digest": "sha256:model", "runtime_manifest_digest": "sha256:runtime"}
        self.payload = {"model": "zro-poc", "messages": [{"role": "user", "content": "hello"}], "stream": False}
        self.context = RequestContext.create(self.payload, policy_version="0.3.0")

    def test_environment_injects_disk_write(self):
        with patch.dict(os.environ, {"ZRO_POC_FORCE_DISK_WRITE": "1"}, clear=False):
            self.assertEqual(audit_overrides_from_env()["persistent_disk_writes"], 1)

    def test_disk_write_is_rejected(self):
        headers, _, bundle = build_mock_exchange("sha256:model", "sha256:runtime", self.payload, self.context.nonce, now=1000, audit_overrides={"persistent_disk_writes": 1})
        with self.assertRaisesRegex(VerificationError, "Zero-retention"):
            check_mock_exchange(headers, bundle, self.trusted, self.context, now=1001)

    def test_egress_violation_is_rejected(self):
        headers, _, bundle = build_mock_exchange("sha256:model", "sha256:runtime", self.payload, self.context.nonce, now=1000, audit_overrides={"network_egress_violations": 1})
        with self.assertRaisesRegex(VerificationError, "Zero-retention"):
            check_mock_exchange(headers, bundle, self.trusted, self.context, now=1001)

    def test_sensitive_logging_is_rejected(self):
        headers, _, bundle = build_mock_exchange("sha256:model", "sha256:runtime", self.payload, self.context.nonce, now=1000, audit_overrides={"request_body_logged": True})
        with self.assertRaisesRegex(VerificationError, "Sensitive body"):
            check_mock_exchange(headers, bundle, self.trusted, self.context, now=1001)

    def test_network_counters_are_consistent(self):
        summary = create_session_audit("session", "sha256:model", "sha256:runtime", {"network_egress_violations": 1})
        self.assertEqual(summary["network_egress_total"], summary["network_egress_allowed"] + summary["network_egress_violations"])


if __name__ == "__main__":
    unittest.main()
