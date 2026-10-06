import sys
import unittest

from audit_harness.collector import collect_external_observation


class ExternalAuditTests(unittest.TestCase):
    def collect(self, mode: str):
        return collect_external_observation([sys.executable, "scripts/audit_probe.py", mode])

    def test_safe_probe_has_no_observed_violation(self):
        observation = self.collect("safe")
        self.assertEqual(observation.exit_code, 0)
        self.assertEqual(observation.persistent_disk_writes, 0)
        self.assertEqual(observation.network_egress_violations, 0)
        self.assertFalse(observation.request_body_logged)

    def test_disk_probe_is_observed_outside_service(self):
        observation = self.collect("disk")
        self.assertEqual(observation.persistent_disk_writes, 1)

    def test_egress_and_logging_markers_are_observed(self):
        egress = self.collect("egress")
        logging = self.collect("logging")
        self.assertEqual(egress.network_egress_violations, 1)
        self.assertTrue(logging.request_body_logged)
        self.assertTrue(logging.response_body_logged)


if __name__ == "__main__":
    unittest.main()
