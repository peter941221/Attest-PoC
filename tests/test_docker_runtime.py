import unittest

from scripts.check_docker_runtime import validate_evidence


class DockerRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.evidence = {"application_version": "0.4.0", "uid": 100, "root_write_succeeded": False, "tmp_write_succeeded": True, "tmp_mount_type": "tmpfs", "capabilities": "0000000000000000", "no_new_privileges": "1", "core_limit": 0, "memory_limit": "134217728", "swap_limit": "0", "pids_limit": "64", "network_interfaces": ["lo"]}

    def test_actual_limits_are_accepted(self):
        validate_evidence(self.evidence)

    def test_unknown_or_weakened_boundaries_are_rejected(self):
        for field, replacement in (("uid", 0), ("tmp_write_succeeded", False), ("tmp_mount_type", "ext4"), ("swap_limit", "unknown"), ("memory_limit", "max"), ("core_limit", 1), ("network_interfaces", ["lo", "eth0"])):
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_evidence({**self.evidence, field: replacement})
