import sys
import unittest

from audit_harness.collector import collect_external_observation
from inference_service.service import build_sp1_exchange
from zro_attest.proof_cli import ProofCliError


class ExternalAuditSp1Tests(unittest.TestCase):
    def test_external_observation_becomes_sp1_input(self):
        observation = collect_external_observation([sys.executable, "scripts/audit_probe.py", "safe"])
        command = [
            sys.executable,
            "-c",
            (
                "import json,sys; p=json.load(sys.stdin); "
                "print(json.dumps({**p,'bundle_version':'0.5.0','proof_system':'sp1','proof_system_version':'6.8.1','proof_id':'proof-'+p['session_id'],"
                "'session_id':p['session_id'],'proof_status':'ready',"
                "'observed_disk':p['persistent_disk_writes']}))"
            ),
        ]
        _, _, bundle = build_sp1_exchange(
            "sha256:model",
            "sha256:runtime",
            {"model": "zro-poc", "messages": [{"role": "user", "content": "test"}], "stream": False},
            "cd" * 32,
            audit_overrides=observation.as_audit_overrides(),
            verifier_command=command,
        )
        self.assertEqual(bundle["observed_disk"], 0)

    def test_external_violation_is_passed_to_sp1_input(self):
        observation = collect_external_observation([sys.executable, "scripts/audit_probe.py", "disk"])
        command = [
            sys.executable,
            "-c",
            (
                "import json,sys; p=json.load(sys.stdin); "
                "assert p['persistent_disk_writes'] == 1; "
                "print(json.dumps({'proof_id':'proof-'+p['session_id'],"
                "'session_id':p['session_id'],'proof_status':'rejected'})); "
                "raise SystemExit(1)"
            ),
        ]
        with self.assertRaises(ProofCliError):
            build_sp1_exchange(
                "sha256:model",
                "sha256:runtime",
                {"model": "zro-poc", "messages": [{"role": "user", "content": "test"}], "stream": False},
                "ef" * 32,
                audit_overrides=observation.as_audit_overrides(),
                verifier_command=command,
            )


if __name__ == "__main__":
    unittest.main()

