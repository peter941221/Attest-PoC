import json
import sys
import unittest

from zro_attest.proof_cli import ProofCliError, run_sp1_cli


class ProofCliTests(unittest.TestCase):
    def test_cli_round_trip_returns_json_object(self):
        command = [sys.executable, "-c", "import json,sys; print(json.dumps({'verified': True, 'value': json.load(sys.stdin)['value']}))"]
        result = run_sp1_cli({"value": 7}, command=command)
        self.assertEqual(result, {"verified": True, "value": 7})

    def test_cli_failure_is_explicit(self):
        command = [sys.executable, "-c", "import sys; print('rejected', file=sys.stderr); sys.exit(1)"]
        with self.assertRaisesRegex(ProofCliError, "rejected"):
            run_sp1_cli({}, command=command)

    def test_cli_non_object_output_is_rejected(self):
        command = [sys.executable, "-c", "import json; print(json.dumps([]))", "--"]
        with self.assertRaises(ProofCliError):
            run_sp1_cli({}, command=command)


if __name__ == "__main__":
    unittest.main()
