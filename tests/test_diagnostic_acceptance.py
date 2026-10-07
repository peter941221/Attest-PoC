import base64
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import run_hardening_acceptance
from zro_attest.audit_v5 import validate_audit_input
from zro_attest.proof_cli import ProofCliError


class DiagnosticAcceptanceTests(unittest.TestCase):
    def test_unbound_diagnostic_checks_protocol_without_strict_authority(self):
        original = {}

        def run_cli(value, *, command):
            if command[-1] == "--execute":
                try:
                    validate_audit_input(value)
                except ValueError as error:
                    raise ProofCliError("invalid diagnostic policy", code="POLICY_REJECTED") from error
                self.fail("unsafe guest fixture must be rejected")
            bundle = {**value, "bundle_version": "0.5.0", "proof_id": "proof-" + value["session_id"], "proof_system": "sp1", "proof_system_version": "6.8.1", "proof_status": "ready", "proof_bytes": base64.b64encode(b"unit-test-not-real-proof").decode(), "guest_program_id": "sha256:" + "0" * 64}
            original.update(bundle)
            return bundle

        def verify(bundle, *, command):
            if bundle != original:
                raise ProofCliError("tampered unit fixture", code="INVALID_PROOF")

        with tempfile.TemporaryDirectory() as directory:
            report_path = Path(directory) / "report.json"
            with patch("sys.argv", ["run_hardening_acceptance", "--report", str(report_path)]), patch.object(run_hardening_acceptance, "default_sp1_command", return_value=["test-host"]), patch.object(run_hardening_acceptance, "run_sp1_cli", side_effect=run_cli), patch.object(run_hardening_acceptance, "verify_sp1", side_effect=verify), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(run_hardening_acceptance.main(), 2)
            report = json.loads(report_path.read_text())
            self.assertEqual(report["protocol_result"], "PASS")
            self.assertEqual(report["overall_result"], "BLOCKED_OBSERVER")
            self.assertIs(report["observation_complete"], False)
            self.assertEqual(len(report["cases"]), 13)
