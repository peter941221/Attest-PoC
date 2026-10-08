from __future__ import annotations

import copy
import json
import subprocess
import sys
import tempfile
from pathlib import Path
import unittest
from dataclasses import replace

from audit_harness.provider import CoverageEnvelope, ObservedCompletion, ObservationError
from audit_harness.rpc_provider import UnixCollectorProvider
from scripts.run_linux_observer_matrix import CASE_EXPECTATIONS, validate_case
from scripts.run_observer_benchmark import observation_metadata
from scripts.run_production_acceptance import (
    CUSTOMER_NEGATIVE_CASES, IDENTITY_FIELDS, PRODUCTION_CASES,
    reports_share_identity, validate_customer_verification, validate_matrix, validate_performance,
)
from zro_attest.canonical import response_commitment


COLLECTOR_DIGEST = "sha256:" + "a" * 64
REQUEST_DIGEST = "sha256:" + "b" * 64
BODY = {"ok": True}


def complete_observation() -> ObservedCompletion:
    coverage = CoverageEnvelope(
        observer_version="observer-envelope-v2", request_id="request", tracee_pid_set=(100,),
        monotonic_start=1.0, monotonic_end=2.0, sequence_start=0, sequence_end=1,
        dropped_reasons=(), coverage_scope=("linux-request-v1",), event_source="ebpf-co-re",
        heartbeat_count=1, collector_version="test", kernel_release="kernel", btf_fingerprint="btf",
        request_digest=REQUEST_DIGEST, response_digest=response_commitment(BODY),
        event_counts=(("file_open", 1),), collector_binary_digest=COLLECTOR_DIGEST,
        worker_pid=100, worker_start_time=1, worker_generation="worker",
        boundary_barrier_version="kernel-inflight-v2", boundary_inflight=0, boundary_drain_complete=True,
        syscall_abi_version="linux-syscall-v3", pending_mutations_at_end=0, network_isolation={"version":"private-loopback-v1", "namespace_inode":2, "host_namespace_inode":1, "interfaces":["lo"], "non_loopback_routes":0, "inherited_fds_closed":True},
    )
    return ObservedCompletion(BODY, REQUEST_DIGEST, response_commitment(BODY), "linux-request-v1", True, 0, UnixCollectorProvider._counters(coverage), coverage)


class ObserverMetadataTests(unittest.TestCase):
    def test_rpc_policy_counters_have_exactly_the_six_protocol_fields(self):
        observed = complete_observation()
        self.assertEqual(set(observed.counters), {"persistent_disk_writes", "network_egress_total", "network_egress_allowed", "network_egress_violations", "request_body_logged", "response_body_logged"})
        observed.require_complete(REQUEST_DIGEST, expected_collector_digest=COLLECTOR_DIGEST)

    def test_worker_identity_and_time_boundaries_must_be_real_and_unique(self):
        observed = complete_observation()
        for changes in ({"worker_start_time": 0}, {"tracee_pid_set": (101,)}, {"tracee_pid_set": (100, 100)}, {"monotonic_end": 1.0}):
            with self.subTest(changes=changes), self.assertRaises(ObservationError):
                replace(observed, coverage=replace(observed.coverage, **changes)).require_complete(REQUEST_DIGEST, expected_collector_digest=COLLECTOR_DIGEST)

    def test_benchmark_reads_coverage_not_policy_counters(self):
        self.assertEqual(observation_metadata(complete_observation(), REQUEST_DIGEST, COLLECTOR_DIGEST), {"ring_buffer_overflow": 0, "dropped_events": 0, "sequence_gap_count": 0})

    def test_benchmark_never_defaults_bad_coverage_to_zero_loss(self):
        observed = complete_observation()
        for field in ("overflow_count", "dropped_events", "sequence_gap_count"):
            with self.subTest(field=field), self.assertRaises(ObservationError):
                observation_metadata(replace(observed, coverage=replace(observed.coverage, **{field: 1})), REQUEST_DIGEST, COLLECTOR_DIGEST)
        with self.assertRaises(ObservationError):
            observation_metadata(replace(observed, coverage=None), REQUEST_DIGEST, COLLECTOR_DIGEST)

    def test_fixture_matrix_classifies_policy_and_observation_failures_separately(self):
        observed = complete_observation()
        status, _ = validate_case(observed.coverage.as_dict(), BODY, REQUEST_DIGEST, COLLECTOR_DIGEST)
        self.assertEqual(status, "PASS")
        dirty = replace(observed.coverage, event_counts=(("file_write", 1),))
        self.assertEqual(validate_case(dirty.as_dict(), BODY, REQUEST_DIGEST, COLLECTOR_DIGEST)[0], "POLICY_REJECTED")
        broken = replace(dirty, dropped_events=1)
        self.assertEqual(validate_case(broken.as_dict(), BODY, REQUEST_DIGEST, COLLECTOR_DIGEST)[0], "OBSERVATION_UNKNOWN")
        self.assertEqual(CASE_EXPECTATIONS["safe"], "PASS")


class ProductionAcceptanceTests(unittest.TestCase):
    def matrix(self):
        return {"status": "PASS", "acceptance_level": "controlled-production", "full_production_matrix_complete": True, "event_source": "ebpf-co-re", "cases": [
            {"case": name, "status": status, "http_status": 200 if status == "PASS" else 503, "verification": "verified" if status == "PASS" else "blocked", "proof_system": "sp1", "response_body_released": status == "PASS"}
            for name, status in PRODUCTION_CASES.items()
        ]}

    def performance(self):
        return {"status": "PASS", "acceptance_level": "controlled-model-performance", "p99_delta_percent": 9.0, "collector_cpu_overhead_percent": 4.0, "ring_buffer_overflow": 0, "dropped_events": 0, "sequence_gap_count": 0, "requests": 200, "warmup": 30, "complete_envelopes": 200, "queue_bounded": True, "same_request_set": True, "same_proof_mode": True}

    def test_sparse_pass_and_component_pass_never_mean_production_pass(self):
        self.assertFalse(validate_matrix({"status": "PASS"}))
        fixture = self.matrix()
        fixture.update(acceptance_level="native-observer-component", full_production_matrix_complete=False)
        self.assertFalse(validate_matrix(fixture))
        self.assertFalse(validate_performance({"status": "PASS"}))
        self.assertFalse(validate_customer_verification({"status": "PASS"}))

    def test_full_matrix_requires_all_cases_and_real_safe_proof(self):
        self.assertTrue(validate_matrix(self.matrix()))
        for field, value in (("proof_system", "poc-mock"), ("verification", "diagnostic"), ("http_status", 503)):
            matrix = self.matrix()
            matrix["cases"][0][field] = value
            self.assertFalse(validate_matrix(matrix))
        matrix = self.matrix()
        matrix["cases"].pop()
        self.assertFalse(validate_matrix(matrix))
        matrix = self.matrix()
        matrix["cases"][-1] = copy.deepcopy(matrix["cases"][0])
        self.assertFalse(validate_matrix(matrix))

    def test_faults_cannot_release_body_or_verified_header(self):
        for field, value in (("response_body_released", True), ("verification", "verified"), ("http_status", 200)):
            matrix = self.matrix()
            matrix["cases"][1][field] = value
            self.assertFalse(validate_matrix(matrix))

    def test_performance_gate_rejects_nan_loss_incomplete_and_wrong_scope(self):
        self.assertTrue(validate_performance(self.performance()))
        for field, value in (("p99_delta_percent", float("nan")), ("p99_delta_percent", 11), ("collector_cpu_overhead_percent", 6), ("collector_cpu_overhead_percent", -1), ("ring_buffer_overflow", 1), ("complete_envelopes", 199), ("queue_bounded", False), ("acceptance_level", "observer-overhead-measurement")):
            self.assertFalse(validate_performance({**self.performance(), field: value}))

    def test_customer_verification_requires_pinned_signatures_and_every_negative_case(self):
        report = {"status": "PASS", "acceptance_level": "offline-customer-verification", "manifest_version": "release-manifest-v2", "independent_environment": True, "signature_verified": True, "pinned_public_key_verified": True, "all_artifact_digests_verified": True, "sp1_verified": True, "normal_bundle_verified": True, "rejected_cases": sorted(CUSTOMER_NEGATIVE_CASES)}
        self.assertTrue(validate_customer_verification(report))
        self.assertFalse(validate_customer_verification({**report, "pinned_public_key_verified": False}))
        self.assertFalse(validate_customer_verification({**report, "rejected_cases": []}))

    def test_reports_cannot_mix_different_hosts_or_binaries(self):
        identity = {field: "identity-" + field for field in IDENTITY_FIELDS}
        reports = [{"experiment_identity": copy.deepcopy(identity)} for _ in range(3)]
        self.assertTrue(reports_share_identity(reports))
        reports[1]["experiment_identity"]["collector_binary_digest"] = "other"
        self.assertFalse(reports_share_identity(reports))
        self.assertFalse(reports_share_identity([{}]))



class WorkerEndpointBindingTests(unittest.IsolatedAsyncioTestCase):
    async def test_strict_rpc_gateway_rejects_unbound_or_external_worker_before_inference(self):
        import httpx
        from inference_service.app import create_app
        for socket_path, base_url in ((None, None), ("/run/zro-attest/worker.sock", "http://external.invalid")):
            with self.subTest(socket_path=socket_path, base_url=base_url):
                provider = UnixCollectorProvider("/run/zro-attest/missing.sock", worker_socket=socket_path)
                app = create_app(mode="strict", inference_backend="sglang", audit_provider=provider, sglang_url=base_url)
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as client:
                    response = await client.post("/v1/chat/completions", json={"model": "zro-poc", "messages": [{"role": "user", "content": "ping"}]}, headers={"X-Zro-Nonce": "11" * 32})
                self.assertEqual(response.status_code, 503)
                self.assertEqual(response.json()["detail"], "OBSERVATION_UNKNOWN")
                self.assertNotEqual(response.headers.get("x-zro-verification"), "verified")
                self.assertEqual(app.state.attestations.bundles, {})


class ReleaseArtifactTests(unittest.TestCase):
    def test_signed_complete_release_verifies_but_missing_or_tampered_artifacts_do_not(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption, PublicFormat
        from zro_attest.release_manifest import PRODUCTION_ARTIFACT_ROLES, build_release_manifest, public_key_fingerprint, sign_manifest, validate_production_manifest
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            files = {}
            for role in sorted(PRODUCTION_ARTIFACT_ROLES):
                artifact = root / role
                artifact.write_bytes(role.encode("ascii"))
                files[role] = artifact
            key = Ed25519PrivateKey.generate()
            private = key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
            public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            fingerprint = public_key_fingerprint(public)
            manifest = build_release_manifest(source_revision="a" * 40, files=files, coverage_scope="linux-request-v1", source_tree_digest="sha256:" + "b" * 64, artifact_roles={role: role for role in files}, public_key_fingerprint=fingerprint, dependency_lockfiles=["collector-lockfile", "proof-lockfile"], build_toolchain={"rust": "1.98.1", "clang": "18.1.3", "bpftool": "7.7.0"}, build_instructions=["build pinned artifacts"], known_limitations=["host root, GPU residue, swap, dumps, backups and side channels are not proven"])
            validate_production_manifest(manifest)
            self.assertIn("netlink-guard-object", manifest["artifact_roles"].values())
            for role in PRODUCTION_ARTIFACT_ROLES:
                damaged = copy.deepcopy(manifest)
                damaged["artifact_roles"][role] = "unspecified"
                with self.subTest(role=role), self.assertRaises(ValueError):
                    validate_production_manifest(damaged)
            manifest_path = root / "release.json"
            signature_path = root / "release.sig"
            key_path = root / "public.key"
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            signature_path.write_text(sign_manifest(manifest, private), encoding="ascii")
            key_path.write_bytes(public)
            command = [sys.executable, "scripts/verify_release_manifest.py", "--manifest", str(manifest_path), "--signature", str(signature_path), "--public-key-file", str(key_path), "--expected-public-key-fingerprint", fingerprint]
            all_files = [argument for name, path in files.items() for argument in ("--file", name + "=" + str(path))]
            self.assertEqual(subprocess.run(command + all_files, capture_output=True).returncode, 0)
            self.assertNotEqual(subprocess.run(command, capture_output=True).returncode, 0)
            self.assertNotEqual(subprocess.run(command + all_files + ["--file", "collector=" + str(files["collector"])], capture_output=True).returncode, 0)
            self.assertNotEqual(subprocess.run(command[:-2] + all_files, capture_output=True).returncode, 0)
            files["bpf-co-re"].write_bytes(b"substituted object")
            self.assertNotEqual(subprocess.run(command + all_files, capture_output=True).returncode, 0)


if __name__ == "__main__":
    unittest.main()
