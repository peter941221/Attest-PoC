import asyncio
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

import httpx
from fastapi import FastAPI
from fastapi.responses import JSONResponse

from audit_harness.linux_feasibility import assess_linux_observation
from audit_harness.event_source import EventSourceStatus
from audit_harness.event_reader import JsonEventReader
from audit_harness.provider import CoverageEnvelope, ObservedCompletion, ObservationError
from audit_harness.request_collector import CollectorEvent, RequestCollector
from audit_harness.rpc import MAX_FRAME_BYTES, CollectorRpcBackend, CollectorRpcError, encode_frame, serve_collector_socket
from audit_harness.rpc_provider import UnixCollectorProvider
from zro_attest.release_manifest import build_release_manifest, sign_manifest, verify_manifest
from audit_harness.strace_provider import StraceMetadataProvider, parse_trace
from audit_harness.strace_runner import run_strace_command
from inference_service.app import create_app
from inference_service.service import finish_sp1_exchange, prepare_sp1_input
from proxy.app import create_proxy_app
from proxy.verifier import VerificationError, check_sp1_binding
from zro_attest.audit_v5 import digest_audit_input, validate_audit_input
from tests.observer_fixtures import complete_coverage
from zro_attest.binding import RequestContext
from zro_attest.canonical import canonical_value, decode_json_object, response_commitment
from zro_attest.config import load_manifest
from zro_attest.manifest import build_merkle_root, sha256_file

MODEL_DIGEST = "sha256:" + "a" * 64
RUNTIME_DIGEST = "sha256:" + "b" * 64
PAYLOAD = {"model": "zro-poc", "messages": [{"role": "user", "content": "hello"}], "stream": False}
BODY = {"choices": [{"message": {"content": "hello"}}], "usage": {"score": 0.5}}
COUNTERS = {"persistent_disk_writes": 0, "network_egress_total": 1, "network_egress_allowed": 1, "network_egress_violations": 0, "request_body_logged": False, "response_body_logged": False}


async def _async_body(body):
    return body


def fake_bundle(value):
    return {**value, "bundle_version": "0.5.0", "proof_system": "sp1", "proof_system_version": "6.8.1", "proof_status": "ready", "proof_id": "proof-" + value["session_id"]}


class EncodingTests(unittest.TestCase):
    def test_object_order_is_stable(self):
        self.assertEqual(response_commitment({"b": 2, "a": "中文"}), response_commitment({"a": "中文", "b": 2}))

    def test_numeric_types_and_signed_zero_are_explicit(self):
        self.assertNotEqual(canonical_value(1), canonical_value(1.0))
        self.assertNotEqual(canonical_value(0.0), canonical_value(-0.0))
        self.assertNotEqual(canonical_value(True), canonical_value(1))

    def test_nonfinite_numbers_and_invalid_unicode_are_rejected(self):
        for value in (float("nan"), float("inf"), "\ud800"):
            with self.subTest(value=repr(value)), self.assertRaises((ValueError, UnicodeError)):
                response_commitment({"value": value})

    def test_duplicate_json_keys_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            decode_json_object(b'{"value":1,"value":2}')

    def test_json_number_overflow_is_rejected(self):
        with self.assertRaises(ValueError):
            decode_json_object(b'{"value":1e999}')

    def test_json_capacity_is_enforced(self):
        with self.assertRaisesRegex(ValueError, "capacity"):
            decode_json_object(b'{"value":1}', limit=2)


class AuditV5Tests(unittest.TestCase):
    def setUp(self):
        self.context = RequestContext.create(PAYLOAD)
        self.coverage = complete_coverage(self.context.commitment, BODY, network=1)
        self.value, self.body = prepare_sp1_input(MODEL_DIGEST, RUNTIME_DIGEST, PAYLOAD, self.context.nonce, now=1000, audit_overrides=COUNTERS, response_body=BODY, coverage=self.coverage)
        self.bundle = fake_bundle(self.value)
        self.headers, _, self.bundle = finish_sp1_exchange(self.value, self.body, self.bundle, coverage=self.coverage)
        self.trusted = {"model_manifest_digest": MODEL_DIGEST, "runtime_manifest_digest": RUNTIME_DIGEST, "collector_binary_digest": "sha256:" + "0" * 64}

    def test_safe_input_and_allowed_network_are_valid(self):
        validate_audit_input(self.value)
        self.assertEqual(self.value["network_egress_allowed"], 1)
        check_sp1_binding(self.headers, self.bundle, self.trusted, self.context, self.body, now=1001)

    def test_each_policy_counter_is_hashed(self):
        for field, replacement in (("persistent_disk_writes", 1), ("network_egress_allowed", 2), ("request_body_logged", True), ("expires_at", 1301), ("response_commitment", "sha256:" + "d" * 64)):
            changed = {**self.value, field: replacement}
            with self.subTest(field=field):
                self.assertNotEqual(digest_audit_input(changed), self.value["audit_digest"])

    def test_invalid_policy_is_rejected_even_with_correct_digest(self):
        for field, replacement in (("persistent_disk_writes", 1), ("network_egress_total", 0), ("request_body_logged", True), ("expires_at", 1301), ("policy_version", "0.3.0"), ("model_manifest_digest", "sha256:model")):
            changed = {**self.value, field: replacement}
            changed["audit_digest"] = digest_audit_input(changed)
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_audit_input(changed)

    def test_boolean_counter_is_not_an_integer(self):
        with self.assertRaises(ValueError):
            digest_audit_input({**self.value, "persistent_disk_writes": False})

    def test_python_rust_known_vector(self):
        value = {**self.value, "session_id": "session-vector", "nonce": "c" * 64, "request_commitment": "sha256:" + "d" * 64, "response_commitment": "sha256:" + "e" * 64, "coverage_commitment": "sha256:" + "f" * 64}
        self.assertEqual(digest_audit_input(value), "sha256:9edb21a2c3ff11ddfe0b0e44615ecbf54f33389360cd7e69a9fa1ba7efa93aab")

    def test_response_substitution_is_rejected(self):
        with self.assertRaisesRegex(VerificationError, "Response commitment"):
            check_sp1_binding(self.headers, self.bundle, self.trusted, self.context, {"choices": []}, now=1001)

    def test_legacy_sp1_is_rejected(self):
        with self.assertRaisesRegex(VerificationError, "metadata"):
            check_sp1_binding(self.headers, {**self.bundle, "bundle_version": "0.3.0"}, self.trusted, self.context, self.body, now=1001)

    def test_time_boundary_is_exclusive(self):
        with self.assertRaisesRegex(VerificationError, "Expired"):
            check_sp1_binding(self.headers, self.bundle, self.trusted, self.context, self.body, now=1300)

    def test_backend_cannot_return_different_response_binding(self):
        with self.assertRaisesRegex(ValueError, "response_commitment"):
            finish_sp1_exchange(self.value, self.body, {**self.bundle, "response_commitment": "wrong"})


class ObservationTests(unittest.TestCase):
    def setUp(self):
        self.collector_digest = "sha256:" + "0" * 64
        self.observation = ObservedCompletion(
            BODY,
            "request",
            response_commitment(BODY),
            "linux-request-v1",
            True,
            0,
            COUNTERS,
            CoverageEnvelope("observer-envelope-v2", "request-id", (100,), 1.0, 2.0, 0, 3, (), ("linux-request-v1",), "ebpf-co-re", 1, 0, "test", "test", "test", "request", response_commitment(BODY), (("request_start", 1),), "sha256:" + "0" * 64, 0, 0, 100, 1, "test-worker-v1", "kernel-inflight-v2", 0, True, syscall_abi_version="linux-syscall-v3", pending_mutations_at_end=0, network_isolation={"version":"private-loopback-v1", "namespace_inode":2, "host_namespace_inode":1, "interfaces":["lo"], "non_loopback_routes":0, "inherited_fds_closed":True}),
        )

    def test_complete_bound_observation_is_accepted(self):
        self.assertEqual(self.observation.require_complete("request", expected_collector_digest=self.collector_digest), COUNTERS)

    def test_observer_identity_malformed_types_fail_as_observation_errors(self):
        for field in ("collector_version", "kernel_release", "btf_fingerprint", "worker_generation", "collector_binary_digest"):
            for value in (None, [], ["unexpected"], 1, True):
                with self.subTest(field=field, value=value), self.assertRaises(ObservationError):
                    coverage = replace(self.observation.coverage, **{field: value})
                    replace(self.observation, coverage=coverage).require_complete("request", expected_collector_digest=self.collector_digest)

    def test_missing_or_dropped_observation_is_rejected(self):
        for changes in ({"complete": False}, {"complete": 1}, {"scope": "portable-probe-v1"}, {"dropped_events": 1}, {"dropped_events": False}):
            with self.subTest(changes=changes), self.assertRaises(ObservationError):
                replace(self.observation, **changes).require_complete("request", expected_collector_digest=self.collector_digest)

    def test_request_and_response_binding_are_required(self):
        with self.assertRaises(ObservationError):
            self.observation.require_complete("other-request", expected_collector_digest=self.collector_digest)
        with self.assertRaises(ObservationError):
            replace(self.observation, body={"changed": True}).require_complete("request", expected_collector_digest=self.collector_digest)

    def test_missing_counter_is_not_zero(self):
        with self.assertRaises(ObservationError):
            replace(self.observation, counters={}).require_complete("request", expected_collector_digest=self.collector_digest)

    def test_feasibility_never_claims_complete_observation(self):
        report = assess_linux_observation()
        self.assertFalse(report["complete"])
        self.assertFalse(report["privileges_changed"])
        self.assertEqual(report["status"], "OBSERVATION_UNKNOWN")

    def test_strace_metadata_parser_counts_external_network_and_write_open(self):
        evidence = parse_trace(
            b'100.000000 connect(3, {sa_family=AF_INET, sin_addr=inet_addr("127.0.0.1")}, 16) = 0\n'
            b'100.100000 connect(4, {sa_family=AF_INET, sin_addr=inet_addr("203.0.113.7")}, 16) = 0\n'
            b'100.200000 openat(AT_FDCWD, "/tmp/output", O_WRONLY|O_CREAT, 0600) = 5\n'
        )
        self.assertEqual(evidence.network_connections, 2)
        self.assertEqual(evidence.external_connections, 1)
        self.assertEqual(evidence.suspicious_file_opens, 1)

    def test_strace_metadata_parser_ignores_normal_lifecycle_lines(self):
        evidence = parse_trace(
            b"100.000000 execve(\"/bin/true\", [\"true\"], 0x0) = 0\n"
            b"+++ exited with 0 +++\n"
            b"--- SIGCHLD {si_signo=SIGCHLD} ---\n"
        )
        self.assertEqual(evidence.parse_errors, 0)

    def test_strace_provider_fails_closed_without_request_coverage(self):
        with tempfile.TemporaryDirectory() as directory:
            trace_path = Path(directory) / "trace.1"
            trace_path.write_text(
                '100.000000 connect(3, {sa_family=AF_INET, sin_addr=inet_addr("127.0.0.1")}, 16) = 0\n',
                encoding="utf-8",
            )
            provider = StraceMetadataProvider(str(Path(directory) / "trace.*"))

            async def completion():
                return BODY

            observation = asyncio.run(provider.observe(completion, "request"))
            self.assertFalse(observation.complete)
            with self.assertRaises(ObservationError):
                observation.require_complete("request", expected_collector_digest=self.collector_digest)

    def test_invalid_coverage_envelope_is_rejected(self):
        changes = (
            {"coverage": None},
            {"coverage": replace(self.observation.coverage, tracee_pid_set=())},
            {"coverage": replace(self.observation.coverage, monotonic_start="bad")},
            {"coverage": replace(self.observation.coverage, sequence_end=0, sequence_start=1)},
            {"coverage": replace(self.observation.coverage, dropped_reasons=("buffer_overflow",))},
            {"coverage": replace(self.observation.coverage, coverage_scope=("portable-probe-v1",))},
        )
        for change in changes:
            with self.subTest(change=change), self.assertRaises(ObservationError):
                replace(self.observation, **change).require_complete("request", expected_collector_digest=self.collector_digest)

    def test_v1_observer_envelope_cannot_authorize_strict_completion(self):
        legacy = replace(self.observation, coverage=replace(self.observation.coverage, observer_version="observer-envelope-v1"))
        with self.assertRaises(ObservationError):
            legacy.require_complete("request", expected_collector_digest=self.collector_digest)

    def test_untrusted_collector_binary_cannot_authorize_strict_completion(self):
        with self.assertRaisesRegex(ObservationError, "trusted"):
            self.observation.require_complete("request", expected_collector_digest="sha256:" + "f" * 64)

    def test_coverage_envelope_serializes_without_private_body(self):
        value = self.observation.coverage.as_dict()
        self.assertEqual(value["tracee_pid_set"], [100])
        self.assertEqual(value["worker_pid"], 100)
        self.assertEqual(value["worker_generation"], "test-worker-v1")
        self.assertNotIn("body", value)

    def test_kernel_boundary_requires_zero_inflight_and_explicit_drain_ack(self):
        for fields in (
            {"boundary_barrier_version": ""},
            {"boundary_inflight": -1},
            {"boundary_inflight": 1},
            {"boundary_inflight": False},
            {"boundary_drain_complete": False},
            {"boundary_drain_complete": "true"},
        ):
            with self.subTest(fields=fields), self.assertRaisesRegex(ObservationError, "kernel request boundary"):
                replace(self.observation, coverage=replace(self.observation.coverage, **fields)).require_complete("request", expected_collector_digest=self.collector_digest)

    def test_missing_boundary_fields_do_not_default_to_complete(self):
        value = self.observation.coverage.as_dict()
        for field in ("boundary_barrier_version", "boundary_inflight", "boundary_drain_complete"):
            value.pop(field)
        coverage = CoverageEnvelope.from_dict(value)
        with self.assertRaisesRegex(ObservationError, "kernel request boundary"):
            replace(self.observation, coverage=coverage).require_complete("request", expected_collector_digest=self.collector_digest)

    def test_baseline_metadata_is_round_tripped_and_validated(self):
        coverage = replace(self.observation.coverage, baseline_sequence_end=3, baseline_event_counts=(("file_open", 3),))
        self.assertEqual(CoverageEnvelope.from_dict(coverage.as_dict()), coverage)
        for counts in ({"file_open": -1}, {"file_open": True}, []):
            with self.subTest(counts=counts), self.assertRaisesRegex(ObservationError, "baseline event counts"):
                CoverageEnvelope.from_dict({**coverage.as_dict(), "baseline_event_counts": counts})
        with self.assertRaisesRegex(ObservationError, "baseline event coverage"):
            replace(self.observation, coverage=replace(coverage, baseline_sequence_end=True)).require_complete("request", expected_collector_digest=self.collector_digest)

    def test_syscall_coverage_fields_cannot_be_omitted_or_fabricated(self):
        for fields in ({"syscall_abi_version": ""}, {"pending_mutations_at_end": -1}, {"pending_mutations_at_end": 1}, {"pending_mutations_at_end": False}):
            with self.subTest(fields=fields), self.assertRaisesRegex(ObservationError, "syscall return coverage"):
                replace(self.observation, coverage=replace(self.observation.coverage, **fields)).require_complete("request", expected_collector_digest=self.collector_digest)

    def test_sequence_loss_and_worker_identity_block_strict_completion(self):
        with self.assertRaisesRegex(ObservationError, "sequence gap"):
            replace(self.observation, coverage=replace(self.observation.coverage, sequence_gap_count=1)).require_complete("request", expected_collector_digest=self.collector_digest)
        with self.assertRaisesRegex(ObservationError, "worker identity"):
            replace(self.observation, coverage=replace(self.observation.coverage, worker_pid=0)).require_complete("request", expected_collector_digest=self.collector_digest)

    def test_event_source_status_is_explicit(self):
        status = EventSourceStatus("linux-audit", False, False, "not installed")
        self.assertEqual(status.as_dict()["permissioned"], False)

    def test_request_collector_accepts_owned_process_tree(self):
        collector = RequestCollector("request-id", 100)
        collector.start(1.0)
        collector.heartbeat(1.1)
        collector.ingest(CollectorEvent("request-id", 0, 100, "request_start", 1.2))
        collector.add_child(100, 101, 1.3)
        collector.heartbeat(1.4)
        envelope = collector.finalize(1.5)
        self.assertEqual(envelope.tracee_pid_set, (100, 101))
        self.assertEqual(envelope.dropped_reasons, ())
        self.assertEqual(envelope.heartbeat_count, 2)

    def test_request_collector_rejects_replay_overflow_and_heartbeat_timeout(self):
        collector = RequestCollector("request-id", 100, capacity=1, heartbeat_timeout=1.0)
        collector.start(1.0)
        collector.heartbeat(1.1)
        collector.ingest(CollectorEvent("request-id", 0, 100, "request_start", 1.2))
        collector.ingest(CollectorEvent("request-id", 0, 100, "replay", 1.3))
        collector.ingest(CollectorEvent("request-id", 1, 100, "overflow", 1.4))
        envelope = collector.finalize(3.0)
        self.assertIn("sequence_gap_or_replay", envelope.dropped_reasons)
        self.assertIn("buffer_overflow", envelope.dropped_reasons)
        self.assertIn("heartbeat_timeout", envelope.dropped_reasons)
        self.assertEqual(envelope.overflow_count, 1)

    def test_json_event_reader_is_bounded_and_reports_malformed_input(self):
        collector = RequestCollector("request-id", 100)
        collector.start(1.0)
        collector.heartbeat(1.1)
        reader = JsonEventReader([
            '{"request_id":"request-id","sequence":0,"pid":100,"kind":"request_start","monotonic_time":1.2}',
            "not-json",
        ], max_events=4)
        stats = reader.ingest_into(collector)
        envelope = collector.finalize(1.3)
        self.assertEqual(stats.malformed_lines, 1)
        self.assertIn("malformed_event", envelope.dropped_reasons)

    def test_collector_rpc_backend_binds_v2_request_and_response(self):
        backend = CollectorRpcBackend()
        self.assertEqual(backend.handle({"operation": "begin", "request_id": "request", "request_digest": "request", "root_pid": 100, "monotonic_time": 1.0, "collector_version": "1", "kernel_release": "6.6", "btf_fingerprint": "btf", "collector_binary_digest": "sha256:" + "0" * 64}), {"ok": True})
        backend.handle({"operation": "heartbeat", "monotonic_time": 1.1})
        backend.handle({"operation": "event", "request_id": "request", "sequence": 0, "pid": 100, "kind": "request_start", "monotonic_time": 1.2})
        result = backend.handle({"operation": "end", "response_digest": response_commitment(BODY), "monotonic_time": 1.3})
        self.assertEqual(result["coverage"]["observer_version"], "observer-envelope-v2")
        self.assertEqual(result["coverage"]["response_digest"], response_commitment(BODY))

    def test_collector_rpc_begin_can_use_collector_owned_worker_identity(self):
        backend = CollectorRpcBackend()
        response = backend.handle({"operation": "begin", "request_id": "request", "request_digest": "request"})
        self.assertTrue(response["ok"])
        self.assertGreater(response["worker_pid"], 0)
        self.assertEqual(response["worker_generation"], "synthetic-worker-v1")

    def test_collector_rpc_rejects_oversized_frames_and_can_abort(self):
        with self.assertRaisesRegex(CollectorRpcError, "capacity"):
            encode_frame({"payload": "x" * MAX_FRAME_BYTES})
        backend = CollectorRpcBackend()
        backend.handle({"operation": "begin", "request_id": "request", "request_digest": "request", "root_pid": 100})
        backend.abort()
        self.assertEqual(backend.handle({"operation": "begin", "request_id": "request-2", "request_digest": "request-2", "root_pid": 100}), {"ok": True})

    def test_unix_collector_provider_keeps_one_request_session_and_fails_closed_identity(self):
        if sys.platform != "linux":
            self.skipTest("Unix socket collector integration is Linux-only")
        async def run():
            with tempfile.TemporaryDirectory() as directory:
                socket_path = str(Path(directory) / "collector.sock")
                backend = CollectorRpcBackend()
                stop = asyncio.Event()
                server_task = asyncio.create_task(serve_collector_socket(socket_path, backend, stop))
                for _ in range(100):
                    if Path(socket_path).exists():
                        break
                    await asyncio.sleep(0.01)
                provider = UnixCollectorProvider(socket_path)
                observed = await provider.observe(lambda: _async_body(BODY), "request")
                self.assertEqual(observed.coverage.observer_version, "observer-envelope-v2")
                with self.assertRaises(ObservationError):
                    observed.require_complete("request", expected_collector_digest="sha256:" + "0" * 64)
                stop.set()
                await server_task

        asyncio.run(run())

    def test_unix_collector_provider_refreshes_heartbeat_during_long_completion(self):
        if sys.platform != "linux":
            self.skipTest("Unix socket collector integration is Linux-only")

        async def run():
            with tempfile.TemporaryDirectory() as directory:
                socket_path = str(Path(directory) / "collector.sock")
                backend = CollectorRpcBackend()
                stop = asyncio.Event()
                server_task = asyncio.create_task(serve_collector_socket(socket_path, backend, stop))
                for _ in range(100):
                    if Path(socket_path).exists():
                        break
                    await asyncio.sleep(0.01)
                provider = UnixCollectorProvider(socket_path, timeout_seconds=0.5)

                async def slow_completion():
                    await asyncio.sleep(0.7)
                    return BODY

                observed = await provider.observe(slow_completion, "request")
                self.assertGreaterEqual(observed.coverage.heartbeat_count, 2)
                stop.set()
                await server_task

        asyncio.run(run())

    def test_release_manifest_signature_is_offline_verifiable(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption, PublicFormat
        with tempfile.TemporaryDirectory() as directory:
            artifact = Path(directory) / "collector"
            artifact.write_bytes(b"collector")
            manifest = build_release_manifest(source_revision="abc", files={"collector": artifact}, coverage_scope="linux-request-v1")
            self.assertEqual(manifest["manifest_version"], "release-manifest-v2")
            self.assertEqual(manifest["required_artifacts"], ["collector"])
            self.assertEqual(manifest["artifact_roles"], {"collector": "unspecified"})
            key = Ed25519PrivateKey.generate()
            private = key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
            public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            verify_manifest(manifest, sign_manifest(manifest, private), public)
            with self.assertRaises(ValueError):
                verify_manifest({**manifest, "source_revision": "tampered"}, sign_manifest(manifest, private), public)

    def test_strace_provider_never_promotes_clean_metadata_to_complete(self):
        with tempfile.TemporaryDirectory() as directory:
            provider = StraceMetadataProvider(str(Path(directory) / "trace.*"), allow_incomplete=False)

            async def completion():
                return BODY

            observation = asyncio.run(provider.observe(completion, "request"))
            self.assertFalse(observation.complete)
            with self.assertRaises(ObservationError):
                observation.require_complete("request")

    def test_post_audit_is_diagnostic_only(self):
        app = create_app(mode="post-audit", inference_backend="mock")
        async def run():
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://service") as client:
                return await client.post("/v1/chat/completions", json=PAYLOAD, headers={"X-Zro-Nonce": "55" * 32})
        response = asyncio.run(run())
        self.assertEqual(response.status_code, 200)
        self.assertNotEqual(response.headers.get("x-zro-verification"), "verified")
        self.assertEqual(response.headers["x-zro-proof-system"], "poc-mock")

    def test_strace_probe_observes_real_disk_and_child_events(self):
        if sys.platform != "linux" or shutil.which("strace") is None:
            self.skipTest("Linux strace is required")
        disk = run_strace_command([sys.executable, "scripts/audit_probe.py", "disk"])
        child = run_strace_command([sys.executable, "scripts/audit_probe.py", "child"])
        self.assertGreaterEqual(disk.suspicious_file_opens, 1)
        self.assertGreaterEqual(child.child_process_execs, 1)

    def test_strace_probe_observes_external_connection_attempt(self):
        if sys.platform != "linux" or shutil.which("strace") is None:
            self.skipTest("Linux strace is required")
        network = run_strace_command([sys.executable, "scripts/audit_probe.py", "network"])
        self.assertGreaterEqual(network.external_connections, 1)


class ManifestIdentityTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.model = self.root / "model"
        self.model.mkdir()
        self.weight = self.model / "weights.bin"
        self.weight.write_bytes(b"model-v1")
        digest = sha256_file(self.weight)
        self.manifest = self.root / "model.json"
        self.manifest.write_text(json.dumps({"manifest_version": "0.1.0", "model_source": "local://" + str(self.model), "files": [{"path": "weights.bin", "size_bytes": 8, "sha256": digest}], "merkle_root": "sha256:" + build_merkle_root([digest])}), encoding="utf-8")

    def tearDown(self):
        self.temporary.cleanup()

    def test_real_model_files_are_checked(self):
        digest, _ = load_manifest(self.manifest, model=True)
        self.assertEqual(len(digest), 71)
        self.weight.write_bytes(b"model-v2")
        with self.assertRaisesRegex(ValueError, "identity"):
            load_manifest(self.manifest, model=True)

    def test_unlisted_model_files_are_rejected(self):
        (self.model / "extra.bin").write_bytes(b"extra")
        with self.assertRaisesRegex(ValueError, "coverage"):
            load_manifest(self.manifest, model=True)

    def test_parent_traversal_is_rejected(self):
        value = json.loads(self.manifest.read_text())
        value["files"][0]["path"] = "../secret"
        self.manifest.write_text(json.dumps(value))
        with self.assertRaisesRegex(ValueError, "Unsafe"):
            load_manifest(self.manifest, model=True)

    def test_generator_orders_paths_and_produces_loadable_identity(self):
        (self.model / "nested").mkdir()
        (self.model / "nested" / "part.bin").write_bytes(b"part")
        (self.model / "Upper.bin").write_bytes(b"upper")
        subprocess.run([sys.executable, "-m", "scripts.gen_model_manifest", "--model-dir", str(self.model), "--output", str(self.manifest)], check=True, stdout=subprocess.DEVNULL)
        _, value = load_manifest(self.manifest, model=True)
        self.assertEqual([entry["path"] for entry in value["files"]], ["Upper.bin", "nested/part.bin", "weights.bin"])


class StrictHttpTests(unittest.IsolatedAsyncioTestCase):
    async def test_service_without_observer_is_not_ready_and_never_releases(self):
        app = create_app(mode="strict", inference_backend="sglang")
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://service") as client:
            self.assertEqual((await client.get("/health")).status_code, 503)
            response = await client.post("/v1/chat/completions", json=PAYLOAD, headers={"X-Zro-Nonce": "11" * 32})
            self.assertEqual(response.status_code, 503)
            self.assertEqual(response.json()["detail"], "OBSERVATION_UNKNOWN")
            self.assertEqual(app.state.attestations.bundles, {})

    async def test_strict_startup_requires_observer(self):
        app = create_app(mode="strict", inference_backend="sglang")
        with self.assertRaises(ObservationError):
            async with app.router.lifespan_context(app):
                self.fail("Strict app should not start")

    async def test_proxy_rejects_mock_in_strict_mode(self):
        upstream = FastAPI()
        @upstream.post("/v1/chat/completions")
        async def chat():
            return JSONResponse(BODY, headers={"X-Zro-Proof-System": "poc-mock"})
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=upstream), base_url="http://upstream") as upstream_client:
            app = create_proxy_app(mode="strict", upstream_client=upstream_client, trusted={"model_manifest_digest": MODEL_DIGEST, "runtime_manifest_digest": RUNTIME_DIGEST}, verifier_command=[sys.executable, "-c", "print('{}')"])
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://proxy") as client:
                response = await client.post("/v1/chat/completions", json=PAYLOAD, headers={"X-Zro-Nonce": "22" * 32})
                self.assertEqual(response.status_code, 502)
                self.assertNotIn("x-zro-verification", response.headers)

    async def test_strict_proxy_rejects_placeholder_configuration(self):
        app = create_proxy_app(mode="strict", trusted={"model_manifest_digest": "sha256:model", "runtime_manifest_digest": "sha256:runtime"})
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://proxy") as client:
            self.assertEqual((await client.get("/health")).status_code, 503)

    async def test_duplicate_request_keys_are_rejected_before_upstream(self):
        app = create_proxy_app(mode="diagnostic")
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://proxy") as client:
            response = await client.post("/v1/chat/completions", content=b'{"model":"a","model":"b"}', headers={"X-Zro-Nonce": "33" * 32, "Content-Type": "application/json"})
            self.assertEqual(response.status_code, 400)
