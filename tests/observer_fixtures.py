from __future__ import annotations

from audit_harness.provider import CoverageEnvelope
from zro_attest.canonical import response_commitment


def complete_coverage(request_digest: str, body: dict, *, network: int = 0) -> dict:
    return CoverageEnvelope(
        observer_version="observer-envelope-v2", request_id="test-request", tracee_pid_set=(100,),
        monotonic_start=1.0, monotonic_end=2.0, sequence_start=0, sequence_end=2,
        dropped_reasons=(), coverage_scope=("linux-request-v1",), event_source="ebpf-co-re",
        heartbeat_count=1, collector_version="test", kernel_release="test", btf_fingerprint="test",
        request_digest=request_digest, response_digest=response_commitment(body),
        event_counts=(("network_connect", network),), collector_binary_digest="sha256:" + "0" * 64,
        worker_pid=100, worker_start_time=1, worker_generation="test-worker",
        boundary_barrier_version="kernel-inflight-v2", boundary_inflight=0, boundary_drain_complete=True,
        syscall_abi_version="linux-syscall-v3", pending_mutations_at_end=0,
        network_isolation={"version":"private-loopback-v1", "namespace_inode":2, "host_namespace_inode":1, "interfaces":["lo"], "non_loopback_routes":0, "inherited_fds_closed":True},
    ).as_dict()
