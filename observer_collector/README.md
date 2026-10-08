# Zro Observer Collector

2026-10-08 scoped Netlink update: ../018-Scoped-Netlink-Guard.md records the implemented six-hook copied-message BPF LSM guard, proof-bound v4 evidence and signed guard-object pinning. Native and development builds/tests pass; Machine2 has compiled BPF LSM support but no active bpf security module. The canonical unit now requires the guard before worker spawn and native acceptance confirms it blocks startup. Live query enforcement, real-model v4 proof and production acceptance remain blocked; no host boot configuration or other GPU task was changed.

Native runtime dependencies and the current Gloo/Netlink startup blocker are recorded in ../016-Controlled-Runtime-Dependencies.md. controlled-runtime-requirements.txt pins the direct selection; controlled-runtime-linux-cp312.lock fixes the 203 actually installed wheel URLs and SHA-256 hashes for Linux x86_64 CPython 3.12. These are environment artifacts, not a successful real-model observer or independently rebuilt signed release. AF_NETLINK is now allowed only together with the mandatory six-hook guard and active bpf LSM; do not remove the guard, broaden its message policy, or erase baseline errors.

Native-host result on 2026-10-07: Machine2 loads and attaches the raw CO-RE tracepoints with only CAP_BPF/CAP_PERFMON, without readable tracefs. Fifteen component scenarios now pass; the worker capability sets are independently checked as zero and an unowned Unix endpoint is rejected. See ../013-Heartbeat-and-Offline-Request-Identity.md and ../013-Machine2-Heartbeat-Boundary-Matrix.json; 010/011/012 remain historical. This does not complete production, real-model or performance acceptance.

The current 144-byte x86_64 ABI pairs syscall entry and return, preserving operation ID, originating generation, descriptor class and signed return value; successful-byte counts use actual return values, not requested lengths. Unix IPC writes are not counted as ordinary-file writes; unknown write destinations fail closed. The 4096-event overflow fixture tests the userspace queue, not BPF ring saturation. The collector now uses an immutable HASH request gate, kernel callback in-flight counter and explicit consumer drain acknowledgement instead of a fixed delay; the callback barrier alone does not wait for underlying syscalls. kernel-inflight-v2 additionally rejects pending risk mutations at BEGIN/END and cross-boundary returns. Idle worker events retain ownership and a bounded baseline. Write/rename/unlink/external-connect attempts outside the request invalidate observation health and block subsequent strict requests. Twenty repeated boundaries and the idle-write guard passed on Machine2. Listed write/open/rename/unlink/network families now have return metadata; other mutation families are unsupported or out of declared scope, not silently promised. Full HTTP/SP1 faults, real ring saturation, real-model performance and independent customer gates remain incomplete. Do not publish this component build as a production-approved release.


This directory contains the Linux-side collector for the controlled production candidate.

The collector is intentionally split into two layers:

- The eBPF CO-RE program runs in the kernel and emits bounded metadata events.
- The Rust userspace loader attaches those programs, consumes the ring buffer, tracks one request-scoped PID tree, and emits `CoverageEnvelope v2` over a Unix socket.

The collector never receives request or response bodies. It records process lifecycle, write-intent and write metadata, rename/unlink metadata, and network address metadata.

## Build

Required environment:

- Ubuntu 24.04.
- Linux kernel 6.6 or newer.
- Readable `/sys/kernel/btf/vmlinux`.
- `clang`, `bpftool`, `libbpf-dev`, `libelf-dev`, and `pkg-config`.
- The pinned Rust toolchain used by this repository.

Run the controlled build from the repository root:

```text
bash observer_collector/build.sh
```

The build performs this bounded pipeline:

```text
/sys/kernel/btf/vmlinux
        |
        v
bpftool -> bpf/vmlinux.h -> clang -> bpf/zro_observer.bpf.o
                                      |
                                      v
                         cargo build --features ebpf
```

The script prints SHA-256 digests for the collector binary and BPF object. Generated `vmlinux.h` and `*.bpf.o` files are build outputs and are not source-controlled.

## Runtime

Current units require PrivateNetwork=true and a protected ZRO_HOST_NETNS_INODE obtained from the host namespace. AF_UNIX/AF_INET/AF_INET6 are permitted only inside that isolated namespace; only lo and no external routes are accepted. The worker inherits no capabilities or pre-opened network descriptors. Runtime readiness checks cover the process tree and kernel event task/socket namespace identities. Strict clients require network_isolation metadata, not an IP-private-range allowlist. See 015-Controlled-Private-Network.md for deployment examples, the native 18-case/20-boundary component results, preserved failures and remaining real-model gates. worker.json.example and collector.env.example are templates, not production-accepted deployment credentials or releases.

The release binary requires the generated BPF object. Set `ZRO_BPF_OBJECT` when the object is not beside the binary:

```text
ZRO_BPF_OBJECT=/opt/zro-attest/share/zro_observer.bpf.o \
  /opt/zro-attest/bin/zro-observer-collector \
  --socket <runtime-socket-path>
```

At startup the loader:

1. Loads the BPF object through libbpf-rs.
2. Attaches every program in the object.
3. Starts a ring-buffer consumer thread.
4. Reads the BPF loss counter for each request.
5. Rejects the request if loading, attachment, decoding, attribution, heartbeat, or loss accounting is incomplete.

The RPC request lifecycle is deliberately serial:

```text
begin(request_id, request_digest, scope)
        |
        v
periodic heartbeat while inference runs
        |
        v
end(response_digest)
        |
        v
close request admission; wait for BPF callback completion
  |
  v
receive consumer drain acknowledgement
        |
        v
CoverageEnvelope v2 or OBSERVATION_UNKNOWN
```

The first production scope is one worker, one tenant, one non-streaming request at a time. The collector checks Linux `SO_PEERCRED` (kernel-provided Unix-socket peer credentials) to authorize the Gateway UID, while the worker PID is selected and supervised by the collector itself. A fork event adds the child PID only when its parent is already owned. An event from an unowned process creates an integrity failure rather than being ignored.

The production RPC no longer accepts a caller-supplied `root_pid`. The collector starts the supervised worker from `ZRO_WORKER_COMMAND` (a JSON argv array), records the worker PID and `/proc` start time, and owns the request PID tree. The Gateway is authorized independently through the Unix peer UID (`ZRO_GATEWAY_UID`) and socket mode. A missing or exited supervised worker makes strict observation unavailable.

Each owned kernel event carries a kernel-side sequence and request generation. Ownership persists across requests, including idle fork/exit updates. Generation zero uses an independently sequenced, bounded baseline; new requests reset only their request sequence after closing the gate and completing the callback barrier. The in-flight counter is never overwritten by user space. Gaps, replays, baseline risk and lost events fail closed. v2 strict validation additionally requires boundary_barrier_version=kernel-inflight-v2, integer boundary_inflight=0 and boolean boundary_drain_complete=true. Strict requires syscall_abi_version=linux-syscall-v3 for the historical no-Netlink scope or linux-syscall-v4 plus proof-bound netlink_guard evidence for the approved guarded Netlink scope. Missing fields are not defaulted to success. The start timestamp is recorded after admission opens and the end before it closes; drain time is not claimed as covered request time. User-space event counts are not treated as proof of kernel delivery.

## Metadata boundary

The BPF event structure contains:

- Monotonic timestamp, PID, parent PID, event kind, and bounded numeric metadata.
- File write flags and write byte counts.
- IPv4/IPv6 family, address, and port metadata for connect events.
- A kernel-side ring-buffer reservation-loss counter.

It does not read request bodies, response bodies, arbitrary syscall payloads, raw file contents, GPU VRAM, swap, crash dumps, backups, or hostile-root state. A proof over the resulting envelope proves that the envelope satisfies policy; it does not independently prove that a malicious host exposed every real event.

## systemd boundary

`systemd/zro-collector.service` runs the collector as the dedicated `zro-collector` user. It grants `CAP_BPF` and `CAP_PERFMON`, does not grant `CAP_SYS_ADMIN`, restricts communication to Unix sockets, and sets `LimitMEMLOCK=64M` for bounded libbpf map memory. The inference service does not receive eBPF capabilities.

The installed object path is declared explicitly as `/opt/zro-attest/share/zro_observer.bpf.o`. The release package must install the object and binary whose digests appear in the signed release manifest.

## WSL2 status on 2026-10-06

The current WSL2 environment has:

- Ubuntu 24.04.4 LTS.
- Kernel `6.6.87.2-microsoft-standard-WSL2`.
- Readable BTF.
- Installed `bpftool`, `libbpf-dev`, `libelf-dev`, `clang`, and `pkg-config`.
- Unreadable tracefs and insufficient BPF privilege for object loading.

The following checks now pass:

```text
cargo +stable check --locked --manifest-path observer_collector/Cargo.toml
cargo +stable check --locked --features ebpf --manifest-path observer_collector/Cargo.toml
cargo +stable fmt --manifest-path observer_collector/Cargo.toml -- --check
bash observer_collector/build.sh
```

The real attach attempt returns `EPERM` from `bpf_object__probe_loading`. The collector reports `OBSERVER_UNAVAILABLE` and does not emit an envelope. This is the correct fail-closed result, but it is not production kernel-observation acceptance. Final acceptance requires a dedicated Ubuntu 24.04 host with the required BPF permissions and the Linux integration matrix.

2026-10-07 native update: 013 records successful real kernel component coverage, not a complete production deployment. 014-Controlled-Model-Runtime-Readiness.md records the real-model startup blocker. A non-root, zero-capability worker-profile probe confirms AF_UNIX and denies AF_INET/AF_INET6; the installed SGLang default port helper fails under that profile. Effective systemd properties are read while the process is alive. The experiment stopped only its own unit and released the shared lock. That AF_UNIX-only profile is historical. The subsequently approved and implemented private-loopback profile permits AF_INET/AF_INET6 only inside a distinct namespace; see 015-Controlled-Private-Network.md for current native evidence and the still-blocked real-model gates.
