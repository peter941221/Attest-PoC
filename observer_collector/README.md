# Zro Observer Collector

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

The release binary requires the generated BPF object. Set `ZRO_BPF_OBJECT` when the object is not beside the binary:

```text
ZRO_BPF_OBJECT=/opt/zro-attest/share/zro_observer.bpf.o \
  /opt/zro-attest/bin/zro-observer-collector \
  --socket /run/zro-attest/collector.sock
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
drain delayed ring-buffer events
        |
        v
CoverageEnvelope v2 or OBSERVATION_UNKNOWN
```

The first production scope is one worker, one tenant, one non-streaming request at a time. The collector checks Linux `SO_PEERCRED` (kernel-provided Unix-socket peer credentials) to authorize the Gateway UID, while the worker PID is selected and supervised by the collector itself. A fork event adds the child PID only when its parent is already owned. An event from an unowned process creates an integrity failure rather than being ignored.

The production RPC no longer accepts a caller-supplied `root_pid`. The collector starts the supervised worker from `ZRO_WORKER_COMMAND` (a JSON argv array), records the worker PID and `/proc` start time, and owns the request PID tree. The Gateway is authorized independently through the Unix peer UID (`ZRO_GATEWAY_UID`) and socket mode. A missing or exited supervised worker makes strict observation unavailable.

Each filtered kernel event carries a kernel-side sequence and request generation. The collector resets the bounded request sequence at `begin`, rejects gaps and replays, and reports `sequence_gap_count` and `dropped_events` in `CoverageEnvelope v2`. User-space event counts are not treated as proof of kernel delivery.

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
