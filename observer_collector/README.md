# Zro Observer Collector

Linux-side kernel telemetry collector for Zro-Attest. It splits observation into two isolated layers:

- **Kernel eBPF Layer (`bpf/`):** CO-RE tracepoints (`zro_observer.bpf.c`) and a 6-hook BPF LSM Netlink guard (`zro_netlink_guard.bpf.c`).
- **Userspace Loader (`src/`):** Rust daemon that attaches BPF programs, drains the ring buffer, supervises the request-scoped worker PID tree, and emits `CoverageEnvelope v2` over a Unix-domain socket.

The collector never reads request prompts or model response bodies; it records only process lifecycle, file-write/rename/unlink metadata, and network-address metadata.

## Build Requirements

- Ubuntu 24.04 (Linux kernel `>= 6.6`) with readable `/sys/kernel/btf/vmlinux`
- `clang`, `bpftool`, `libbpf-dev`, `libelf-dev`, `pkg-config`, and stable Rust toolchain

```bash
cargo test --locked --manifest-path observer_collector/Cargo.toml
bash observer_collector/build.sh
```

`build.sh` compiles the eBPF CO-RE objects against `/sys/kernel/btf/vmlinux` and prints SHA-256 digests for the collector binary and BPF artifacts.

## Request Boundary & ABI

```text
Gateway (Unix socket, SO_PEERCRED UID verified)
   |
   +--> begin request (close gate -> callback barrier -> drain ack)
   +--> supervised worker executes inside PrivateNetwork=true (lo-only)
   +--> end request (drain ack -> emit CoverageEnvelope v2 or OBSERVATION_UNKNOWN)
```

- **144-byte x86_64 Syscall ABI:** Pairs syscall entry and return with originating generation, descriptor class, and signed return value (`linux-syscall-v3` or guarded `linux-syscall-v4`).
- **Fail-Closed Guarantees:** Ring-buffer loss, sequence gaps, unowned process events, or out-of-window mutations invalidate strict observation (`OBSERVATION_UNKNOWN`).
- **systemd Hardening (`systemd/`):** Dedicated `zro-collector` user with minimal `CAP_BPF` and `CAP_PERFMON` (no `CAP_SYS_ADMIN`), `PrivateNetwork=true`, `ProtectSystem=strict`, `NoNewPrivileges=true`, `MemoryDenyWriteExecute=true`, and `LimitMEMLOCK=64M`.
