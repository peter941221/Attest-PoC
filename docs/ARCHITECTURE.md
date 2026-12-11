# Zro-Attest Architecture (`v0.5.0`)

## 1. Design Principles

1. **Fail-Closed by Default:** Services refuse to return `verified` when manifests, observer sockets, or cryptographic commitments are missing or stale (`OBSERVATION_UNKNOWN` / `POLICY_REJECTED`). Mock mode requires explicit `ZRO_MODE=diagnostic` and always labels responses `diagnostic`.
2. **Separation of Control & Telemetry:** The inference gateway communicates with the supervised worker over bounded Unix-domain HTTP while an independent Rust collector owns the worker process tree and observes syscalls out-of-band.
3. **Zero Payload Exposure:** Kernel telemetry records monotonic timestamps, PIDs, syscall classes, descriptor families, and byte counts. Request prompts and model completions never enter the eBPF ring buffer or metadata evidence packs.

## 2. Protocol & Verification Flow

```text
+-------------------+       +-------------------+       +------------------------+
|  Client / Proxy   | ----> |  Inference        | ----> |  Supervised Worker     |
|  - Fresh Nonce    |       |  Gateway          |       |  - PrivateNetwork=true |
|  - Expected Digests       |  (Unix Socket)    |       |  - lo-only, Zero Caps  |
+-------------------+       +-------------------+       +------------------------+
         ^                            |                              |
         |                            v                              | eBPF Tracepoints
         |                  +-------------------+                    | & BPF LSM Guard
         |                  |  SP1 Proof Host   | <------------------+
         |                  |  (v0.5.0 Guest)   |    CoverageEnvelope v2
         |                  +-------------------+    (144-byte syscall ABI)
         |                            |
         +----------------------------+
             Signed Evidence Pack + SP1 Proof
```

## 3. Security Controls Implemented

- **144-Byte Syscall ABI (`linux-syscall-v3` / `v4`):** Pairs syscall entry and return with originating generation IDs, preventing pending-syscall ambiguity or cross-boundary mutation attribution.
- **Scoped Netlink Guard (`zro_netlink_guard.bpf.c`):** Six BPF LSM hooks restrict `AF_NETLINK` to `NETLINK_ROUTE` kernel-targeted `RTM_GETLINK` / `RTM_GETADDR` queries for runtime interface discovery while blocking external network routes.
- **Anti-Replay & Freshness:** Customers retain `--expected-nonce` locally rather than trusting bundle-supplied nonces. Authorization windows expire after `<= 300 s`.
- **PID Reuse Protection:** Worker supervision tracks `pidfd` + `/proc` start-time identity up to bounded capacity, preventing stale-PID signaling.

## 4. Repository Layout

| Path | Responsibility |
| :--- | :--- |
| `zro_attest/` | Canonical hashing, release manifests, audit v4/v5 structures, network-isolation checks, offline evidence CLI |
| `inference_service/` | FastAPI gateway, supervised worker launcher, SGLang client adapter |
| `proxy/` | Fail-closed verification proxy enforcing proof, freshness, and digest checks |
| `observer_collector/` | Rust eBPF CO-RE loader, BPF LSM Netlink guard, systemd hardening templates |
| `proof_service/` | SP1 `6.8.1` Rust workspace (`proof-types`, `proof-program`, `proof-host`) |
| `audit_harness/` | Collector providers and Linux feasibility / strace probes |
| `scripts/` | Manifest generators, offline `.pyz` builder, acceptance & Docker runtime checks |
| `tests/` | 200 unit and integration tests covering protocol tampering, proxy fail-closed gates, and worker isolation |
