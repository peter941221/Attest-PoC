# Zro-Attest Controlled Production Acceptance

2026-10-07 gate update: an eight-case native-observer-component PASS is not a full HTTP/SP1 matrix. The gate separately requires --strict-http-matrix-report (or ZRO_STRICT_HTTP_MATRIX_REPORT), ZRO_BENCHMARK_REPORT and ZRO_CUSTOMER_VERIFICATION_REPORT. The full matrix must contain every required scenario and actual HTTP/SP1/body-release outcomes; benchmark fields must meet numeric thresholds and completeness; customer evidence must include pinned-key, artifact and proof checks plus all tamper negatives. All three reports must carry the same experiment_identity (source revision, kernel/BTF, collector/BPF, model and runtime identities). Missing inputs remain BLOCKED. These operational reports are not hardware attestation or proof of a truthful hostile host.

The release-manifest-v2 CLI now requires all nine production artifact roles and pinned public-key verification of every file, exactly once. Three-role v2 draft packages no longer pass the production CLI. See 010-Machine2-Native-Observer-Acceptance.md for the historical component/reproducibility evidence and 011-Machine2-Request-Boundary-Acceptance.md for the newer callback barrier and idle-baseline checks. The latest matrix adds twenty repeated boundaries and a background-write rejection guard, but still reports native-observer-component and full_production_matrix_complete=false. Callback completion is not underlying syscall-return completion. Missing kernel-inflight-v1 barrier fields now block strict v2 validation.


This document separates three claims that must not be conflated:

```text
PoC acceptance
  = protocol, proof binding, and synthetic failure semantics pass

Linux observer acceptance
  = real eBPF CO-RE programs load, attach, and deliver events

Customer release acceptance
  = signed artifacts and evidence can be verified offline
```

## What changed

The production observer now treats the collector as the owner of the inference worker. The Gateway sends `begin(request_id, request_digest, scope)` without a caller-supplied PID. The collector starts the worker from `ZRO_WORKER_COMMAND`, records its PID and `/proc` start time, filters events to the owned process tree, and returns `OBSERVATION_UNKNOWN` if the worker or event stream becomes incomplete.

Each kernel event has a kernel-side sequence and request generation. A sequence gap, replay, malformed event, ring-buffer loss, worker exit, or heartbeat timeout prevents a strict response from being released.

## Linux host prerequisites

- Ubuntu 24.04.
- Linux kernel 6.6 or newer.
- Readable `/sys/kernel/btf/vmlinux`.
- `clang`, `bpftool`, `libbpf-dev`, `libelf-dev`, and `pkg-config`.
- A systemd service account with `CAP_BPF` and `CAP_PERFMON` only.
- A dedicated Gateway UID configured through `ZRO_GATEWAY_UID`.

WSL2 is a build and protocol-test environment. It is not production eBPF evidence when `bpf_object__probe_loading` returns `EPERM`.

## Build and status checks

```text
bash observer_collector/build.sh

ZRO_BPF_OBJECT=/opt/zro-attest/share/zro_observer.bpf.o \
ZRO_WORKER_COMMAND='["/opt/zro-attest/bin/inference-worker","--port","18080"]' \
ZRO_GATEWAY_UID=1001 \
/opt/zro-attest/bin/zro-observer-collector \
  --socket /run/zro-attest/collector.sock
```

The status response distinguishes static capability from usable production state:

```text
capability_available
loader_ready
worker_ready
production_usable
```

Strict mode requires `production_usable=true`. BTF or object availability alone is not sufficient.

## Real observer matrix

Run on the dedicated Linux host:

```text
python scripts/run_linux_observer_matrix.py \
  --collector observer_collector/target/release/zro-observer-collector \
  --bpf-object observer_collector/bpf/zro_observer.bpf.o \
  --report observer-matrix.json
```

Expected result:

```text
safe/fork       -> PASS
disk/egress     -> POLICY_REJECTED
observer faults -> OBSERVATION_UNKNOWN
```

The matrix stores only status, event counts, sequence metadata, and digests. It does not store request or response bodies.

## Customer trust model

The customer receives:

- Signed `release-manifest-v2`.
- Collector binary and BPF CO-RE object.
- SP1 guest/host and offline verifier.
- Dependency lockfiles and reproducible build instructions.
- Coverage declaration and known limitations.
- Evidence envelope and proof bundle without request/response bodies.

The customer verifies the chain locally:

```text
fixed public key
      |
      v
Ed25519 manifest signature
      |
      v
SHA-256 artifact digests
      |
      v
CoverageEnvelope v2
      |
      v
SP1 proof and request/response binding
```

This proves artifact identity and logical consistency. It does not turn a hostile root, compromised kernel, GPU memory, swap, crash dump, backup, or side channel into a solved problem.

For a customer-pinned key, the offline verifier is invoked with `--expected-public-key-fingerprint sha256:<public-key-digest>`. It rejects a signed manifest whose embedded fingerprint does not match the supplied public key or the customer-pinned value.

## Production gate

The existing `scripts/run_acceptance.py` remains the cross-platform PoC gate. It must not be renamed or interpreted as real kernel acceptance.

The production gate is complete only when all conditions hold:

- Real Linux BPF load and attach succeed.
- Supervised worker is alive and its PID tree is covered.
- Safe matrix cases produce complete v2 envelopes.
- Loss, gap, replay, timeout, and restart cases fail closed.
- p99 latency increase is no more than 10 percent.
- Collector CPU overhead is no more than 5 percent.
- Signed release manifest and offline verifier pass all positive and negative tests.

The final marker is:

```text
PRODUCTION_ACCEPTANCE: PASS
```

The orchestration entrypoint is:

```text
python scripts/run_production_acceptance.py --report production-acceptance.json
```

On Windows or WSL2 without BPF load permission it intentionally reports `PRODUCTION_ACCEPTANCE: BLOCKED` or `FAIL`; it never converts a build-only result into a production pass.

2026-10-07 v0.5 更新：012-Syscall-Returns-and-Customer-Verification.md 和两份 012 JSON 记录初次 v0.5 组件证据。真实 syscall entry/return、描述符分类、14 场景/20 边界和 SP1 覆盖包承诺绑定已通过组件检查。200 次轻量 Unix 样本性能未通过；真实模型、完整 HTTP/SP1 故障、ring saturation、正式客户密钥和客户独立验证仍缺少验收。旧 0.4 strict proof 不再被 0.5 客户端接受。生产状态保持 BLOCKED，不把组件 PASS 当作生产 PASS。

最终更新见 013-Heartbeat-and-Offline-Request-Identity.md：15 个原生组件场景、迟到心跳超时保留、同连接心跳排空、客户 expected-nonce 和最新真实 SP1 绑定通过；轻量样本性能仍 FAIL（p99 +1681.60%，单核 CPU 7.96%），生产保持 BLOCKED。

2026-10-07 runtime prerequisite update: 014-Controlled-Model-Runtime-Readiness.md and 014-Machine2-Runtime-Preflight.json record a limited isolation probe, not PRODUCTION_ACCEPTANCE. The SGLang default TCP/HTTP path is incompatible with the unchanged AF_UNIX-only worker profile. Real inference did not run; model dependencies and project files remain unprepared in the checked environment. Private-loopback isolation awaits explicit approval. Full HTTP/SP1 faults, real-model performance, formal keys and independent customer verification remain mandatory.
