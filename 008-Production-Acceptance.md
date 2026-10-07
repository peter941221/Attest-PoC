# Zro-Attest Controlled Production Acceptance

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
