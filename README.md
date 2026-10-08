# Project Zro-Attest PoC

2026-10-08 scoped Netlink update: 018-Scoped-Netlink-Guard.md records the implemented six-hook copied-message BPF LSM guard, proof-bound v4 evidence and signed guard-object pinning. Native and development builds/tests pass; Machine2 has compiled BPF LSM support but no active bpf security module. The canonical unit now requires the guard before worker spawn and native acceptance confirms it blocks startup. Live query enforcement, real-model v4 proof and production acceptance remain blocked; no host boot configuration or other GPU task was changed.

Customer third-party verification: see 017-Customer-Third-Party-Verification.md for primary-source research, the distinction between policy-audit proof and model-computation proof, current Core-format compatibility gaps, and privacy-preserving independent verification. No public proof website, blockchain submission or third-party request upload is integrated. The existing offline verifier remains the approved customer verification direction; a valid audit proof is not a certificate of hardware erasure or model-answer correctness.

2026-10-07 controlled-runtime update: an independent native SGLang 0.5.19 environment installs consistently with 203 digest-pinned wheel artifacts, the ten engineering-model files match, and a zero-capability CUDA 2x2 computation succeeds under the unchanged protection profile. The default compiler-cache /home failure is fixed by bounded runtime paths and source-bytecode suppression. Actual SGLang startup remains blocked on Machine2 because Gloo interface discovery requires Netlink and the host has no active bpf LSM for the approved guard. See 016-Controlled-Runtime-Dependencies.md and its separate original/retest/diagnostic reports.

2026-10-07 private-network update: the approved loopback-only namespace passed native Machine2 checks, all 18 kernel component scenarios, 20 repeated boundaries and real SP1 network-evidence tampering rejection. Gateway transport remains a pathname Unix socket; SGLang TCP is confined to a separate network namespace with only lo and no external routes. The collector now retains linux-syscall-v3 for the historical scope and adds linux-syscall-v4 for the approved guarded Netlink query scope. See 015-Controlled-Private-Network.md and its JSON evidence. A supervised real-SGLang Unix front end is implemented and unit-tested, but has not run a native model. Existing checked native environments lack a live bpf LSM guard; full model, performance, signed-release and independent customer gates remain BLOCKED.

2026-10-07 native Linux update: Machine2 passed eight observer component scenarios, 20 repeated request boundaries and a request-external write rejection check. The collector now closes admission, waits for BPF callbacks, receives a ring-buffer drain acknowledgement and keeps a bounded idle baseline. See 011-Machine2-Request-Boundary-Acceptance.md and its metadata-only JSON report. Historical two-directory reproducibility is recorded in 010 for the previous revision, not the current artifacts. This is not production acceptance: successful-return/full-family syscall coverage, pending-syscall attribution, real-model HTTP/SP1 faults, performance and customer-independent release validation remain pending. Strict Unix-collector deployments require ZRO_WORKER_SOCKET and cannot call an external SGLang endpoint. Remote connections always use headless CLI.


This repository implements a controlled Zro verifiable zero-retention prototype. The v0.5.0 protocol binds request/response fingerprints, the complete coverage-envelope fingerprint, audit input, and validity window to the SP1 public commitment. This is not proof of truthful observation or hardware-level erasure.

For the approved 2026-10-06 roadmap, evidence, implementation status, and remaining boundaries, see `002-PoC-Hardening.md`. The recommended complete observer design is in `006-Complete-Observer-Plan.md`; the implemented controlled-production boundary is in `007-Controlled-Production-Implementation.md`.

Service and proxy default to strict mode. Strict service startup requires real manifests, SP1, SGLang, and an independently configured audit provider. No production-accepted Linux request observer is shipped yet, so the default service intentionally refuses startup rather than substituting zero-valued counters. Mock v0.3.0 requires `ZRO_MODE=diagnostic`; the proxy labels it `diagnostic`, never `verified`.

New checks:

- `python scripts/check_linux_observer.py`: read-only Linux feasibility assessment; exit 2 means incomplete observation.
- `python scripts/run_hardening_acceptance.py`: real v0.4 proof, verifier tampering, and guest negative cases. Protocol pass still exits 2 while the complete observer is unavailable.
- `python scripts/check_docker_runtime.py`: actual non-root/read-only/tmpfs, memory/process limits, no swap/core dumps, dropped capabilities, and isolated-network checks for a small runtime probe, not GPU inference deployment.

The HTTP runtime uses one serial execution lane, four waiting slots, ten-second body/admission limits, a 300-second execution deadline, and a 240-second proof CLI deadline. Its proof cache also has a 32 MiB encoded-content budget. Run one application worker. Strict HTTP proof cancellation is Linux-native; Windows-to-WSL launchers are rejected because terminating the launcher does not establish Linux process-tree cleanup. Standalone controlled CLI demos support direct WSL execution with a 300-second CLI deadline.

Response fingerprints use the documented type-tagged encoding, not an implied JSON standard. Model manifests cover actual local files; runtime manifests declare intended policy, not measured runtime truth.

```text
[model files] -> [model manifest] -> [trusted digest]
                                      |
[mock response] -> [runtime/audit metadata] -> [fail-closed verifier]
```

The strict code verifies the policy program and request/response bindings. It does not establish collector truthfulness or protection against host tampering.

Run: `python -m unittest discover -s tests -v`

The next milestone is a complete independent Linux observer for the real request path. Protocol verification and observer completeness remain separate acceptance gates.

## Controlled Production Observer

The production candidate selects an independent Unix-socket collector with `ZRO_COLLECTOR_SOCKET`. Strict mode requires `observer-envelope-v2`, the `ebpf-co-re` event source, zero dropped events, and a collector digest matching `ZRO_TRUSTED_COLLECTOR_DIGEST`. If the socket or Linux observer is unavailable, strict mode returns `OBSERVATION_UNKNOWN` instead of falling back to `strace` or zero-valued counters.

```text
ZRO_COLLECTOR_SOCKET -> UnixCollectorProvider -> CoverageEnvelope v2
                                                   |
                                                   v
                                      trusted digest + SP1 proof
                                                   |
                                                   v
                                           response release
```

`post-audit` returns a diagnostic response first and never emits `verified`. It is a measurement mode, not a strict zero-retention guarantee.

Build the Linux-side observer on the controlled Ubuntu host with `bash observer_collector/build.sh`. The script requires BTF, a runnable `bpftool`, `clang`, libbpf/libelf development files, and the configured Rust toolchain. The current WSL2 environment now builds the CO-RE object and Rust loader, but the real attach returns `EPERM`; WSL2 must not be used as production eBPF evidence.

Create and verify a signed offline release manifest with `scripts/gen_release_manifest.py` and `scripts/verify_release_manifest.py`. Include the collector, SP1 guest/host, offline verifier, dependency lockfiles, reproducible build instructions, coverage declaration, and known limitations.

The production release format is `release-manifest-v2`. It keeps the legacy `files` map for compatibility and additionally records required artifact roles, build toolchain metadata, lockfiles, observer version, and the BPF object digest.

Run the real observer matrix only on a dedicated Linux host:

```text
python scripts/run_linux_observer_matrix.py --report observer-matrix.json
```

`scripts/run_acceptance.py` is the PoC gate. Real kernel acceptance is reported separately as `PRODUCTION_ACCEPTANCE: PASS`; WSL2 compilation or an attach failure is not production evidence.
## Phase 1 HTTP Concepts

The following examples describe legacy diagnostics. Set `ZRO_MODE=diagnostic` explicitly; they do not establish v0.4 strict observation guarantees.

- HTTP request: the client asks the service to perform an operation.
- HTTP response: the service returns a body plus metadata headers.
- Attestation bundle: a structured record that links the response session, audit summary, and proof identifier.
- Fail closed: if required evidence is missing or inconsistent, the proxy rejects the response instead of guessing that it is safe.

Run the service with:

```text
uvicorn inference_service.app:app --host 127.0.0.1 --port 8000
```

The diagnostic backend remains `poc-mock`. Strict mode uses SP1 6.8.1 and additionally requires independent observation and real manifests.
## Request Binding Basics

A nonce is a one-time random challenge. The request commitment is a SHA-256 fingerprint of the request payload plus that nonce. The proxy compares both values so a response for one request cannot be replayed for another.

The `poc-mock` status is intentionally diagnostic. In SP1 mode, the service calls the Rust prover and the proxy trusts only an independent Rust verifier result.
## Runtime Boundary Demo

The `Dockerfile` runs as a non-root user with a read-only root filesystem when started with `--read-only` and a writable `/tmp` `tmpfs` mount. The environment variables `ZRO_POC_FORCE_DISK_WRITE=1`, `ZRO_POC_FORCE_EGRESS_VIOLATION=1`, `ZRO_POC_FORCE_REQUEST_LOG=1`, and `ZRO_POC_FORCE_RESPONSE_LOG=1` inject deterministic audit violations for demonstrations.

Container verification requires a running Docker Linux engine. The current code has not claimed a container result when that daemon is unavailable.
## SP1 Proof Backend

The repository now contains a real SP1 v6.8.1 guest, JSON stdin/stdout CLI, and verifier adapter under `proof_service/`.

```text
AuditInput -> SP1 guest policy assertions -> PublicCommitment -> SP1 proof -> verifier
```

The guest proves policy satisfaction for the supplied audit input. It does not prove that the audit collector observed reality. Run the backend in WSL2 after installing `sp1up`:

```text
cargo +succinct check --locked --manifest-path proof_service/Cargo.toml
cargo +succinct run --release --manifest-path proof_service/Cargo.toml -p proof-host
```

The CLI accepts versioned `AuditInput` JSON and emits a v0.3.0 proof bundle. The Python service can select it with `ZRO_PROOF_BACKEND=sp1`; unit tests keep `poc-mock` as the default fast backend.
## Fail-Closed HTTP Proxy

The HTTP proxy is implemented in `proxy/app.py`. It forwards a non-streaming request, fetches the attestation bundle, verifies the mock or real SP1 evidence, and only then releases the upstream response body.

```text
Client -> proxy -> inference service
             |
             +--> fetch bundle
             +--> verify proof and request binding
             +--> release only after success
```

Run it with:

```text
uvicorn proxy.app:app --host 127.0.0.1 --port 8100
```

For the real local SGLang plus SP1 path, configure the proxy with `ZRO_UPSTREAM_URL=http://127.0.0.1:8001` and `ZRO_UPSTREAM_TIMEOUT_SECONDS=900`. The long timeout is required because proving and independent verification are deliberately synchronous in this PoC. The proxy uses `trust_env=False` for its local HTTP client so a desktop Clash or corporate proxy cannot intercept loopback traffic.
## Independent Audit Harness

The repository now includes a separate observer under `audit_harness/`. It launches a probe in a temporary sandbox and records filesystem writes, explicit egress markers, and sensitive-body markers without importing the inference service's internal audit state.

Run the deterministic demo:

```text
python scripts/run_demo.py
```

Expected result:

```text
safe    | PASS
 disk   | REJECT
 egress  | REJECT
 logging | REJECT
```

This collector is intentionally best-effort. It demonstrates the trust boundary and produces external evidence for the PoC; it is not a kernel-level monitor and cannot prove that arbitrary network traffic, swap, crash dumps, GPU memory, or a malicious root administrator are absent. The next POC step is to feed this external observation into the SP1 `AuditInput` path and verify the Docker runtime with a real Linux engine.

## Docker Runtime Check

P7 is validated by `scripts/check_docker_runtime.py`. The check builds the image, starts it as the image's non-root user with a read-only root filesystem and a writable `/tmp` tmpfs, then requires root writes to fail while `/tmp` writes succeed.

```text
python scripts/check_docker_runtime.py
```

If Docker Desktop's Linux engine is unavailable, the command exits with `2` and reports `BLOCKED`; that is an environment prerequisite failure, not a passing runtime result.

## External Audit to SP1 Demo

`scripts/run_sp1_external_demo.py` is the bridge between the independent observer and the real SP1 path. It collects an external observation, converts only the observed policy fields into `AuditInput`, and invokes the configured SP1 host CLI.

Set `ZRO_SP1_PROOF_COMMAND` to a JSON string array for the Rust host command, then run:

```text
python scripts/run_sp1_external_demo.py safe
python scripts/run_sp1_external_demo.py disk
```

The safe case must print `SP1_READY`. The disk, egress, and logging cases must print `SP1_REJECTED`. Without the command variable the script exits with `2`, because no proof backend is configured.

The external-audit-to-SP1 bridge has a second fail-closed guard: if external evidence contains a policy violation but a misconfigured backend returns `ready`, the Python demo rejects that result instead of releasing it. The final acceptance uses the already-built release SP1 host binary through WSL, so it avoids repeated Cargo startup and compilation.

## Final Acceptance Demo

Once the release SP1 host binary exists and Docker Desktop's Linux engine is running, execute the complete P8 acceptance flow with one command:

```text
python scripts/run_acceptance.py
```

The command runs the Python suite, the independent observer matrix, real SP1 safe and violation cases, and the Docker non-root/read-only/tmpfs check. It prints `ACCEPTANCE: PASS` only when every stage succeeds.

## Verified Acceptance Result

The complete flow is now executable with:

```text
python scripts/run_acceptance.py
```

The verified run returned:

```text
ACCEPTANCE: PASS
```

This result covers the Python tests, independent external audit matrix, real release SP1 safe/violation paths, and Docker non-root/read-only/tmpfs runtime checks. It is a controlled-environment PoC result, not a production zero-retention guarantee.

## SGLang Inference Backend

The inference service can now use a real SGLang OpenAI-compatible server while keeping the existing mock backend for fast tests.

```text
ZRO_INFERENCE_BACKEND=sglang
ZRO_MODE=diagnostic
ZRO_SGLANG_URL=http://127.0.0.1:30000
ZRO_SGLANG_MODEL=your-served-model-name
ZRO_SGLANG_TIMEOUT_SECONDS=120
uvicorn inference_service.app:app --host 127.0.0.1 --port 8000
```

Diagnostic mode preserves the SGLang response and attaches mock metadata; the proxy performs consistency checks only. Strict mode requires an independent observer to wrap the request and supply complete bound evidence before producing and verifying a real proof.

The verified local runtime on 2026-10-06 used SGLang 0.5.19, Qwen2.5-0.5B-Instruct, an RTX 5090, and SP1 6.8.1.
For the RTX 5090 WSL2 runtime, start SGLang with the repository launcher so the compiler and GPU architecture are deterministic:

```text
wsl.exe -e bash <workspace>/scripts/run_sglang_wsl.sh
```

The launcher pins CUDA 13.0 nvcc, FLASHINFER_CUDA_ARCH_LIST=12.0f, loopback binding, Torch-native attention, PyTorch sampling, disabled Radix cache, and disabled CUDA Graphs. The CUDA 12.0 system compiler is incompatible with the installed FlashInfer JIT flags and must not be used for this runtime.
 The historical PoC gateway returned real model content with `proof_status=ready`; its then-current proxy returned `X-Zro-Verification: verified`. This is not a v0.5 controlled-production result; a separately launched SGLang server cannot satisfy the current collector-owned Unix-worker strict boundary. This is controlled PoC evidence, not a production guarantee that model data cannot remain in GPU memory, drivers, swap, crash dumps, or hardware.

For the first zero-retention experiment, keep SGLang conservative: use `stream=false`, disable prefix/Radix cache, do not enable LMCache or other external KV cache, avoid session-shared caches, and do not log request or response bodies. These settings reduce reuse and persistence paths; they do not prove that GPU memory or every driver-level buffer has been erased.

```text
Client
  |
  v
Python attestation gateway
  |
  +--> SGLang /v1/chat/completions
  +--> external audit evidence
  +--> SP1 proof bundle
  |
  v
fail-closed proxy releases the real SGLang response
```

SGLang references:

- OpenAI-compatible API and quickstart: https://github.com/sgl-project/sglang/blob/main/docs/docs/get-started/quickstart.mdx
- Server arguments, including `--disable-radix-cache`: https://sglang.org/zh/advanced_features/server_arguments
- Session radix cache behavior: https://github.com/sgl-project/sglang/blob/main/docs/docs/advanced_features/session_radix_cache.mdx


## v0.5 Native Components and Offline Delivery

Controlled real-model startup is blocked by a measured runtime conflict. See 014-Controlled-Model-Runtime-Readiness.md and 014-Machine2-Runtime-Preflight.json. The current SGLang default HTTP/TCP bootstrap does not fit the approved AF_UNIX-only worker profile: its pinned default port helper fails with EAFNOSUPPORT on the native host. No model inference ran and no permissions were widened. scripts/check_controlled_runtime.py separates metadata inventory from a limited sandbox probe; neither is production acceptance. A private-loopback design is proposed for explicit approval, not deployed.

See 012-Syscall-Returns-and-Customer-Verification.md for What/Why/How and 013-Heartbeat-and-Offline-Request-Identity.md for the final results. Machine2 passed fifteen real kernel component scenarios and twenty repeated request boundaries. The new 128-byte x86_64 ABI pairs syscall entry/return, counts actual successful bytes, distinguishes Unix IPC from file retention, and rejects pending/cross-boundary mutation uncertainty. Strict requires kernel-inflight-v2 and linux-syscall-v2.

Real SP1 proving/verification binds the native envelope fingerprint; both simple substitution and substitution with recomputed outer digests fail. Evidence: 013-Machine2-Heartbeat-Boundary-Matrix.json and 013-SP1-Coverage-Binding.json; 012 remains historical. Test model/runtime digests in this component proof are placeholders, not evidence of real model execution.

The 200-request lightweight Unix fixture benchmark failed: p99 +1681.60%, collector CPU 7.96% of one logical CPU. Complete envelopes had zero loss. This is not a real-model benchmark and must not be relabeled as one; production remains BLOCKED pending the controlled real model, full HTTP/SP1 faults, customer request set, formal keys and independent customer verification.

Build the complete deterministic Python verifier code archive with python scripts/build_offline_verifier.py --output /release/offline-verifier.pyz. Run it outside the checkout using python -I /release/offline-verifier.pyz; it exposes the same arguments as scripts/verify_evidence_pack.py. Customer-controlled Python and pinned cryptography remain runtime prerequisites, not part of the archive digest. Sign the archive itself as the offline-verifier artifact, alongside the other eight required roles; do not sign only a thin entry script.

The offline evidence CLI verifies customer-pinned Ed25519 signatures, every artifact digest, guest and collector identities, request/response/coverage/audit commitments, complete observation and actual SP1 proof. It does not claim an independent customer environment. Request/response inputs remain customer-owned and never enter the metadata evidence pack. Legacy strict 0.4 proofs are intentionally incompatible with 0.5; rebuild guest/host and update all verification clients together.

Offline verification additionally requires --expected-nonce retained from the original customer request, not copied from the evidence. This distinguishes repeated identical request bodies and prevents a bundle from choosing its own freshness challenge. Fresh-response authorization expires after at most 300 seconds; offline means no vendor API dependency, not unlimited certificate validity.
