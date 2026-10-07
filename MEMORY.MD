# Project memory for the PRD review
# MEMORY.MD

2026-10-05: Reviewed docs/001-PRD.txt against Docker tmpfs, RISC Zero, vLLM, NVIDIA Trusted Computing, Apple PCC, Privatemode and Tinfoil sources. Key invariant: zkVM proves the supplied audit input satisfies policy; it does not prove the audit input is truthful. The PRD now requires fail-closed proof handling, request/nonce binding, separate model manifest and artifact digests, explicit swap/cache/log limits, and a production-boundary disclaimer. ASCII tables are rendered with aligned text fences.

2026-10-05: Started implementation with a Python standard-library verification core. Added deterministic SHA-256 file hashing and Merkle-root construction in zro_attest/manifest.py, audit summary and digest helpers in zro_attest/protocol.py, mock response metadata in inference_service/service.py, and fail-closed header verification in proxy/verifier.py. Added manifest generator entrypoints under scripts/ and six behavior tests under tests/. All tests pass with python -m unittest discover -s tests -v; this milestone intentionally does not claim cryptographic proof validity or collector truthfulness.

2026-10-07: Implemented the controlled production observer boundary. CoverageEnvelope v2 now records dropped events, kernel sequence gaps, supervised worker identity, worker start time, and worker generation. The Python Unix provider no longer submits Gateway PID as root_pid; the Rust collector owns the worker through a JSON argv command in ZRO_WORKER_COMMAND, filters events with BPF request-control/owned-PID maps, validates kernel-side sequence and generation, and authorizes the Gateway UID through ZRO_GATEWAY_UID. Added Linux-only real observer matrix and benchmark entrypoints; they return BLOCKED rather than passing when the host cannot attach eBPF. Release manifests default to signed release-manifest-v2 with artifact roles, required artifacts, toolchain metadata, lockfiles, and BPF object coverage. Windows Python regression remains 111 tests passing; WSL2 compiles the updated collector and CO-RE object, but its EPERM attach result remains a production-host blocker.
2026-10-05: Phase 1 HTTP integration completed. inference_service/app.py exposes /health, /v1/chat/completions, and /zro/attestation/{proof_id}; proxy/verifier.py now validates proof ID, proof system, audit digest, session binding, model/runtime digests, and zero-retention policy fields. Added 11 tests including ASGI end-to-end verification and tamper rejection. FastAPI, Uvicorn, and HTTPX versions are pinned in inference_service/requirements.txt.

2026-10-05: Added request binding with nonce, SHA-256 request commitment, policy version, 60-second validity window, bounded in-memory attestation storage, strict request validation, and mock-only diagnostic verification. The verifier now rejects mock data when presented as ready proof and checks replay, request substitution, expiration, audit counter consistency, and policy violations. Tests now total 14.

2026-10-05: Added inference_service/audit.py with deterministic environment-driven violations for persistent disk writes, network egress, and sensitive logging. Added Dockerfile and .dockerignore for non-root, read-only-rootfs deployment, plus 5 audit tests; total tests are 19. Docker CLI is installed, but Docker Desktop Linux engine was unavailable during verification, so container build/runtime remains unverified.

2026-10-05: Selected SP1. Added proof_service workspace pinned to SP1 6.8.1 with proof-types, proof-program guest, and proof-host. Official SP1 tag v6.8.1 resolves to commit c84ada1ed5911f28c4d3c9d0ed2f9e6cd7edb824. Installed sp1up and the succinct Rust toolchain in WSL2 through the host-side Clash proxy. Windows-native cargo failed because sp1-jit requires Unix file descriptors/shared memory; WSL2 cargo check succeeded. Real release proving succeeded: guest executed 20,414 instructions and the SP1 proof verified. Current limitation: host uses fixed sample input and is not connected to Python HTTP or persisted proof bundles.

2026-10-05: Fixed SP1 negative execution semantics. In SP1 6.8.1, a guest assertion failure returns `Ok((public_values, ExecutionReport))` from `execute()` with `ExecutionReport.exit_code != 0`; it is not necessarily an `Err`. The host now rejects all non-zero guest exit codes and confirms four deterministic violations (disk, egress, request logging, response logging), while valid input exits with code 0. Release execution then generated and verified a real SP1 proof; tampered public values were rejected. Python regression suite remains green with 19 tests. The next boundary is wiring a real Python attestation bundle into the Rust host instead of the fixed sample input.
2026-10-05: Rewrote docs/001-PRD.txt around the selected Python + Rust/SP1 architecture. The POC now specifies a Python data plane, independent audit harness, Rust SP1 6.8.1 CLI over stdin/stdout, versioned bundle v0.3.0, and a Python proxy that trusts only an actual Rust verifier result. The PRD completion boundary is P1-P8: cross-language AuditInput, real proof bundle, verifier adapter, request binding, independent evidence, Docker runtime evidence, and repeatable demo report. It explicitly preserves the limitation that SP1 proves the supplied summary satisfies policy, not that the collector truthfully observed reality.
2026-10-05: Implemented the first Python/SP1 integration slice. proof-host now reads AuditInput JSON from stdin, runs the SP1 6.8.1 guest, generates and locally verifies a real proof, and emits a versioned v0.3.0 ProofBundle JSON; `--verify` independently validates the bundle and public commitment. Added Python proof_cli.py subprocess adapter, SP1 bundle checks, selectable `ZRO_PROOF_BACKEND=sp1` service path, explicit HTTP 503 on unavailable proving, and adapter tests. Cross-language WSL2 smoke test generated a real bundle from Python-shaped JSON. Python suite now passes 25 tests.
2026-10-06: Added `proxy/app.py`, a fail-closed FastAPI proxy. It forwards the request upstream, fetches the referenced attestation bundle, validates mock diagnostics or invokes the Rust SP1 verifier adapter, and returns the response only after verification. Added ASGI integration tests for release, missing nonce, and tampered bundle blocking. Python suite now passes 28 tests.
## 2026-10-06 - Independent audit harness

Implemented `audit_harness/collector.py`, a separate best-effort observer that runs probes in a temporary sandbox and emits external evidence for disk writes, explicit egress markers, and sensitive logging markers. Added four-mode demo and focused tests. The result proves the POC can keep observer logic outside the inference service; it does not upgrade the observer into a kernel-level monitor.

## 2026-10-06 - Docker runtime check

Added `scripts/check_docker_runtime.py` for P7. The current machine has Docker CLI 29.5.2 but no reachable Docker Linux daemon, so the runtime check is blocked rather than reported as passed.

## 2026-10-06 - External audit wired to SP1

Added the external-audit-to-SP1 demo and integration tests. The bridge passes only the observation-derived policy fields into `build_sp1_exchange`; safe input is expected to produce a ready proof, while violations are expected to fail the guest/proof command.

## 2026-10-06 - Real external-to-SP1 runtime result

The external-audit bridge and its tests pass with a fake CLI. Two attempts to run the real WSL SP1 host command through the bridge exceeded the adapter's 300-second timeout, once with `--release` and once with the debug profile. This is recorded as an unresolved runtime-performance/environment blocker, not as a successful end-to-end result.

## 2026-10-06 - Final acceptance entrypoint

Added `scripts/run_acceptance.py`, which orchestrates the full P8 flow: 33 Python tests, independent audit matrix, real SP1 safe/violation modes, and Docker runtime boundary checks. The release SP1 binary and Docker Linux engine are now available in the local environment for final execution.

## 2026-10-06 - P8 acceptance completed

Final command: `python scripts/run_acceptance.py`.

Observed result: `ACCEPTANCE: PASS`.

Evidence: 33 Python tests passed; the external audit matrix classified safe as PASS and disk/egress/logging as REJECT; the real release SP1 host produced `SP1_READY` for safe evidence and `SP1_REJECTED` for all three violation classes; Docker runtime reported UID 100, failed root filesystem write, and successful `/tmp` tmpfs write.

The prior 300-second timeout applied to invoking `cargo run` through the bridge. The final acceptance uses the already-built release host binary directly through WSL, avoiding repeated Cargo startup and compilation.

## 2026-10-06 - SGLang adapter

Added `inference_service/sglang_client.py` and an SGLang-selectable path in `inference_service/app.py`. The gateway now calls a non-streaming SGLang OpenAI-compatible endpoint, carries the real response body through the attestation exchange, and leaves the fail-closed proxy unchanged. Added two ASGI integration tests; total suite is now 35 tests.

## 2026-10-06 - SGLang integration validation

The SGLang-selectable gateway path now preserves the real upstream chat-completion JSON and attaches the existing attestation bundle to that response. The ASGI integration suite passed 35 tests in total. This validates the adapter contract without claiming that a real GPU-backed SGLang server was available in the current test environment.

## 2026-10-06 - Real SGLang and SP1 path

SGLang 0.5.19 served a real Qwen2.5-0.5B-Instruct response; the Python gateway returned HTTP 200 with `X-Zro-Proof-System: sp1` and `X-Zro-Proof-Status: ready`; the fail-closed proxy independently verified the SP1 6.8.1 bundle and returned HTTP 200 with `X-Zro-Verification: verified`. The first proxy attempt failed because HTTPX inherited the Windows Clash proxy and defaulted to a five-second timeout. `proxy/app.py` now uses `trust_env=False`, configurable `ZRO_UPSTREAM_TIMEOUT_SECONDS` (default 900), and explicit 503 handling for upstream HTTP errors. The successful proxy request completed in 58.52 seconds. This remains a controlled PoC: SP1 proves supplied policy fields, not truthful collection or hardware-level zero retention.

## 2026-10-06 - Progress review and proposed hardening roadmap

The progress review reran the one-command acceptance successfully: 35 Python tests, the observer matrix, real SP1 safe/violation cases, and Docker UID 100/read-only/tmpfs checks. The real SGLang request was not rerun; its 58.52-second result remains a prior single-request observation, not a throughput benchmark.

Added root document 002-PoC-Hardening.md with evidence, trust boundaries, proposed protocol integrity fixes, real-request observation, manifest identity, bounded execution, data lifecycle, fault classification, acceptance criteria, and deferred features. Linked it from README.md and recorded reusable review caveats in AGENTS.MD.

D1-D3 remain pending: a new strict protocol version with isolated legacy diagnostics; a restricted Linux observer feasibility trial with single-request attribution; and a local, single-tenant, non-streaming delivery scope. No protocol, runtime, permissions, or security behavior was changed. Observer tool selection and any extra kernel privileges require a separate decision after feasibility evidence.


## 2026-10-06 - Approved v0.4 hardening implementation

D1-D3 were approved. Implemented v0.4 response and timestamp public commitments, deterministic cross-language audit hashing recomputed in the guest, strict-by-default HTTP paths, isolated v0.3 mock diagnostics, actual model manifest verification, and a bound/completeness-checked observer interface. No complete Linux observer is shipped; strict startup and requests remain blocked without one rather than substituting zero counters.

Added serial admission, bounded waiting, ten-second body reception, asynchronous proof workers, cancellation and process-group cleanup, active proof expiry with a 32 MiB encoded-content budget, and bounded nonce reuse rejection. Windows-to-WSL launchers are intentionally excluded from strict cancellable HTTP workers; controlled CLI demos invoke the Linux binary directly. Output errors are sanitized; policy rejection, invalid proof, timeout, output capacity, and backend failures are distinguishable. The Docker context now includes only runtime packages and the probe imports the v0.4 application.

Final validation: 89 Python tests passed on Windows and Linux/WSL, with ResourceWarning treated as an error in dedicated suite runs; four Rust shared-type tests and the stable formatting check passed; the release host built with Succinct. The complete controlled P8 command passed again with 89 tests, safe SP1 ready, three explicit policy rejections, and Docker UID 100/read-only/tmpfs plus actual 128 MiB memory, zero swap, 64 pids, zero core limit, zero effective capabilities, no-new-privileges, and loopback-only interfaces. These Docker observations are not GPU deployment or host-wide erasure guarantees.

004-hardening-results.json records a real model answer bound to a real SP1 proof with controlled audit and identity inputs. All 13 cases passed: one safe proof and twelve tamper/policy rejections. The latest Windows-to-WSL run measured inference 0.129 seconds, proving 40.226 seconds, verification 17.647 seconds, and the entire matrix 201.345 seconds. The serialized binary proof was 2,779,502 bytes. This is a single-run acceptance measurement, not throughput, a speedup claim, or complete strict HTTP observation.

003-observer-feasibility.json records OBSERVATION_UNKNOWN: the live model responded, but auditctl/bpftrace/strace are absent, tracefs is unreadable, effective capabilities are zero and ptrace_scope is 1. Host swap remains 8 GiB and the existing SGLang listener is 0.0.0.0; external reachability was not tested. No observer tool was installed, no kernel permission was expanded and no existing service was restarted. Overall hardening remains BLOCKED_OBSERVER; tool selection/installation and a controlled model restart need a separate decision.

002-PoC-Hardening.md now contains approval, exact encoding/deadline definitions, implementation scope, remaining risks, results, and reproduction explanations. AGENTS.MD records reusable pitfalls: stable tooling for rustfmt/rustdoc, direct WSL binary argument forwarding, active pipe draining after cancellation/output failure, explicit application lifespans in integration tests, and the distinction between controlled protocol acceptance and complete observation.

## 2026-10-06 - strace feasibility attempt

With explicit approval, installed Linux strace 6.8 through apt without changing effective capabilities, ptrace_scope, or other kernel settings. A controlled restart attempted to bind the SGLang service to 127.0.0.1 and used metadata-only syscall filters; strace captured model-initialization file/process events without request-body tracing. The localhost launch did not reach a stable ready state. A recovery launch briefly listened on the original address, then its scheduler failed with `FlashInfer requires GPUs with sm75 or higher` and the service exited. No real request was sent, so request-level observation remains unverified and the service is currently not ready. `003-observer-feasibility.json` records this as `OBSERVATION_UNKNOWN`, not success.


## 2026-10-06 - RTX 5090 runtime repair

The SGLang failure had two environment causes: FlashInfer auto-detection produced an empty target set for SM 12.0, and /usr/bin/nvcc was CUDA 12.0 while the installed PyTorch/FlashInfer runtime was CUDA 13.0. Setting FLASHINFER_CUDA_ARCH_LIST=12.0f and CUDA_HOME=/usr/local/cuda-13.0 fixed JIT compilation; the repository launcher scripts/run_sglang_wsl.sh now makes these requirements reproducible. With Torch-native attention, PyTorch sampling, disabled Radix cache and disabled CUDA Graphs, FlashInfer kernels compiled and the service bound to 127.0.0.1. The first request spent about 120 seconds in warmup and exceeded the short client timeout; the warmed second request returned HTTP 200 in 1 second with a 514-byte response, and the traced service remained healthy. This validates runtime recovery and a real local request, not complete independent retention observation.


## 2026-10-06 - Conservative strace provider

Added audit_harness/strace_provider.py to parse externally managed strace metadata for file-open and network-connect diagnostics. It deliberately returns complete=false because the current trace filter has no per-request marker and does not cover write/send payload events; strict verification therefore remains fail-closed. Tests cover loopback versus external connections, write-open detection and rejection of incomplete coverage.

## 2026-10-06 - Strace diagnostic matrix hardening

Fixed a fail-open risk where `allow_incomplete=False` could promote clean parsing into `complete=true`; the provider now always returns `complete=false` until a real coverage proof exists. Added Linux-only runner enforcement, process-group cleanup on timeout, bounded stdout/stderr and trace reads, lifecycle-line parsing, and safe-mode rejection for timeout, parse errors, non-zero exit, or trace truncation.

The WSL2 five-case matrix is recorded in `005-strace-probe-results.json`: safe passed with zero observed violations; disk, external network, sensitive logging, and child process probes were each rejected with the expected signal. Windows ran the same suite with Linux-only probes skipped; WSL ran all 95 tests successfully. This is diagnostic evidence only and does not make the observer complete or production-grade.

## 2026-10-06 - Phase 1 coverage envelope

Added `CoverageEnvelope` to the observer contract. Strict authorization now requires the versioned envelope, non-empty positive tracee PID set, finite monotonic start/end boundary, ordered event sequence, empty dropped-reason list, and exact `linux-request-v1` scope. Missing or malformed envelope data fails closed; the existing positional `ObservedCompletion` constructor remains source-compatible, but legacy instances cannot pass strict completeness without the envelope.

The strace provider emits a diagnostic envelope with `request_scope_unproven` and `complete=false`. When controlled trace files exist, the envelope records their actual PID set; this is process ownership evidence, not complete kernel observation.

## 2026-10-06 - Controlled PID ownership and event-source probe

Extended the controlled strace runner to record the PID set represented by `-ff` trace files, monotonic start/end, and parsed event sequence length. Added a read-only Linux event-source probe for auditctl and bpftrace/tracefs; it never activates kernel rules or changes privileges. On 2026-10-06 both event sources were unavailable in WSL (`auditctl` absent; bpftrace or readable tracefs unavailable), so the probe returned structured status and exit 2. These are process-ownership and capability signals, not complete kernel observation evidence.

## 2026-10-06 - Request collector failure semantics

Added `audit_harness/request_collector.py` with bounded request-scoped collection semantics: owned PID tree, ordered event sequence, heartbeat, buffer capacity, request mismatch, replay, unowned process, clock regression, overflow, and heartbeat timeout. Added tests for accepted process ownership and fail-closed fault classification. This is an event-source-independent contract layer; it does not claim that Linux audit/eBPF is active.

## 2026-10-06 - Event reader and customer trust model

Added bounded `JsonEventReader` as the adapter boundary for a future audit/eBPF bridge. It rejects oversized/malformed events, limits event count, and reports reader failures into the collector envelope. Added a seven-case collector fault matrix script covering safe, disk, network, logging, timeout, collector-stop, and replay semantics. Documented the customer trust model: cryptographic binding is independently verifiable, runtime coverage is evidence-based, and host/kernel/GPU/backup trust remains an explicit boundary.

The fault matrix now runs directly from both Windows and WSL after adding repository-root import setup. Safe/disk/network/logging preserve clean coverage semantics; timeout, collector-stop, and replay produce explicit dropped reasons.

## 2026-10-06 - Controlled production observer boundary

Implemented the first controlled-production integration slice. The gateway now selects a Unix-socket collector provider from `ZRO_COLLECTOR_SOCKET`, uses one RPC connection for `begin -> heartbeat -> end`, and clears an active request when the connection closes. Strict mode requires a trusted Ed25519-release-listed collector digest and accepts only `observer-envelope-v2`; v1 and untrusted binary identities fail closed. `post-audit` remains diagnostic-only and is explicitly tested not to emit `verified`.

Added `scripts/gen_release_manifest.py` and `scripts/verify_release_manifest.py` for signed offline artifact manifests. Added the Linux-side eBPF source coverage for process lifecycle, file write intent/write metadata, rename/unlink, and network syscall metadata, plus `observer_collector/build.sh` and a hardened systemd unit. The Rust socket control surface now handles multiple frames per connection, bounds frames, and returns structured `OBSERVER_UNAVAILABLE` / `OBSERVER_NOT_READY` responses instead of pretending to collect events.

Verification on 2026-10-06: targeted Python tests pass. The real Rust `--features ebpf` build is blocked in the current WSL2 environment by missing `libelf.h`/`libelf.pc`; BTF exists but tracefs is unreadable and bpftool/auditctl/bpftrace are absent. This is an environment blocker, not a code-level authorization to claim eBPF coverage.

## 2026-10-06 - Real eBPF loader and bounded runtime

Completed the first real libbpf-rs loader slice. `observer_collector/src/main.rs` now loads the generated CO-RE object, attaches every program, consumes the ring buffer on a dedicated thread, decodes the fixed metadata ABI, tracks request-owned PID trees, classifies write and network metadata, reads the kernel reservation-loss counter, drains delayed events before finalization, and emits `observer-envelope-v2`. Missing BPF object, BTF, attach permission, ring buffer, stats, event decoding, PID ownership, or heartbeat coverage remains fail-closed.

Extended the BPF event with bounded IPv4/IPv6 address metadata and a kernel-side loss counter. The Python provider now sends periodic heartbeats during long inference; a single pre-inference heartbeat is no longer treated as sufficient for a multi-second request. Disk counters include write intent, writes, rename, and unlink; network totals count actual connect events without double-counting the external marker.

Installed WSL2 build prerequisites on 2026-10-06: `bpftool`, `libbpf-dev`, `libelf-dev`, `clang`, `llvm`, and `pkg-config`. CO-RE generation, default Rust build, `--features ebpf` build, release build, and formatting pass. The real WSL2 attach attempt still returns `EPERM` from libbpf because the kernel does not grant the required BPF privilege/resource path; the collector reports `OBSERVER_UNAVAILABLE` and emits no envelope. WSL2 remains development evidence only.

The loader also validates Linux `SO_PEERCRED` on the Unix socket. The request's `root_pid` must equal the actual RPC peer PID, so a client cannot select an unrelated process tree by changing a JSON field. This is process identity binding, not a claim that the collector owns or controls a hostile root administrator.
2026-10-07: Finalized the controlled-production implementation slice. Matrix, benchmark, and production-acceptance reports now create their parent directory and remain fail-closed when run on Windows/WSL2. The benchmark measures collector CPU as a before/after delta for the enabled cohort and requires an explicit collector PID. Release-manifest-v2 CLI generation now requires a source-tree digest and Ed25519 public-key fingerprint; offline verification binds the signed manifest fingerprint to the supplied key and can enforce a customer-pinned fingerprint. Corrected the collector README and root README so the collector-owned worker protocol is unambiguous. Verification: 111 Python tests passed, compileall passed, Rust fmt/build passed, WSL2 observer matrix returned BLOCKED because real eBPF acceptance requires Linux, and a signed manifest E2E verified then rejected a tampered artifact.
