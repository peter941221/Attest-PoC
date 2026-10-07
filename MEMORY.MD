# Project memory for the PRD review
# MEMORY.MD

2026-10-07: Located the existing Machine2 transport in the neighboring Pearl-OptionB project and completed a live read-only SSH inventory using known host keys. Restored its existing disconnected VPN tunnel without saving new credentials. Machine2 reports Ubuntu 24.04.3 LTS, native x86_64 Linux 7.0.0-31-generic, readable BTF, RTX 5090, and a free shared experiment lock at the sampling instant. Rust stable exists under the user cargo directory; Clang and libbpf/libelf development packages are missing. Existing password-authenticated sudo passed an id-only check, but the normal user has no effective BPF/perfmon capabilities. Swap remains enabled. No software installation, BPF load/attach, GPU workload, mining, or remote deployment was performed. The remaining environment blocker is provisioning and real acceptance, not absence of an identified Linux host. See 009-Machine2-Host-Assessment.md; this inventory is not PRODUCTION_ACCEPTANCE: PASS.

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


2026-10-07 - Machine2 native observer component and headless transport

Prepared the approved shared Linux lab using clang-18/libbpf/libelf headers, a zro-collector nologin user and zro-gateway group. Did not upgrade the host, add SYS_ADMIN, stop Pearl, change GPU power or disable shared swap. Each workload used the nonblocking shared flock and unique source/release paths.

The first real tracepoint object was rejected with EACCES because observe_fork passed a context-field address as a map key. Replaced the process/syscall hooks with raw CO-RE tracepoints, copied task PIDs to stack and retained only CAP_BPF/CAP_PERFMON. The native host can now attach even though tracefs is unreadable. Ring events carry kernel sequence/generation; Rust reorders in a bounded queue, checks the final generated watermark and does not double-count the same gap and queue overflow as separate dropped events.

Supervised workers clear ambient/permitted/effective/inheritable capability sets before exec and are checked independently via /proc. Added pidfd identity, process-group shutdown and task-tree initialization. Fixed RPC lifetime/request IDs and six-field counter schema. Found and fixed a separate attribution weakness: strict Gateway could previously call an unrelated SGLang URL while observing a managed worker. Strict RPC deployments now require ZRO_WORKER_SOCKET, collector verifies its listening inode belongs to the managed tree, and Gateway forces Unix HTTP transport and rejects external/custom-client bypasses.

Final native source /home/peter/zro-attest-lab/007-20261007-native and installed /opt/zro-attest-lab/007-20261007-native passed eight component cases plus rejection of an unowned worker socket. The service zro-attest-lab-007 was stopped and confirmed inactive after testing. Safe/fork/thread had no dropped events/gaps; disk/egress/static logging were POLICY_REJECTED; bounded userspace queue overflow and heartbeat timeout were OBSERVATION_UNKNOWN. JSON reports contain metadata only and retain native-observer-component / full_production_matrix_complete=false.

Same-source path-independent builds under 007 and 008 matched after path remapping: collector sha256:545407447738f183798a2afb6a50b62bbb3261dfd8ccf70f4e9efe295bd6f088; BPF object sha256:5ec1f192df0547b1643933b7f14172422b13728726b06c478fc6319b72f1077c. This is same-host two-artifact reproducibility, not a full customer build/package acceptance.

Python full suite: Ran 124 tests, OK (skipped=4), meaning 120 passed and four platform-dependent skips. WSL and native Rust each pass the same nine unit tests. compileall and diff whitespace checks are part of final local validation. One intermediate Python run hit the existing proof-cancellation PID-file race (file existed before contents were visible); a subsequent full run passed without changing that unrelated test. Another new endpoint test initially used a model rejected by the existing schema; corrected its input to zro-poc so it reaches the observation guard.

Release production CLI now requires nine artifact roles, lockfiles/toolchain/source digests/build instructions/limitations; offline verification rejects missing/duplicate artifact files and an unpinned key. Temporary test keys exercise signed positive and substituted-BPF negatives only, not a customer release. Performance tooling now validates complete coverage, reads loss from envelopes and excludes warmup CPU; production aggregation requires full HTTP/SP1, controlled-model performance and customer-independent reports with matching identities. Component PASS or sparse status=PASS reports never qualify.

VPN dropped before the last native upload. Restored Machine-2 with FortiVPN CLI, CREATE_NO_WINDOW/hidden startup, existing configuration credentials and no --savecredentials flag. Waited beyond the CLI's initial exit code 0 to confirm Connected and SSH reachability, then authenticated using RejectPolicy/known host keys. No credentials were printed or copied to this project.

Remaining production work is explicit in 010-Machine2-Native-Observer-Acceptance.md: complete syscall families and successful-return accounting, background baseline and in-flight barriers, real model Unix worker/HTTP/SP1 fault matrix, performance gates, and customer-owned signed independent verification. The current egress attempt deliberately fails, /run file writing is not ordinary-disk persistence, static stderr is not body classification, and queue overflow is not ring reserve saturation. No IMPLEMENTATION_COMPLETE or PRODUCTION_ACCEPTANCE: PASS claim is justified. No new commit/push was made in this run.


2026-10-07 - Mandatory headless transport and native request-boundary component

Promoted all remote connections to a permanent headless CLI rule: no GUI or interactive/manual login when CLI transport is configured. FortiVPN ran with hidden/no-window flags, ignored neighboring credentials, no savecredentials; Starting/exit 0 was not accepted as connectivity. A tunnel drop caused the initial SSH port timeout; CLI reconnection then confirmed Connected, SSH reachability and known-host authenticated Paramiko RejectPolicy. No credentials or process arguments were logged or copied.

Replaced the 100ms correctness assumption with immutable HASH gate snapshots, an independent kernel-only in-flight callback counter and a ring-consumer drain ticket/acknowledgement with a two-second total deadline. Hooks increment before gate lookup and decrement after event submission/ownership updates. The user never resets in-flight counters; sequence reset is request-only after closure. This is callback completion, not syscall-return/async/GPU completion. Declared start is after gate open, declared end before gate close; the drain wait does not inflate claimed covered time.

Ownership now persists during idle requests. Generation zero has independent sequence reordering and bounded aggregate metadata. Baseline risk or integrity failure invalidates current/future requests and changes availability to false instead of being cleared by BEGIN. New strict v2 barrier fields fail closed if absent, wrong-typed or incomplete; synthetic observers do not forge them. Fixed a relevant /proc enumeration race discovered by concurrent Rust tests: non-root tasks disappearing while reading children are skipped, while worker root identity checks remain mandatory.

Native run source /home/peter/zro-attest-lab/009-20261007-boundary-141555 and corresponding root-owned release passed eight expected cases, 20/20 repeated safe boundaries, unauthorized endpoint rejection, and idle disk-attempt rejection for the next request. Background guard recorded background_activity/boundary_activity and production_usable=false. Safe/fork/thread and policy cases had zero gaps/loss; bounded userspace overflow had 1908 gaps/lost events; slow was heartbeat_timeout. Service zro-attest-lab-009-141555 was stopped in finally and recorded inactive, with shared flock released. Only this experiment service was managed; no Pearl/GPU-power/kernel/swap changes or SYS_ADMIN were introduced.

Evidence: 011-Machine2-Request-Boundary-Matrix.json and 011-Machine2-Request-Boundary-Acceptance.md. New native collector digest sha256:8c37479933cc8df9eb5c45014d76bc64ff53f98a0fcfb3d4c2e88a2d47e22ac8; BPF sha256:6d4e2654790f06a7804944f0746e6311d71acdfa5a01262ec881f007d1804d8f. 010 dual-directory reproduction remains historical for the previous revision, not current-artifact reproducibility. Python: 127 tests, OK, four skipped (123 passed); WSL/native Rust: 13 tests each passed.

Remaining: full declared syscall families and actual successful-return/byte accounting, pending-syscall cross-boundary attribution, real ring saturation and complete HTTP/SP1 faults, collector-owned real model command, performance gates, customer keys and independent release verification. Existing malicious-root/GPU/swap/dump/backup/side-channel limits remain. No IMPLEMENTATION_COMPLETE/PRODUCTION_ACCEPTANCE: PASS, commit or push was made.

Final local validation for the boundary revision: Python full suite again passed 127 run / 123 passed / four skips; compileall, Rust fmt --check, thirteen Rust tests and git diff --check passed. The production acceptance entrypoint on Windows explicitly returned BLOCKED (dedicated Linux acceptance required), never a pass. Native component evidence remains separate from missing full-production inputs.


2026-10-07 — syscall return metadata, v0.5 coverage binding and offline delivery

Continued the approved implementation and the user's request to commit/push all dirty files. The headless VPN/known-host SSH rule remains binding. Machine2 was reserved through the shared nonblocking flock; only versioned experiment units were started/stopped. No Pearl, GPU power, swap, kernel privilege or SYS_ADMIN changes were made. Credentials were read from the ignored neighboring transport configuration without printing/copying them.

Added 128-byte x86_64 entry/return frames, kernel operation IDs and originating generation, bounded pending_syscalls, actual signed return accounting and descriptor classification. Covered listed write/open/rename/unlink/network variants; selected mmap/zero-copy/io_uring mutations fail closed as unsupported. Unix IPC and /dev/null bytes are separate from file writes. BEGIN refuses pending idle risk mutations; END refuses pending/cross-boundary risks. WSL/native Rust tests now include partial writes, failure, IPC, mismatched return and boundary crossing (17 observer tests). Syscall return is not GPU/asynchronous completion or universal syscall coverage.

Found and fixed an important trust-boundary gap: old coverage metadata was not in the SP1 public commitment. Introduced v0.5 audit encoding/coverage_commitment across Python/Rust guest/host. Client derives counters from the complete envelope, recomputes audit digest and pins collector identity. v0.4 strict proofs are deliberately incompatible; historical audit_v4 keeps its own 0.4 version. Four proof-types tests and a rebuilt real SP1 guest/host passed. Real proving/verification on the native envelope rejected response substitution, coverage substitution and coverage substitution with recomputed outer digests. These use placeholder model/runtime digests, not a real model. Evidence: 012-SP1-Coverage-Binding.json, correlated by request/response/coverage fingerprints to the native safe envelope.

Latest native source: /home/peter/zro-attest-lab/012-20261007-152848; corresponding root-owned release under /opt/zro-attest-lab. Artifact digests: collector sha256:16743b986c9694425575112b1ef50e4cdb4e304e53a33ee55d09c14207552865; BPF sha256:6b7b7287cad5e24db6bb89a391baf9f1cf51f7454b580a519210dba96c682e46. The fourteen-case component matrix and 20/20 repeated boundaries passed. Worker CapEff/Prm/Inh/Amb are zero. Idle file-write guard invalidated health and the next request. Overflow produced 7914 lost/gap events and unknown; slow failed heartbeat. The 15-byte fixed file-write test originally expected 14, then was corrected to derive the string length and rerun. It writes /run, not ordinary disk. External connect is intentionally unsuccessful; stderr is a fixed marker; queue overflow is not forced BPF ring saturation. Both experiment/baseline services ended inactive and flock released.

Measured 30 warmups + 200 requests, identical lightweight Unix GET worker cohorts, no proof in either group. p99 1.904324ms -> 33.885182ms (+1679.3811%); collector CPU 0.54s / 6.5588s = 8.2332% of one logical core. All 200 envelopes were complete with zero loss/overflow, but both performance thresholds failed. Raw report accidentally retained initial collector_overhead=not_measured despite complete numerical measurement; preserve original evidence plus explicit note, do not rewrite it to pass. Later producer code corrects the label, adds bounded same-input POST/request-set support and VmHWM peak memory; these later additions are not backfilled into old measurements.

Added metadata-only offline evidence validation, customer-pinned Ed25519/all-artifact verification, guest identity and real SP1 invocation, an offline CLI, and deterministic complete Python verifier .pyz packaging. Unit tests cover artifact/signature/key/envelope/response/scope/diagnostic tampering and isolated archive execution. Test keys are ephemeral memory-only; formal release key/signature/customer verification have not happened. Python/cryptography runtime remains outside the source archive and must be independently pinned. Updated README, observer/proof docs, 007/008, and new customer-facing 012 explanation with What/Why/How/limitations.

Machine2 has no discovered torch/SGLang/transformers model environment, and no customer-owned managed-model command/request set/formal signing keys/independent environment were supplied. Full real-model HTTP/SP1 faults, ring saturation, performance and formal customer release are not passed. Production status remains BLOCKED; do not emit IMPLEMENTATION_COMPLETE or PRODUCTION_ACCEPTANCE: PASS. Detector rejection cannot undo an already completed file write. Commit/push outcomes and final suite results are recorded after final validation.


2026-10-07 — final heartbeat, external nonce and publication checkpoint

Final review found a normal-completion heartbeat cancellation race: an in-flight reply could be abandoned and misread as END. The provider now interrupts the periodic wait through an Event and awaits any bounded outstanding heartbeat exchange before END; cancellation/error still closes the session. Added a portable regression proving no heartbeat cancellation on normal completion. Rust now also checks every heartbeat gap and retains heartbeat_timeout, so a late refresh cannot wash away a six-second interruption. Deterministic regression added; observer tests 18/18.

Latest native run /home/peter/zro-attest-lab/012-20261007-160902 (and root-owned /opt counterpart) passed 15 component cases including slow-recovered=OBSERVATION_UNKNOWN with heartbeat_timeout, plus 20/20 repeated safe boundaries and idle-write guard. Latest collector sha256:82524c274bfd0d6bfe8a116d0f11448c14771661dbef953d6c2c0e1e9543977f; BPF unchanged sha256:6b7b7287cad5e24db6bb89a391baf9f1cf51f7454b580a519210dba96c682e46. Only CAP_BPF/CAP_PERFMON; worker four masks zero; experiment and baseline units inactive, flock released. Latest 200-request fixture performance: p99 1.898675ms -> 33.826795ms (+1681.60%), one-logical-core CPU 7.9619%, lifetime VmHWM 38,387,712 bytes; 200 complete envelopes, zero loss. Measured label fixed; result remains FAIL, not model performance acceptance.

Latest native envelope was proved and verified with real SP1; its request/response/coverage fingerprints and new collector identity match 013-SP1-Coverage-Binding.json. Recomputed-digest coverage substitution still fails original SP1 proof. Explicit test model/runtime placeholders and WSL CPU proving remain declared, not customer model acceptance.

Offline evidence now requires a caller-provided expected_nonce retained from the original request. It must not use a pack's own nonce as proof of transaction identity; new same-body/wrong-challenge negative test rejects before crypto. Published Python verifier archive requires isolated Python and independently pinned cryptography runtime. Fresh authorization expires after at most 300 seconds; historical proof validity is not fresh-response release.

Canonical PoC acceptance passed (then 141 tests, real external-audit SP1 violation rejection, actual Docker 0.5 hardening). After the two final regressions, Windows full suite passed 143 run/139 passed/four Linux-only skips; WSL full suite passed all 143, including Unix RPC and strace diagnostics. Rust observer 18 and proof-types four passed; formatting, compileall and evidence JSON/hash correspondence checks passed. Standalone diagnostic v0.5 script was fixed to use real cryptography/immutable exchange binding without weakening strict envelope requirements; 13 real protocol cases passed and overall intentionally remained BLOCKED_OBSERVER (prove 41.175s, verify 17.728s). Root 013 JSON/doc files hold current evidence; 010/011/012 remain historical.

Origin was checked private. User authorized all-dirty-file commit/push; staged filenames/content and configured-credential scans must pass, excluding keys, binaries, caches, bodies and private neighboring transport. Actual publication identity is recorded by Git history/remote refs rather than claiming customer release signing. Formal model/full HTTP-SP1 faults/ring saturation/customer requests/production performance/keys/independent verification remain blocked. No IMPLEMENTATION_COMPLETE or PRODUCTION_ACCEPTANCE: PASS.

## 2026-10-07 Controlled-model runtime preflight and measured startup blocker

User continued the approved work. Headless FortiVPN status was Connected; authenticated Machine2 SSH used the existing known-host set and RejectPolicy. The native experiment acquired the shared nonblocking flock, deployed only versioned root-owned probe files, stopped its own transient unit and released the lock. No shared model process, Pearl workload, GPU power, swap or kernel policy was changed.

Added scripts/check_controlled_runtime.py and eight focused regression tests. Inventory is metadata-only and never authorizes production; the process sandbox probe checks non-root identity, all four zero capability masks, no-new-privileges/seccomp, socket-family creation and denied writable-executable mapping. It does not infer CUDA/model readiness from device file access or model directory layout. Source inspection records hashes, locations and actual call keywords without importing SGLang.

Final native probe at 2026-10-07 09:00:26 UTC on Ubuntu 24.04.3/kernel 7.0.0-31-generic/RTX5090: UID997/GID983, four zero masks, Unix socket creation allowed, IPv4/IPv6 denied with errno97, executable writable mapping denied with errno13. Live systemd property read confirmed the requested non-root/zero-capability/AF_UNIX/NoNewPrivileges/MemoryDenyWriteExecute/ProtectSystem/ProtectHome constraints. Its unit was inactive after cleanup; lock release was confirmed. This is sandbox-profile-only, not a collector-owned real-model request.

Installed WSL SGLang0.5.19 default HTTP calls use host/port without uds; default PortArgs allocation and TCP bootstrap conflict with AF_UNIX-only. Three unchanged network helper functions from the fingerprinted installed file were executed in the native profile and get_free_port failed EAFNOSUPPORT. Full SGLang was not imported or launched; GPU inference did not run. The checked native system interpreter lacks the model dependencies and the checked project model directories are absent. Do not describe this as an exhaustive whole-host search.

The native helper source hash is e5fa85f769b8d4cdfaddebf8944e4a1bdb92f11a8e2cdf62d2af58ba56906ae1; final probe hash bf061a2b077d3797089c74e79f5d573f082e5ecf3bbec5effedf5847b370bb94. Raw 014 JSON contains the previous published base revision f14d7b5 and the exact working probe digest; it is not a new signed collector/model release. Source snapshots contain probe files only.

Kept initial and timeout native records unchanged. Fixed the initial check to accept both EPERM and EACCES for executable-memory denial, not ENOMEM or unrelated failure. Effective property reads after transient-unit unloading are invalid; capture while the process is alive. An intermediate RemainAfterExit/--wait probe waited until timeout, then its finally cleanup stopped only its own service and released the lock. Final probe removed that combination and succeeded normally.

Final Windows tests:151 run,147 passed,four Linux-only skips. Final WSL tests with existing /home/peter/venv-sglang/bin/python:151 passed. A first WSL system-python attempt lacked httpx/FastAPI dependencies (69 run/seven import errors) and is preserved as an invalid environment run, not a regression pass. The development model tree was actually hashed:32 files,999605348 bytes,merkle root c2d24833456f1d349726b5431107c3ab655d6251f8d2c9d95218ba67db07378d. Its local source path and download-cache metadata make this a development snapshot, not a formal portable model release or SP1 execution.

014-Controlled-Model-Runtime-Readiness.md explains What/Why/How and the measured conflict. Proposed recommendation: supervised Unix front end and SGLang descendants inside a private loopback-only network namespace, preserving whole-tree observation and zero worker privileges. This changes the approved network boundary and therefore requires explicit user approval before any systemd/worker/policy change. Pure Unix upstream fork and diagnostic-only operation are alternatives. No new architecture was implemented.

Production remains BLOCKED. The 013 real-kernel/SP1 component checks remain current; lightweight fixture performance still fails. Real-model/full HTTP faults/actual ring saturation/formal keys/customer inputs/independent customer verification are not completed by this preflight. No IMPLEMENTATION_COMPLETE or PRODUCTION_ACCEPTANCE:PASS. Origin was rechecked private before preparing publication; actual commit/push identity must be verified from Git, not claimed as formal customer release signing.
