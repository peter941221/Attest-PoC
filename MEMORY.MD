# Project memory for the PRD review
# MEMORY.MD

2026-10-05: Reviewed docs/001-PRD.txt against Docker tmpfs, RISC Zero, vLLM, NVIDIA Trusted Computing, Apple PCC, Privatemode and Tinfoil sources. Key invariant: zkVM proves the supplied audit input satisfies policy; it does not prove the audit input is truthful. The PRD now requires fail-closed proof handling, request/nonce binding, separate model manifest and artifact digests, explicit swap/cache/log limits, and a production-boundary disclaimer. ASCII tables are rendered with aligned text fences.

2026-10-05: Started implementation with a Python standard-library verification core. Added deterministic SHA-256 file hashing and Merkle-root construction in zro_attest/manifest.py, audit summary and digest helpers in zro_attest/protocol.py, mock response metadata in inference_service/service.py, and fail-closed header verification in proxy/verifier.py. Added manifest generator entrypoints under scripts/ and six behavior tests under tests/. All tests pass with python -m unittest discover -s tests -v; this milestone intentionally does not claim cryptographic proof validity or collector truthfulness.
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
