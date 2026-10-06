# Project Zro-Attest PoC

## Project Overview
This repository implements the first Python-only verification core for the Zro verifiable zero-retention prototype: manifests, mock inference metadata, and a fail-closed client verifier.

The prototype does not prove that audit input is truthful and is not production-grade protection against a malicious host, root administrator, side channels, or compromised hardware.

## Commands
- `python scripts/gen_model_manifest.py --model-dir <path> --output manifests/model_manifest.json`
- `python scripts/gen_runtime_manifest.py --output manifests/runtime_manifest.json`
- `python -m unittest discover -s tests -v`
- `uvicorn inference_service.app:app --host 127.0.0.1 --port 8000`
- `docker build -t zro-attest-poc:0.2.0 .`
- WSL2: `cargo +succinct check --locked --manifest-path proof_service/Cargo.toml`
- WSL2: `cargo +succinct run --locked --release --manifest-path proof_service/Cargo.toml -p proof-host`
- SP1 prove: pipe versioned `AuditInput` JSON to `proof-host`; verify: append `--verify` and pipe the bundle JSON.
- Real HTTP backend: set `ZRO_PROOF_BACKEND=sp1` and configure `ZRO_SP1_PROOF_COMMAND` as a JSON command array.
- Proxy app: `uvicorn proxy.app:app --host 127.0.0.1 --port 8100`; it verifies the upstream bundle before releasing the response.

## Project Structure
- `zro_attest/`: deterministic hashing and protocol primitives.
- `scripts/`: manifest generation entrypoints.
- `inference_service/`: mock response metadata.
- `proxy/`: fail-closed client verification and HTTP proxy app.
- `tests/`: focused behavior tests.
- `docs/001-PRD.txt`: product and security boundary specification.
- `proof_service/`: SP1 v6.8.1 guest, host prover/verifier, and shared proof types.

## Coding Conventions & Review Expectations
Use Python 3.11+ standard-library code for the first milestone. Keep protocol fields explicit and deterministic. Security checks fail closed and have negative tests. Never treat `pending` or `mock` as verified. `mock` only means diagnostic consistency checks are available.

## Git, Branching & PR Norms
This is an independent Git repository with a private GitHub origin. Use focused changes and imperative commit subjects. Exclude Rust target directories and proof artifacts from commits.

## Environment, Secrets & Deployment
The current milestone uses FastAPI, Uvicorn, HTTPX, and SP1 v6.8.1. SP1 proving is Linux-native in this setup and must run in WSL2 with the `succinct` toolchain; Docker is required for container verification, but the Docker daemon must be running. No external services or secrets are required. Future Docker, proof-system, and inference-engine integrations must record pinned versions and runtime assumptions.

## Known Pitfalls / Gotchas
- A proof over an audit summary proves the summary satisfies policy; it does not prove the collector observed reality.
- `pending`, missing, or malformed proof metadata must block sensitive responses.
- `tmpfs` is temporary memory storage, not by itself proof that data never reaches swap, crash dumps, logs, or backups.
- SP1 requires the Succinct Rust toolchain; Windows-native cargo cannot compile `sp1-jit` because it uses Unix file descriptors and shared memory.
- SP1 `execute()` reports guest assertion failures through `ExecutionReport.exit_code`; check for a non-zero exit code instead of assuming the future resolves to `Err`. Only exit code 0 is an accepted policy execution.
- The Python service defaults to `poc-mock` for tests. `sp1` mode requires a Linux/WSL2 CLI command and returns HTTP 503 when proof generation is unavailable.

## Independent Audit Harness
- `audit_harness/collector.py` is intentionally outside `inference_service/`; it observes a probe in a temporary sandbox and emits external evidence.
- The portable collector sees files created under `ZRO_AUDIT_SANDBOX`, explicit `zro-egress: N` markers, and sensitive-body markers. It does not claim kernel-level network or memory visibility.
- `python scripts/run_demo.py` is the deterministic acceptance smoke test for the collector: only `safe` may pass.

## Docker Runtime Check
- `scripts/check_docker_runtime.py` is the canonical P7 check.
- It must report a non-zero UID, failed `/app` write, and successful `/tmp` write.
- Docker Desktop's Linux daemon must be running; a missing daemon is recorded as blocked, never as passed.

## External Audit to SP1 Boundary
- `scripts/run_sp1_external_demo.py` is the canonical bridge from external evidence to `AuditInput`.
- The observer owns the evidence; the service only receives the selected policy fields as explicit overrides.
- A safe observation must produce a ready SP1 bundle; an observed violation must cause the SP1 host path to reject it.

## Runtime Blocker
- The bridge is tested with a fake CLI and rejects backend false-positives for observed violations.
- The release WSL SP1 host command now succeeds from Python; a real safe bundle returned `proof_status=ready` on 2026-10-06.
- P8 is complete only when the acceptance script reports `ACCEPTANCE: PASS`; the real SGLang-to-proxy path is verified separately, while Docker status remains an environment prerequisite.

## Final Acceptance
- `scripts/run_acceptance.py` is the one-command P8 acceptance entrypoint.
- It derives the release SP1 host command on Windows through WSL when `ZRO_SP1_PROOF_COMMAND` is not set.
- It treats missing binaries, unavailable Docker, test failures, SP1 false acceptance, and runtime errors as non-passing results.


## SGLang Integration
- Select with `ZRO_INFERENCE_BACKEND=sglang`; default remains `mock` so unit tests do not require a GPU or a running model server.
- Configure `ZRO_SGLANG_URL`, `ZRO_SGLANG_MODEL`, and `ZRO_SGLANG_TIMEOUT_SECONDS`.
- The gateway calls SGLang non-streaming, preserves the returned chat-completion JSON, and creates the attestation for that same request session.
- Keep prefix/Radix cache, HiCache, LMCache, and request/response body logging disabled for the first retention experiment. These are operational assumptions, not cryptographic guarantees.
- On RTX 5090 / compute capability 12.0, use CUDA 13.0 plus Torch-native attention and disable FlashInfer-backed paths; the system CUDA compiler may otherwise fail on `compute_120a`.
- WSL2 may emit a localhost proxy warning; unset proxy variables inside the SGLang launch shell. Windows HTTP clients must use `trust_env=False` for loopback calls, or Clash can intercept `127.0.0.1` and cause misleading timeout/502 failures.
- Real SP1 proving is synchronous and measured at roughly 40 seconds for the small Qwen request in this environment; set `ZRO_UPSTREAM_TIMEOUT_SECONDS` to a value such as `900` on the proxy.
