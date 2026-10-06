# Project Zro-Attest PoC

This is the first implementation slice of the Zro verifiable zero-retention prototype.

```text
[model files] -> [model manifest] -> [trusted digest]
                                      |
[mock response] -> [runtime/audit metadata] -> [fail-closed verifier]
```

The current code verifies protocol consistency only. It does not claim that the audit collector is honest or that the host cannot tamper with runtime state.

Run: `python -m unittest discover -s tests -v`

The next integration step is a real HTTP service, followed by a version-pinned zkVM verifier.
## Phase 1 HTTP Concepts

- HTTP request: the client asks the service to perform an operation.
- HTTP response: the service returns a body plus metadata headers.
- Attestation bundle: a structured record that links the response session, audit summary, and proof identifier.
- Fail closed: if required evidence is missing or inconsistent, the proxy rejects the response instead of guessing that it is safe.

Run the service with:

```text
uvicorn inference_service.app:app --host 127.0.0.1 --port 8000
```

The default test backend remains `poc-mock` for fast diagnostics. The real backend is SP1 6.8.1 and is selected with `ZRO_PROOF_BACKEND=sp1`.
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
ZRO_SGLANG_URL=http://127.0.0.1:30000
ZRO_SGLANG_MODEL=your-served-model-name
ZRO_SGLANG_TIMEOUT_SECONDS=120
uvicorn inference_service.app:app --host 127.0.0.1 --port 8000
```

The gateway sends the request to SGLang first, receives the complete non-streaming JSON response, then attaches the attestation bundle to that exact response. The proxy releases the response only after the configured proof verifier succeeds.

The verified local runtime on 2026-10-06 used SGLang 0.5.19, Qwen2.5-0.5B-Instruct, an RTX 5090, and SP1 6.8.1. The gateway returned real model content with `proof_status=ready`; the proxy then returned `X-Zro-Verification: verified`. This is controlled PoC evidence, not a production guarantee that model data cannot remain in GPU memory, drivers, swap, crash dumps, or hardware.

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
