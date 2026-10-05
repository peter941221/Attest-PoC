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

The current proof system is `poc-mock`; it checks consistency but is not a cryptographic zkVM proof.
## Request Binding Basics

A nonce is a one-time random challenge. The request commitment is a SHA-256 fingerprint of the request payload plus that nonce. The proxy compares both values so a response for one request cannot be replayed for another.

The current `poc-mock` status is intentionally diagnostic, not a cryptographic proof. It checks that headers and audit data agree, but the project still needs a real zkVM verifier before a response can be called cryptographically verified.
## Runtime Boundary Demo

The `Dockerfile` runs as a non-root user with a read-only root filesystem when started with `--read-only` and a writable `/tmp` `tmpfs` mount. The environment variables `ZRO_POC_FORCE_DISK_WRITE=1`, `ZRO_POC_FORCE_EGRESS_VIOLATION=1`, `ZRO_POC_FORCE_REQUEST_LOG=1`, and `ZRO_POC_FORCE_RESPONSE_LOG=1` inject deterministic audit violations for demonstrations.

Container verification requires a running Docker Linux engine. The current code has not claimed a container result when that daemon is unavailable.
## SP1 Proof Backend

The repository now contains a real SP1 v6.8.1 guest and host under `proof_service/`.

```text
AuditInput -> SP1 guest policy assertions -> PublicCommitment -> SP1 proof -> verifier
```

The guest proves policy satisfaction for the supplied audit input. It does not prove that the audit collector observed reality. Run the backend in WSL2 after installing `sp1up`:

```text
cargo +succinct check --locked --manifest-path proof_service/Cargo.toml
cargo +succinct run --release --manifest-path proof_service/Cargo.toml -p proof-host
```

The current host uses a fixed sample input and verifies locally. It is not yet connected to the Python HTTP service.