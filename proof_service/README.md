# SP1 proof service

This workspace is pinned to SP1 `6.8.1`.

```text
proof-types  -> shared AuditInput, PublicCommitment, and ProofBundle
proof-program -> SP1 guest policy checks
proof-host    -> JSON stdin/stdout prover and verifier CLI
```

The CLI has two modes:

```text
# Prove: read AuditInput JSON from stdin and emit a ready ProofBundle JSON
cargo +succinct run --locked --release --manifest-path proof_service/Cargo.toml -p proof-host < audit-input.json

# Verify: read ProofBundle JSON from stdin and emit verified JSON or fail
cargo +succinct run --locked --release --manifest-path proof_service/Cargo.toml -p proof-host -- --verify < proof-bundle.json
```

The default input mode performs guest execution, rejects non-zero guest exit codes, generates a proof, verifies it locally, and emits `bundle_version=0.5.0`. Proof and public values are serialized as base64-wrapped bincode for this pinned SP1 version.

The Python service defaults to strict fail-closed operation. Unit tests explicitly select mock diagnostics or adapters. Set `ZRO_PROOF_BACKEND=sp1` and configure `ZRO_SP1_PROOF_COMMAND` as a JSON string array containing the prover command. The same command is invoked with `--verify` by the verifier adapter.

The v0.5 guest commits request, response, coverage-envelope fingerprint, audit digest and validity window. The Python client independently validates the complete envelope and recomputes policy counters. A modified envelope cannot be paired with an old proof, even if its outer digest is recomputed. The guest proves the supplied audit satisfies policy; it does not prove that the collector observed reality. Old v0.4 proofs are not accepted in v0.5 strict mode. See ../012-Syscall-Returns-and-Customer-Verification.md and scripts/run_sp1_coverage_check.py for the real native-envelope/WSL-SP1 component check and its explicit test-model limitation.
