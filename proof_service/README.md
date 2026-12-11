# SP1 Proof Service

This workspace is pinned to SP1 `6.8.1`.

```text
proof-types   -> shared AuditInput, PublicCommitment, and ProofBundle
proof-program -> SP1 guest policy checks
proof-host    -> JSON stdin/stdout prover and verifier CLI
```

## CLI Modes

```bash
# Prove: read AuditInput JSON from stdin and emit a ready ProofBundle JSON
cargo +succinct run --locked --release --manifest-path proof_service/Cargo.toml -p proof-host < audit-input.json

# Verify: read ProofBundle JSON from stdin and emit verified JSON or fail
cargo +succinct run --locked --release --manifest-path proof_service/Cargo.toml -p proof-host -- --verify < proof-bundle.json
```

The default mode runs guest execution, rejects non-zero guest exit codes, generates and locally verifies the SP1 proof, and emits `bundle_version=0.5.0`.

The Python service defaults to strict fail-closed verification. To enable real SP1 proving, set `ZRO_PROOF_BACKEND=sp1` and configure `ZRO_SP1_PROOF_COMMAND` as a JSON string array pointing to the `proof-host` binary/command.

The `v0.5.0` guest binds request/response commitments, the complete `CoverageEnvelope v2` fingerprint, audit digest, and validity window. Any envelope mutation invalidates the proof even if outer digests are recomputed.
