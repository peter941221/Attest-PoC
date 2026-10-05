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

The default input mode performs guest execution, rejects non-zero guest exit codes, generates a proof, verifies it locally, and emits `bundle_version=0.3.0`. Proof and public values are serialized as base64-wrapped bincode for this pinned SP1 version.

The Python service keeps the mock backend as the default for fast unit tests. Set `ZRO_PROOF_BACKEND=sp1` and configure `ZRO_SP1_PROOF_COMMAND` as a JSON string array containing the prover command. The same command is invoked with `--verify` by the verifier adapter.

The guest proves that the supplied audit summary satisfies the policy; it does not prove that the audit collector observed reality.
