# SP1 proof service

This workspace is pinned to SP1 `6.8.1`.

```text
proof-types  -> shared AuditInput and PublicCommitment
proof-program -> SP1 guest policy checks
proof-host    -> execute, prove, read public values, verify receipt
```

Run from this directory:

```text
cargo check --workspace
cargo run -p proof-host
```

The host currently runs a fixed local sample. It is not connected to the Python HTTP service yet. The guest proves that the supplied audit summary satisfies the policy; it does not prove that the audit collector observed reality.