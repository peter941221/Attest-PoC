# Customer & Third-Party Verification Framework

When evaluating a zero-data-retention AI endpoint, enterprise buyers (particularly in regulated financial services) should avoid treating a generic "verified" badge as an undifferentiated guarantee. Zro-Attest decomposes verification into four concrete, auditable questions:

| Customer Question | Required Cryptographic / Telemetry Evidence | What It Proves (and Does Not Prove) |
| :--- | :--- | :--- |
| **1. Is the running software the committed version?** | Customer-pinned Ed25519 public key, signed release manifest, and SHA-256 digests of the collector, BPF objects, verifier archive, and model manifest. | Proves artifact integrity and publisher identity; does not guarantee the source code is bug-free. |
| **2. Does this evidence correspond to my specific request?** | Customer-retained `--expected-nonce`, request/response SHA-256 commitments, `CoverageEnvelope v2` fingerprint, and `<= 300 s` validity window. | Prevents replay of older clean proofs or substitution across requests; request bodies stay client-side. |
| **3. Did any disk writes or external egress occur during my request?** | Kernel eBPF syscall telemetry (`write`/`open`/`rename`/`unlink`/`connect`) bound to the SP1 `v0.5.0` proof commitment. | Proves the observed metadata envelope satisfies policy; relies on kernel observer coverage rather than physical hardware erasure proofs. |
| **4. Can I verify this without trusting the vendor API?** | Standalone deterministic `offline-verifier.pyz` executed locally (`python -I offline-verifier.pyz`). | Removes runtime dependency on vendor verification endpoints once release keys are pinned. |

## Policy-Audit Proof vs. Compute Proof

Zro-Attest intentionally implements a **policy-audit proof**: the SP1 guest proves that the telemetry collector's `CoverageEnvelope` and audit summary satisfy zero-retention invariants (zero unauthorized disk writes, zero external network egress, zero dropped kernel events). It does not re-execute neural-network matrix multiplications inside a ZK circuit, keeping verification latency practical for interactive inference workflows.
