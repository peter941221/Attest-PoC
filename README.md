# Zro-Attest PoC

**An open-source reference architecture for verifiable zero-data-retention and model-integrity attestation in LLM inference.**

Zro-Attest explores how regulated enterprises (such as financial services and healthcare organizations) can verify that an AI inference endpoint ran the committed model artifacts under strict zero-retention policies—without exposing request or response bodies to external auditors.

> **Status:** Controlled Engineering PoC (`v0.5.0` protocol). Kernel eBPF components, isolated loopback worker supervision, SP1 cryptographic commitment binding, fail-closed proxy verification, and offline customer Ed25519 verification are implemented and covered by unit/integration tests. See [Scope & Boundaries](#scope--boundaries) for what this PoC proves and what remains outside its threat model.

---

## Why This Exists

Regulated AI adopters often face a trust gap when calling hosted LLM APIs: **"How do we verify that prompts were not persisted to disk, logged, or routed externally, and that the expected model weights actually served the request?"**

Zro-Attest separates inference execution from independent kernel telemetry and cryptographic commitment:

```text
Customer Client (holds nonce + expected digests)
   |
   |  1. Inference request + freshness nonce
   v
Fail-Closed Verification Proxy (proxy/)
   |
   +--> Inference Gateway (inference_service/) [Unix socket]
   |       |
   |       +--> Isolated Worker (PrivateNetwork=true, lo-only, zero caps)
   |       +--> eBPF CO-RE + BPF LSM Collector (observer_collector/)
   |               |-- tracks syscalls (write/open/rename/unlink/connect)
   |               |-- enforces 6-hook NETLINK_ROUTE guard
   |               +--> emits CoverageEnvelope v2 (metadata only, zero body)
   |       +--> SP1 Proof Service (proof_service/, SP1 6.8.1)
   |               +--> binds request/response digests, envelope & policy window
   v
Offline Customer Verifier (scripts/build_offline_verifier.py -> offline-verifier.pyz)
   +-- verifies Ed25519 release signatures, artifact digests, nonce, and SP1 proof
```

---

## Core Capabilities

- **Fail-Closed Verification Proxy (`proxy/`):** Rejects responses with missing nonces, expired freshness windows (`<= 300 s`), mismatched model/runtime digests, tampered coverage envelopes, or policy violations.
- **Zero-Body eBPF Kernel Telemetry (`observer_collector/`):** Rust userspace loader paired with eBPF CO-RE tracepoints (`zro_observer.bpf.c`) and a 6-hook BPF LSM Netlink guard (`zro_netlink_guard.bpf.c`). Captures 144-byte paired syscall entry/return metadata without ever reading prompt or response payloads.
- **Private Loopback Worker Supervision:** Confines the inference child process inside `PrivateNetwork=true` (`lo`-only, zero Linux capabilities, `NoNewPrivileges=true`, `MemoryDenyWriteExecute=true`, `pidfd` ownership cleanup).
- **Cryptographic Commitment (`proof_service/` & `zro_attest/`):** Binds request/response SHA-256 commitments, `CoverageEnvelope v2` fingerprints, audit inputs, and validity timestamps inside SP1 (`v0.5.0` protocol).
- **Offline Customer Verification (`scripts/verify_evidence_pack.py` & `build_offline_verifier.py`):** Packages a standalone deterministic `.pyz` verifier so customers can validate Ed25519-signed release manifests, artifact hashes, `--expected-nonce`, and SP1 proofs offline without calling any vendor API.

---

## Quick Start & Verification

### 1. Run the Python Test Suite (200 unit & integration tests)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r inference_service/requirements.txt
python -m unittest discover -s tests -v
```

### 2. Verify Hardening & Offline Evidence Workflows

```bash
# Build standalone offline customer verifier archive
python scripts/build_offline_verifier.py --output dist/offline-verifier.pyz

# Check Linux observer feasibility (read-only diagnostic; exit 2 = incomplete host privilege)
python scripts/check_linux_observer.py

# Run non-root, read-only container runtime check
python scripts/check_docker_runtime.py
```

### 3. Build the Rust eBPF Observer (Linux / WSL2)

```bash
cargo test --locked --manifest-path observer_collector/Cargo.toml
# On Linux kernels >= 6.6 with readable /sys/kernel/btf/vmlinux, clang, bpftool, libbpf-dev:
bash observer_collector/build.sh
```

---

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — System architecture, `v0.5.0` protocol specification, isolated worker boundaries, and repository layout.
- [docs/CUSTOMER_VERIFICATION.md](docs/CUSTOMER_VERIFICATION.md) — The 4-question customer verification framework distinguishing policy-audit proofs from compute-correctness proofs.
- [observer_collector/README.md](observer_collector/README.md) — eBPF CO-RE collector, 144-byte syscall ABI, and systemd hardening profile.
- [proof_service/README.md](proof_service/README.md) — SP1 `6.8.1` guest/host prover and verifier CLI.

---

## Scope & Boundaries

Zro-Attest is a technical proof-of-concept designed to make zero-retention audit assumptions explicit rather than implicit:

| Question | What This PoC Establishes | Explicit Boundary |
| :--- | :--- | :--- |
| **Software Identity** | Ed25519-signed release manifests bind exact binary, BPF object, and model-manifest SHA-256 digests. | Assumes customer pins the release public key out-of-band. |
| **Policy Enforcement** | SP1 `v0.5.0` proofs verify that the observed `CoverageEnvelope` satisfies zero-disk-write and no-external-egress policy. | Proves policy compliance over collector telemetry, not hardware-level memory erasure. |
| **Kernel Observation** | eBPF collector tracks syscall entry/return metadata for the collector-owned worker PID tree and fails closed on gaps or overflow. | Live host enforcement requires `CAP_BPF`/`CAP_PERFMON` and kernel `CONFIG_BPF_LSM` enabled at boot. |
| **Model Output Integrity** | Binds request/response commitments and nonces to prevent replay or silent bundle substitution. | Does not re-execute LLM matrix multiplications inside ZK (audit-policy proof, not verifiable inference compute). |

---

## License

[MIT](LICENSE)
