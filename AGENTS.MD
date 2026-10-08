# Project Zro-Attest PoC

## Project Overview
This repository implements the controlled Zro zero-retention prototype with Python HTTP services, an independent audit boundary, and a v0.5 attestation protocol backed by SP1 6.8.1. Strict mode binds request/response and complete coverage fingerprints, audit input and timestamps; v0.3 mock remains explicitly diagnostic only.

The prototype does not prove that audit input is truthful and is not production-grade protection against a malicious host, root administrator, side channels, or compromised hardware.

## Private Loopback Worker Boundary
- Private-loopback was explicitly approved on 2026-10-07. Keep Gateway on pathname Unix sockets, the collector and managed SGLang descendants in PrivateNetwork=true, only lo/no external routes, and worker capabilities zero. Do not add CAP_SYS_ADMIN, relax executable-memory protection, inherit host network sockets or forward to an unrelated model process.
- ZRO_HOST_NETNS_INODE is a required protected administrator input obtained from the host namespace, not from Gateway. Current strict validation requires linux-syscall-v3 for the historical no-Netlink scope or linux-syscall-v4 plus complete proof-bound network_isolation and netlink_guard metadata for the approved scoped Netlink extension. Older envelopes do not authorize the upgraded strict boundary.
- Netlink-capable deployments use linux-syscall-v4 with a proof-bound netlink_guard and customer-pinned guard digest. V3 only preserves the historical no-Netlink boundary; clients that pin the new guard reject v3 downgrade. Offline v4 release inventory must contain the signed netlink-guard-object role.
- The 144-byte ABI carries task and network-socket namespace identities. Validate both against the collector namespace; private LAN IP ranges are not loopback. BPF_CORE_READ_INTO must receive a pointer to the whole IPv6 array: passing a decayed byte pointer reads sizeof(*dst)=1 instead of 16. Failed metadata reads contribute to loss, not a fabricated safe destination.
- scripts/run_controlled_sglang.py requires a protected root-owned JSON config, the same pinned SGLang 0.5.19 interpreter for front end and child, bounded serial non-streaming HTTP, descendant listener ownership and no inherited proxies/secrets. Install under /opt; ProtectHome makes neighboring developer environments unsuitable as production worker paths. Use PurePosixPath for target-Linux path construction in cross-platform configuration tests.
- Closed-gate and idle-baseline writes are both invalid: native acceptance accepts only boundary_activity/background_activity with next-request OBSERVATION_UNKNOWN and availability false. Do not erase a sticky error or add sleeps to force one diagnostic label.
- A failed multi-file apply_patch can leave preceding files already changed. Inspect the actual targeted diff before retrying; do not assume rollback. Worker cleanup uses pidfd plus start-time identity and bounded live ownership records, never a stale PID alone.
- The private-network and SP1 component reports in 015 are not a real-model production pass. Keep original failed reports, original 014 constraints and the prior failed performance evidence. No complete implementation/production claim before model, fault, performance, signed-release and independent customer gates.

## Commands
- Read-only dependency declarations: python -m scripts.check_controlled_dependencies. It examines public metadata and a digest-checked Linux CPython 3.12 wheel when JSON declarations are missing; no direct conflict does not establish full dependency resolution or runtime readiness.
- `python -m scripts.gen_model_manifest --model-dir <path> --output manifests/model_manifest.json`
- `python -m scripts.gen_runtime_manifest --engine <pinned-real-engine> --output manifests/runtime_manifest.json`
- `python -m unittest discover -s tests -v`
- `uvicorn inference_service.app:app --host 127.0.0.1 --port 8000`
- `docker build -t zro-attest-poc:0.5.0 .`
- WSL2: `cargo +succinct check --locked --manifest-path proof_service/Cargo.toml`
- WSL2: `cargo +succinct run --locked --release --manifest-path proof_service/Cargo.toml -p proof-host`
- WSL2 shared-type tests: `cargo +stable test --locked --manifest-path proof_service/Cargo.toml -p proof-types`
- WSL2 formatting: `cargo +stable fmt --manifest-path proof_service/Cargo.toml --all`
- SP1 prove: pipe versioned `AuditInput` JSON to `proof-host`; verify: append `--verify` and pipe the bundle JSON.
- Strict HTTP additionally requires SGLang, real manifests and a configured independent audit provider. The Linux provider now has a real libbpf-rs implementation, but strict startup must remain blocked until a production Linux host passes attach, event, fault-matrix and performance gates.
- Set `ZRO_MODE=diagnostic` explicitly for legacy mock HTTP demos. They return `diagnostic`, not `verified`.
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
- The 016 native environment has a complete 203-wheel artifact graph, pip check succeeds, all ten pinned Qwen files match, and a zero-capability CUDA 2x2 operation succeeds. Those are separate component checks, not inference/production acceptance. Keep all native failure and retest reports; no business inference or proof was released.
- TorchVision imports TorchDynamo even for the text model; compiler-cache initialization can happen before a request. Worker HOME/TORCHINDUCTOR_CACHE_DIR/TRITON_CACHE_DIR must stay under the approved runtime-memory directory, and the frontend disables source-bytecode writes. Do not disable ProtectHome to fix a default /home cache path.
- The scoped NETLINK_ROUTE query extension is approved. Canonical deployment now requires ZRO_NETLINK_GUARD_OBJECT and active bpf LSM before worker spawn; six hooks inspect SOCK_RAW|SOCK_CLOEXEC creation, protocol, kernel-only destination and the already-copied fixed 20-byte RTM_GETLINK/RTM_GETADDR messages. Never replace this with user-pointer authorization, remove the guard while retaining AF_NETLINK, widen other protocols/operations, add capabilities or alter/reboot the shared host. Machine2 has CONFIG_BPF_LSM=y but no active bpf module: 018 confirms fail-closed startup, not live query enforcement. Preserve baseline/startup errors.
- The scoped NETLINK_ROUTE query extension is approved. Canonical deployment now requires ZRO_NETLINK_GUARD_OBJECT and active bpf LSM before worker spawn; six hooks inspect protocol, kernel-only destination and the already-copied fixed 20-byte RTM_GETLINK/RTM_GETADDR messages. Never replace this with user-pointer authorization, remove the guard while retaining AF_NETLINK, widen other protocols/operations, add capabilities or alter/reboot the shared host. Machine2 has CONFIG_BPF_LSM=y but no active bpf module: 018 confirms fail-closed startup, not live query enforcement. Preserve baseline/startup errors.
- apply_patch hunks within one file must follow source order. A failed later hunk can leave preceding file additions in place; inspect targeted state and retry only unapplied changes. Native builds use the documented CLANG=clang-18 and CARGO_BUILD_JOBS=2; an absent unversioned clang is not a reason to reinstall tools or skip C-policy tests.
- Large Windows apply_patch arguments exceed the native command-length limit; the vendor entrypoint requires a UTF-8 argument and does not accept stdin. Apply bounded chunks and validate the final JSON/record count. Read generated JSON with explicit UTF-8; Windows default GBK fails on upstream package metadata. Keep only dependency identity/origin/hash facts in the tracked graph, preserving the original report digest and native original.
- Never infer Torch/TorchAudio incompatibility from unequal release numbers. The checked TorchAudio 2.11.0 Linux wheel declares no Requires-Dist; an absent declaration is unknown runtime compatibility, not a fabricated exact Torch requirement. Run the actual resolver and measured imports/model startup. Keep failed probe evidence and clearly distinguish corrected reasoning.
- SGLang 0.5.19 pins cuda-tile 1.6.0rc5. Its PyPI release is a wheel-stub source distribution pointing to NVIDIA's official index, not proof that the version is globally unavailable. The controlled requirements pin the exact Linux CPython 3.12 NVIDIA wheel URL and SHA-256 without widening all package searches to an extra index. Do not bypass dependency checking with --no-deps, silently upgrade the dependency, or call installation a production pass.
- Customer-third-party research in 017 does not authorize public uploads/providers/contracts or a proof-mode change. Current Core/base64-bincode bundles are not directly the zkVerify shrink or Solidity proofBytes format. Pin the actual audit program; this guest checks policy counters/bindings, not model arithmetic. Core is not a blanket zero-knowledge/privacy promise. Keep customer bodies local and use official domains as source evidence, not lookalike search-result sites.
- A proof over an audit summary proves the summary satisfies policy; it does not prove the collector observed reality.
- `pending`, missing, or malformed proof metadata must block sensitive responses.
- `tmpfs` is temporary memory storage, not by itself proof that data never reaches swap, crash dumps, logs, or backups.
- SP1 requires the Succinct Rust toolchain; Windows-native cargo cannot compile `sp1-jit` because it uses Unix file descriptors and shared memory.
- SP1 `execute()` reports guest assertion failures through `ExecutionReport.exit_code`; check for a non-zero exit code instead of assuming the future resolves to `Err`. Only exit code 0 is an accepted policy execution.
- The service and proxy default to strict mode; tests explicitly select diagnostics or supply test adapters. Strict proof workers run natively in Linux; the standalone controlled CLI demos may still invoke WSL from Windows.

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

## Strace Diagnostic Boundary
- `scripts/run_strace_probe.py` is a Linux-only diagnostic tool; Windows must skip it rather than accept any PATH executable named `strace`.
- `005-strace-probe-results.json` is the reproducible five-case matrix. Its PASS means expected diagnostic signals were detected, not that observation coverage is complete.
- `audit_harness/strace_provider.py` must remain `complete=False` until request-scoped coverage, event-loss detection, and response binding are independently proven.
- Clean parsing is not complete coverage. Timeouts, non-zero exits, parse errors, and trace truncation are evidence-quality failures for the safe probe.
- `scripts/check_linux_event_sources.py` is read-only. Exit 2 means auditctl/bpftrace/tracefs capability is unavailable; it must not install tools, activate kernel rules, or change privileges.
- Controlled `strace -ff` PID filenames provide ownership evidence for the launched process tree, not proof that every kernel event is visible.

## Final Acceptance
- `scripts/run_acceptance.py` is the one-command P8 acceptance entrypoint.
- It derives the release SP1 host command on Windows through WSL when `ZRO_SP1_PROOF_COMMAND` is not set.
- It treats missing binaries, unavailable Docker, test failures, SP1 false acceptance, and runtime errors as non-passing results.


## SGLang Integration
- Select with `ZRO_INFERENCE_BACKEND=sglang`; default remains `mock` so unit tests do not require a GPU or a running model server.
- Configure `ZRO_SGLANG_URL`, `ZRO_SGLANG_MODEL`, and `ZRO_SGLANG_TIMEOUT_SECONDS`.
- The gateway calls SGLang non-streaming, preserves the returned chat-completion JSON, and creates the attestation for that same request session.
- Keep prefix/Radix cache, HiCache, LMCache, and request/response body logging disabled for the first retention experiment. These are operational assumptions, not cryptographic guarantees.
- On RTX 5090 / compute capability 12.0, use CUDA 13.0 plus Torch-native attention, PyTorch sampling, and no FlashInfer attention/GEMM backend. SGLang may still JIT-compile FlashInfer normalization kernels; the system CUDA compiler must therefore be CUDA 13.0 and the architecture must be fixed to 12.0f.
- Start the local RTX 5090 service with `wsl.exe -e bash scripts/run_sglang_wsl.sh` from the repository. The launcher fixes `CUDA_HOME=/usr/local/cuda-13.0`, `FLASHINFER_CUDA_ARCH_LIST=12.0f`, loopback binding, Torch-native attention, PyTorch sampling, no Radix cache and disabled CUDA Graphs. Do not rely on `/usr/bin/nvcc` (CUDA 12.0); FlashInfer JIT uses CUDA 13.0 flags such as `--compress-mode=size`.
- WSL2 may emit a localhost proxy warning; unset proxy variables inside the SGLang launch shell. Windows HTTP clients must use `trust_env=False` for loopback calls, or Clash can intercept `127.0.0.1` and cause misleading timeout/502 failures.
- HTTP proving is asynchronous and serialized. Proxy upstream timeout defaults to 300 seconds and must be finite and no greater than 300; HTTP proof CLI defaults to 240 seconds, standalone CLI to 300. Body reception has its own ten-second deadline.

## Hardening Review Boundaries
- D1-D3 were approved on 2026-10-06. `002-PoC-Hardening.md` records implementation and limits; observation tool installation, additional privileges and model restart remain separate decisions.
- The v0.3.0 public commitment omits timestamps and response content. Outer bundle expiry checks do not establish cryptographic timestamp binding.
- Mock diagnostic success must never be labeled `verified`; strict paths accept only v0.4 SP1.
- Legacy diagnostic paths use placeholders. Strict paths load and check actual model files, require runtime policy manifests and complete bound observation; missing observation returns `OBSERVATION_UNKNOWN`.
- Proof backend unavailability is not correct policy rejection. Negative acceptance must distinguish policy rejection from timeout and infrastructure failure.
- Releasing Python references is not physical memory erasure. Observation gaps and unobservable GPU state remain explicit limitations.
- The audit digest has a fixed cross-language binary encoding. The guest recomputes it; do not revert to committing an unchecked caller-provided digest.
- Response fingerprints use type-tagged encoding, not generic JSON serialization. Reject duplicate keys, invalid Unicode and non-finite numbers.
- Run one application worker: cache, admission and nonce replay state are process-local. Cache has a 32 MiB encoded-content budget plus entry limits; these are not Python heap measurements.
- Keep nonce retries fresh. Strict proxy retains used challenges for 600 seconds with a 128-entry cap; restart does not preserve the registry.
- The custom Succinct toolchain lacks rustfmt and rustdoc in this environment. Use stable for formatting and shared-type tests, but Succinct for guest/host builds.
- Windows WSL commands must invoke the Linux binary directly, not `bash -lc binary --verify`, where the extra argument becomes the shell name instead of a binary argument.
- The earlier WSL feasibility snapshot is `OBSERVATION_UNKNOWN`: observer tools/tracefs were unavailable, swap remained enabled and the external model listener was `0.0.0.0`. It is historical development evidence, not the current native Machine2 state; see 011 for native component checks and remaining production limits.
- Docker probe isolation is not GPU-service deployment evidence. `.dockerignore` restricts build context to runtime packages and excludes private root documents, Rust build output and proof reports.

## Controlled Production Observer Implementation
- Machine2 is a shared native Linux experiment host accessed through the neighboring Pearl-OptionB transport. Use existing known host keys; never copy its credentials into this repository. Read 009-Machine2-Host-Assessment.md before provisioning; recheck and honor its shared experiment lock rather than treating an idle GPU snapshot as a reservation.
- `inference_service/app.py` selects `UnixCollectorProvider` only when `ZRO_COLLECTOR_SOCKET` is configured; an unavailable socket is an observation failure, never a zero-counter fallback.
- Strict authorization requires `observer-envelope-v2`, `event_source=ebpf-co-re`, complete request/response binding, zero dropped or overflow events, and `ZRO_TRUSTED_COLLECTOR_DIGEST` matching the envelope.
- `post-audit` may return before observation completes, but the service and proxy must label it diagnostic and must never emit `X-Zro-Verification: verified`.
- The Python RPC session keeps `begin`, `heartbeat`, and `end` on one Unix socket connection. A disconnected session is discarded by `CollectorRpcBackend`.
- `observer_collector/build.sh` requires readable BTF, a runnable `bpftool`, `clang`, libbpf/libelf development headers, and Linux capabilities. It discovers versioned Ubuntu kernel tools when `/usr/sbin/bpftool` is only a wrapper.
- `observer_collector/src/main.rs` now loads and attaches the eBPF object, consumes ring-buffer events, tracks owned PID trees, checks kernel loss counters, and emits v2 envelopes. WSL2 can compile it but the real attach currently returns `EPERM`; never describe WSL2 probe or build output as production observation evidence.
- The Python Unix provider sends an initial heartbeat and periodic heartbeats during inference. A request longer than five seconds must not be treated as covered if the heartbeat loop fails.
- The systemd unit uses `LimitMEMLOCK=64M` while retaining only `CAP_BPF` and `CAP_PERFMON`; production hosts must validate that the bounded memlock limit is sufficient before considering any extra capability.
- `scripts/gen_release_manifest.py` and `scripts/verify_release_manifest.py` provide Ed25519-signed offline artifact verification. Include collector, proof host/guest, verifier, lockfiles, build instructions, and limitations in customer releases.
- `CoverageEnvelope v2` now carries dropped-event count, sequence-gap count, worker PID identity, worker start time, and worker generation. Strict verification rejects non-zero loss/gaps and missing worker identity.
- The real Rust collector accepts `begin` without a caller-supplied `root_pid`; it starts a JSON argv worker from `ZRO_WORKER_COMMAND`, filters BPF events through request generation and owned-PID maps, and authorizes the Gateway through `ZRO_GATEWAY_UID`.
- `scripts/run_linux_observer_matrix.py` is Linux-only and returns `BLOCKED` when the host cannot attach eBPF. `scripts/run_observer_benchmark.py` must not emit a performance pass without both baseline and collector-enabled cohorts.
- `release-manifest-v2` requires `observer-envelope-v2`, `required_artifacts`, `artifact_roles`, and `build_toolchain`; BPF object digests are part of the customer trust boundary.

- Machine2 native evidence: 010 records the previous component/reproducibility revision; 011-Machine2-Request-Boundary-Acceptance.md and its JSON record callback barriers, 20 repeated boundaries and idle-write rejection. CAP_BPF/CAP_PERFMON only. 012 records the current syscall entry/return revision with fourteen component cases and real SP1 coverage binding. Full HTTP/SP1 faults, real ring saturation, real-model performance and customer-independent gates remain incomplete.
- All remote connections must use headless CLI (command-line operation without visible windows or interactive login), including Machine2 VPN and SSH. Do not use GUI automation or ask for manual login when the configured CLI transport is available. Use FortiVPN.exe --cli with CREATE_NO_WINDOW/hidden startup, then authenticated SSH with existing known host keys and RejectPolicy.
- Read connection credentials only from the neighboring ignored configuration; never print credentials/argv, save credentials, or copy them into this repository. Exit code 0/Starting is not Connected: confirm CLI status Connected, SSH port reachability and known-host authenticated SSH before any remote operation. Honor the shared nonblocking experiment lock; never preempt another workload.
- Native experiments honor <machine2-source-path> using flock -n -E 75; a busy lock blocks the experiment. Use versioned source/release paths, root-owned installed artifacts and finally stop only the experiment's own unit. Do not stop Pearl or alter GPU power, shared swap or host kernel permissions.
- Raw CO-RE fork hooks copy child PID to stack before map updates; a verifier ctx/map-key error is a program error, not a reason to add CAP_SYS_ADMIN. Raw tracepoints work without readable tracefs on the tested host.
- Worker capabilities must be cleared before exec, including ambient and inheritable sets. Check all four capability masks independently through /proc, not just through worker response JSON. Keep pidfd plus start-time identity; TIDs prevent thread exit from deleting the entire worker's ownership.
- Strict UnixCollectorProvider deployments require ZRO_WORKER_SOCKET. The collector checks listening socket inodes against its worker tree and Gateway forces that Unix transport. Never bind observation of a managed fixture to an unrelated external SGLang response.
- The current x86_64 ABI is 144 bytes: paired syscall entry/return with operation ID, signed actual result, originating generation and descriptor classification. Count actual successful bytes, not requested write lengths; Unix IPC is not ordinary-file retention. Unknown/FIFO/other write targets and selected unsupported mutation syscalls fail closed. User queue overflow is not ring saturation; static stderr is not sensitive-content inspection; /run regular-file writes are not evidence of ordinary-disk persistence. Callback completion does not prove GPU/async work completed.
- Keep request_control as an atomically replaced HASH snapshot and inflight as an independent kernel-owned counter. Every owned callback increments before reading the gate and decrements after ring submission/tree updates. Never reset inflight from user space; close admission before resetting request sequence, then wait for zero and consumer drain ACK with a finite deadline.
- Keep owned PID state and generation-zero baseline across requests. Baseline gaps/replay/loss or write/rename/unlink/external-connect attempts invalidate current/future requests and availability; BEGIN must not erase unresolved failures. Strict v2 requires kernel-inflight-v2, zero callback in-flight, true drain ACK, linux-syscall-v3 and integer pending_mutations_at_end=0; BEGIN also rejects pending idle mutations.
- Record declared start after opening the gate and end before closing it; drain latency is outside that declared interval. A transient /proc task disappearance is not root-worker death: skip vanished non-root task entries, but retain pidfd/start-time root checks and fail on real identity loss.
- Kernel sequence reordering is bounded; finalize compares the generated watermark, not just received-event count. Keep six policy fields separate from envelope loss/overflow fields. Benchmark observations must pass require_complete and read metrics from coverage, never default absent loss counters to zero.
- build.sh remaps source paths; same-host independent-directory collector/BPF builds matched on Machine2. This is narrower than reproducible builds of the complete customer package. Native rustfmt is not installed; use WSL stable rustfmt without installing new host tooling just to hide that condition.
- Production release v2 CLI requires nine roles, pinned Rust/clang/bpftool metadata, signed lockfiles, build instructions and limitations. Offline CLI requires a customer-pinned key fingerprint and every artifact exactly once; v1 diagnostics and low-level draft construction remain separate.


- Current strict attestation is v0.5.0: coverage_commitment hashes the entire type-tagged envelope and is included in both audit_digest and SP1 public values. Clients recompute envelope/counters/audit and pin the collector binary; changing coverage and recomputing outer digests must still fail real SP1 verification. Rebuild guest/host and upgrade clients together; retain audit_v4 only as version-pinned historical code.
- scripts/verify_evidence_pack.py validates a pinned signed v2 release and all artifacts before invoking the signed SP1 host. Export is not verification. Metadata evidence rejects unknown/body containers; customer request/response files remain external inputs. Do not self-certify independent_environment or turn diagnostic/post-audit into strict evidence.
- scripts/build_offline_verifier.py deterministically packs the full required project verifier code. Sign the .pyz, not just its entrypoint; use python -I outside the checkout. Python and cryptography are customer-controlled runtime prerequisites and must be pinned separately; the source archive is not a self-contained native binary.
- Machine2 012 component matrix passed 14 cases and 20 repeated boundaries; lightweight Unix performance failed (p99 +1679.38%, 8.23% CPU on a one-logical-core basis). Never divide by host core count or insert artificial delay to manufacture a pass. The producer's old not_measured label is retained in historical evidence with a note; later reports correctly set measured and collect VmHWM. Same-input overhead without proof is separate from end-to-end SP1 cost.
- Native source snapshots in 010/011/012 identify component experiments, not the complete final customer release. Model/runtime identities in the 012 SP1 check are explicit placeholders; they are not real-model acceptance. Formal keys, customer inputs, full faults and independent customer verification remain required. No IMPLEMENTATION_COMPLETE or PRODUCTION_ACCEPTANCE: PASS while those gates are missing.

- Standalone controlled-audit diagnostic scripts verify real cryptography and immutable exchange binding without calling the production strict-envelope verifier on unbound input. They remain BLOCKED_OBSERVER; never add a skip-coverage option to strict verification just to make an old diagnostic pass.

- Final 013 supersedes the 012 component snapshot: 15 native cases/20 repeated boundaries; latest collector sha256:82524c274bfd0d6bfe8a116d0f11448c14771661dbef953d6c2c0e1e9543977f, 18 Rust tests. A late heartbeat must retain any preceding timeout. Normal completion stops heartbeat scheduling and drains an outstanding reply before END; cancellation still aborts the session.
- Offline evidence must receive --expected-nonce from the original customer request, not infer it from the pack; identical body is not identical transaction. Fresh-response authorization is at most 300 seconds. The archive/signature verifies artifacts and proof, not hostile-host truth or unlimited historical freshness.
- Final validation: Windows 143 run/139 passed/four Linux-only skips; WSL 143 passed; proof-types four passed; Docker 0.5 hardening and PoC acceptance passed. Latest fixture performance remains FAIL (p99 +1681.60%, one-core CPU 7.96%, zero loss, VmHWM 38,387,712 bytes); no production pass. See 013 documents.

- 014 records a measured startup conflict: installed SGLang 0.5.19 uses host/port HTTP and default TCP bootstrap while the approved worker permits only AF_UNIX. Its pinned default port helper fails with EAFNOSUPPORT on Machine2. Never invent --uds, bind a fixture to an unrelated model, or silently widen RestrictAddressFamilies. The user subsequently approved private-loopback isolation on 2026-10-07. Current deployments require PrivateNetwork=true, only lo/no external routes, trusted ZRO_HOST_NETNS_INODE and proof-bound network_isolation evidence; do not silently weaken other restrictions.
- scripts/check_controlled_runtime.py never makes production_usable true. SANDBOX_CONFIRMED covers only constraints probed in the current process; device file access is not CUDA execution, model layout is not weight verification and source inspection is not production acceptance.
- Read transient systemd properties while the unit is loaded and its process is alive; post-unload defaults are not effective configuration. RemainAfterExit with systemd-run --wait waits for deactivation. EPERM/EACCES mean denied executable-memory permissions; allocation exhaustion does not demonstrate a restriction.
- Machine2 real-model dependencies are missing in the checked project environment. WSL full regressions currently work with <machine2-source-path> system python3 lacks HTTP dependencies. 014 passes Windows 151 run/147 passed/four Linux skips and WSL 151 passed, while all real-model, fault, performance and customer gates remain in force.
