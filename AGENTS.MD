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

## Project Structure
- `zro_attest/`: deterministic hashing and protocol primitives.
- `scripts/`: manifest generation entrypoints.
- `inference_service/`: mock response metadata.
- `proxy/`: fail-closed client verification.
- `tests/`: focused behavior tests.
- `docs/001-PRD.txt`: product and security boundary specification.

## Coding Conventions & Review Expectations
Use Python 3.11+ standard-library code for the first milestone. Keep protocol fields explicit and deterministic. Security checks fail closed and have negative tests. Never treat `pending` or `mock` as verified. `mock` only means diagnostic consistency checks are available.

## Git, Branching & PR Norms
The current workspace is not initialized as a Git repository. When Git is introduced, use focused branches and imperative commit subjects.

## Environment, Secrets & Deployment
The current milestone uses FastAPI, Uvicorn, and HTTPX for local HTTP tests; Docker is required for container verification, but the Docker daemon must be running. No external services or secrets are required. Future Docker, proof-system, and inference-engine integrations must record pinned versions and runtime assumptions.

## Known Pitfalls / Gotchas
- A proof over an audit summary proves the summary satisfies policy; it does not prove the collector observed reality.
- `pending`, missing, or malformed proof metadata must block sensitive responses.
- `tmpfs` is temporary memory storage, not by itself proof that data never reaches swap, crash dumps, logs, or backups.