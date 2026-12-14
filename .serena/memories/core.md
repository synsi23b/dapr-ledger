# dapr-ledger Core

Tamper-evident audit ledger and WORM checkpoint receiver for Dapr Python microservices.

## Source Map
- `src/dapr_ledger/`: main library package
  - Core kernel (SLOC-capped): `__init__.py`, `_internal.py`, `dapr_http.py`, `checkpoint.py`, `errors.py`, `jcs.py`, `ledger.py`, `models.py`, `publisher.py`, `registry.py`, `signing.py`, `storage.py`, `verification.py`, `version.py`
  - Adapters & verification tools (per-file SLOC-capped): `azure.py`, `dapr_state.py`, `file_storage.py`, `mongo.py`, `postgres.py`, `reconcile.py`, `testing.py`, `worm.py`
  - Reference receiver server: `src/dapr_ledger/reference/` (`app.py`, `auth.py`, `config.py`)
- `tools/ledger-cli/`: standalone CLI package (`dapr-ledger-cli`) and its tests
- `tests/`: `unittest` suite for core library, adapters, security reviews, SLOC budgets, and coverage ratchet
- `scripts/`: local check runner (`check.sh`), coverage ratchet (`check_coverage.py`, `coverage_ratchet.json`), live integration runner (`integration_test.sh`), live backend verifier (`verify_live_backends.py`)
- `dapr/`: sample Dapr component YAMLs and `allowlist.example.json`
- `playground/`: Docker/Podman Compose stack (Redis, `daprd`, `init-keys`, `producer`, `checkpoint-receiver`, `cli`)
- `.github/workflows/`: CI (`ci.yml`) and release pipelines (`publish-pypi.yml`, `publish-testpypi.yml`, `publish-ghcr.yml`)

## Project-Wide Invariants
- Base package (`pip install dapr-ledger`) must run and pass base tests without optional extras (`pymongo`, `psycopg`, `azure-*`, `fastapi`).
- HTTP client dependency is `httpx2`, never `httpx`.
- Safe reads (`get_latest()`) replay the full hash chain and raise `LedgerTamperedError` on tampering; unverified fast reads are explicit (`*_unverified`).
- Cryptography uses RFC 8785 (JCS) canonicalization, SHA-256 chaining, and ES256 (`IEEE P1363`) signatures.
- Version string must stay synchronized across `pyproject.toml`, `src/dapr_ledger/version.py`, and `tools/ledger-cli/pyproject.toml`.

## Memory Index
- Runtime versions, dependencies, optional extras, and build/container tooling: `mem:tech_stack`
- Local dev, test, lint, audit, container, and integration commands (plus Darwin notes): `mem:suggested_commands`
- Code style, Ruff/Bandit rules, SLOC caps, coverage ratchet, and architecture conventions: `mem:conventions`
- Required verification steps before finishing a coding task: `mem:task_completion`
- FastAPI reference receiver (`src/dapr_ledger/reference/`) and distroless container hardening invariants: `mem:reference/core`
- Standalone `tools/ledger-cli` package architecture and testing: `mem:ledger_cli/core`
- Rules for creating, organizing, and updating project memories: `mem:memory_maintenance`