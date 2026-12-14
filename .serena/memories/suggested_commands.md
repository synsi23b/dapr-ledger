# Suggested Commands

## Containerized Full-Parity Checks (Recommended)
Auto-detects `docker` or `podman` (override with `CONTAINER_RUNTIME=podman|docker`):
- `./scripts/check.sh` — run `tests`, `lint`, `audit`, and `container`
- `./scripts/check.sh tests` — build `Dockerfile.test` and run unit tests + SLOC budgets + coverage ratchet
- `./scripts/check.sh lint` — Ruff lint (incl. Bandit SAST) and format check across `src tests tools/ledger-cli playground scripts`
- `./scripts/check.sh audit` — `pip-audit --skip-editable --progress-spinner off`
- `./scripts/check.sh container` — build distroless image, assert hardening invariants, run read-only smoke test, run Trivy config + image scans
- `./scripts/check.sh integration` — run `scripts/integration_test.sh` (live Playground Compose + live `daprd`/PostgreSQL/MongoDB)

## Host Python Commands (when venv has `.[all,dev]` and `./tools/ledger-cli`)
- `python -m unittest discover -s tests -v` — core test suite
- `python -m unittest discover -s tools/ledger-cli/tests -v` — CLI test suite
- `python -m unittest tests/test_sloc.py -v` — SLOC budget check
- `python scripts/check_coverage.py` — run both suites under branch+line coverage and enforce `scripts/coverage_ratchet.json`
- `python scripts/check_coverage.py --update` — ratchet `scripts/coverage_ratchet.json` upward after improving coverage (add `--allow-lower` only if explicitly justified)
- `ruff check src tests tools/ledger-cli playground scripts` — lint
- `ruff format --check src tests tools/ledger-cli playground scripts` — format check
- `python -m build && python -m build tools/ledger-cli --outdir dist-cli` — build wheels/sdists

## Playground Stack
- `docker compose -f playground/docker-compose.yml up --build -d`
- `docker compose -f playground/docker-compose.yml run --rm cli receiver metrics`

## Darwin (macOS) Notes
- BSD `sed -i` requires a backup extension (`sed -i '' ...`), unlike GNU `sed -i`.
- Default `/bin/bash` is 3.2; scripts use `#!/usr/bin/env bash` and stay Bash 3.2 compatible.
- `CONTAINER_RUNTIME` may be `podman` or `docker` (Colima/OrbStack/Docker Desktop); pass `CONTAINER_RUNTIME=...` if auto-detection picks the wrong daemon.