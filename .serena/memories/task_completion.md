# Task Completion Checklist

Before considering a coding task done, run and confirm green:

1. Lint & format (Ruff + Bandit SAST):
   - `ruff check src tests tools/ledger-cli playground scripts`
   - `ruff format --check src tests tools/ledger-cli playground scripts`
   - Or `./scripts/check.sh lint`
2. Unit tests, SLOC budgets, and coverage ratchet:
   - `python scripts/check_coverage.py` (runs both `tests` and `tools/ledger-cli/tests`, verifies `tests/test_sloc.py` and `scripts/coverage_ratchet.json`)
   - Or `./scripts/check.sh tests`
   - If you added/touched base-package code, also verify base tests pass without optional extras installed (see `.github/workflows/ci.yml` `test` job).
3. Dependency CVE audit (when changing `pyproject.toml` or dependencies):
   - `./scripts/check.sh audit` (or `pip-audit --skip-editable --progress-spinner off`)
4. Container & security invariants (when changing `Dockerfile`, `src/dapr_ledger/reference/`, `pyproject.toml`, or `dapr/`):
   - `./scripts/check.sh container`
5. Live integration tests (when changing Dapr HTTP, state stores, pub/sub, playground, or CLI flows):
   - `./scripts/check.sh integration`