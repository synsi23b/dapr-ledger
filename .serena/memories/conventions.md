# Code & Architecture Conventions

## Python Style & Typing
- Every module starts with `from __future__ import annotations`.
- Package ships `src/dapr_ledger/py.typed` (PEP 561 typed package); preserve full type annotations.
- Line length: `100`, target version `py311`.
- Ruff lint rule sets: `E`, `F`, `I`, `UP`, `B`, `S` (Bandit SAST). `fastapi.Depends` is configured in `flake8-bugbear.extend-immutable-calls`.
- `tests/**` ignores only `S101`, `S103`, `S105`, `S106`.

## SLOC Budgets (`tests/test_sloc.py`)
- Core kernel files (`CORE_SLOC_BUDGET`) are strictly capped both per-file and in aggregate (`MAX_CORE_SLOC = 4765`).
- Adapter files (`ADAPTER_SLOC_BUDGET`: `azure.py`, `dapr_state.py`, `file_storage.py`, `mongo.py`, `postgres.py`, `reconcile.py`, `testing.py`, `worm.py`) are capped per-file. Adding a new adapter requires registering its entry in `ADAPTER_SLOC_BUDGET`.
- `count_sloc` counts non-blank, non-comment, non-docstring physical lines via `tokenize` + `ast`.

## Coverage Ratchet (`scripts/coverage_ratchet.json`)
- Metric is `branch_and_line` (branch coverage enabled in `pyproject.toml`), floored to `0.1%`.
- Enforced per-file and per-suite (`core` total min `97.9%`, `cli` total min `74.2%`).
- New files must reach at least `80.0%` (`min_new_file_percent`) unless overridden.
- Never silently lower ratchet baselines; update upward via `python scripts/check_coverage.py --update`.

## Design Patterns
- Logging-style producer API: global `LedgerRuntime` in `registry.py` (`configure`, `get_ledger`, `reset`, `close`, background worker helpers).
- Storage and crypto abstractions use protocols/ABCs in `storage.py` (`LedgerStorage`, `CheckpointStorage`) and `signing.py` (`Signer`, `KeyResolver`).
- All domain errors inherit from `LedgerError` in `errors.py`.
- Optional-extra imports must stay lazy or isolated in their adapter module so base package imports succeed without extras installed.
- Identifiers (`app_id`, `ledger_id`, `stream_key`) are validated via `validate_identifier` in `models.py` and path-encoded via `_encode_seg` in `storage.py`.