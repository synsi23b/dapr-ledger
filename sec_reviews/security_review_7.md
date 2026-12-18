# Seventh-pass security review and bug report

Scope: `src/dapr_ledger`, `src/dapr_ledger/reference`, `tools/ledger-cli`, `playground`, `scripts`, `Dockerfile*`, `dapr/`, and `.github/workflows/` on `dev` at commit `c319b89` (excluding findings already addressed in [security_review.md](security_review.md), [security_review_2.md](security_review_2.md), [security_review_3.md](security_review_3.md), [security_review_4.md](security_review_4.md), [security_review_5.md](security_review_5.md), and [security_review_6.md](security_review_6.md)).

Threat actors:

1. **Unauthenticated Pub/Sub sender or HTTP caller**: can publish arbitrary JSON payloads to the Dapr topic or reach unauthenticated `/health` and `/readyz` routes without signing keys or read-API tokens.
2. **Producer storage attacker**: can mutate or truncate producer state or, under PostgreSQL `SELECT, INSERT`-only hardening or MongoDB append-only hardening, `INSERT` rows/documents without holding valid signing keys or while holding only a retired key.
3. **Mutable receiver-state attacker**: can alter, corrupt, spoof, or delete mutable cursor state in `receiver-state` / `cursors/` without write or delete access to WORM `checkpoints`, `incidents`, or `halts`.
4. **Local operator / CI / mounted-volume writer**: supplies environment variables or CLI flags, edits mounted Secret/ConfigMap files, or cuts release tags through GitHub Actions.

## Summary

| # | Priority | Problem |
|---|----------|---------|
| 1 | High | Pre-start reconciliation gate (`dapr-ledger-reconcile`) skips producer cryptographic verification on matching head versions, trusts mutable or deleted receiver cursors, and accepts duplicate/misplaced offline WORM records |
| 2 | High | `CheckpointReceiver` trusts spoofed mutable `cursor.status="halted"` without an authoritative WORM halt marker, enabling stream freeze DoS and suppressing `HeadAttestation` rollback/fork detection |
| 3 | High | Opt-in in-place `Chain Reset` (`on_tamper="continue"` / `allow_chain_reset=True`) fails on warm `get_latest`, snapshot-less cold `get_latest`, paginated `iter_history`, and `cutover_stream_epoch` |
| 4 | Medium | Unbounded integers (`> 2^53 - 1`) in wire models, HTTP parameters, and incident `raw_event` payloads act as a `daprd` JSON poison pill, and `resolve_schema_for_version` accepts negative/boolean indices |
| 5 | Medium | `dapr-ledger-reconcile` leaks ambient `DAPR_API_TOKEN` when cleared, skips Dapr path-segment and HTTP timeout/retry validation, and races concurrent Entra token refreshes |
| 6 | Medium | `dapr-ledger-cli reconcile` ignores `incidents.jsonl` halt markers under `--worm-jsonl`, allows `--restore` onto permanently halted streams, and exits `0` on un-cutover halted streams |
| 7 | Low | `scripts/bump_version.sh` fails on test version literals and adjacent matches, `ci.yml` base-package matrix omits `test_schema_versioning.py` (which fails without `psycopg`), and `.dockerignore` omits `sec_reviews` and `.worktrees` |

## High priority findings

### 1. Pre-start reconciliation gate skips producer verification on matching heads, trusts mutable/deleted cursors, and accepts duplicate/misplaced WORM records

Location: `src/dapr_ledger/reconcile.py` (`_verify_stream_gate`), `src/dapr_ledger/reconcile_io.py` (`ReceiverHttpWormReader._fast_forward_cursor`, `JsonlWormReader._ensure_loaded`, `AzureBlobWormReader._ensure_ledger_loaded`).

Problem:

1. In `_verify_stream_gate` (`reconcile.py:950-966`), when `prod_ver == worm_ver` and `prod_hash == cursor.last_entry_hash`, the gate returns `in_sync` immediately without verifying the producer hash/signature chain (`verify_chain`) or checking for missing historical rows. Similarly, when `prod_ver > worm_ver`, `replay_ahead_entries` only verifies entries starting at `worm_ver`. A producer database with an in-place payload mutation or deleted historical rows passes `mode="verify"`.
2. In `ReceiverHttpWormReader._fast_forward_cursor` (`reconcile_io.py:366-392`), if a mutable receiver cursor has an inflated `last_version` or has been deleted, `get_checkpoint(..., last_version + 1)` returns `None`, so an inflated/spoofed cursor or phantom cursor is trusted, and a deleted cursor leaves `cursor=None` in `_verify_stream_gate`, masking WORM halts and rollbacks.
3. `JsonlWormReader._ensure_loaded` (`reconcile_io.py:495`) silently overwrites duplicate or forked version lines (`self._records.setdefault(sid, {})[rec.entry.version] = rec`), and `AzureBlobWormReader._ensure_ledger_loaded` (`reconcile_io.py:625-631`) skips malformed/misplaced/non-halted halt blobs instead of raising `LedgerTamperedError`.

Fix:

1. Verify the producer chain prefix (`_verify_producer_gate_prefix`) in `_verify_stream_gate` both when `prod_ver == worm_ver` and before `replay_ahead_entries` when `worm_ver > 1 and not allow_chain_reset`.
2. Heal inflated/spoofed cursors from WORM roots (`cursor.start_version`, `1`) in `ReceiverHttpWormReader._fast_forward_cursor` (returning `None` for phantom cursors with no WORM checkpoints), and check `worm_reader.get_halt` / WORM checkpoints in `_verify_stream_gate` when `cursor is None`.
3. Reject duplicate/forked checkpoint versions in `JsonlWormReader._ensure_loaded` and invalid or misplaced halt blobs in `AzureBlobWormReader._ensure_ledger_loaded` with `LedgerTamperedError`.

### 2. `CheckpointReceiver` trusts spoofed mutable `cursor.status="halted"` without an authoritative WORM halt marker

Location: `src/dapr_ledger/checkpoint.py` (`_resolve_stream_state`, `get_cursor`, `_authoritative_cursors`, `_apply_verified_attestation`).

Problem:

1. `_resolve_stream_state` (`checkpoint.py:575-576`) and `get_cursor` (`checkpoint.py:1156-1157`) short-circuit immediately when the mutable cursor has `cursor.status == "halted"`, without checking whether an authoritative WORM halt marker (`get_halt`) exists. A mutable receiver-state attacker can freeze any active stream (DoS) or plant phantom halted cursors.
2. `_apply_verified_attestation` (`checkpoint.py:942`) reads `self._storage.list_cursors()` directly instead of `_authoritative_cursors()`, so spoofed mutable `status="halted"` cursors suppress `HeadAttestation` rollback/fork checks.

Fix:

1. Check `get_halt` / `list_halts` authoritatively before treating any stream cursor as halted, healing uncorroborated mutable `status="halted"` cursors back to active WORM state (or omitting phantom cursors with no WORM checkpoints).
2. Read `_authoritative_cursors()` in `_apply_verified_attestation`.

### 3. Opt-in `Chain Reset` fails on warm `get_latest`, snapshot-less cold `get_latest`, paginated `iter_history`, and `cutover_stream_epoch`

Location: `src/dapr_ledger/ledger.py` (`_verify_append_base`, `_active_verified_segment`, `_verify_incremental_tail`, `get_latest`, `iter_history`), `src/dapr_ledger/reconcile.py` (`cutover_stream_epoch`), `tools/ledger-cli/ledger_cli/client.py` (`op_reconcile`).

Problem:

1. On `on_tamper="continue"`, when another writer performs an in-place chain reset after tampering/truncation, a warm `Ledger` instance in `_verify_incremental_tail` fails to isolate the post-reset segment, and a cold `get_latest` without snapshots fails in `_read_verified_stream` when the pre-reset segment is broken or truncated.
2. `iter_history` (`ledger.py:1180-1188`) unconditionally raises `LedgerTamperedError` on `first.prev_hash is None` when `min_version > 1` or when a page boundary starts on a chain-reset entry.
3. `cutover_stream_epoch` (`reconcile.py:685-720`) calls `verify_stream_checkpoints` without `allow_chain_reset`, blocking epoch cutover on streams that previously underwent a chain reset.

Fix:

1. Extract `_find_chain_reset_tail` in `Ledger` and use it consistently in `_verify_append_base`, `_verify_incremental_tail`, and cold `get_latest`.
2. Allow `first.prev_hash is None` at page/range starts in `iter_history` when `self._on_tamper == "continue" and first.version > 1`.
3. Add `allow_chain_reset: bool = False` to `cutover_stream_epoch` and pass it from `op_reconcile` in `ledger_cli/client.py`.

## Medium priority findings

### 4. Unbounded integers in wire models, HTTP parameters, and incident `raw_event` payloads act as a `daprd` JSON poison pill, and `resolve_schema_for_version` accepts negative/boolean indices

Location: `src/dapr_ledger/models.py` (`resolve_schema_for_version`, `LedgerEntryData`, `StreamSnapshotData`, `StreamHead`, `HeadAttestationData`, `SecurityIncident`, `StartVersionPin`), `src/dapr_ledger/checkpoint.py` (`_exceeds_depth`, `_cap_raw_event`), `src/dapr_ledger/reference/app.py` (`list_stream_cursors`, `get_checkpoint_version`).

Problem:

1. Wire models and FastAPI `offset`/`version` parameters lack `le=_MAX_SAFE_INT` (`2^53 - 1`), and `_cap_raw_event` only checks byte length and nesting depth, letting arbitrary-precision integers (`> 2^53 - 1` or `> 1e308`) pass into `daprd` state writes where Go `encoding/json` rejects them.
2. `resolve_schema_for_version` (`models.py:87-89`) indexes `table[schema_version]` directly without `_validate_schema_version_int`, accepting negative or boolean indices.

Fix:

1. Validate `schema_version` with `_validate_schema_version_int` in `resolve_schema_for_version` and add `le=_MAX_SAFE_INT` to integer wire fields and FastAPI query/path bounds.
2. Summarize `raw_event` in `_cap_raw_event` whenever any integer exceeds `_MAX_SAFE_INT` in magnitude.

### 5. `dapr-ledger-reconcile` leaks ambient `DAPR_API_TOKEN`, skips config/header/segment validation, and races concurrent Entra token refreshes

Location: `src/dapr_ledger/reconcile_io.py` (`ReceiverHttpWormReader`, `ReconcileGateConfig.from_env_and_args`, `open_gate_resources`), `src/dapr_ledger/reference/config.py` (`ReferenceConfig.from_env`).

Problem:

1. `ReconcileGateConfig.from_env_and_args` (`reconcile_io.py:975-979`) falls back to `resolve_dapr_api_token(None)`, leaking ambient `os.environ["DAPR_API_TOKEN"]` even when an isolated `environ` omits it, and `open_gate_resources` passes `str | None` instead of `str`.
2. `ReceiverHttpWormReader.__init__` and `ReconcileGateConfig.from_env_and_args` do not validate `timeout_seconds`/`http_timeout` (`NaN`/`<= 0`), `retry_base_delay` (`< 0`), `max_retries`/`http_retries` (`< 1`), CRLF in auth headers, or Dapr path segments (`statestore`, `pubsub`, `topic`), and `ReferenceConfig.from_env` omits `validate_path_segment` and empty-string fallbacks.
3. `ReceiverHttpWormReader._auth_headers` refreshes Entra tokens without an `asyncio.Lock`, allowing concurrent tasks to stampede `cred.get_token(...)`.

Fix:

1. Read `DAPR_API_TOKEN` only from explicit `env` in `ReconcileGateConfig.from_env_and_args` and pass `cfg.dapr_api_token or ""` in `open_gate_resources`.
2. Validate HTTP timeouts, retries, header control characters, and Dapr path segments in `reconcile_io.py` and `reference/config.py`, and guard Entra token refresh with `asyncio.Lock`.

### 6. `dapr-ledger-cli reconcile` ignores `incidents.jsonl` halt markers, allows `--restore` on halted streams, and exits `0` on un-cutover halted streams

Location: `tools/ledger-cli/ledger_cli/client.py` (`_load_worm_from_jsonl`, `op_reconcile`, `_run_with_storage`), `tools/ledger-cli/ledger_cli/cli.py` (`_dispatch`).

Problem:

1. `_load_worm_from_jsonl` only parses checkpoint lines and ignores `incidents.jsonl` and missing-version gaps.
2. `op_reconcile(..., restore=True)` does not block restoring onto a WORM-halted stream, and `cli.py` exits `0` on a halted `in_sync` stream even without `--cutover-to`.

Fix:

1. Use `JsonlWormReader` + `load_worm_checkpoints_for_stream` in `_load_worm_from_jsonl` so halts and missing-version gaps are loaded and surfaced.
2. Reject `restore=True` on halted streams with `LedgerTamperedError`, and exit `2` in `cli.py` on halted streams unless `--cutover-to` remediates them.

## Low priority findings

### 7. `bump_version.sh` rewrites test literals and misses adjacent matches, `ci.yml` omits `test_schema_versioning.py`, and `.dockerignore` omits `sec_reviews` and `.worktrees`

Location: `scripts/bump_version.sh`, `tests/test_schema_versioning.py`, `.github/workflows/ci.yml`, `.dockerignore`.

Problem:

1. `scripts/bump_version.sh` searches `tests/` and `sec_reviews/` and runs a single anchored `sed` pass that misses adjacent single-character-separated version matches on the same line.
2. `.github/workflows/ci.yml` base-package test list omits `tests/test_schema_versioning.py` and `tests/test_security_review_7.py`, and `tests/test_schema_versioning.py` imports `PostgresLedgerStorage` at module top level (failing when `psycopg` is not installed).
3. `.dockerignore` omits `.worktrees` and `sec_reviews`.

Fix:

1. Exclude `:!tests/`, `:!tools/ledger-cli/tests/`, and `:!sec_reviews/` in `scripts/bump_version.sh` and pipe the anchored `sed -E` command twice.
2. Guard `PostgresLedgerStorage` / `_FakePool` in `tests/test_schema_versioning.py` with `importlib.util.find_spec("psycopg")`, add `tests/test_schema_versioning.py` and `tests/test_security_review_7.py` to `.github/workflows/ci.yml`, and add `.worktrees` and `sec_reviews` to `.dockerignore`.
