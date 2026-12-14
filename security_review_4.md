# Fourth-pass security review and bug report

Scope: `src/dapr_ledger`, `src/dapr_ledger/reference`, `tools/ledger-cli`, `playground`, `scripts`, `Dockerfile*`, `dapr/`, and `.github/workflows/` at commit `5215ceb` (excluding findings already addressed in [security_review.md](security_review.md), [security_review_2.md](security_review_2.md), and [security_review_3.md](security_review_3.md)).

Threat actors:

1. **Unauthenticated Pub/Sub sender or HTTP caller**: can publish arbitrary messages to the Dapr topic or call unauthenticated `/health` and `/readyz` endpoints without signing keys or read-API tokens.
2. **Producer storage attacker**: can mutate or truncate producer state or, under PostgreSQL `SELECT, INSERT`-only hardening, `INSERT` rows into producer tables without holding valid signing keys or while holding only a retired key.
3. **Mutable receiver-state attacker**: can alter or delete mutable cursor state in `receiver-state` / `cursors/` without write or delete access to WORM `checkpoints` or `incidents` storage.
4. **Local operator / mounted-volume writer**: updates mounted ConfigMap/Secret files or runs `dapr-ledger-cli` commands under untrusted environment variables.

## Summary

| # | Priority | Problem |
|---|----------|---------|
| 1 | High | Receiver cursor, metrics, and `/readyz` read paths trust mutable cursors and ignore WORM halt markers |
| 2 | High | Stream reconciler and halt-recovery helpers omit key/policy authorization, trust unverified `app_id` and mutable `cursor.start_version`, and fail on mid-history WORM streams |
| 3 | High | `Ledger.iter_history` and cold-snapshot `get_latest` miss or overwrite `_known_heads` forks/rollbacks, and snapshot reads do not bind rows/objects to signed snapshot metadata |
| 4 | Medium | `Ledger.retry_unpublished` starves behind failing head-of-line entries and crashes on corrupted versions, and `DaprStateLedgerStorage.list_unpublished` truncates before filtering published items |
| 5 | Medium | OpenTelemetry `dapr_ledger.incidents_recorded` counter emits attacker-controlled `reason` strings as unbounded metric attributes |
| 6 | Medium | Offline WORM verifier skips misplaced cross-stream blobs under filtered prefixes and mis-orders multi-digit JSONL duplicate lines, and `verify_chain` accepts boolean `version=True` |
| 7 | Medium | `LocalPemKeyResolver` hot-reload crashes on `UnsupportedAlgorithm` keys and breaks `keys_by_id` reloads when `key_path` is absent, and `AllowlistPolicy.config` mutates without lock synchronization |
| 8 | Medium | `LedgerRuntime.configure` / `configure_unsafe` orphans active `BackgroundWorker` loops and leaks owned `DaprEventPublisher` HTTP clients on reconfiguration |
| 9 | Low | `dapr-ledger-cli` interpolates unvalidated `DAPR_HTTP_PORT` / URLs and unencoded stream paths |
| 10 | Low | CI base-package tests omit new suites and fail without optional extras, TestPyPI workflow omits CLI/script gates, and container invariants omit Postgres driver exclusions |

## High priority findings

### 1. Receiver cursor, metrics, and `/readyz` read paths trust mutable cursors and ignore WORM halt markers

Location: `src/dapr_ledger/checkpoint.py`, `src/dapr_ledger/storage.py`, `src/dapr_ledger/azure.py`, `src/dapr_ledger/dapr_state.py`, `src/dapr_ledger/file_storage.py`, `src/dapr_ledger/testing.py`.

Problem:

`CheckpointReceiver._apply_state_machine` (`src/dapr_ledger/checkpoint.py:883`) and `_check_attested_head` (`src/dapr_ledger/checkpoint.py:1261`) enforce immutable WORM halt markers during event ingestion, but `CheckpointReceiver.get_cursor` (`src/dapr_ledger/checkpoint.py:1423-1425`), `list_cursors` (`1427-1464`), and `get_metrics` (`1474-1489`) read only mutable cursor storage (`storage.get_cursor` / `storage.list_cursors`).

If a receiver-state attacker resets a halted stream's cursor `status` to `"active"` or deletes the cursor file/blob while no new events arrive on that stream, `GET /checkpoints/{app}/{ledger}/{stream}` returns `"active"` or `404`, `GET /checkpoints?status=halted` omits the halted stream, and `GET /metrics`, `GET /metrics/prometheus`, and `GET /readyz` report `halted_streams=0` (`status="ready"` even when `READYZ_FAIL_ON_HALTED=true`).

Fix:

1. Add `list_halts()` to `CheckpointStorage` and implement it across `InMemoryCheckpointStorage`, `FileCheckpointStorage`, `AzureBlobCheckpointStorage`, and `DaprStateCheckpointStorage` (with a persisted halts index on `put_incident`).
2. Enforce `_enforce_worm_halt` inside `CheckpointReceiver.get_cursor`, and merge WORM halt markers over mutable cursors in `_authoritative_cursors` used by `list_cursors` and `get_metrics`.

### 2. Reconciler and recovery helpers omit authorization, trust unverified `app_id` and mutable `cursor.start_version`, and fail on mid-history streams

Location: `src/dapr_ledger/reconcile.py`, `tools/ledger-cli/ledger_cli/client.py`, `tools/ledger-cli/ledger_cli/cli.py`.

Problem:

1. `_verify_worm_records`, `reconcile_stream`, `restore_stream_from_worm`, and `cutover_stream_epoch` in `src/dapr_ledger/reconcile.py` never accept or enforce `allowed_key_ids` or `AllowlistPolicy`, allowing any key known to a shared `KeyResolver` to validate records. `restore_stream_from_worm` (`src/dapr_ledger/reconcile.py:486`) derives `app_id = worm_checkpoints[0].entry.app_id` without verification, allowing cross-app records to be written into wiped producer storage.
2. `load_worm_checkpoints_for_stream` (`src/dapr_ledger/reconcile.py:116-127`) trusts mutable `cursor.start_version` whenever `cursor is not None`. Tampering `cursor.start_version` (e.g., from `1` to `3`) causes `reconcile_stream` to skip `v1..v2` and falsely report intact WORM records as `worm_corrupted`.
3. For mid-history WORM streams (`start_version > 1`), `reconcile_stream` misclassifies pre-onboarding producer entries (`v1..start_version-1`) as `missing_in_worm`, and `restore_stream_from_worm` rejects them with `producer_extra_version:v1` (or writes `vK > 1` onto an empty producer store without `v1..vK-1`).
4. In `tools/ledger-cli/ledger_cli/client.py:497-498`, `_fetch_worm_from_receiver` silently `break`s on HTTP `404` mid-range instead of reporting a missing checkpoint, and `op_reconcile` does not configure `ctx.ledger` with `--public-key` or enforce allowlist/key pins.

Fix:

1. Probe `get_latest_checkpoint`, `v1`, and checkpoint `start_version` metadata in `load_worm_checkpoints_for_stream` rather than trusting mutable `cursor.start_version`.
2. Add `allowed_key_ids`, `policy`, and explicit `app_id` verification across `reconcile_stream`, `restore_stream_from_worm`, and `cutover_stream_epoch`.
3. Verify pre-WORM producer prefixes cleanly in mid-history streams (checking `entry_hash` continuity at `worm_start_ver - 1`), and fail loudly on missing range checkpoints and forward CLI `--allowlist-path` / `--allowed-key-id` / `--public-key` settings.

### 3. `Ledger.iter_history` and cold-snapshot `get_latest` bypass `_known_heads` checks, and snapshot adapters do not bind stored metadata

Location: `src/dapr_ledger/ledger.py`, `src/dapr_ledger/postgres.py`, `src/dapr_ledger/mongo.py`, `src/dapr_ledger/dapr_state.py`, `src/dapr_ledger/testing.py`.

Problem:

1. `Ledger.iter_history` (`src/dapr_ledger/ledger.py:924-970`) invokes `_guard_head` only when `not seen_any`. On a warm `Ledger` that already saw `v5`, rolling storage back to `v1..v3` yields `v1..v3` without raising `LedgerRollbackError`, and replacing storage with a longer fork `v1'..v6'` yields the fork and overwrites `_known_heads` / `_verified_heads`.
2. In `Ledger.get_latest` (`src/dapr_ledger/ledger.py:735-759`), when `_verified_heads` is empty but `_known_heads` holds `v5`, loading a `StreamSnapshot` at `v6'` overwrites `_known_heads` and `_verified_heads` before verifying tail continuity from `v5`, allowing a fork at `v5` to slip through and poisoning `_verified_heads` even if tail verification fails.
3. `PostgresLedgerStorage.get_latest_snapshot` (`src/dapr_ledger/postgres.py:435-456`) selects `ORDER BY version DESC LIMIT 1` without checking `snap.snapshot.version == row_version` or `ledger_id`/`stream_key`, enabling an `INSERT`-only DB attacker to insert an old `v1` snapshot JSON at SQL `version = 2147483647` to permanently downgrade cold-start verification. `MongoLedgerStorage` and `DaprStateLedgerStorage` likewise skip `ledger_id`/`stream_key` binding checks on snapshot reads.

Fix:

1. Enforce per-page fork checks against `_known_heads` and post-loop `_guard_head` checks in `Ledger.iter_history`.
2. In `Ledger.get_latest`, never mutate `_verified_heads` prior to verified tail completion, preserve `known_before` as the fetch anchor when `snap_anchor` jumps ahead of `known_before`, and verify the returned entries reach and match `snap_target`.
3. Enforce `ledger_id` binding in `put_snapshot` and verify `(version, ledger_id, stream_key)` binding in `get_latest_snapshot` across all snapshot-capable storage adapters.

## Medium priority findings

### 4. Bounded outbox starvation and corrupted-version crash in `retry_unpublished`, and premature slice in `DaprStateLedgerStorage.list_unpublished`

Location: `src/dapr_ledger/ledger.py`, `src/dapr_ledger/dapr_state.py`.

Problem:

1. `Ledger.retry_unpublished(batch_size=N)` (`src/dapr_ledger/ledger.py:580-615`) always requests `limit=batch_size`. When `N` or more unpublished entries at the head of the outbox fail to publish, every subsequent query returns only those failed entries, `batch_retried` stays `0`, and `retry_unpublished` exits early, starving all healthy entries behind them.
2. `int(doc.get("version", 0))` at line 591 runs outside the per-entry `try:` block, so one corrupted outbox document with a non-integer or `None` version aborts `retry_unpublished` for the entire ledger.
3. `DaprStateLedgerStorage.list_unpublished` (`src/dapr_ledger/dapr_state.py:293-306`) slices `keys[:limit]` before sorting by `(stream_key, version)` and before filtering `published is False`, returning fewer than `limit` entries (or `[]`) when stale published keys precede valid unpublished entries.

Fix:

1. Request `limit=batch_size + len(failed)` in `Ledger.retry_unpublished`, handle non-integer versions inside the per-entry error boundary, and stop only when the backend returns fewer items than requested or zero unfailed items remain.
2. Deduplicate, sort `(stream_key, version)` pairs, and filter `published is False` in chunks before applying `limit` in `DaprStateLedgerStorage.list_unpublished`.

### 5. OpenTelemetry `incidents_recorded` counter exposes unbounded cardinality via attacker `reason` suffixes

Location: `src/dapr_ledger/checkpoint.py`.

Problem:

`CheckpointReceiver._record_incident` (`src/dapr_ledger/checkpoint.py:546-549`) attaches the full `safe_reason` string (`unauthorized_key_id:<key_id>`, `unauthorized_app_id:<app_id>`, `unauthorized_ledger_id:<app>/<ledger>`) as the `"reason"` metric attribute on `dapr_ledger.incidents_recorded`. Unauthenticated senders supplying random `key_id` or `app_id` values trigger unbounded metric time-series growth in OpenTelemetry meter storage.

Fix:

Truncate the metric attribute at the first `":"` (`reason.split(":", 1)[0] or "unknown"`) while preserving the full detailed `reason` in `SecurityIncident` records and structured logs.

### 6. Offline WORM verifier misses misplaced cross-prefix blobs, mis-orders multi-digit JSONL lines, and `verify_chain` accepts `version=True`

Location: `src/dapr_ledger/worm.py`, `src/dapr_ledger/verification.py`.

Problem:

1. `verify_worm_azure_blob` (`src/dapr_ledger/worm.py:442-459`) skips blobs failing `_matches_filter` before comparing `name != expected_name`, so a foreign stream's checkpoint blob planted under a filtered prefix is ignored instead of failing verification.
2. `_verify_single_stream` (`src/dapr_ledger/worm.py:83`) sorts equal-version records by source string (`"path:line:10"` < `"path:line:9"`), inverting canonical vs duplicate order when JSONL logs cross 10+ lines.
3. `verify_chain` (`src/dapr_ledger/verification.py:309-312, 371`) accepts Python booleans (`True == 1` and `isinstance(True, int)`), allowing `"version": True` to pass version continuity checks.

Fix:

1. Sort same-version records by original record index alongside version in `_verify_single_stream`, and flag `blob_path_mismatch` on any blob under a queried prefix even if its embedded identifiers do not match the filter.
2. Reject booleans explicitly (`isinstance(version, int) and not isinstance(version, bool)`) in `verify_chain`.

### 7. `LocalPemKeyResolver` reload crashes on `UnsupportedAlgorithm` / absent `key_path`, and `AllowlistPolicy.config` lacks locking

Location: `src/dapr_ledger/signing.py`, `src/dapr_ledger/checkpoint.py`.

Problem:

1. `LocalPemKeyResolver._parse_pem_bytes` (`src/dapr_ledger/signing.py:184-188`) catches `(ValueError, TypeError)` from `load_pem_public_key` but not `cryptography.exceptions.UnsupportedAlgorithm`, causing reloads of unsupported PEM algorithms to raise instead of failing closed to last known-good keys.
2. `_load_disk_keys` (`src/dapr_ledger/signing.py:225-228`) treats `not self._key_path.exists()` as fatal whenever `self._file_keys` is non-empty, breaking `keys_by_id` reloads when `key_path` never existed; `_ignored_bad_files` also accumulates stale paths across deletions.
3. `AllowlistPolicy.config` property getter and setter (`src/dapr_ledger/checkpoint.py:111-118`) access `self._config` without acquiring `self._lock`.

Fix:

1. Catch `(ValueError, TypeError, UnsupportedAlgorithm)` in `LocalPemKeyResolver._parse_pem_bytes`, track `_had_key_path_keys` separately from `keys_by_id`, and prune stale `_ignored_bad_files` entries on directory reload.
2. Guard `AllowlistPolicy.config` getter and setter with `with self._lock:`.

### 8. `LedgerRuntime.configure` / `configure_unsafe` orphans active `BackgroundWorker` tasks and owned HTTP clients

Location: `src/dapr_ledger/registry.py`.

Problem:

`LedgerRuntime._apply_config` (`src/dapr_ledger/registry.py:256-294`) overwrites `self._config` without stopping an active `self._worker` or closing the prior runtime-owned `DaprEventPublisher`, leaking running asyncio tasks (blocking future `start_background_worker()` calls) and open `httpx2.AsyncClient` pools.

Fix:

Cancel any active `self._worker` and close the previously owned publisher cleanly when reconfiguring `LedgerRuntime`, and await any background close tasks during `LedgerRuntime.close()`.

## Low priority findings

### 9. `dapr-ledger-cli` interpolates unvalidated `DAPR_HTTP_PORT` / URLs and unencoded stream paths

Location: `tools/ledger-cli/ledger_cli/client.py`.

Problem:

1. `CliConfig._default_dapr_url` (`tools/ledger-cli/ledger_cli/client.py:32-38`) and `CliConfig` accept arbitrary `DAPR_HTTP_PORT`, `--dapr-url`, and `--receiver-url` values without validating scheme, host, port, userinfo, queries, or fragments, allowing malformed env/CLI URLs to leak `dapr-api-token`.
2. `op_receiver` and `_fetch_worm_from_receiver` (`tools/ledger-cli/ledger_cli/client.py:443, 448, 482, 494`) interpolate `app_id`, `ledger_id`, and `stream` without identifier validation or URL segment encoding.

Fix:

1. Validate `DAPR_HTTP_PORT` (`1..65535`) and validate both `dapr_http_url` and `receiver_url` in `CliConfig`.
2. Validate and URL-encode `app_id`, `ledger_id`, and `stream` path segments in `op_receiver` and `_fetch_worm_from_receiver`.

### 10. CI base-package matrix gaps, missing CLI/script gates in TestPyPI workflow, and container driver exclusions

Location: `.github/workflows/ci.yml`, `.github/workflows/publish-testpypi.yml`, `scripts/check.sh`, `tests/test_hot_reload.py`, `tests/test_snapshots_and_pagination.py`.

Problem:

1. `.github/workflows/ci.yml:43` omits newer core test suites (`test_worm_verify.py`, `test_reconcile.py`, `test_hot_reload.py`, `test_background_worker.py`, `test_snapshots_and_pagination.py`, `test_security_review_4.py`), and `tests/test_hot_reload.py` / `tests/test_snapshots_and_pagination.py` fail when run without `fastapi`, `pyjwt`, or `pymongo` extras.
2. `.github/workflows/publish-testpypi.yml:91-96` omits `tools/ledger-cli`, `playground`, and `scripts` from Ruff and unit test gates.
3. `.github/workflows/ci.yml:89` and `scripts/check.sh:101` forbid `pymongo` in the hardened consumer container image (`EXTRAS=azure,fastapi`) but omit `psycopg` and `psycopg-pool`.

Fix:

1. Guard optional-extra test cases in `tests/test_hot_reload.py` and `tests/test_snapshots_and_pagination.py` and add all new test modules to the base-package CI step in `.github/workflows/ci.yml`.
2. Align `.github/workflows/publish-testpypi.yml` lint and test gates with `publish-pypi.yml`.
3. Add `'psycopg'` and `'psycopg-pool'` to the forbidden package assertions in `.github/workflows/ci.yml` and `scripts/check.sh`.
