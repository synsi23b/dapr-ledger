# Eighth-pass security review and bug report

Scope: `src/dapr_ledger`, `src/dapr_ledger/reference`, `tools/ledger-cli`, `playground`, `scripts`, `Dockerfile*`, `dapr/`, and `.github/workflows/` on `dev` at commit `e748867` (excluding findings already addressed in [security_review.md](security_review.md), [security_review_2.md](security_review_2.md), [security_review_3.md](security_review_3.md), [security_review_4.md](security_review_4.md), [security_review_5.md](security_review_5.md), [security_review_6.md](security_review_6.md), and [security_review_7.md](security_review_7.md)).

Threat actors:

1. **Unauthenticated Pub/Sub sender or HTTP caller**: can publish arbitrary JSON payloads to the Dapr topic or reach unauthenticated `/health` and `/readyz` routes without signing keys or read-API tokens.
2. **Producer storage attacker**: can mutate or truncate producer state or, under PostgreSQL `SELECT, INSERT`-only hardening or MongoDB append-only hardening, `INSERT` rows/documents without holding valid signing keys or while holding only a retired key.
3. **Mutable receiver-state attacker**: can alter, corrupt, spoof, or delete mutable cursor state in `receiver-state` / `cursors/` without write or delete access to WORM `checkpoints`, `incidents`, or `halts`.
4. **Local operator / CI / mounted-volume writer**: supplies environment variables or CLI flags, edits mounted Secret/ConfigMap files, or cuts release tags through GitHub Actions.

## Summary

| # | Priority | Problem |
|---|----------|---------|
| 1 | High | Concurrent halt CAS race in `heal_worm_stream` allows post-halt WORM checkpoint writes and un-halts the stream cursor |
| 2 | High | Pre-start reconciliation gate skips producer prefix verification on opted-in `producer_ahead` streams and passes when the reported head entry vanishes |
| 3 | High | Outbox `list_unpublished` starvation via phantom heads or missing-prefix gaps, duplicate/dropped entries on MongoDB, and OOM on inflated `head_version` |
| 4 | High | Mutable receiver-state tampering in `ReceiverChainResetSeal` (phantom active cursor seals new ledger) and `Reconciler` (spoofed halted cursor and missing pinned-`start_version` probe on deleted cursor) |
| 5 | Medium | Unauthenticated non-ASCII `dapr-api-token` crashes `_verify_token` with HTTP 500 and `verify_incoming` drops attestation authorization filters |
| 6 | Medium | `PublishCursor.from_fields` crashes on non-JSON string `extra`, Dapr state index lists crash on non-string entries and `get_history` stops blind at `v500`, and `PostgresLedgerStorage.list_stream_keys` queries mutable `stream_heads` |
| 7 | Medium | Explicit `--incidents-jsonl` fails open when missing and `dapr-ledger-cli reconcile --cutover-to --dry-run` silently ignores `--dry-run` |
| 8 | Low | `Outbox._lease_cache` grows unboundedly and drifts past lease expiry, `MongoLedgerStorage.mark_published` livelocks on missing cursor fields, runtime/reconcile cleanup gaps, and whitespace `LOCAL_PUBLIC_KEY_PATH` handling |
| 9 | Low | `scripts/bump_version.sh` fails on benchmark literals, `.github/workflows/ci.yml` base-package matrix omits `test_config.py`/`test_playground_failure_modes.py`, `playground/init_keys.py` strips `chain_reset_ledgers`, and loadtest `check_gaps.py` ignores `worm.global_issues` and truncates global halts |

## High priority findings

### 1. Concurrent halt CAS race in `heal_worm_stream` allows post-halt WORM checkpoint writes and un-halts the stream cursor

Location: `src/dapr_ledger/worm_state.py` (`_resolve_stream_impl`, `_recover`, fast-forward path), called from `src/dapr_ledger/checkpoint.py` (`_apply_state_machine`).

Problem:

1. In `_resolve_stream_impl` (`worm_state.py:256-272` in `_recover` and `304-325` in fast-forward), Replica 1 reads an active lagging cursor `(active, v1, etag1)` and `halt_inc = None`.
2. Replica 2 concurrently detects a fork/rollback, writes the immutable WORM halt marker (`put_incident(halted=True)`), and persists `(status="halted", last_version=2, etag2)`.
3. Replica 1 calls `advance_cursor_to_checkpoint`, which swallows `PreconditionFailedError`, re-reads `(halted_v2, etag2, False)`, and `_resolve_stream_impl` returns `WormStreamState("active", cursor=halted_v2, etag=etag2, tip=cp2)` without checking `updated.status == "halted"` or re-reading `get_halt`.
4. `CheckpointReceiver._apply_state_machine` accepts the incoming entry, writes a WORM checkpoint onto the halted stream, and overwrites the halted cursor back to `"active"` using `etag2`.

Fix:

In `_resolve_stream_impl`, whenever `advance_cursor_to_checkpoint` returns `(updated, new_etag, False)` with `updated is not None and updated.status == "halted"` (in both `_recover` and fast-forward), re-query `get_halt`: return `WormStreamState("halted", cursor=updated, etag=new_etag, halt_incident=halt_now)` if corroborated by a WORM halt marker, or raise `PreconditionFailedError` so `CheckpointReceiver` retries cleanly.

### 2. Pre-start reconciliation gate skips producer prefix verification on opted-in `producer_ahead` streams and passes when the reported head entry vanishes

Location: `src/dapr_ledger/reconcile.py` (`Reconciler._verify_stream_gate`).

Problem:

1. In `Reconciler._verify_stream_gate` (`reconcile.py:926`), `slice_start = cur_start if (worm_ver > 1 and not can_reset_ahead) else max(1, worm_ver)` skips `cur_start..worm_ver-1` whenever `can_reset_ahead=True`, even when `worm_ver + 1` is not a Chain Reset (`reset_at_next=False`). A producer storage attacker can mutate or delete historical rows on an opted-in `producer_ahead` stream and still pass `mode="verify"`.
2. At `reconcile.py:937`, `if reasons:` does not check `prod_ver not in prod_by_ver` (unlike the `in_sync` branch), so if entries vanish between `get_latest` and `get_history`, `_verify_stream_gate` returns `status="producer_ahead", ok=True`.

Fix:

Always set `slice_start = cur_start if worm_ver > 1 else 1` (`_verify_producer_slice` already isolates valid chain resets), and fail closed with `status="tampered", ok=False` when `prod_ver is not None and prod_ver not in prod_by_ver`.

### 3. Outbox `list_unpublished` starvation via phantom heads or missing-prefix gaps, duplicate/dropped entries on MongoDB, and OOM on inflated `head_version`

Location: `src/dapr_ledger/postgres.py`, `src/dapr_ledger/mongo.py`, `src/dapr_ledger/dapr_state.py`, `src/dapr_ledger/testing.py` (`list_unpublished`).

Problem:

1. Under `PostgresLedgerStorage` and `DaprStateLedgerStorage`, inserting `>= limit` phantom rows into mutable `stream_heads` / `head` ahead of legitimate streams causes `list_unpublished(limit=N)` to select only phantom keys, return `[]`, and permanently starve all legitimate streams in the ledger.
2. Across all four backends, a single stream with `>= limit` missing prefix versions (e.g. `v1..v50` wiped and `v51` present) permanently starves `v51+`.
3. In `MongoLedgerStorage.list_unpublished(..., limit=N)`, when stream `"a"` is missing and stream `"b"` has `v1..v2`, loop retries do not advance `"b"`'s working cursor, returning `[("b", 1), ("b", 1)]` (duplicates, omitting `v2`).
4. When `head_version` is inflated (e.g. `2_000_000_000`) and `limit=None`, `select_unpublished_versions` materializes a multi-billion-element `range(...)` list, causing OOM.

Fix:

1. Query existing unpublished entries directly in `PostgresLedgerStorage` (single CTE joining `behind` to `entries` with `ROW_NUMBER()` round-robin when `limit` is set) and in `MongoLedgerStorage` (direct `col.find({"sk": sk, "v": {"$gte": pt + 1}})` with bounded fetch and round-robin merge, plus conditional stale-head healing on EOF).
2. In `DaprStateLedgerStorage.list_unpublished`, stream bounded waves round-robin without expanding `head_ver` upfront; probe `head_ver` when a wave returns empty to drop phantom/inflated heads immediately and skip large missing-prefix gaps.
3. In `InMemoryLedgerStorage.list_unpublished`, derive unpublished versions directly from existing documents in `by_key`.

### 4. Mutable receiver-state tampering in `ReceiverChainResetSeal` and `Reconciler`

Location: `src/dapr_ledger/policy.py` (`ReceiverChainResetSeal._resolve`), `src/dapr_ledger/reconcile.py` (`Reconciler._load_worm`, `Reconciler._verify_stream_gate`).

Problem:

1. `ReceiverChainResetSeal._resolve` treats any cursor returned by `resolve_authoritative_cursors` as proof of existing ledger history. A mutable receiver-state attacker can plant a phantom active cursor on a brand-new opted-in ledger before its first `v1` arrives, forcing an irreversible WORM `"sealed"` marker.
2. `Reconciler._load_worm` retains mutable `cursor.status == "halted"` even when `halt is None` (no authoritative WORM halt marker), allowing a mutable receiver-state attacker to block `restore()` and `replay_ahead()`.
3. When a mutable cursor is deleted on a stream with pinned `expected_start_versions > 1`, `Reconciler._load_worm` and `_verify_stream_gate` omit the pinned start version from probe candidates, missing WORM checkpoints `vPinned..vN` and reporting `empty` (`ok=True`).

Fix:

1. In `ReceiverChainResetSeal._resolve`, verify candidate cursors for the target ledger against authoritative WORM state via `resolve_worm_stream` before declaring the ledger ineligible for `opt_in`.
2. In `Reconciler._load_worm`, discard uncorroborated `cursor.status == "halted"` when `halt is None`, and include pinned `start_version > 1` in probe candidates in both `_load_worm` and `_verify_stream_gate`.

## Medium priority findings

### 5. Unauthenticated non-ASCII `dapr-api-token` crashes `_verify_token` with HTTP 500 and `verify_incoming` drops attestation authorization filters

Location: `src/dapr_ledger/fastapi.py` (`mount_dapr_pubsub` -> `_verify_token`), `src/dapr_ledger/verification.py` (`verify_incoming_attestation`, `verify_incoming`).

Problem:

1. Sending a non-ASCII `dapr-api-token` header (e.g. latin-1 bytes `0x80..0xFF`) causes `hmac.compare_digest(provided, expected)` in `fastapi.py:120` to raise `TypeError` (HTTP 500) instead of HTTP 401.
2. Calling `verify_incoming(..., accept_attestations=True, ledger_ids=..., expected_app_ids=..., allowed_key_ids=...)` drops all three filters when delegating to `verify_incoming_attestation`, accepting signed attestations from unauthorized co-tenants.

Fix:

Encode both tokens as UTF-8 bytes before `hmac.compare_digest`, and add/forward `ledger_ids`, `expected_app_ids`, and `allowed_key_ids` (with `policy` mutual exclusion) in `verify_incoming_attestation` and `verify_incoming`.

### 6. Storage adapter corruption and authority hardening (`PublishCursor.from_fields`, Dapr state indexes/history, `PostgresLedgerStorage.list_stream_keys`)

Location: `src/dapr_ledger/storage.py` (`PublishCursor.from_fields`), `src/dapr_ledger/dapr_state.py` (`append_entry`, `put_cursor`, `put_incident`, `get_history`), `src/dapr_ledger/postgres.py` (`list_stream_keys`).

Problem:

1. `PublishCursor.from_fields` calls `json.loads(extra)` without catching `(ValueError, RecursionError)`, allowing a single malformed string in `extra` to crash `list_unpublished` for the entire ledger and lock `mark_published`.
2. `DaprStateLedgerStorage.append_entry` and `DaprStateCheckpointStorage.put_cursor` / `put_incident` crash with `TypeError` when mutable index lists (`streams`, `cursors:index`, `halts:index`, `incidents:index`) contain non-string items.
3. `DaprStateLedgerStorage.get_history` breaks on the first empty 500-version chunk, blinding cold reads, Chain Reset recovery, and reconciliation above `v500`.
4. `PostgresLedgerStorage.list_stream_keys` queries mutable `stream_heads` instead of immutable `entries`, allowing an `UPDATE` on `stream_heads` to hide streams from `list_streams`, `verify_all`, and `publish_head_attestation`.

Fix:

1. Guard `json.loads(extra)` with `except (ValueError, RecursionError): raw_extra = None` in `PublishCursor.from_fields`.
2. Filter `isinstance(x, str)` on mutable Dapr state index lists before sorting.
3. In `DaprStateLedgerStorage.get_history`, when a forward chunk is empty and `end < end_ver`, probe backward from `end_ver` in bounded chunks to recover tail segments above `v500`.
4. Query `SELECT DISTINCT stream_key FROM {entries} WHERE ledger_id = %s ORDER BY stream_key ASC` in `PostgresLedgerStorage.list_stream_keys`.

### 7. Explicit `--incidents-jsonl` fails open when missing and `dapr-ledger-cli reconcile --cutover-to --dry-run` silently ignores `--dry-run`

Location: `src/dapr_ledger/worm.py` (`_load_worm_jsonl`), `tools/ledger-cli/ledger_cli/client.py` (`op_reconcile`).

Problem:

1. `_load_worm_jsonl` silently ignores an explicitly passed `incidents_path` (`--incidents-jsonl` / `CHECKPOINT_INCIDENTS_FILE`) when the file does not exist, treating halted streams as active.
2. `op_reconcile(..., cutover_to="...", dry_run=True)` silently ignores `dry_run=True` and executes a live Epoch Cutover (appending and publishing a genesis entry), and also permits `dry_run=True` with bare diff mode or `restore=True` combined with `cutover_to`.

Fix:

Raise `FileNotFoundError` in `_load_worm_jsonl` when an explicit `incidents_path` is not a file (leaving auto-discovery of sibling `incidents.jsonl` optional). In `op_reconcile`, raise `ValueError` when `restore and cutover_to is not None` or when `dry_run and not restore`.

## Low priority findings

### 8. Outbox lease cache bounds/drift, MongoDB CAS missing-field livelock, runtime/reconcile cleanup gaps, and whitespace `LOCAL_PUBLIC_KEY_PATH`

Location: `src/dapr_ledger/outbox.py`, `src/dapr_ledger/mongo.py`, `src/dapr_ledger/registry.py`, `src/dapr_ledger/reconcile_io.py`, `src/dapr_ledger/reconcile.py`, `src/dapr_ledger/reference/config.py`.

Problem:

1. `Outbox._acquire_leases` computes `renew_at` after `asyncio.gather(...)` (drifting past actual lease expiry when sibling requests stall) and never prunes expired entries from `_lease_cache`.
2. `MongoLedgerStorage.mark_published` uses `cur.get("published_through", 0)` and `cur.get("extra", [])` in `cas_filter`, which never matches documents missing those fields in real MongoDB (livelocking after 10 attempts).
3. `LedgerRuntime.reset()` does not retire owned publishers/worker tasks via `_retire_prev_state`, and `LedgerRuntime.close(drain=True)` leaks owned publishers if `flush()` raises.
4. `open_gate_resources` calls `wait_for_healthz` outside `try: ... finally: await dapr_http.shutdown()`, and `reconcile.main()` ignores `LOG_FORMAT=json`.
5. `ReferenceConfig.from_env` treats whitespace-only `LOCAL_PUBLIC_KEY_PATH` as `Path("   ")` instead of falling back to the default path.

Fix:

Compute `renew_at` from pre-`gather` `now` and bound/prune `_lease_cache`; use `{"$exists": False}` in MongoDB `cas_filter` when keys are absent; retire/close resources inside `finally` in `LedgerRuntime`; move `wait_for_healthz` inside `try:` and honor `LOG_FORMAT=json` in `reconcile.main()`; strip-or-default `LOCAL_PUBLIC_KEY_PATH`.

### 9. Release, CI, and playground hygiene gaps

Location: `playground/benchmark/benchmark.py`, `scripts/bump_version.sh`, `.github/workflows/ci.yml`, `playground/init_keys.py`, `playground/loadtest/check_gaps.py`, `playground/loadtest_dapr_store_combined/check_gaps.py`.

Problem:

1. `scripts/bump_version.sh` fails on `HEAD` because `playground/benchmark/benchmark.py`, `playground/benchmark/bare_append.py`, and `docs/benchmark-results.md` match `0.3.0`.
2. `.github/workflows/ci.yml` base-package test list omits `tests/test_config.py`, `tests/test_playground_failure_modes.py`, and `tests/test_security_review_8.py`.
3. `playground/init_keys.py` reconstructs `AppAllowlistEntry` without preserving `chain_reset_ledgers`.
4. `playground/loadtest*/check_gaps.py` ignore `worm.global_issues` in `Report.passed` / `print_report()` and detect global halts only via `list_incidents(limit=1000)` instead of also querying `list_halts()`.

Fix:

Use `dapr_ledger.__version__` in `playground/benchmark/benchmark.py`; add `playground/benchmark/bare_append.py` to `FILES` and exclude `:!docs/benchmark-results.md` in `scripts/bump_version.sh`; add the 3 test files to `.github/workflows/ci.yml`; preserve `chain_reset_ledgers` via `entry.model_copy(...)` in `playground/init_keys.py`; fail on `worm_global` / `not worm.valid` and union `list_halts()` into `halted` in both `check_gaps.py` scripts.
