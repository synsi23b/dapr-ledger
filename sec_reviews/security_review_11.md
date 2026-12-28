# Eleventh-pass security review and bug report

Scope: `src/dapr_ledger`, `src/dapr_ledger/reference`, `tools/ledger-cli`, `playground`, `scripts`, `Dockerfile`, `Dockerfile.test`, `dapr/`, and `.github/workflows/` on `dev` at commit `6f199cb` (excluding findings already addressed in [security_review.md](security_review.md), [security_review_2.md](security_review_2.md), [security_review_3.md](security_review_3.md), [security_review_4.md](security_review_4.md), [security_review_5.md](security_review_5.md), [security_review_6.md](security_review_6.md), [security_review_7.md](security_review_7.md), [security_review_8.md](security_review_8.md), [security_review_9.md](security_review_9.md), and [security_review_10.md](security_review_10.md)).

Threat actors:

1. **Unauthenticated Pub/Sub sender or HTTP caller**: can publish arbitrary JSON payloads to the Dapr topic or reach unauthenticated `/health` and `/readyz` routes without signing keys or read-API tokens.
2. **Producer storage attacker**: can mutate or truncate producer state or, under PostgreSQL `SELECT, INSERT`-only hardening or MongoDB append-only hardening, `INSERT` rows/documents without holding valid signing keys or while holding only a retired key (or forge entries in keyless unsigned Direct-to-WORM mode).
3. **Mutable receiver-state / watermark attacker**: can alter, corrupt, spoof, or delete mutable cursor state in `receiver-state` / `cursors/` or mutable verification watermarks in `reconcile-state` / Dapr state / local watermark files without write or delete access to WORM `checkpoints`, `incidents`, or `halts`.
4. **Local operator / CI / mounted-volume writer**: supplies environment variables or CLI flags, edits mounted Secret/ConfigMap files, or cuts release tags through GitHub Actions.

## Summary

| # | Priority | Problem |
|---|----------|---------|
| 1 | High | `CheckpointStorageWormReader.discover_streams` trusts unverified mutable cursors, and `Reconciler._acquire_cursor_tip` drops `resolve_tip().halt` |
| 2 | High | `Reconciler.restore()` ignores vanishing producer heads and `_acquire_full_load` overwrites `producer_head_version` downward on concurrent append |
| 3 | High | `DaprStateWatermarkStore._register_stream` silently overwrites corrupted stream indexes and `_parse_watermark_strict` omits `RecursionError` |
| 4 | Medium | `CheckpointReceiverClient` sibling methods leak raw `ValidationError`/`TypeError`/`RecursionError` and skip cursor list identity validation |
| 5 | Medium | `_BoundedVersionProber.probe_many` skips `_validate_record` under concurrency, and direct-WORM/Dapr JSON decoders leak `RecursionError` |
| 6 | Medium | `AllowlistPolicy.config` setter bypasses validation, `AzureBlobWormReader.discover_streams` accepts stray leaf blobs under `walk_blobs`, and `ReconcileGateConfig` mishandles blank flags/env vars |
| 7 | Low | Strict numeric validation gaps (`NaN`, `inf`, `bool`) in core modules and Direct-to-WORM playground hardening gaps |

## High priority findings

### 1. `CheckpointStorageWormReader.discover_streams` trusts unverified mutable cursors, and `Reconciler._acquire_cursor_tip` drops `resolve_tip().halt`

Location: `src/dapr_ledger/worm.py` (`CheckpointStorageWormReader.discover_streams`), `src/dapr_ledger/reconcile.py` (`Reconciler._acquire_cursor_tip`).

Problem:

1. `CheckpointStorageWormReader.discover_streams` returns cursors from `list_stream_cursors` / `WormStreamCoordinator.list_cursors` without refreshing them against authoritative WORM checkpoints via `WormStreamView.refresh_cursors` (unlike `CheckpointReceiverClient.list_stream_cursors`). A mutable receiver-state attacker who rewrites an active cursor to match a rolled-back or forked producer entry causes `Reconciler.verify()` on the cursor-tip fast path to accept the stream as `in_sync`.
2. When `cursor` is `None` during `_acquire_cursor_tip`, `Reconciler` calls `worm_reader.resolve_tip(...)` and keeps only `.cursor`, silently discarding `.halt` and failing to short-circuit if `resolve_tip()` returns a halted stream state (for example when a halt marker appeared after the initial `get_halt` check).

Fix:

Refresh listed cursors via `WormStreamView(self).refresh_cursors(cursors)` in `CheckpointStorageWormReader.discover_streams`, and in `Reconciler._acquire_cursor_tip` capture `tip = await worm_reader.resolve_tip(...)` and immediately return halted `StreamEvidence` when `tip.halt is not None` or `tip.cursor.status == "halted"`.

### 2. `Reconciler.restore()` ignores vanishing producer heads and `_acquire_full_load` overwrites `producer_head_version` downward

Location: `src/dapr_ledger/reconcile.py` (`Reconciler._acquire_full_load`), `src/dapr_ledger/_reconcile_eval.py` (`evaluate_stream`).

Problem:

1. `Reconciler._acquire_full_load` overwrites `evidence.producer_head_version` whenever `evidence.producer_head_version != prod_ver`, which overwrites a newer version discovered by `get_history` downward if a concurrent append occurred between `get_latest` and `get_history`.
2. `evaluate_stream` checks `prod_head not in evidence.producer_docs` only on the `verify` path, not on the `restore` path. If `get_latest` returns a version that vanishes from `get_history` (for example `v3` reported by `get_latest` while `get_history` returns only `[v1, v2]`), `Reconciler.restore()` treats the stream as `in_sync` and advances the watermark instead of failing closed.

Fix:

In `Reconciler._acquire_full_load`, override `producer_head_version` only when `prod_ver not in evidence.producer_docs`. In `evaluate_stream`, fail closed with `("tampered", (f"missing_version:v{prod_head}",))` at the top of the `restore` branch when `prod_head is not None and prod_head not in evidence.producer_docs`.

### 3. `DaprStateWatermarkStore._register_stream` silently overwrites corrupted stream indexes and `_parse_watermark_strict` omits `RecursionError`

Location: `src/dapr_ledger/watermark.py` (`_parse_watermark_strict`, `DaprStateWatermarkStore._register_stream`, `DaprStateWatermarkStore._raw_list_watermarks`).

Problem:

1. `DaprStateWatermarkStore._register_stream` silently filters non-string entries and resets non-list index values to `[]`, allowing a corrupted or tampered stream index to be overwritten instead of failing closed like `_raw_list_watermarks` does.
2. `_parse_watermark_strict` catches `(ValidationError, ValueError, TypeError)` but not `RecursionError`, so deeply nested JSON in a watermark record crashes callers with an unhandled `RecursionError` instead of raising `LedgerTamperedError`.

Fix:

Catch `RecursionError` in `_parse_watermark_strict`, and extract a shared `_parse_dapr_stream_index(raw)` helper that rejects non-lists, non-strings, and invalid stream-key identifiers with `LedgerTamperedError("_watermark", ["corrupted_watermark"])` in both `_register_stream` and `_raw_list_watermarks`.

## Medium priority findings

### 4. `CheckpointReceiverClient` sibling methods leak raw validation/recursion errors and skip cursor list identity validation

Location: `src/dapr_ledger/receiver_client.py` (`_get_json`, `get_metrics`, `list_incidents`, `list_cursors`, `get_cursor`, `get_checkpoint`, `get_halt`, `list_stream_cursors`).

Problem:

1. Only `get_cursor` wraps `ValidationError` into `StorageUnavailableError`. Sibling methods (`get_metrics`, `list_incidents`, `list_cursors`, `get_checkpoint`, and `get_halt`) let raw `ValidationError`, `TypeError`, or `RecursionError` escape on malformed server responses, and `list_incidents` does not assert that the decoded JSON is a `list`.
2. `_get_json` catches `ValueError` on `resp.json()` but not `RecursionError`.
3. `list_stream_cursors` does not verify that every returned cursor matches the requested `(app_id, ledger_id)`.

Fix:

Catch `(ValueError, RecursionError)` in `_get_json`, route all model decoding through a `_validate_model` helper that wraps `(ValidationError, ValueError, TypeError, RecursionError)` in `StorageUnavailableError`, verify `isinstance(data, list)` in `list_incidents`, and verify `(c.app_id, c.ledger_id) == (app_clean, ledger_clean)` for every item in `list_stream_cursors`.

### 5. `_BoundedVersionProber.probe_many` skips `_validate_record` under concurrency, and JSON decoders leak `RecursionError`

Location: `src/dapr_ledger/worm.py` (`_BoundedVersionProber.probe_many`), `src/dapr_ledger/worm_publisher.py` (`_validate_direct_event_match`), `src/dapr_ledger/dapr_http.py` (`DaprHttpClient.state_get`, `DaprHttpClient.state_bulk_get`).

Problem:

1. In `_BoundedVersionProber.probe_many`, the concurrent branch (`_concurrency > 1 and len(pending) > 1`) stores fetched records directly into `self.fetched` without calling `self._validate_record(ver, rec)`, bypassing identity and bounds checks enforced on the sequential path.
2. `_validate_direct_event_match` catches `(ValidationError, ValueError, TypeError)` but leaks `RecursionError` on deeply nested JSON strings.
3. `DaprHttpClient.state_get` and `DaprHttpClient.state_bulk_get` catch `ValueError` / `UnicodeDecodeError` when parsing JSON responses and byte `data` fields, but leak `RecursionError` on deeply nested JSON.

Fix:

Invoke `self._validate_record(ver, rec)` in `_BoundedVersionProber.probe_many` before recording each fetched entry, and catch `RecursionError` in `_validate_direct_event_match`, `DaprHttpClient.state_get`, and `DaprHttpClient.state_bulk_get`.

### 6. `AllowlistPolicy.config` setter bypasses validation, `AzureBlobWormReader.discover_streams` accepts stray leaf blobs, and `ReconcileGateConfig` mishandles blank values

Location: `src/dapr_ledger/allowlist.py` (`AllowlistPolicy.config` setter), `src/dapr_ledger/worm_readers.py` (`AzureBlobWormReader.discover_streams`), `src/dapr_ledger/reconcile_io.py` (`ReconcileGateConfig.from_env_and_args`).

Problem:

1. Assigning directly to `AllowlistPolicy.config` calls `self._reloader.set(value)` without running `self._validate_config(value)`, bypassing `strict` (`allow_all_local`) and `forbid_unsigned` (`allow_unsigned=True`) guards.
2. In `AzureBlobWormReader.discover_streams`, the `walk_blobs` branch strips trailing `/` without verifying `item.name.endswith("/")`, treating stray leaf blobs directly under `app_id/ledger_id/` as stream keys (unlike the `list_blobs` fallback).
3. `ReconcileGateConfig.from_env_and_args` does not fall back to defaults when `WORM_SOURCE=""` or `RECONCILE_PUBLISHER_BACKEND=""`, accepts blank explicit `--key-vault-allowed-hosts "   "`, and does not reject blank entries in `--allowed-key-id`.

Fix:

Validate in `AllowlistPolicy.config`'s setter before storing, skip non-directory items in `AzureBlobWormReader.discover_streams`'s `walk_blobs` loop, and tighten blank env/flag handling in `ReconcileGateConfig.from_env_and_args`.

## Low priority findings

### 7. Strict numeric parameter validation in core modules and Direct-to-WORM playground hardening

Location: `src/dapr_ledger/incidents.py` (`IncidentTracker.__init__`), `src/dapr_ledger/attestation.py` (`AttestationEvaluator.__init__`), `src/dapr_ledger/stream_verifier.py` (`StreamVerifier.iter_history`), `src/dapr_ledger/ledger.py` (`Ledger.publish_head_attestation`, `Ledger.iter_history`, `Ledger.iter_history_unverified`), `playground/loadtest_direct_worm/writer.py` (`DirectWormWriter.start`), `playground/loadtest_direct_worm/dashboard_app.py` (`DashboardReader.read_worm_blob`), `playground/loadtest_direct_worm/docker-compose.yml`.

Problem:

1. `IncidentTracker.__init__` accepts `NaN`, `inf`, and `bool` for `gap_timeout_seconds`.
2. `AttestationEvaluator.__init__` accepts `NaN`, `inf`, and `bool` for `clock_skew_seconds`.
3. `StreamVerifier.iter_history` and `Ledger` (`publish_head_attestation`, `iter_history`, `iter_history_unverified`) use `< 1` checks instead of `validate_pos_int`, allowing `bool` (`True`).
4. `DirectWormWriter.start` does not close opened `_runtime`, `_publisher`, or `_mongo_client` handles if initialization (for example `ensure_container()`) fails.
5. `DashboardReader.read_worm_blob` leaks `RecursionError` on deeply nested JSON blobs.
6. The Direct-to-WORM dashboard Compose `healthcheck` uses `urllib.request.urlopen`, which honors `HTTP_PROXY`/`HTTPS_PROXY` environment variables.

Fix:

Use `validate_pos_float` in `IncidentTracker.__init__`, reject `bool`/non-finite/`< 0` in `AttestationEvaluator.__init__`, use `validate_pos_int` in `StreamVerifier.iter_history` and `Ledger` methods, add `try/except BaseException` cleanup in `DirectWormWriter.start`, catch `(ValueError, RecursionError)` in `DashboardReader.read_worm_blob`, and use `ProxyHandler({})` in the Direct-to-WORM dashboard healthcheck.
