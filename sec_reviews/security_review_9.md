# Ninth-pass security review and bug report

Scope: `src/dapr_ledger`, `src/dapr_ledger/reference`, `tools/ledger-cli`, `playground`, `scripts`, `Dockerfile`, `dapr/`, and `.github/workflows/` on `dev` at commit `19b90c4` (excluding findings already addressed in [security_review.md](security_review.md), [security_review_2.md](security_review_2.md), [security_review_3.md](security_review_3.md), [security_review_4.md](security_review_4.md), [security_review_5.md](security_review_5.md), [security_review_6.md](security_review_6.md), [security_review_7.md](security_review_7.md), and [security_review_8.md](security_review_8.md)).

Threat actors:

1. **Unauthenticated Pub/Sub sender or HTTP caller**: can publish arbitrary JSON payloads to the Dapr topic or reach unauthenticated `/health` and `/readyz` routes without signing keys or read-API tokens.
2. **Producer storage attacker**: can mutate or truncate producer state or, under PostgreSQL `SELECT, INSERT`-only hardening or MongoDB append-only hardening, `INSERT` rows/documents without holding valid signing keys or while holding only a retired key (or forge entries in keyless unsigned Direct-to-WORM mode).
3. **Mutable receiver-state / watermark attacker**: can alter, corrupt, spoof, or delete mutable cursor state in `receiver-state` / `cursors/` or mutable verification watermarks in `reconcile-state` / Dapr state / local watermark files without write or delete access to WORM `checkpoints`, `incidents`, or `halts`.
4. **Local operator / CI / mounted-volume writer**: supplies environment variables or CLI flags, edits mounted Secret/ConfigMap files, or cuts release tags through GitHub Actions.

## Summary

| # | Priority | Problem |
|---|----------|---------|
| 1 | High | `heal_worm_stream` trusts unverified, downgraded, or missing mutable cursors on CAS conflict, bypassing rollback/fork detection and corrupting WORM baselines |
| 2 | High | Planted or orphaned pending mutable cursor (`last_version=0`) permanently freezes stream initialization |
| 3 | High | Rewinding mutable cursor before an existing `chain_reset` checkpoint causes permanent false WORM halt on sealed ledgers and spurious duplicate `chain_reset_detected` incidents |
| 4 | High | `CheckpointReceiverClient.list_stream_cursors` silently drops migrated (`start_version > 1`) WORM streams when mutable cursor metadata is tampered, allowing wiped streams to pass `Reconciler.run_gate` |
| 5 | High | Reconciler watermark verification gaps: missing watermark version skipped in `full_verify`/`is_direct`, fast cursor-tip path ignores `watermark`, anchored `verify_stream_checkpoints` permits `CheckpointRecord` → direct-WORM downgrade, and `AzureBlobWormReader._halts_cache` hides new WORM halts across passes |
| 6 | Medium | Reference server bypasses `insecure_settings` `allow_unsigned=true` production guard when allowlist is loaded from `ALLOWLIST_JSON` / `ALLOWLIST_PATH` |
| 7 | Medium | Watermark store corruption and lax validation: `DaprStateWatermarkStore` crashes on non-string index entries and fails open on non-list index; `FileWatermarkStore` / `AzureBlobWatermarkStore` raise raw `ValueError`; `VerificationWatermark` coerces bool/string versions and `FileWatermarkStore` accepts `format_version: true` |
| 8 | Medium | Base-package CI test matrix omits `tests/test_worm_publisher.py` and `tests/test_watermark.py`, and `dapr-ledger-cli verify-worm` silently ignores `--public-key` when combined with `--key-vault-allowed-hosts` |
| 9 | Low | `AttestationEvaluator.check_missing_stream` omits known cursor/pinned `probe_versions`, silently skipping missing-stream rollback if the mutable cursor is cleared concurrently |
| 10 | Low | Playground security, allowlist symmetry, and load-test harness defects (`run.sh` `LOADTEST_CONTROL_PORT` Python injection, allowlist helpers stripping `allow_unsigned`, `coordinator.py` socket leak and dead `published_by_drain` key, `loadtest/worker.py` cleanup gaps, and `check_gaps.py` passing on non-halting incidents) |

## High priority findings

### 1. `heal_worm_stream` trusts unverified, downgraded, or missing mutable cursors on CAS conflict, bypassing rollback/fork detection and corrupting WORM baselines

Location: `src/dapr_ledger/worm_state.py` (`_resolve_stream_impl`, lines `316-330`), called via `heal_worm_stream` from `src/dapr_ledger/checkpoint.py` (`_apply_state_machine`) and `src/dapr_ledger/attestation.py` (`check_head`).

Problem:

1. After `advance_cursor_to_checkpoint(heal_storage, found, etag)` swallows `PreconditionFailedError` and re-reads `(updated, new_etag, False)`, `_resolve_stream_impl` only checks `updated.status == "halted"` and trusts any non-halted or missing `updated` cursor without validating it against the authoritative WORM tip `found`.
2. **Downgraded WORM tip (`worm_state.py:324-325, 330`)**: when WORM holds `v1..v10` (`found = cp10`) and a concurrent write sets the mutable cursor to stale `v5`, `updated.last_version != found.entry.version` overwrites `found = get_checkpoint(..., 5)` and returns `WormStreamState("active", updated(v5), new_etag, cp5)`. In `AttestationEvaluator.check_head`, a rolled-back producer attesting `(v5, H5)` matches `head.version == cursor.last_version` and passes as `"in_sync"`.
3. **Tampered cursor metadata (`worm_state.py:324-330`)**: when a concurrent write sets `last_version=10` with forged `start_version=999` or bogus hashes, `updated.last_version == found.entry.version` skips re-reading and returns unverified cursor metadata. In `AttestationEvaluator.check_head`, `head.version < cursor.start_version` looks up `v999` (`None`) and returns `"skipped"`.
4. **Missing or unbacked cursor during recovery (`worm_state.py:317-318, 326-328`)**: when `recovering=True` with `found = cp10` (initial `cursor=None, tip=None`) and a concurrent write deletes the cursor (`updated is None`) or writes an unbacked `last_version` (`0` or `999`), `_resolve_stream_impl` returns `cursor=None, tip=None` or `WormStreamState("empty")`. `CheckpointReceiver._apply_state_machine` routes the non-empty stream into `_handle_empty_stream`, where under `expected_start_versions: "any"` an incoming `v11` writes a broken WORM baseline (`start_version=11, prev_checkpoint_hash=None`).

Fix:

In `_resolve_stream_impl`, after `advance_cursor_to_checkpoint`:
- Raise `PreconditionFailedError` if `updated is None`, if `updated.last_version < found.entry.version`, or if `updated.last_version > found.entry.version` and `get_checkpoint(*sid, updated.last_version)` returns `None`.
- Always verify `(updated.start_version, updated.last_entry_hash, updated.last_checkpoint_hash) == (found.start_version, found.entry_hash, found.checkpoint_hash)`, raising `PreconditionFailedError` on any mismatch so `CheckpointReceiver` retries cleanly.

### 2. Planted or orphaned pending mutable cursor (`last_version=0`) permanently freezes stream initialization

Location: `src/dapr_ledger/checkpoint.py` (`_persist_checkpoint_and_cursor`, lines `365-377`), interacting with `src/dapr_ledger/worm_state.py` (`resolve_authoritative_cursors`).

Problem:

1. Before a new stream writes its first WORM checkpoint, a mutable receiver-state attacker writes an active cursor with `last_version=0, last_entry_hash="", last_checkpoint_hash=""` and `start_version=2` (on a pinned `v1` stream) or `start_version=999` (under `"any"`). The same stuck state also occurs if a replica writes a baseline reservation under `"any"` and crashes before `put_checkpoint_if_absent` while that version is never redelivered.
2. When legitimate `v1` arrives, `heal_worm_stream` sees `last_version == 0`, finds empty WORM, and returns `WormStreamState("empty", etag=etag)`.
3. `_handle_empty_stream` validates `entry.version == pinned` and calls `_persist_checkpoint_and_cursor`. At `checkpoint.py:374-376`, `current.start_version != start_version` raises `PreconditionFailedError("Waiting for reserved stream baseline")` (`ProcessResult(action="RETRY")`) on every retry forever, because neither `expected_start_version` pinning nor `current.updated_at` staleness/expiry is checked.
4. `resolve_authoritative_cursors` (`worm_state.py:389-397`) probes `not c.last_version`, finds empty WORM, and hides the cursor from `list_cursors`, `/checkpoints`, `/metrics`, and `/readyz`, creating a stealth permanent DoS.

Fix:

In `_persist_checkpoint_and_cursor`, treat an existing pending reservation (`last_version == 0`) as stale and overwrite it via ETag CAS with `pending` whenever:
- `pinned = self._policy.expected_start_version(*stream_id)` is set and `current.start_version != pinned`, or
- `current.updated_at` is unparseable or outside a short active reservation window (`-5s <= age <= 30s` relative to current UTC time).

### 3. Rewinding mutable cursor before an existing `chain_reset` checkpoint causes permanent false WORM halt on sealed ledgers and spurious duplicate `chain_reset_detected` incidents

Location: `src/dapr_ledger/checkpoint.py` (`_apply_state_machine`, lines `198-203, 219, 256-273`), interacting with `src/dapr_ledger/worm_state.py` (`_resolve_stream_impl`, line `305`).

Problem:

1. An opted-in ledger checkpoints `v1` and legitimately accepts a Chain Reset entry `v2` (`allow_chain_reset=True, prev_hash=None`, WORM checkpoint `v2` persisted with `chain_reset=True`).
2. Later, the ledger is sealed in WORM (`"sealed"`), and either a mutable-state attacker rewinds the cursor to `v1` or a crash between `put_checkpoint_if_absent(v2)` and `put_cursor(v2)` leaves the cursor at `v1`.
3. When `v2` is redelivered, `heal_worm_stream(..., fast_forward_if_above=2)` checks `2 > 1 + 1` (`False`), returning `cursor=v1, tip=cp1`.
4. `can_reset` is `False` (sealed), so `entry.prev_hash != prev_cp.entry_hash` (`None != cp1.entry_hash`) enters `checkpoint.py:266-270` and calls `_drop_with_incident(reason="prev_hash_mismatch", halt_stream=True)`, permanently writing an immutable WORM Halt Marker onto a healthy stream for an already-accepted checkpoint.
5. Even before sealing (`can_reset=True`), redelivering `v2` against a lagging `v1` cursor records a spurious duplicate `chain_reset_detected:v2_after_v1` WORM incident before `_persist_checkpoint_and_cursor` discovers `BlobAlreadyExistsError`.

Fix:

On the cold `entry.prev_hash != prev_cp.entry_hash` branch in `_apply_state_machine`, query `existing = await self._storage.get_checkpoint(*stream_id, entry.version)` first. If `existing` exists:
- When `existing.start_version == prev_cp.start_version`, `existing.prev_checkpoint_hash == prev_cp.checkpoint_hash`, and `checkpoint_matches_event(existing, event)`, advance the cursor to `await checked_tip(self._storage, existing)` and return `ProcessResult(action="SUCCESS", detail="recovered_existing_checkpoint")` without recording a duplicate incident or halting.
- Otherwise, heal the WORM stream if `existing.prev_checkpoint_hash == prev_cp.checkpoint_hash` and drop/halt with `fork_detected:v{entry.version}`.

### 4. `CheckpointReceiverClient.list_stream_cursors` silently drops migrated (`start_version > 1`) WORM streams when mutable cursor metadata is tampered, allowing wiped streams to pass `Reconciler.run_gate`

Location: `src/dapr_ledger/receiver_client.py` (`get_latest_checkpoint`, lines `278-281`; `list_stream_cursors`, lines `315-347`), called from `src/dapr_ledger/reconcile.py` (`Reconciler.run_gate`).

Problem:

1. Migrated stream `s1` has WORM checkpoints `v50..v60` (`start_version=50`). Producer storage is wiped (`s1` is absent from producer `list_stream_keys`), and a mutable receiver-state attacker mutates `s1`'s active cursor to `start_version=999, last_version=999`.
2. `Reconciler.run_gate(["orders"], mode="verify")` discovers WORM-only streams via `CheckpointReceiverClient.list_stream_cursors`.
3. `CheckpointReceiver.list_cursors` skips probing active cursors with `last_version > 0`, returning `cursor(start_version=999, last_version=999)`.
4. `CheckpointReceiverClient._refresh` calls `resolve_worm_stream(self, ..., probe_versions=(1, 999, 999), ...)`. Both `v1` and `v999` return 404, and `self.get_latest_checkpoint(...)` unconditionally returns `None` (`receiver_client.py:278-281`).
5. `resolve_worm_stream` returns `WormStreamState("empty", cursor=None)`, `_refresh` drops `s1`, and `Reconciler.run_gate` exits `ok=True` despite complete loss of `s1`.

Fix:

In `CheckpointReceiverClient.list_stream_cursors` (`_refresh`), when `state.cursor is None`, fall back to `server_cur, _ = await self.get_cursor(cursor.app_id, cursor.ledger_id, cursor.stream_key)` (which invokes server-side `resolve_worm_stream` with `get_latest_checkpoint`). If `server_cur` is returned and not halted, verify it against WORM checkpoints via `resolve_worm_stream(self, ..., probe_versions=(1, server_cur.start_version, server_cur.last_version), fast_forward=True, known_cursor=server_cur, known_halt=None)`. Genuine phantom cursors still return 404 and remain excluded.

### 5. Reconciler watermark verification gaps, anchored `CheckpointRecord` → direct-WORM downgrade, and stale `AzureBlobWormReader` halt cache

Location: `src/dapr_ledger/reconcile.py` (`_verify_stream_gate`, lines `1244-1285, 1299-1435`), `src/dapr_ledger/worm.py` (`verify_stream_checkpoints`, lines `216-245`), `src/dapr_ledger/worm_publisher.py` (`AzureBlobWormReader.list_stream_keys`, `_load_halts`, lines `478-530`).

Problem:

1. **Missing watermark version silently skipped in `full_verify`/`is_direct` (`reconcile.py:1258`)**: when `watermark` is at `v3` and WORM starts at `v5` (e.g., `v1..v4` missing/deleted in direct-WORM with `policy=None` or `"any"`), `rep.worm_head_version == 5 >= 3` passes the version check, `rec._worm_by_ver.get(3)` is `None`, `if wm_rec is not None:` skips the hash check, and line `1277` overwrites the watermark to `v5` with `ok=True`.
2. **Fast cursor-tip path ignores `watermark` completely (`reconcile.py:1299-1435`)**: when `Reconciler` runs against `CheckpointReceiverClient` (or any `WormLedgerReader` without `load_stream_tail`) with a `WatermarkStore` and `full_verify=False`, `_verify_stream_gate` never checks `watermark` for rollbacks/forks and never persists watermarks, silently accepting full rollbacks/wipes below the stored watermark.
3. **Anchored `verify_stream_checkpoints` allows `CheckpointRecord` → direct-WORM downgrade (`worm.py:216-245`)**: when `anchor=(3, H3, CP3)` carries a `verified_checkpoint_hash` from a receiver `CheckpointRecord` stream, passing a direct-WORM `LedgerEntryAppendedEvent` at `v4` is accepted as `valid=True` with `last_checkpoint_hash=None`, allowing an attacker to break the `CheckpointRecord` chain and clear `verified_checkpoint_hash` in the watermark store (asymmetric with the `CheckpointRecord` branch at `worm.py:282`, which rejects `anchor[2] is None`).
4. **Stale `AzureBlobWormReader._halts_cache` hides new WORM halts (`worm_publisher.py:478-502`)**: `_halts_cache` caches halts per `(app_id, ledger_id)` for the lifetime of the reader instance. Reusing an `AzureBlobWormReader` / `Reconciler` across multiple `run_gate()` ticks never re-lists `halts/`, causing newly halted streams to keep reporting `in_sync` (`ok=True`).

Fix:

1. In `reconcile.py` (`full_verify`/`is_direct`), fail closed with `tampered` (`missing_worm_checkpoint:v{wm_ver}`) when `watermark is not None` and `rec._worm_by_ver.get(wm_ver) is None`.
2. In `reconcile.py` (fast cursor-tip path), enforce `watermark` rollback/fork checks (comparing against `cursor` and WORM checkpoint at `wm_ver` when `worm_ver > wm_ver`) and persist the verified watermark at `worm_ver` when clean.
3. In `worm.py` (`verify_stream_checkpoints`), reject direct-WORM `LedgerEntryAppendedEvent` records with `"mixed_worm_record_formats"` when `anchor is not None and idx == 0 and anchor[2] is not None`.
4. In `AzureBlobWormReader.list_stream_keys`, invalidate `self._halts_cache` for `(app_clean, ledger_clean)` before calling `_load_halts` so every `run_gate()` pass refreshes WORM halts once per ledger while reusing the snapshot across streams in that pass.

## Medium priority findings

### 6. Reference server bypasses `insecure_settings` `allow_unsigned=true` production guard when allowlist is loaded from `ALLOWLIST_JSON` / `ALLOWLIST_PATH`

Location: `src/dapr_ledger/reference/app.py` (`create_app`, `lifespan`, lines `195-209, 241`), `src/dapr_ledger/reference/config.py` (`insecure_settings`, lines `66-68`).

Problem:

1. `insecure_settings()` rejects any allowlist containing `allow_unsigned=true` outside `DAPR_LEDGER_INSECURE_DEV=1`.
2. In `create_app()`, `insecure_settings(..., policy=policy)` runs before `lifespan`, when `policy` is `None` in every environment-configured deployment (including `reference/app.py:main()`).
3. Inside `lifespan` (`app.py:241`), `resolved_policy = policy or cfg.build_policy()` loads `ALLOWLIST_JSON` / `ALLOWLIST_PATH`, and `insecure_settings` is never re-evaluated on `resolved_policy`, allowing the reference server to start in production with `allow_unsigned=true` in its allowlist.

Fix:

Re-check `insecure_settings(..., policy=resolved_policy)` in `lifespan` (and reject `allow_unsigned=true` during production `create_app` / `lifespan` startup) unless `cfg.insecure_dev` is enabled, logging a warning in dev mode just like `create_app`.

### 7. Watermark store corruption, fail-open index handling, and lax type validation

Location: `src/dapr_ledger/watermark.py` (`VerificationWatermark`, `FileWatermarkStore._load_unlocked`, `FileWatermarkStore._list_sync`, `AzureBlobWatermarkStore.list_watermarks`, `DaprStateWatermarkStore._register_stream`, `DaprStateWatermarkStore.list_watermarks`).

Problem:

1. `DaprStateWatermarkStore._register_stream` (`watermark.py:424-432`) copies `raw` without filtering `isinstance(x, str)`, so any non-string item (e.g. `123` or `{}`) in the mutable index crashes `put_watermark` with `TypeError` for the entire ledger.
2. `DaprStateWatermarkStore.list_watermarks` (`watermark.py:481-486`) returns `{}` when `raw_streams` is a non-list truthy value (e.g. `{}` or `"corrupt"`), failing open and hiding all watermarks for the ledger, and raises raw `ValueError` (instead of `LedgerTamperedError`) if an index entry fails `validate_identifier`.
3. `FileWatermarkStore._list_sync` (`watermark.py:254`) and `AzureBlobWatermarkStore.list_watermarks` (`watermark.py:374`) raise raw `ValueError` instead of `LedgerTamperedError` when a stored `stream_key` fails identifier validation.
4. `VerificationWatermark.verified_version` (`watermark.py:49`) omits `strict=True, le=MAX_SAFE_INT`, accepting `true`, `"5"`, or floats; `FileWatermarkStore._load_unlocked` (`watermark.py:191`) uses `data.get("format_version") != 1`, which accepts `format_version: true`.

Fix:

1. Enforce `strict=True, ge=1, le=MAX_SAFE_INT` on `VerificationWatermark.verified_version` and strict non-bool `int` check on `format_version` in `FileWatermarkStore._load_unlocked`.
2. Wrap identifier validation errors on stored watermark payloads/keys into `LedgerTamperedError(..., ["corrupted_watermark"])` across `FileWatermarkStore`, `AzureBlobWatermarkStore`, and `DaprStateWatermarkStore`.
3. In `DaprStateWatermarkStore._register_stream`, filter `isinstance(x, str)` before sorting; in `DaprStateWatermarkStore.list_watermarks`, fail closed with `LedgerTamperedError("_watermark", ["corrupted_watermark"])` if `raw_streams is not None` and is not a list or contains invalid entries.

### 8. Base-package CI test matrix omits `tests/test_worm_publisher.py` and `tests/test_watermark.py`, and `dapr-ledger-cli verify-worm` silently ignores `--public-key` when combined with `--key-vault-allowed-hosts`

Location: `.github/workflows/ci.yml` (line `43`), `tools/ledger-cli/ledger_cli/cli.py` (`_run_verify_worm`, lines `455-476`).

Problem:

1. `.github/workflows/ci.yml:43` runs an explicit allowlist of base-package (no-extras) tests across Python 3.11–3.14, omitting `tests/test_worm_publisher.py`, `tests/test_watermark.py`, and the new `tests/test_security_review_9.py`, even though none depend on optional extras.
2. In `tools/ledger-cli/ledger_cli/cli.py:471`, passing both `--public-key` and `--key-vault-allowed-hosts` selects `backend = "azure"` and silently discards `--public-key` instead of failing closed.

Fix:

Add `tests/test_worm_publisher.py`, `tests/test_watermark.py`, and `tests/test_security_review_9.py` to `.github/workflows/ci.yml:43`, and raise `ValueError` in `_run_verify_worm` when both `--public-key` and `--key-vault-allowed-hosts` are supplied.

## Low priority findings

### 9. `AttestationEvaluator.check_missing_stream` omits known cursor/pinned `probe_versions`, silently skipping missing-stream rollback if the mutable cursor is cleared concurrently

Location: `src/dapr_ledger/attestation.py` (`apply`, lines `135-150`; `check_missing_stream`, lines `298-327`).

Problem:

1. `AttestationEvaluator.apply` resolves `cur` for each missing stream from `resolve_authoritative_cursors`, then calls `check_missing_stream(raw_event, event, cur.stream_key, ...)` without passing `cur`'s version hints.
2. `check_missing_stream` calls `heal_worm_stream(..., fast_forward=True)` with `probe_versions=()`.
3. If the mutable cursor is deleted or corrupted between `resolve_authoritative_cursors` and `check_missing_stream`, `worm_state.py:302` skips WORM recovery and returns `WormStreamState("empty")`, causing `check_missing_stream` to return `"skipped"` and miss the deleted-stream rollback (unlike sibling `check_head` at `attestation.py:166-179`).

Fix:

Pass `probe_versions` derived from `(1, cur.start_version, cur.last_version)` and `self._policy.expected_start_version(data.app_id, data.ledger_id, stream_key)` into `check_missing_stream` -> `heal_worm_stream`.

### 10. Playground security, allowlist symmetry, and load-test harness defects

Location: `playground/loadtest_dapr_store_combined/run.sh` (lines `13, 91-98`), `playground/loadtest/init_vault.py` (lines `72-76`), `playground/loadtest_dapr_store_combined/init_vault.py` (lines `72-76`), `playground/failure-modes/common/lab_helper.py` (lines `70-74`), `playground/loadtest/coordinator.py` (lines `678-699`), `playground/loadtest_dapr_store_combined/coordinator.py` (lines `685, 706-727`), `playground/loadtest/worker.py` (lines `303-325, 356-360`), `playground/loadtest/check_gaps.py` (lines `114-121, 277-285`), `playground/loadtest_dapr_store_combined/check_gaps.py` (lines `113-120, 268-276`).

Problem:

1. `playground/loadtest_dapr_store_combined/run.sh:96` interpolates `${url}` (containing `LOADTEST_CONTROL_PORT`) directly into `python3 -c "... urlopen('${url}') ..."`, allowing shell-to-Python code injection via a crafted `LOADTEST_CONTROL_PORT`.
2. `playground/loadtest/init_vault.py`, `playground/loadtest_dapr_store_combined/init_vault.py`, and `playground/failure-modes/common/lab_helper.py` reconstruct `AppAllowlistEntry` manually instead of using `entry.model_copy(...)`, silently stripping `allow_unsigned=True`.
3. Both `coordinator.py` HTTP handlers only catch a narrow exception tuple and close `writer` outside a `finally:` block, leaking sockets on malformed `/report` bodies raising `KeyError`/`TypeError`/`AttributeError`; `loadtest_dapr_store_combined/coordinator.py:685` also reads the nonexistent key `published_by_drain` instead of `drained`/`remaining_unpublished`.
4. `playground/loadtest/worker.py` starts `daprd` and opens `mongo_client` before `try: ... finally:` (orphaning both if setup fails) and cancels `poller`/`reporter` without awaiting them before final reporting and client close.
5. Both `check_gaps.py` scripts ignore non-halting security incidents for the target `(app_id, ledger_id)` when deciding `RESULT: PASS` (exit `0`), contradicting their documented invariant.

Fix:

Validate `CONTROL_PORT` as `1..65535` and pass `${url}` via `sys.argv[1]` in `run.sh`; use `entry.model_copy(...)` in all three allowlist updaters; wrap `_handle_http` writer close in `finally:` and catch `(KeyError, TypeError, AttributeError)` returning HTTP 400; align `loadtest_dapr_store_combined/coordinator.py` drain summary with `worker_test_harness.py`; move `daprd`/`mongo_client` into `try: ... finally:` and await cancelled tasks in `loadtest/worker.py`; fail `check_gaps.py` when security incidents exist for the target ledger.
