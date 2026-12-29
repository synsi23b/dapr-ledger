# Tenth-pass security review and bug report

Scope: `src/dapr_ledger`, `src/dapr_ledger/reference`, `tools/ledger-cli`, `playground`, `scripts`, `Dockerfile`, `Dockerfile.test`, `dapr/`, and `.github/workflows/` on `dev` at commit `395e38b` (excluding findings already addressed in [security_review.md](security_review.md), [security_review_2.md](security_review_2.md), [security_review_3.md](security_review_3.md), [security_review_4.md](security_review_4.md), [security_review_5.md](security_review_5.md), [security_review_6.md](security_review_6.md), [security_review_7.md](security_review_7.md), [security_review_8.md](security_review_8.md), and [security_review_9.md](security_review_9.md)).

Threat actors:

1. **Unauthenticated Pub/Sub sender or HTTP caller**: can publish arbitrary JSON payloads to the Dapr topic or reach unauthenticated `/health` and `/readyz` routes without signing keys or read-API tokens.
2. **Producer storage attacker**: can mutate or truncate producer state or, under PostgreSQL `SELECT, INSERT`-only hardening or MongoDB append-only hardening, `INSERT` rows/documents without holding valid signing keys or while holding only a retired key (or forge entries in keyless unsigned Direct-to-WORM mode).
3. **Mutable receiver-state / watermark attacker**: can alter, corrupt, spoof, or delete mutable cursor state in `receiver-state` / `cursors/` or mutable verification watermarks in `reconcile-state` / Dapr state / local watermark files without write or delete access to WORM `checkpoints`, `incidents`, or `halts`.
4. **Local operator / CI / mounted-volume writer**: supplies environment variables or CLI flags, edits mounted Secret/ConfigMap files, or cuts release tags through GitHub Actions.

## Summary

| # | Priority | Problem |
|---|----------|---------|
| 1 | High | Unauthenticated Pub/Sub sender can supply unbounded `app_id`/`ledger_id`/`stream_key` strings on rejected security incidents, bypassing `SecurityIncident` caps |
| 2 | High | `FileCheckpointStorage._policy_log` silently skips corrupted lines (allowing ADR 0004 seal/reset bypass), races on duplicate policy appends, and `ReferenceConfig` omits `CHECKPOINT_POLICIES_FILE` |
| 3 | High | `CheckpointReceiver.get_cursor` fails to recover deleted cursors on streams with `start_version > 1`, `WormReader.load_stream` trusts tampered cursors, and `CheckpointReceiverClient.get_cursor` leaks raw `ValidationError` without verifying cursor identity |
| 4 | High | `OfflineWormReader` skips WORM verification in favor of the fast cursor-tip path, and `_verify_stream_gate` / `_verify_stream_incremental` mishandle ADR 0004 Chain Reset and vanishing producer heads |
| 5 | High | Watermark downgrade and enforcement gaps: `VerificationWatermark.format_version` is non-strict, `validate_watermark_advance` allows clearing `verified_checkpoint_hash`, `_check_watermark_match` skips format check when `check_checkpoint_hash=False`, `_restore_stream_gate` ignores watermarks, and watermark stores mishandle corruption/IO errors |
| 6 | Medium | `AllowlistPolicy` hot-reload accepts `allow_unsigned=true` in production after startup, and `reconcile_io.from_env_and_args` validates unused `RECEIVER_URL` |
| 7 | Medium | `parse_worm_record` leaks `RecursionError`, `probe_stream_tail` does not enforce `max_probes`, and `AzureBlobWormReader.get_halt` reads stale `_halts_cache` |
| 8 | Medium | Storage adapter defects: `DaprStateCheckpointStorage` scan/history/halt bounds and identity checks, `PostgresCheckpointStorage` pool leak on failed `open()`, `Mongo` lazy `limit` validation, `interleave_round_robin` `limit < 1`, and `FileWormPublisher` raw `OSError` |
| 9 | Medium | CI/release gate drift: `scripts/check.sh` imports removed `.reference.dashboard`, CI/GHCR workflows omit container hardening checks and no-extras tests, and `Dockerfile` `HEALTHCHECK` honors proxy env vars |
| 10 | Medium | Load-test `check_gaps.py` scripts call removed `OfflineWormReader.from_azure_blob`, pass vacuously on empty/errored results, ignore `bool` as `int`, and `loadtest_dapr_store_combined/run.sh` ignores coordinator exit code |
| 11 | Low | CLI and release-script validation gaps: `attack_spoof_app` drops `public_key_export_path` and uses truthiness checks, `op_verify_worm` accepts blank `--key-vault-allowed-hosts`, and `scripts/bump_version.sh` mishandles PEP 440 pre-releases |
| 12 | Low | Playground FM9, loadtest worker/coordinator, lab helper, and benchmark robustness defects |

## High priority findings

### 1. Unbounded untrusted stream IDs on rejected security incidents

Location: `src/dapr_ledger/checkpoint.py` (`_clean_id`), `src/dapr_ledger/incidents.py` (`IncidentTracker.record_incident`), `src/dapr_ledger/models.py` (`SecurityIncident`).

Problem:

1. `_clean_id` returns arbitrary-length strings extracted from unauthenticated Pub/Sub payloads without capping length.
2. `IncidentTracker.record_incident` passes fallback `app_id`, `ledger_id`, and `stream_key` through unmodified when `entry is None` (unlike `reason`, `key_id`, and `event_id`, which are bounded via `_cap_str`).
3. `SecurityIncident` sets no `max_length` on `app_id`, `ledger_id`, or `stream_key`, allowing an unauthenticated sender to force oversized metadata strings into WORM incident storage and logs.

Fix:

Cap `_clean_id` with `_cap_str(cleaned, 128)`, sanitize fallback `app_id`/`ledger_id`/`stream_key` with `_cap_str(..., 128)` when `entry is None` in `IncidentTracker.record_incident`, and add `max_length=256` on `SecurityIncident.app_id`, `ledger_id`, and `stream_key`.

### 2. `FileCheckpointStorage._policy_log` fails open on corruption, races on append, and omits `CHECKPOINT_POLICIES_FILE`

Location: `src/dapr_ledger/file_storage.py` (`IndexedJsonlLog`, `FileCheckpointStorage._policy_log`, `FileCheckpointStorage._put_ledger_policy_sync`), `src/dapr_ledger/reference/config.py` (`ReferenceConfig`).

Problem:

1. `IndexedJsonlLog.sync` logs a warning and skips corrupted JSONL lines, so a corrupted policy marker in `policies.jsonl` silently disappears and allows a sealed or non-resettable ledger to bypass ADR 0004 policy checks.
2. `_put_ledger_policy_sync` checks for duplicate markers before calling `_policy_log.append(...)` without passing a `precheck`, creating a race window across concurrent processes sharing `policies.jsonl`.
3. `ReferenceConfig` exposes `CHECKPOINT_WORM_FILE` and `CHECKPOINT_INCIDENTS_FILE` but omits `CHECKPOINT_POLICIES_FILE`, and file-backend auto-detection ignores `CHECKPOINT_INCIDENTS_FILE` and `CHECKPOINT_POLICIES_FILE`.

Fix:

Add `strict: bool = False` to `IndexedJsonlLog` so corrupted lines raise `StorageUnavailableError` when `strict=True`, enable `strict=True` on `_policy_log`, move the duplicate marker check into `append(..., precheck=...)` under `flock`, and wire `CHECKPOINT_POLICIES_FILE` (plus `incidents_file_raw or policies_file_raw` auto-detection) into `ReferenceConfig`.

### 3. Deleted cursor recovery gap in `get_cursor`, tampered cursor trust in `WormReader.load_stream`, and unvalidated `CheckpointReceiverClient.get_cursor`

Location: `src/dapr_ledger/checkpoint.py` (`CheckpointReceiver.get_cursor`), `src/dapr_ledger/worm.py` (`WormReader.load_stream`), `src/dapr_ledger/receiver_client.py` (`CheckpointReceiverClient.get_cursor`).

Problem:

1. `CheckpointReceiver.get_cursor` does not pass `probe_versions` derived from `(1, pinned)` to `resolve_worm_stream`, so deleting the mutable cursor of a stream with `start_version > 1` causes `get_cursor` to return `None` instead of recovering from WORM.
2. `WormReader.load_stream` adds `cursor.last_version` into `missing`, allowing a tampered cursor with an arbitrary `last_version` to influence loaded state instead of synthesizing the cursor solely from the verified WORM tip/halt.
3. `CheckpointReceiverClient.get_cursor` lets raw Pydantic `ValidationError` escape on malformed server JSON and does not verify that the returned cursor matches the requested `(app_id, ledger_id, stream_key)`.

Fix:

Pass `probe_versions=(1, pinned)` (when `pinned > 1`, else `(1,)`) in `CheckpointReceiver.get_cursor`; stop adding `cursor.last_version` to `missing` and always synthesize the cursor from the WORM tip/halt in `WormReader.load_stream`; wrap `ValidationError` into `StorageUnavailableError` and verify cursor identity in `CheckpointReceiverClient.get_cursor`.

### 4. `OfflineWormReader` skips WORM verification and reconciler gate modes mishandle Chain Reset

Location: `src/dapr_ledger/worm.py` (`OfflineWormReader`), `src/dapr_ledger/reconcile.py` (`_verify_stream_gate`, `_verify_stream_incremental`).

Problem:

1. `OfflineWormReader` relies on the fast cursor-tip path rather than setting `prefers_full_load = True`, bypassing full WORM verification on offline dumps when a mutable cursor is present.
2. `_verify_stream_gate` (full-load mode) does not cleanly handle a producer head that disappears between listing and reading, or ADR 0004 Chain Reset transitions (`reset_at_next` / accepted WORM `chain_reset`).
3. `_verify_stream_incremental` reads the producer tail before loading and verifying the WORM tail when `prod_ver > wm_ver`, omits WORM `chain_reset` versions from `allow_reset`, and does not handle `reset_at_next` or sealed pre-seal resets.

Fix:

Set `prefers_full_load = True` on `OfflineWormReader` and remove `prefers_full_load_for`; harden `_verify_stream_gate` for vanishing producer heads and ADR 0004 Chain Reset; update `_verify_stream_incremental` to load and verify the WORM tail first when `prod_ver > wm_ver`, include WORM `chain_reset` versions in `allow_reset`, and handle `reset_at_next` / sealed pre-seal resets while keeping a single `load_stream_tail` call.

### 5. Watermark downgrade paths, unenforced restore watermarks, and watermark store error handling

Location: `src/dapr_ledger/watermark.py` (`VerificationWatermark`, `validate_watermark_advance`, `FileWatermarkStore`, `DaprStateWatermarkStore`), `src/dapr_ledger/reconcile.py` (`_check_watermark_match`, `_restore_stream_gate`).

Problem:

1. `VerificationWatermark.format_version` accepts coerced non-int values such as `true` or `"1"`.
2. `validate_watermark_advance` allows clearing a non-null `verified_checkpoint_hash` to `None`, permitting downgrade from `CheckpointRecord` mode to direct-WORM mode.
3. `_check_watermark_match` skips checking `verified_checkpoint_hash` when `check_checkpoint_hash=False`, even if the stored watermark already recorded a `verified_checkpoint_hash`.
4. `_restore_stream_gate` does not accept, enforce, or persist verification watermarks on clean restore.
5. `FileWatermarkStore._load_unlocked` lets `RecursionError` escape, `FileWatermarkStore` async methods leak raw `OSError`, and `DaprStateWatermarkStore.list_watermarks` silently ignores an indexed stream whose watermark key returns `None`.

Fix:

Enforce `Field(default=1, strict=True)` on `VerificationWatermark.format_version`; reject clearing non-null `verified_checkpoint_hash` with `mixed_worm_record_formats`; reject `not check_checkpoint_hash and watermark.verified_checkpoint_hash is not None` in `_check_watermark_match`; accept/enforce/persist `watermark` in `_restore_stream_gate`; catch `RecursionError` in `FileWatermarkStore._load_unlocked`, wrap `OSError` to `StorageUnavailableError` in `FileWatermarkStore`, and raise `LedgerTamperedError` when an indexed watermark key is `None` in `DaprStateWatermarkStore.list_watermarks`.

## Medium priority findings

### 6. Production `allow_unsigned` hot-reload bypass and unused `RECEIVER_URL` validation

Location: `src/dapr_ledger/allowlist.py`, `src/dapr_ledger/config.py`, `src/dapr_ledger/reference/config.py`, `src/dapr_ledger/reconcile_io.py`.

Problem:

1. Even when `DAPR_LEDGER_INSECURE_DEV` is false and the server starts with a valid allowlist, a subsequent hot-reload of `ALLOWLIST_PATH` containing `allow_unsigned: true` is accepted by `AllowlistPolicy`.
2. `reconcile_io.from_env_and_args` validates `RECEIVER_URL` even when neither `--receiver-url` nor `worm_source == "receiver"` is used.

Fix:

Add `forbid_unsigned: bool = False` to `AllowlistPolicy.__init__`, `_from_env_common`, and `from_env` to reject `allow_unsigned=True` on load and reload; forward `forbid_unsigned` through `build_allowlist_policy` and set `forbid_unsigned=not self.insecure_dev` in `ReferenceConfig.build_policy`; call `resolve_receiver_client_config` in `reconcile_io.from_env_and_args` only when `args.receiver_url or worm_source == "receiver"`.

### 7. `RecursionError` in `parse_worm_record`, unbounded `probe_stream_tail`, and stale `AzureBlobWormReader.get_halt`

Location: `src/dapr_ledger/worm.py` (`parse_worm_record`, `probe_stream_tail`, `AzureBlobWormReader.get_halt`).

Problem:

1. Deeply nested JSON passed to `parse_worm_record` raises `RecursionError` instead of `ValueError`.
2. `probe_stream_tail` does not enforce `max_probes` across its `(after_version, through_version]` and upward probing loops, allowing excessive storage calls.
3. `AzureBlobWormReader.get_halt` reads from `_halts_cache`, returning stale non-halted results if a halt marker is written after the cache was populated.

Fix:

Catch `RecursionError` and raise `ValueError` in `parse_worm_record`; enforce `max_probes` in `probe_stream_tail` raising `StorageUnavailableError` when exceeded; perform a direct point-read with halt identity validation in `AzureBlobWormReader.get_halt`.

### 8. Storage adapter scan bounds, pool cleanup, lazy validation, and error mapping

Location: `src/dapr_ledger/dapr_state.py`, `src/dapr_ledger/postgres.py`, `src/dapr_ledger/mongo.py`, `src/dapr_ledger/storage.py`, `src/dapr_ledger/worm_publisher.py`.

Problem:

1. `DaprStateCheckpointStorage.list_unpublished` does not bound wave streams to `remaining` or per-stream wave size; `get_history` prematurely clamps `end_ver` when `limit` is set; `get_halt` does not verify `halt_stream_id` and `list_halts` does not skip mismatched/non-halt keys.
2. `PostgresCheckpointStorage._get_pool` leaks an owned pool if `open(wait=True)` fails.
3. `MongoCheckpointStorage.iter_unpublished_batches` validates `limit` lazily on iteration instead of eagerly.
4. `interleave_round_robin` does not guard `limit < 1`.
5. `FileWormPublisher.publish` leaks raw `OSError` instead of raising `StorageUnavailableError`.

Fix:

Bound `list_unpublished` waves, remove premature `end_ver` clamping in `get_history`, and validate halt identity in `DaprStateCheckpointStorage`; close and clear the owned pool on failed `open()` in `PostgresCheckpointStorage._get_pool`; validate `limit` eagerly with `validate_pos_int` in `Mongo`; guard `limit < 1` in `interleave_round_robin`; wrap `OSError` to `StorageUnavailableError` in `FileWormPublisher.publish`.

### 9. CI/GHCR gate drift, broken `check.sh` import, and `Dockerfile` healthcheck proxy usage

Location: `scripts/check.sh`, `.github/workflows/ci.yml`, `.github/workflows/publish-ghcr.yml`, `tests/test_unsigned_mode.py`, `Dockerfile`.

Problem:

1. `scripts/check.sh` imports removed module `.reference.dashboard` instead of `.reference.app`.
2. `.github/workflows/ci.yml` omits `test_storage_contract.py`, `test_unsigned_mode.py`, and `test_security_review_10.py` from the no-extras test matrix, and both `ci.yml` and `publish-ghcr.yml` lack container hardening parity with `check.sh`.
3. `tests/test_unsigned_mode.py` imports `fastapi` unconditionally in a test that should be skipped when extras are absent.
4. `Dockerfile` `HEALTHCHECK` uses `urllib.request.urlopen`, which honors `HTTP_PROXY`/`HTTPS_PROXY` environment variables.

Fix:

Switch `.reference.dashboard` to `.reference.app` in `scripts/check.sh`; add the missing tests to the no-extras matrix and sync container hardening checks in `ci.yml` and `publish-ghcr.yml`; guard the `fastapi`-dependent test in `tests/test_unsigned_mode.py` with `skipUnless`; pass `ProxyHandler({})` in `Dockerfile` `HEALTHCHECK`.

### 10. Load-test `check_gaps.py` regression, vacuous passes, and swallowed exit code

Location: `playground/loadtest/check_gaps.py`, `playground/loadtest_dapr_store_combined/check_gaps.py`, `playground/loadtest_dapr_store_combined/run.sh`.

Problem:

1. Both `check_gaps.py` scripts still call the removed `OfflineWormReader.from_azure_blob` helper.
2. Both scripts pass vacuously when `db_streams` is empty or `per_producer` reports errors, do not filter `list_unpublished` by `db_streams`, and treat `bool` as `int` in `isinstance(..., int)` checks.
3. `playground/loadtest_dapr_store_combined/run.sh` ignores the coordinator exit code.

Fix:

Switch both `check_gaps.py` scripts to `async with AzureBlobWormReader(...)`, fail closed when `not db_streams` or `per_producer` has `errors`, filter `list_unpublished` by `db_streams`, exclude `bool` from integer checks, and check the coordinator exit code in `run.sh`.

## Low priority findings

### 11. CLI flag validation and `bump_version.sh` PEP 440 pre-release handling

Location: `tools/ledger-cli/ledger_cli/attacks.py`, `tools/ledger-cli/ledger_cli/client.py`, `scripts/bump_version.sh`.

Problem:

1. `attack_spoof_app` drops `public_key_export_path` and uses truthiness checks instead of `is None` for `version` and `target_ledger`.
2. `op_verify_worm` accepts blank/whitespace `--key-vault-allowed-hosts` before checking conflicting flags.
3. `scripts/bump_version.sh` does not properly handle PEP 440 pre-release suffixes and loose right-hand boundaries.

Fix:

Pass `public_key_export_path` and use `is None` checks in `attack_spoof_app`; reject blank/whitespace `--key-vault-allowed-hosts` early in `op_verify_worm`; tighten the PEP 440 pre-release regex and right boundary in `scripts/bump_version.sh`.

### 12. Playground FM9, loadtest harness, lab helper, and benchmark robustness defects

Location: `playground/failure-modes/fm9-cursors-vs-worm/create_fault.sh`, `fix_fault.sh`, `wizard.sh`, `playground/failure-modes/common/lab_helper.py`, `playground/failure-modes/fm7-*/producer_fm7.py`, `playground/basic/producer.py`, `playground/loadtest/worker.py`, `playground/loadtest/coordinator.py`, `playground/loadtest_dapr_store_combined/worker.py`, `playground/loadtest_dapr_store_combined/worker_test_harness.py`, `playground/loadtest_dapr_store_combined/coordinator.py`, `playground/benchmark/benchmark.py`.

Problem:

1. FM9 `create_fault.sh` wipes cursors / runs `FLUSHDB` while `producer` is still running; `fix_fault.sh` omits `CHECKPOINT_INCIDENTS_FILE`; FM1 `wizard.sh` omits `--unverified`.
2. `lab_helper.py` omits ID validation in `set_expected_start_any` and `fm6_diff`, treats any error as 404 in `fm6_diff`, and leaks clients in `fm1_rotated_append`/`fm2_create_gap`.
3. `producer_fm7.py` and `playground/basic/producer.py` do not reliably close `storage`.
4. Loadtest workers start `daprd` outside `try/finally`, skip `proc.wait()` after `kill()`, lack `RateState.wake()`, and leave background tasks unguarded; both coordinators mutate `_seen_reports`/`StepBucket` before validating finite non-negative `latencies_ms`; `loadtest/coordinator.py:status()` omits `workers_drain`.
5. `playground/benchmark/benchmark.py` omits the sign specifier when formatting `overhead_ms`.

Fix:

Stop `producer` in FM9 `create_fault.sh`, pass `CHECKPOINT_INCIDENTS_FILE` in `fix_fault.sh`, add `--unverified` in `wizard.sh`, harden `lab_helper.py` with ID validation, 404-only handling, and `AsyncExitStack`, close `storage` reliably in both producers, tighten worker cleanup/wakeup/task guards and coordinator latency validation + `workers_drain`, and format `overhead_ms` as `{diff['overhead_ms']:+.3f}ms`.
