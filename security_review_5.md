# Fifth-pass security review and bug report

Scope: `src/dapr_ledger`, `src/dapr_ledger/reference`, `tools/ledger-cli`, `playground`, `scripts`, `Dockerfile*`, `dapr/`, and `.github/workflows/` on `dev` at commit `b561296` plus the uncommitted `stream_key` registration change (excluding findings already addressed in [security_review.md](security_review.md), [security_review_2.md](security_review_2.md), [security_review_3.md](security_review_3.md), and [security_review_4.md](security_review_4.md)).

Threat actors:

1. **Unauthenticated Pub/Sub sender or HTTP caller**: can publish arbitrary JSON payloads to the Dapr topic or reach unauthenticated `/health` and `/readyz` routes without signing keys or read-API tokens.
2. **Producer storage attacker**: can mutate or truncate producer state or, under PostgreSQL `SELECT, INSERT`-only hardening or MongoDB append-only hardening, `INSERT` rows/documents without holding valid signing keys or while holding only a retired key.
3. **Mutable receiver-state attacker**: can alter, corrupt, spoof, or delete mutable cursor state in `receiver-state` / `cursors/` without write or delete access to WORM `checkpoints`, `incidents`, or `halts`.
4. **Local operator / CI / mounted-volume writer**: supplies environment variables or CLI flags, edits mounted Secret/ConfigMap files, or cuts release tags through GitHub Actions.

## Summary

| # | Priority | Problem |
|---|----------|---------|
| 1 | High | Receiver `_checked_unhalted` cache and unverified/corrupted mutable cursor state allow WORM chain corruption, false halts, and halt/rollback bypass |
| 2 | High | Unauthenticated poison-pill HTTP 500 DoS via `normalize_timestamp` `OverflowError` and deeply nested raw-event `PydanticSerializationError` (also suppresses WORM halts) |
| 3 | High | `Ledger.iter_history` silently misses deleted entries on page boundaries and `StoredLedgerEntry` non-strict `version: int` bypasses `verify_chain` tamper checks |
| 4 | High | `cutover_stream_epoch` drops `epoch_cutover` on typed ledgers and races onto existing streams; reconciler trusts mutable cursor status/bounds, recommends impossible restores, and crashes on non-JCS WORM records |
| 5 | High | `dapr-ledger-cli` `_fetch_worm_from_receiver` fails on halted streams with deleted cursors and trusts mutable cursor bounds; `DaprStateCheckpointStorage.get_latest_checkpoint` always returns `v1` |
| 6 | Medium | `MongoLedgerStorage.list_unpublished` starves behind fresh or corrupt outbox pointers, and `DaprStateLedgerStorage` crashes on non-dict outbox items |
| 7 | Medium | `_CooldownJWKClient` enables `cache_keys=True` (no TTL), accepting revoked Entra ID signing keys indefinitely |
| 8 | Medium | Dapr HTTP client and CLI allow dot-segment URL path traversal (`..` -> `/v1.0/shutdown`), leak `DAPR_API_TOKEN` when cleared, mask empty HTTP errors, and create `LocalSigner` in read-only reconcile |
| 9 | Medium | Lifecycle and resource cleanup leaks in FastAPI lifespan, Azure adapters, `PostgresLedgerStorage.close`, and `dapr-ledger-cli` |
| 10 | Medium | Release workflow and check-script defects: `publish-testpypi.yml` PEP 440 install break, `publish-ghcr.yml` over-scoped `packages: write` & missing release gates, and `scripts/check.sh` container/tarball leak |
| 11 | Low | `LocalPemKeyResolver._load_disk_keys` blocks reloads on initially absent `keys_by_id` paths; parser and bounds edge cases in `app.py`, `azure.py`, `checkpoint.py`, `file_storage.py`, and `dapr-ledger-cli` |
| 12 | Low | `playground/Dockerfile` leaves `tools/ledger-cli` build files in `/app` and grants runtime UID `65532` write ownership of `/app` |

## High priority findings

### 1. Receiver `_checked_unhalted` cache and unverified/corrupted mutable cursor state allow WORM chain corruption, false halts, and halt/rollback bypass

Location: `src/dapr_ledger/checkpoint.py`, `src/dapr_ledger/azure.py`, `src/dapr_ledger/file_storage.py`, `src/dapr_ledger/dapr_state.py`, `src/dapr_ledger/testing.py`.

Problem:

1. `CheckpointReceiver._enforce_worm_halt` (`src/dapr_ledger/checkpoint.py:854`) caches `(app_id, ledger_id, stream_key)` in process-local `self._checked_unhalted` (also unbounded). In a multi-replica deployment (or if Replica B crashes between `put_incident(halted=True)` and `_persist_halted_cursor`, or a mutable receiver-state attacker flips `cursor.status` back to `"active"`), Replica A sees `cursor.status == "active"` and `sid in _checked_unhalted`, skips `storage.get_halt`, accepts new entries onto an immutable-halted stream, and overwrites the cursor. Additionally, `_recover_cursor_if_worm_exists` runs before `_enforce_worm_halt`, writing a temporary `status="active"` cursor when a halted stream's cursor was deleted.
2. `_apply_state_machine` (`src/dapr_ledger/checkpoint.py:920-972`), `_check_attested_head` (`1293-1358`), and `_check_missing_attested_stream` (`1405-1427`) trust mutable `cursor.start_version`, `cursor.last_version`, `cursor.last_entry_hash`, and `cursor.last_checkpoint_hash` without comparing against the authoritative WORM checkpoint at `cursor.last_version`. A mutable cursor attacker can corrupt subsequent WORM checkpoints (`last_checkpoint_hash` or `start_version` mutation), trigger permanent false WORM halts (`last_entry_hash` or inflated `last_version` mutation), or suppress attestation rollback checks (`start_version=last_version=999`).
3. `get_cursor` does not validate `(cursor.app_id, cursor.ledger_id, cursor.stream_key)` against the requested key, allowing cross-stream cursor substitution. Worse, `AzureBlobCheckpointStorage.get_cursor` and `FileCheckpointStorage.get_cursor` raise `StorageUnavailableError` on invalid JSON instead of returning `(None, etag)`, permanently wedging event ingestion (`RETRY` loop), aborting entire multi-stream `HeadAttestation` batches, and hiding WORM halts behind HTTP `503`.

Fix:

1. Remove `self._checked_unhalted`; always call `storage.get_halt` when `cursor is None or cursor.status != "halted"`, and run `_enforce_worm_halt` before `_recover_cursor_if_worm_exists`.
2. Validate `(cursor.app_id, cursor.ledger_id, cursor.stream_key)` in `get_cursor` across all `CheckpointStorage` adapters and return `(None, etag)` on `ValidationError` or identity mismatch so the corrupted blob/file can be atomically overwritten via conditional `put_cursor(..., etag)`. Thread `etag` through `_recover_cursor_if_worm_exists` and `_handle_empty_stream`.
3. Verify mutable cursor metadata against WORM `get_checkpoint(app_id, ledger_id, stream_key, cursor.last_version)` before evaluating event/attestation rules or persisting new WORM checkpoints; heal from WORM when it disagrees, and source `start_version` and `prev_checkpoint_hash` from the verified WORM checkpoint.

### 2. Unauthenticated poison-pill HTTP 500 DoS via `normalize_timestamp` `OverflowError` and nested raw-event `PydanticSerializationError`

Location: `src/dapr_ledger/verification.py`, `src/dapr_ledger/storage.py`, `src/dapr_ledger/checkpoint.py`.

Problem:

1. `normalize_timestamp` (`src/dapr_ledger/verification.py:59`) calls `dt.astimezone(UTC)` without catching `OverflowError`. Sending `"9999-12-31T23:59:59-05:00"` (or `"0001-01-01T00:00:00+05:00"`) raises unhandled `OverflowError`. An unauthenticated `HeadAttestationEvent` hits `normalize_timestamp(data.attested_at)` (`src/dapr_ledger/checkpoint.py:1144`) before authorization or signature checks, returning HTTP 500 and triggering infinite Dapr Pub/Sub retries. `deserialize_stored_entry` (`src/dapr_ledger/storage.py:26`) also leaves `normalize_timestamp` unguarded for `datetime` objects.
2. `_cap_raw_event` (`src/dapr_ledger/checkpoint.py:340-353`) bounds encoded byte length (`<= 4096`) but not JSON nesting depth. A 520-byte JSON object nested `>= 256` levels passes `_cap_raw_event`, and `put_incident` (`incident.model_dump_json()`) raises unhandled `PydanticSerializationError` (`Maximum serialization depth exceeded`), causing HTTP 500 with no incident recorded. Moreover, adding an extra nested key to a validly signed conflicting event (`extra="ignore"` on `LedgerEntryAppendedEvent`) hits `raw_event if halt_stream else ...` at line `546`, crashing `put_incident` and suppressing the WORM halt marker.

Fix:

1. Catch `OverflowError` in `normalize_timestamp` and raise `ValueError`. Wrap `normalize_timestamp` in `deserialize_stored_entry` with `except (TypeError, ValueError): return data`.
2. Enforce an iterative nesting-depth limit (`<= 64`) in `_cap_raw_event` and apply `_cap_raw_event` even when `halt_stream=True` if nesting depth exceeds `64`.

### 3. `Ledger.iter_history` misses page-boundary deletions and `StoredLedgerEntry` non-strict `version: int` bypasses `verify_chain`

Location: `src/dapr_ledger/ledger.py`, `src/dapr_ledger/models.py`.

Problem:

1. In `Ledger.iter_history` (`src/dapr_ledger/ledger.py:963-1000`), if producer storage deletes the last entry (`v5`) of a 5-entry page (`v1..v5` where `v6` exists) on a cold `Ledger` (`page_size=5`), page 1 returns `v1..v4` (`len < 5`) and the loop breaks without checking `storage.get_latest`, missing truncated `v5` (and `v6`). Similarly, if `_known_heads` holds `v3` and the caller calls `iter_history(min_version=4)`, `_known_heads` is never checked at `v3` before yielding `v4'..v5'`.
2. Although `security_review_4` rejected boolean `version` inside `verify_chain`, `StoredLedgerEntry.version: int` (`src/dapr_ledger/models.py:133`) lacks `strict=True, ge=1`. `deserialize_stored_entry` (`src/dapr_ledger/storage.py:28`) runs `StoredLedgerEntry.model_validate(data)`, coercing `"version": True`, `"1"`, or `1.0` in tampered storage docs to `int(1)` before `verify_chain` sees it. `CheckpointRecord.format_version`/`start_version` and `StreamCursor.start_version`/`last_version` likewise lack strict bounds.

Fix:

1. Tighten `version`, `format_version`, and `start_version` (`strict=True, ge=1, le=_MAX_SAFE_INT`) and `StreamCursor.last_version` (`strict=True, ge=0, le=_MAX_SAFE_INT`) in `models.py`.
2. In `Ledger.iter_history`, verify stored tail anchors when `known[0] < min_version` and inspect `storage.get_latest` before breaking on short pages to detect truncated tail entries (`version_gap`).

### 4. `cutover_stream_epoch` drops anchor metadata and races; reconciler trusts mutable cursors and crashes on non-JCS WORM records

Location: `src/dapr_ledger/reconcile.py`, `src/dapr_ledger/worm.py`, `src/dapr_ledger/ledger.py`.

Problem:

1. `cutover_stream_epoch` (`src/dapr_ledger/reconcile.py:729-738`) injects `payload["epoch_cutover"]` and calls `ledger.append`. On any typed `Ledger` whose Pydantic model uses default `extra="ignore"`, `_validate_payload` silently strips `epoch_cutover` before hashing, signing, and storing `v1`. Additionally, checking `get_latest_unverified(new_clean)` (`line 711`) outside the stream lock allows a concurrent writer to land `v1` first and causes `cutover_stream_epoch` to append as `v2` instead of failing closed.
2. `load_worm_checkpoints_for_stream` (`reconcile.py:119-146`) uses mutable `cursor.last_version` / `cursor.start_version` as `range(...)` loop bounds without probing existence first, letting a `cursor.last_version = 1_000_000_000` tamper trigger `10**9` `get_checkpoint` calls.
3. `reconcile_stream` (`reconcile.py:521-548`) copies `cursor.status` and `cursor.halted_reason` instead of deriving halt state from immutable `halt_incident`, leaving tampered `cursor.status="active"` streams classified as `in_sync` (`recommended_action="none"`). On mid-history streams (`worm_start_ver > 1`) where `v(worm_start_ver - 1)` is missing from producer storage, `reconcile_stream` recommends `restore_from_worm`, which immediately fails with `missing_pre_worm_prefix`.
4. `_records_equivalent` and `_compute_checkpoint_hash` in `worm.py` and `reconcile.py` call `canonicalize(...)` without catching `(TypeError, ValueError)`, crashing offline verification and reconciliation on non-JCS integers (`>= 2**53`) or deep nesting inside WORM JSON.

Fix:

1. Verify `ledger._validate_payload(payload)[1]` preserves `"epoch_cutover"` in `cutover_stream_epoch`, and perform an atomic genesis-only append (`_require_empty=True` inside `Ledger._append_internal`) without nested lock acquisition.
2. Anchor `load_worm_checkpoints_for_stream` on immutable `latest` checkpoints, clamping `start_ver >= 1` and verifying any expanded mutable `cursor` bound with an O(1) `get_checkpoint` probe first.
3. Derive `cursor_status`, `halted_reason`, and `recommended_action="cutover_new_epoch"` from `halt_incident` and missing mid-history pre-WORM prefixes in `reconcile_stream`.
4. Catch `(TypeError, ValueError)` from `canonicalize(...)` in `_records_equivalent` and `_compute_checkpoint_hash`.

### 5. `dapr-ledger-cli` `_fetch_worm_from_receiver` fails on deleted cursors / trusts mutable bounds; `DaprStateCheckpointStorage.get_latest_checkpoint` always returns `v1`

Location: `tools/ledger-cli/ledger_cli/client.py`, `src/dapr_ledger/dapr_state.py`.

Problem:

1. When mutable cursor state is deleted on a halted stream, `CheckpointReceiver.get_cursor` synthesizes `StreamCursor(..., start_version=h.version or 1, last_version=0)`. `_fetch_worm_from_receiver` (`tools/ledger-cli/ledger_cli/client.py:510`) sees `0 >= 1` (`False`), fetches zero WORM checkpoints, misclassifies the stream in `reconcile`, restores nothing, and crashes `--cutover-to`. It also stops at downgraded `cursor.last_version`, fails to backfill raised `cursor.start_version`, trusts inflated `cursor.last_version` without an O(1) probe, bails on cursor `404`, and caps `/incidents` lookup at `100`.
2. `DaprStateCheckpointStorage.put_checkpoint_if_absent` (`src/dapr_ledger/dapr_state.py:550-558`) only writes `_cp_anchor_key` when `anchor_val is None` (at `v1`), never advancing it on `v2+`. `get_latest_checkpoint()` therefore always returns `v1`.

Fix:

1. Mirror hardened `load_worm_checkpoints_for_stream` probing logic in `_fetch_worm_from_receiver` and raise `/incidents` query `limit` to `1000`.
2. Monotonically advance `_cp_anchor_key` via conditional ETag CAS when `e.version > anchor_val` in `DaprStateCheckpointStorage.put_checkpoint_if_absent`.

## Medium priority findings

### 6. `MongoLedgerStorage.list_unpublished` starves behind fresh/corrupt outbox pointers; `DaprStateLedgerStorage` crashes on non-dict outbox items

Location: `src/dapr_ledger/mongo.py`, `src/dapr_ledger/dapr_state.py`.

Problem:

1. `MongoLedgerStorage.list_unpublished(limit=N)` (`src/dapr_ledger/mongo.py:209-256`) queries `outbox.find(...).limit(N)` without `skip`. When `>= N` fresh orphan pointers (age `< orphan_grace_seconds`) or malformed outbox docs sit at the front of the outbox (`reaped == 0`), `list_unpublished` breaks and returns `[]` even when valid unpublished entries follow behind them.
2. `DaprStateLedgerStorage.append_entry` (`line 206`) and `mark_published` (`line 267`) call `item.get(...)` / `x.get(...)` on elements of the `unpublished` list without checking `isinstance(..., dict)`.

Fix:

1. Paginate `MongoLedgerStorage.list_unpublished` with `.skip(offset)` (advancing `offset` by kept/skipped items in each page) and reap malformed pointers.
2. Guard `isinstance(item, dict)` in `DaprStateLedgerStorage`.

### 7. `_CooldownJWKClient` enables `cache_keys=True` (no TTL), accepting revoked Entra ID signing keys indefinitely

Location: `src/dapr_ledger/reference/auth.py`.

Problem:

`Authenticator.__init__` (`src/dapr_ledger/reference/auth.py:133-141`) sets `cache_keys=True, cache_jwk_set=True, lifespan=300`. In PyJWT, `cache_keys=True` wraps `get_signing_key` in an unbounded `lru_cache(maxsize=16)` without TTL expiration or invalidation when `jwk_set_cache` refreshes, keeping revoked `kid`s valid after `lifespan=300` elapses.

Fix:

Set `cache_keys=False` in `Authenticator.__init__` while retaining `cache_jwk_set=True, lifespan=300`.

### 8. Dapr HTTP client and CLI allow dot-segment path traversal, leak `DAPR_API_TOKEN` when cleared, mask empty HTTP errors, and create `LocalSigner` in read-only reconcile

Location: `src/dapr_ledger/_dapr_http.py`, `tools/ledger-cli/ledger_cli/client.py`, `tools/ledger-cli/ledger_cli/attacks.py`.

Problem:

1. `DaprHttpClient` (`src/dapr_ledger/_dapr_http.py:144,194,206`) and `_DaprRawClient` (`tools/ledger-cli/ledger_cli/attacks.py:79,84,98,111`) quote `pubsub`, `topic`, and `statestore` with `urllib.parse.quote(x, safe="")`, which leaves `".."` intact. `DAPR_PUBSUB_NAME=.. LEDGER_TOPIC=shutdown` produces `/v1.0/publish/../shutdown` -> `POST /v1.0/shutdown` on the Dapr sidecar. `_validate_dapr_url` also accepts embedded whitespace and `\r\n`, and `state_bulk_get` lets `UnicodeDecodeError` escape unmapped.
2. `open_ledger_context` (`tools/ledger-cli/ledger_cli/client.py:154,161`) passes `api_token=cfg.dapr_api_token` (`None`), causing `resolve_dapr_api_token` to fall back to `os.environ["DAPR_API_TOKEN"]` even when `--dapr-api-token ""` cleared the token.
3. `_DaprRawClient.state_get` (`attacks.py:90-92`) returns `None, None` on `not resp.content` before calling `resp.raise_for_status()`, masking empty-body 401/403/500 responses.
4. `op_reconcile` (`client.py:574`) always constructs `LocalSigner(cfg.key_path, public_key_export_path=...)` even when `public_key` is given and `cutover_to is None`, failing in read-only environments or overwriting `PUBLIC_KEY_EXPORT_PATH`.

Fix:

1. Reject whitespace/control chars in `_validate_dapr_url`, reject empty/`"."`/`".."` segments and `/` in Dapr pubsub/topic/store names across `_dapr_http.py` and `CliConfig`/`attacks.py`, and wrap `state_bulk_get` bytes decoding in `StorageUnavailableError`.
2. Pass `api_token=cfg.dapr_api_token or ""` in `open_ledger_context`.
3. Call `resp.raise_for_status()` before `not resp.content` in `_DaprRawClient.state_get`.
4. Avoid `LocalSigner` in read-only `op_reconcile(..., public_key=...)`.

### 9. Lifecycle and resource cleanup leaks across FastAPI lifespan, Azure adapters, `PostgresLedgerStorage.close`, and `dapr-ledger-cli`

Location: `src/dapr_ledger/reference/app.py`, `src/dapr_ledger/azure.py`, `src/dapr_ledger/postgres.py`, `tools/ledger-cli/ledger_cli/cli.py`, `tools/ledger-cli/ledger_cli/client.py`.

Problem:

1. `lifespan` (`reference/app.py:213-257`) leaves `resolved_storage` and `resolved_key` outside `try: ... finally:` during startup/policy checks and skips closing `resolved_key` if `resolved_storage.close()` raises.
2. `AzureKeyVaultSigner.__init__`/`close`, `AzureKeyVaultKeyResolver.close`, and `AzureBlobCheckpointStorage.__init__` leak `_credential` and clients on partial construction failure or partial close error.
3. `PostgresLedgerStorage.close` (`postgres.py:197-202`) closes `self._pool` without acquiring `self._pool_lock`.
4. `_run_verify_worm` (`cli.py:454-466`) allocates `AzureKeyVaultKeyResolver` before `AllowlistPolicy.from_env(...)` and outside `try/finally`; `open_ledger_context` (`client.py:185-188`) closes adapters sequentially without `AsyncExitStack`.

Fix:

Guard initialization/shutdown cleanup with `try/finally` or `AsyncExitStack` across `app.py`, `azure.py`, `cli.py`, and `client.py`, and acquire `self._pool_lock` in `PostgresLedgerStorage.close`.

### 10. Release workflow and `scripts/check.sh` defects

Location: `.github/workflows/publish-testpypi.yml`, `.github/workflows/publish-pypi.yml`, `.github/workflows/publish-ghcr.yml`, `.github/workflows/ci.yml`, `scripts/check.sh`.

Problem:

1. `publish-testpypi.yml:92` runs `pip install -e ".[all,dev]" -e ./tools/ledger-cli`. On `workflow_dispatch` (`0.2.0.devN`) or pre-release tags, `dapr-ledger-cli`'s `dapr-ledger>=0.2.0` constraint conflicts under PEP 440, breaking TestPyPI publishing.
2. `publish-ghcr.yml` sets `packages: write` at top-level workflow scope (exposing write tokens to the `verify` job), skips tag-to-version matching, and omits `pip-audit`, full container hardening checks, live smoke tests, and Trivy scans. Both `publish-pypi.yml` and `publish-testpypi.yml` also omit `pip-audit`.
3. `scripts/check.sh:127-131` sets `trap cleanup_container RETURN` inside `run_container()` under `set -euo pipefail`, which never triggers on `set -e` command failures or signals, leaking containers and saved `.tar` archives.

Fix:

Install `tools/ledger-cli` with `--no-deps` in `publish-testpypi.yml`, add `pip-audit` to PyPI/TestPyPI/GHCR workflows, scope `packages: write` to the `docker` job and enforce release gates in `publish-ghcr.yml`, add `tests/test_security_review_5.py` to `ci.yml`, and move `scripts/check.sh` cleanup to a script-level `EXIT` trap.

## Low priority findings

### 11. `LocalPemKeyResolver._load_disk_keys` blocks reloads on absent `keys_by_id` paths; parser and bounds edge cases

Location: `src/dapr_ledger/signing.py`, `src/dapr_ledger/checkpoint.py`, `src/dapr_ledger/reference/app.py`, `src/dapr_ledger/azure.py`, `src/dapr_ledger/file_storage.py`, `tools/ledger-cli/ledger_cli/client.py`, `tools/ledger-cli/ledger_cli/cli.py`.

Problem:

1. `LocalPemKeyResolver._load_disk_keys` (`signing.py:220-226`) fails any `reload()` (`fail_on_error=True`) if any configured `keys_by_id` path was never created yet.
2. `CheckpointReceiver.list_incidents` (`checkpoint.py:1524`) and `AzureBlobCheckpointStorage._list_and_parse` (`azure.py:527`) accept negative `limit`, slicing `names[:-N]`.
3. `reference/app.py:328` and `azure.py:414` call `.isdigit()` without `.isascii()` (raising `ValueError` on Unicode digits like `"²"`), and `azure.py:414` matches nested blob names under `prefix`.
4. `file_storage.py:161-168` (`_sync_log`) indexes `(pos, len(stripped))` using pre-whitespace `pos`, truncating lines with leading spaces.
5. `azure.py:242` (`_parse_key_id`) lets `urlparse` strip `\t`/`\r`/`\n`/spaces from Key Vault `key_id` values.
6. In `tools/ledger-cli`: `op_verify` (`client.py:359`) treats `--stream ""` as `None`; `CliConfig.timeout_seconds` and `op_loop` `interval` accept `NaN`/`inf`/`<= 0`; `_resolve_config` fails on unused/overridden env URLs and runs for offline `verify-worm`.

Fix:

Track `_loaded_by_id_keys`, validate `limit` consistently, require `.isascii()` and direct child segments, adjust `_sync_log` offset for leading whitespace, reject control/whitespace chars in `_parse_key_id`, and tighten CLI `stream` / float / override checks.

### 12. `playground/Dockerfile` leaves `tools/ledger-cli` build files in `/app` and grants UID `65532` write ownership of `/app`

Location: `playground/Dockerfile`.

Problem:

`playground/Dockerfile:15-25` copies `tools/ledger-cli` into `/app/tools/ledger-cli` without removing it after `pip install`, and runs `chown -R 65532:65532 /app /data`, leaving `/app` writable by the runtime UID if launched without `--read-only`.

Fix:

Stage `tools/ledger-cli` under `/tmp/ledger-cli-src`, remove both `/tmp/*-src` directories in the same `RUN` step, lock `/app` read-only (`chmod -R a+rX,go-w /app`), and `chown -R 65532:65532 /data` only.
