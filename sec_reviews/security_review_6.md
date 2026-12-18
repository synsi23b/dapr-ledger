# Sixth-pass security review and bug report

Scope: `src/dapr_ledger`, `src/dapr_ledger/reference`, `tools/ledger-cli`, `playground`, `scripts`, `Dockerfile*`, `dapr/`, and `.github/workflows/` on `dev` at commit `653edbb` (excluding findings already addressed in [security_review.md](security_review.md), [security_review_2.md](security_review_2.md), [security_review_3.md](security_review_3.md), [security_review_4.md](security_review_4.md), and [security_review_5.md](security_review_5.md)).

Threat actors:

1. **Unauthenticated Pub/Sub sender or HTTP caller**: can publish arbitrary JSON payloads to the Dapr topic or reach unauthenticated `/health` and `/readyz` routes without signing keys or read-API tokens.
2. **Producer storage attacker**: can mutate or truncate producer state or, under PostgreSQL `SELECT, INSERT`-only hardening or MongoDB append-only hardening, `INSERT` rows/documents without holding valid signing keys or while holding only a retired key.
3. **Mutable receiver-state attacker**: can alter, corrupt, spoof, or delete mutable cursor state in `receiver-state` / `cursors/` without write or delete access to WORM `checkpoints`, `incidents`, or `halts`.
4. **Local operator / CI / mounted-volume writer**: supplies environment variables or CLI flags, edits mounted Secret/ConfigMap files, or cuts release tags through GitHub Actions.

## Summary

| # | Priority | Problem |
|---|----------|---------|
| 1 | High | Halting `raw_event` bypasses `_cap_raw_event` and `NaN`/`Infinity` JSON constants act as a Dapr Pub/Sub poison pill (`RETRY` loop / WORM halt suppression) |
| 2 | Medium | Non-dict inputs crash `verify_incoming_entry`/`verify_incoming_attestation` with `AttributeError`, and `LedgerSubscriber.process_raw_event` drops `head_attestation` |
| 3 | Medium | `MongoLedgerStorage.list_unpublished` cannot reap orphan outbox pointers with `NaN`, `+inf`, or far-future `created_at` timestamps |
| 4 | Low | `DaprStateCheckpointStorage`, `InMemoryCheckpointStorage`, and `FileCheckpointStorage` `list_incidents` accept negative or boolean `limit` |
| 5 | Low | `ci.yml` base-package test list omits `test_subscriber.py`, `test_imports.py`, and `test_security_review_6.py`; `scripts/bump_version.sh` uses unanchored `sed` replacement |

## High priority findings

### 1. Halting `raw_event` bypasses `_cap_raw_event` and `NaN`/`Infinity` JSON constants act as a Dapr poison pill

Location: `src/dapr_ledger/checkpoint.py` (`_cap_raw_event`, `CheckpointReceiver._record_incident`), `src/dapr_ledger/verification.py` (`verify_incoming`).

Problem:

1. `CheckpointReceiver._record_incident` (`src/dapr_ledger/checkpoint.py:293-297`) skips `_cap_raw_event(raw_event)` whenever `halt_stream=True and not _exceeds_depth(raw_event)`. Because `LedgerEntryAppendedEvent` uses Pydantic's default `extra="ignore"`, a replayed or forked validly signed event padded with up to 1 MiB of unsigned extra fields forces uncapped 1 MiB WORM incident and halt writes. Worse, an unserializable extra field passed via `handle_event` or `process_raw_event` raises `PydanticSerializationError` inside `put_incident` before persisting the WORM halt marker.
2. `_cap_raw_event` (`checkpoint.py:86-98`) calls `json.dumps(raw_event, default=str, ...)` without `allow_nan=False`, so both non-JSON-serializable objects (coerced by `default=str` when `<= 4096` bytes) and `float("nan")`/`float("inf")` survive into `SecurityIncident.raw_event`. Likewise, `verify_incoming` (`verification.py:698`) calls `json.loads(raw_bytes)` without `parse_constant`, accepting `NaN`/`Infinity` in HTTP bodies. When `DaprStateCheckpointStorage.put_incident` sends `incident.model_dump(mode="json")` to `daprd`, Go `encoding/json` rejects `NaN`, raising `StorageUnavailableError` and causing an infinite `RETRY` loop.

Fix:

1. Reject non-standard JSON constants (`NaN`, `Infinity`, `-Infinity`) via `parse_constant` in `verify_incoming` (`verification.py`).
2. Call `json.dumps(raw_event, separators=(",", ":"), allow_nan=False)` in `_cap_raw_event` (without `default=str`), returning `{"truncated": True, "unserializable": True}` on `RecursionError`/`ValueError`/`TypeError`.
3. Always pass `raw_event` through `_cap_raw_event(raw_event)` in `CheckpointReceiver._record_incident`, including when `halt_stream=True`.

## Medium priority findings

### 2. Non-dict inputs crash `verify_incoming_entry`/`verify_incoming_attestation` and `LedgerSubscriber.process_raw_event` drops `head_attestation`

Location: `src/dapr_ledger/verification.py` (`_reject`, `verify_incoming_entry`, `verify_incoming_attestation`), `src/dapr_ledger/subscriber.py` (`LedgerSubscriber.process_raw_event`).

Problem:

1. Passing a non-dict `raw_event` (such as `[]`, `None`, or `"x"`) directly to `verify_incoming_entry` or `verify_incoming_attestation` triggers `ValidationError`, and `_reject` (`verification.py:524`) calls `raw_event.get("event_id")`, raising an uncaught `AttributeError` instead of returning `RejectedEvent(DropReason.INVALID_EVENT_PAYLOAD, ...)`.
2. `LedgerSubscriber.process_raw_event` (`subscriber.py:114-116`) forwards unwrapped dicts directly to `verify_incoming_entry` without ignoring `event_type == "head_attestation"`, unlike `handle_bytes` and `handle_event`. Periodic head attestations on `ledger-entries` are therefore dropped as `INVALID_EVENT_SCHEMA` and trigger `on_drop`.

Fix:

1. Guard `isinstance(raw_event, dict)` in `verify_incoming_entry`, `verify_incoming_attestation`, and `_reject`, returning `DropReason.INVALID_EVENT_PAYLOAD` on non-dict inputs.
2. Return `DeliveryResult(action="SUCCESS", detail="ignored_head_attestation")` in `LedgerSubscriber.process_raw_event` when `raw_event.get("event_type") == "head_attestation"`.

### 3. `MongoLedgerStorage.list_unpublished` cannot reap orphan outbox pointers with `NaN`, `+inf`, or far-future `created_at`

Location: `src/dapr_ledger/mongo.py` (`MongoLedgerStorage.list_unpublished`).

Problem:

`MongoLedgerStorage.list_unpublished` (`src/dapr_ledger/mongo.py:219-227`) checks `isinstance(created, (int, float)) and not isinstance(created, bool)` and reaps orphans when `(now - created) >= self._orphan_grace_seconds`. An append-only writer with `insert` on `outbox_collection` (or a corrupted document) with `created_at` set to `NaN`, `+inf`, or a far-future timestamp makes `(now - created) >= grace` permanently `False`, leaving un-reapable orphan pointers at the front of the outbox.

Fix:

Require `math.isfinite(created)` and also reap orphan pointers whose `created > now + self._orphan_grace_seconds`.

## Low priority findings

### 4. `DaprStateCheckpointStorage`, `InMemoryCheckpointStorage`, and `FileCheckpointStorage` `list_incidents` accept negative or boolean `limit`

Location: `src/dapr_ledger/dapr_state.py` (`DaprStateCheckpointStorage.list_incidents`), `src/dapr_ledger/testing.py` (`InMemoryCheckpointStorage.list_incidents`), `src/dapr_ledger/file_storage.py` (`FileCheckpointStorage.list_incidents`, `_list_incidents_sync`).

Problem:

`AzureBlobCheckpointStorage._list_and_parse` (`src/dapr_ledger/azure.py:527`) and `CheckpointReceiver.list_incidents` (`src/dapr_ledger/checkpoint.py:934`) reject negative or boolean `limit` with `ValueError("limit must be a non-negative integer")` and return `[]` for `limit == 0`. Calling `list_incidents(limit=-1)` or `list_incidents(limit=True)` directly on `DaprStateCheckpointStorage` or `InMemoryCheckpointStorage` slices `[:-1]` or `[:1]`, and `FileCheckpointStorage.list_incidents` returns `[]` for `-1` and 1 item for `True`.

Fix:

Validate `isinstance(limit, bool) or not isinstance(limit, int) or limit < 0` -> `ValueError` and `limit == 0` -> `[]` across `DaprStateCheckpointStorage.list_incidents`, `InMemoryCheckpointStorage.list_incidents`, and `FileCheckpointStorage.list_incidents`.

### 5. CI base-package test list and `scripts/bump_version.sh` replacement gaps

Location: `.github/workflows/ci.yml` (`test` job), `scripts/bump_version.sh`.

Problem:

1. `.github/workflows/ci.yml:39` hardcodes `test_security_review_2..5.py` in the base-package (no extras) test step, omitting `tests/test_security_review_6.py`, `tests/test_subscriber.py`, and `tests/test_imports.py`.
2. `scripts/bump_version.sh:108` runs unanchored `sed "s/${OLD_REGEX}/${NEW_VERSION}/g"` (unlike the boundary regex `(^|[^0-9.])${OLD_REGEX}([^0-9.]|$)` used in `git grep` on line 94), corrupting superstrings such as `10.3.0` or `0.3.01` inside `FILES`.

Fix:

1. Add `tests/test_subscriber.py`, `tests/test_imports.py`, and `tests/test_security_review_6.py` to the base-package test command in `.github/workflows/ci.yml`.
2. Use the same boundary-anchored regex in `scripts/bump_version.sh` when substituting `${OLD_VERSION}` -> `${NEW_VERSION}`.
