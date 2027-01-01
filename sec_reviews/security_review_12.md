# Twelfth-pass security review and bug report

Scope: `src/dapr_ledger`, `src/dapr_ledger/reference`, `tools/ledger-cli`, `playground`, `scripts`, `Dockerfile`, `Dockerfile.test`, `.dockerignore`, `dapr/`, and `.github/workflows/` on `dev` at commit `b7bd4c5` (excluding findings already addressed in [security_review.md](security_review.md), [security_review_2.md](security_review_2.md), [security_review_3.md](security_review_3.md), [security_review_4.md](security_review_4.md), [security_review_5.md](security_review_5.md), [security_review_6.md](security_review_6.md), [security_review_7.md](security_review_7.md), [security_review_8.md](security_review_8.md), [security_review_9.md](security_review_9.md), [security_review_10.md](security_review_10.md), and [security_review_11.md](security_review_11.md)).

Threat actors:

1. **Unauthenticated Pub/Sub sender or HTTP caller**: can publish arbitrary JSON payloads to the Dapr topic or reach unauthenticated `/health` and `/readyz` routes without signing keys or read-API tokens.
2. **Producer storage attacker**: can mutate or truncate producer state or, under PostgreSQL `SELECT, INSERT`-only hardening or MongoDB append-only hardening, `INSERT` rows/documents without holding valid signing keys or while holding only a retired key (or forge entries in keyless unsigned Direct-to-WORM mode).
3. **Mutable receiver-state / watermark attacker**: can alter, corrupt, spoof, or delete mutable cursor state in `receiver-state` / `cursors/` or mutable verification watermarks in `reconcile-state` / Dapr state / local watermark files without write or delete access to WORM `checkpoints`, `incidents`, or `halts`.
4. **Local operator / CI / mounted-volume writer**: supplies environment variables or CLI flags, edits mounted Secret/ConfigMap files, or cuts release tags through GitHub Actions.
5. **Privacy subject-store / multi-replica concurrent writer**: races `delete_by_subject_id`, `delete_by_external_id`, `rename_external_id`, or decrypts tampered/forged envelopes.

## Summary

| # | Priority | Problem |
|---|----------|---------|
| 1 | High | `WormStreamCoordinator.is_ledger_empty` trusts mutable cursors over authoritative WORM checkpoints, enabling WORM `opt_in` bypass |
| 2 | High | `ReferenceConfig` direct construction bypasses `insecure_settings` production guards and `from_env` leaks `os.environ` Dapr URL |
| 3 | High | `Ledger.verify_all(decrypt=True)` swallows decrypted schema violations, has a TOCTOU unverified second read, and caches `_verified_heads` before privacy verification |
| 4 | High | `DaprStateSubjectStore` unguarded deletes race with `rename_external_id` and recreate, bricking subjects or orphaning live GDPR DEKs |
| 5 | High | `Reconciler` chain-reset continuation drops unversioned/corrupted docs, `Reconciler.inspect` omits vanishing/corrupted head checks, and `StreamVerifier.commit_append` turns `require_empty=True` rollback into a chain reset |
| 6 | High | `DaprStateLedgerStorage.list_unpublished` strands entries on streams starting above `wave_size` and starves subsequent streams when `wave_keys` is empty |
| 7 | High | `.dockerignore` leaks Terraform secrets/state/providers into `Dockerfile.test`, `DirectWormWriter.start()` calls nonexistent `LedgerRuntime.aclose()`, and Direct-to-WORM Terraform exposes unauthenticated public dashboard ingress |
| 8 | Medium | `PrivacyPolicy` allows overlapping `encrypt_fields`, `_enc_json` permits `NaN`/`Infinity`, and `_dec_tok` leaks `RecursionError` |
| 9 | Medium | `StreamVerifier` rollback/truncation gaps (`_confirm_or_raise`, `verify_stream` empty known stream, `_verify_iter_prefix` unbounded query) and `Ledger.iter_history_unverified` infinite loop |
| 10 | Medium | `IndexedJsonlLog.append` skips unterminated EOF lines (bypassing `strict=True` on `policies.jsonl`), and `incident_blob_name` / `DaprStateCheckpointStorage._incident_key` allow path/key escape |
| 11 | Medium | Unhandled `RecursionError` / `ValidationError` leaks in `AllowlistPolicy`, `CheckpointReceiverClient.get_halt`, and storage/WORM decoders |
| 12 | Medium | `mount_dapr_pubsub` `NaN`/`inf` `max_event_bytes` bypass & >4300-digit `Content-Length` HTTP 500, plus `LiveStatsCollector` `NaN`/`inf` cap bypass & clock-outside-lock race |
| 13 | Medium | CI/release gate gaps (`ci.yml` omits privacy tests without extras, `publish-*.yml` omit `mypy`, `scripts/check_pr_diff_size.py` rename & SLOC-ceiling bypasses) |
| 14 | Low | Strict numeric validation (`NaN`/`inf`/`bool`), secret `repr=False`, CLI flag hygiene, and orphan `stream_issues` in `verify_decoded_batch` |
| 15 | Low | Playground scripts, dashboard fetch cancellation/validation, and local healthcheck proxy bypass hardening |

## High priority findings

### 1. `WormStreamCoordinator.is_ledger_empty` trusts mutable cursors over authoritative WORM checkpoints, enabling WORM `opt_in` bypass

Location: `src/dapr_ledger/worm_state.py` (`WormStreamCoordinator.is_ledger_empty`), `src/dapr_ledger/storage.py` (`BaseCheckpointStorage`), `src/dapr_ledger/azure_blob.py` (`AzureBlobCheckpointStorage`), `src/dapr_ledger/file_storage.py` (`FileCheckpointStorage`), `src/dapr_ledger/testing.py` (`InMemoryCheckpointStorage`).

Problem:

`WormStreamCoordinator.is_ledger_empty` checks only mutable `list_cursors()` (cursors + halts). A mutable receiver-state attacker who deletes or clears mutable cursors on an existing non-empty ledger with an unset chain-reset policy causes `is_ledger_empty()` to return `True`, allowing `ReceiverChainResetSeal` to mint an irreversible WORM `opt_in` marker instead of `sealed`.

Fix:

Add `async def has_ledger_checkpoints(self, app_id: str, ledger_id: str) -> bool` on `BaseCheckpointStorage` (defaulting to `False` for stores without prefix scanning) and override it on `AzureBlobCheckpointStorage` (single-item `list_blobs(name_starts_with=prefix)`), `FileCheckpointStorage` (`_cp_log.sync()` + `_cp_offsets` check), and `InMemoryCheckpointStorage` (`checkpoints` prefix check). Check `has_ledger_checkpoints` first in `WormStreamCoordinator.is_ledger_empty`.

### 2. `ReferenceConfig` direct construction bypasses `insecure_settings` production guards and `from_env` leaks `os.environ` Dapr URL

Location: `src/dapr_ledger/reference/config.py` (`ReferenceConfig`, `insecure_settings`, `from_env`, `build_storage`, `build_key_resolver`).

Problem:

Direct construction such as `create_app(config=ReferenceConfig(key_resolver_backend="NONE", storage_backend="MEMORY", env="production"))` bypasses `insecure_settings()` (exact lowercase checks) while `build_key_resolver()` normalizes to `"none"` (`NoopKeyResolver`) and `build_storage()` silently falls through to `InMemoryCheckpointStorage()`. Direct construction also skips `from_env()` validation. In addition, `from_env(custom_env)` with `DAPR_STATESTORE_NAME` leaves `dapr_http_url=None`, allowing `os.environ["DAPR_HTTP_URL"]` / `DAPR_HTTP_PORT` to leak into the constructed client.

Fix:

Add `ReferenceConfig.__post_init__` to normalize and validate backend/mode strings and numeric fields (rejecting `bool`, non-positive, and non-finite values). Normalize fields in `insecure_settings()`. Make `build_storage()` match `"memory"` explicitly and raise `ValueError` on unknown backends. Resolve `dapr_http_url` from `environ` inside `from_env()` when `storage_backend == "dapr"`.

### 3. `Ledger.verify_all(decrypt=True)` swallows decrypted schema violations, has a TOCTOU unverified second read, and caches `_verified_heads` before privacy verification

Location: `src/dapr_ledger/ledger.py` (`Ledger.verify_all`), `src/dapr_ledger/stream_verifier.py` (`StreamVerifier.verify_all`, `_verify_all_entries`).

Problem:

When `transforms_payload=True` and a typed `schema` is configured, `self._verifier` runs with `schema=None`. `Ledger.verify_all(decrypt=True)` calls `self._verifier.verify_all()` (populating `_verified_heads` before privacy verification), calls `get_history()` a second time (TOCTOU unverified read if a forged entry is appended between reads), skips schema validation on `docs[:-1]`, and swallows `LedgerTamperedError("schema_violation")` on `docs[-1]`, returning `status="valid"`.

Fix:

Add internal `StreamVerifier._verify_all_entries(self, *, remember_heads: bool = True)` returning `(summary, docs, head_ref)` per stream. In `Ledger.verify_all(decrypt=True)`, call `_verify_all_entries(remember_heads=False)`, batch-unprotect the already-verified docs in memory, validate every entry via `_decode` (allowing `SubjectShreddedError`, recording `v{n}:schema_violation` / `v{n}:invalid_entry_envelope`), and only remember heads when the final status is `"valid"`.

### 4. `DaprStateSubjectStore` unguarded deletes race with `rename_external_id` and recreate, bricking subjects or orphaning live GDPR DEKs

Location: `src/dapr_ledger/privacy_stores.py` (`_delete_op`, `delete_by_external_id`, `delete_by_subject_id`, `_dec_dapr`, `PostgresSubjectStore.__init__`).

Problem:

1. `delete_by_external_id` and `delete_by_subject_id` issue 2-key delete transactions without ETags, and `_delete_op` omits `options={"concurrency": "first-write", "consistency": "strong"}`. Racing `delete_by_subject_id` against `rename_external_id` orphans `ext(new)->sid` and bricks `resolve_subject(new)`. Racing `delete_by_external_id` against delete+recreate wipes `ext->sid2` while leaving `id(sid2)`'s DEK live and unreachable by `erase(ext)`.
2. `_dec_dapr` / subject getters leak raw `KeyError`/`TypeError`/`binascii.Error` instead of `PrivacyError` on corrupted records.
3. `PostgresSubjectStore.__init__` accepts `bool` values for `min_size` and `max_size`.

Fix:

Include `first-write`/`strong` options in `_delete_op` when `etag is not None`; wrap `delete_by_external_id` and `delete_by_subject_id` in bounded ETag CAS retry loops fetching both `ext` and `id` keys+ETags and verifying cross-linkage; raise `PrivacyError` on malformed Dapr subject records; validate `PostgresSubjectStore` pool sizes with `validate_pos_int`.

### 5. `Reconciler` chain-reset continuation drops unversioned/corrupted docs, `Reconciler.inspect` omits vanishing/corrupted head checks, and `StreamVerifier.commit_append` turns `require_empty=True` rollback into a chain reset

Location: `src/dapr_ledger/reconcile.py` (`_verify_producer_slice`, `_acquire_incremental`, `Reconciler.inspect`), `src/dapr_ledger/stream_verifier.py` (`StreamVerifier.commit_append`).

Problem:

1. `_verify_producer_slice` (`reset_at_next=True`) and `_acquire_incremental` (`verify_start > wm_ver`) drop `v is None` docs, emptying `unversioned_producer_reasons` so `evaluate_chain_reset_continuation` returns `eligible=True` where `full_verify=True` fails closed.
2. `Reconciler.inspect()` skips `_read_producer_head` (vanishing/corrupted head check) and `(prod_ver, prod_ver + 1)` WORM probe seeds.
3. `StreamVerifier.commit_append(..., can_reset=True, require_empty=True)` catches `LedgerRollbackError` on a wiped known stream and fabricates a `v(N+1)` chain reset instead of raising.

Fix:

Retain `v is None` docs in `_verify_producer_slice` and `_acquire_incremental`, reuse `_acquire_full_load` in `Reconciler.inspect()`, and change `if not can_reset:` to `if not can_reset or require_empty:` in `StreamVerifier.commit_append`.

### 6. `DaprStateLedgerStorage.list_unpublished` strands entries on streams starting above `wave_size` and starves subsequent streams when `wave_keys` is empty

Location: `src/dapr_ledger/dapr_state.py` (`_probe_empty_streams`, `list_unpublished`), `src/dapr_ledger/_internal.py` (`find_first_present_versions`).

Problem:

1. `_probe_empty_streams` jumps `st[2]` straight to `max(st[2], head_ver - _SCAN_WAVE_SIZE + 1)`, permanently stranding unpublished entries below `head_ver - 499` on streams starting above `wave_size` (e.g., a chain reset at `v100` with head `v700` strands `v100..v200` and publishes `v201` out of order).
2. `if not wave_keys: break` drops remaining streams in `next_active` whenever the first `limit` streams have all remaining versions in `extra`.

Fix:

Binary-search the earliest present version in `[cur_v, head_ver]` via `find_first_present_versions` once `head_ver` is confirmed present (preserving instant phantom/inflated-head rejection), and change `if not wave_keys: break` to `if not wave_keys: active = next_active; continue`.

### 7. `.dockerignore` leaks Terraform secrets/state/providers into `Dockerfile.test`, `DirectWormWriter.start()` calls nonexistent `LedgerRuntime.aclose()`, and Direct-to-WORM Terraform exposes unauthenticated public dashboard ingress

Location: `.dockerignore`, `playground/loadtest_direct_worm/writer.py` (`DirectWormWriter.start`), `playground/loadtest_direct_worm/terraform/compute/{variables.tf,main.tf,terraform.tfvars.example}`.

Problem:

1. `.dockerignore` does not exclude `.terraform`, `*.tfstate`, `*.tfstate.*`, `terraform.tfvars`, or `.dapr-ledger-cli`, leaking local Terraform secrets/state into container build contexts.
2. `DirectWormWriter.start()` calls `await self._runtime.aclose()` (nonexistent; should be `close()`) during startup failure rollback without suppressing secondary cleanup errors.
3. The Direct-to-WORM Terraform dashboard Container App enables public `external_enabled = true` ingress with no IP restriction variable.

Fix:

Exclude Terraform state/tfvars/`.terraform`/`.dapr-ledger-cli` in `.dockerignore`; switch `aclose()` to `close()` and wrap rollback cleanup calls in `contextlib.suppress(Exception)`; add `dashboard_external_enabled` (default `false`) and `dashboard_allowed_cidrs` (`dynamic "ip_security_restriction"`) to `terraform/compute/{variables.tf,main.tf,terraform.tfvars.example}`.

## Medium priority findings

### 8. `PrivacyPolicy` allows overlapping `encrypt_fields`, `_enc_json` permits `NaN`/`Infinity`, and `_dec_tok` leaks `RecursionError`

Location: `src/dapr_ledger/privacy.py` (`_normalize_encrypt_fields`, `_enc_json`, `_dec_tok`).

Problem:

Overlapping ancestor/descendant `encrypt_fields` (such as `"a"` and `"a.b"`) are accepted, `_enc_json` serializes non-standard `NaN`/`Infinity` floats, and deeply nested JSON inside an encrypted token leaks an unhandled `RecursionError`.

Fix:

Reject overlapping ancestor/descendant paths in `_normalize_encrypt_fields`, pass `allow_nan=False` in `_enc_json`, and catch `RecursionError` in `_dec_tok`.

### 9. `StreamVerifier` rollback/truncation gaps (`_confirm_or_raise`, `verify_stream` empty known stream, `_verify_iter_prefix` unbounded query) and `Ledger.iter_history_unverified` infinite loop

Location: `src/dapr_ledger/stream_verifier.py` (`_confirm_or_raise`, `verify_stream`, `_verify_iter_prefix`), `src/dapr_ledger/ledger.py` (`iter_history_unverified`).

Problem:

1. `_confirm_or_raise` accepts a higher head version even if a previously known anchor vanished or mismatched.
2. `verify_stream` returns `status="empty"` when `not docs` even if `_known_heads` has a recorded head (unlike `verify_all`).
3. `_verify_iter_prefix` omits `max_version=min_version - 1` when calling `get_history`.
4. `Ledger.iter_history_unverified` can loop indefinitely if a page returns only unversioned or non-advancing docs.

Fix:

Verify known anchors in `_confirm_or_raise`, report `status="tampered"` with `anchor_violations` in `verify_stream` when a known stream is empty, pass `max_version=min_version - 1` in `_verify_iter_prefix`, and break in `iter_history_unverified` when `last_ver is None or last_ver < cursor_ver`.

### 10. `IndexedJsonlLog.append` skips unterminated EOF lines (bypassing `strict=True` on `policies.jsonl`), and `incident_blob_name` / `DaprStateCheckpointStorage._incident_key` allow path/key escape

Location: `src/dapr_ledger/file_storage.py` (`IndexedJsonlLog.append`), `src/dapr_ledger/storage.py` (`incident_blob_name`), `src/dapr_ledger/dapr_state.py` (`_incident_key`), `src/dapr_ledger/_internal.py` (`encode_incident_key_part`).

Problem:

1. `IndexedJsonlLog.append` can append directly onto an unterminated trailing line without detecting it, bypassing `strict=True` on `policies.jsonl` or corrupting the previous record under `strict=False`.
2. `incident_blob_name` and `DaprStateCheckpointStorage._incident_key` interpolate `incident_id` and `detected_at` without percent-encoding path/key separators.

Fix:

Under `LOCK_EX` after `self.sync()`, detect `st.st_size > self._indexed_size` (raise `StorageUnavailableError` when `strict=True`, prepend `\n` when non-strict and trailing byte is not `\n`). Percent-encode unsafe path/key characters via `encode_incident_key_part` while leaving normal ISO timestamps and IDs unchanged.

### 11. Unhandled `RecursionError` / `ValidationError` leaks in `AllowlistPolicy`, `CheckpointReceiverClient.get_halt`, and storage/WORM decoders

Location: `src/dapr_ledger/allowlist.py`, `src/dapr_ledger/receiver_client.py` (`get_halt`), `src/dapr_ledger/storage.py` (`decode_dapr_state_event`, `deserialize_stream_snapshot`), `src/dapr_ledger/postgres.py`, `src/dapr_ledger/worm_readers.py`, `src/dapr_ledger/file_storage.py`.

Problem:

Deeply nested JSON payloads trigger unhandled `RecursionError` in `AllowlistPolicy` and storage/WORM JSON decoders, and malformed cursor fallbacks in `CheckpointReceiverClient.get_halt` leak raw `ValidationError`.

Fix:

Use `AllowlistConfig.model_validate_json(...)` and include `RecursionError` in `FailClosedReloader` error types; wrap cursor-fallback `SecurityIncident` validation in `receiver_client.py`; catch `RecursionError` (and invalid JSON/type errors) cleanly across `storage.py`, `postgres.py`, `worm_readers.py`, and `file_storage.py`.

### 12. `mount_dapr_pubsub` `NaN`/`inf` `max_event_bytes` bypass & >4300-digit `Content-Length` HTTP 500, plus `LiveStatsCollector` `NaN`/`inf` cap bypass & clock-outside-lock race

Location: `src/dapr_ledger/fastapi.py` (`mount_dapr_pubsub`), `src/dapr_ledger/reference/stats.py` (`LiveStatsCollector`).

Problem:

1. `mount_dapr_pubsub` accepts `NaN`/`inf`/`bool` `max_event_bytes`, and a >4300-digit `Content-Length` header triggers an unhandled `ValueError` (HTTP 500) in `int(declared)`.
2. `LiveStatsCollector` accepts `NaN`/`inf`/`bool` caps/`max_points`/`duration_ms` and samples `_monotonic()`/`_wall()` outside `self._lock`.

Fix:

Validate `max_event_bytes` with `validate_pos_int` and map oversized digit `Content-Length` headers to HTTP 413. Validate `LiveStatsCollector` numeric inputs strictly and sample clocks inside `self._lock`.

### 13. CI/release gate gaps (`ci.yml` omits privacy tests without extras, `publish-*.yml` omit `mypy`, `scripts/check_pr_diff_size.py` rename & SLOC-ceiling bypasses)

Location: `.github/workflows/ci.yml`, `.github/workflows/publish-pypi.yml`, `.github/workflows/publish-testpypi.yml`, `.github/workflows/publish-ghcr.yml`, `scripts/check_pr_diff_size.py`.

Problem:

1. `ci.yml` does not run `tests/test_privacy.py` or `tests/test_playground_privacy.py` in the base-package job.
2. All three `publish-*.yml` workflows omit `mypy` (and PyPI/TestPyPI omit a base-package import smoke test).
3. `scripts/check_pr_diff_size.py` can be bypassed via cross-bucket or `.txt -> .py` renames, deleting `tests/test_sloc.py`, removing a ceiling constant/key, or replacing a literal ceiling with a non-literal expression.

Fix:

Add privacy and review-12 tests to `ci.yml`, add `mypy` (and import smoke test where applicable) to all three `publish-*.yml` workflows, split cross-bucket/`.py` renames in `check_pr_diff_size.py`, and fail closed on deleted/missing/non-literal SLOC ceilings.

## Low priority findings

### 14. Strict numeric validation (`NaN`/`inf`/`bool`), secret `repr=False`, CLI flag hygiene, and orphan `stream_issues` in `verify_decoded_batch`

Location: `src/dapr_ledger/dapr_http.py`, `src/dapr_ledger/azure_blob.py`, `src/dapr_ledger/postgres.py`, `src/dapr_ledger/mongo.py`, `src/dapr_ledger/outbox.py`, `src/dapr_ledger/storage.py`, `src/dapr_ledger/checkpoint.py`, `src/dapr_ledger/_internal.py`, `src/dapr_ledger/config.py`, `src/dapr_ledger/stream_verifier.py`, `src/dapr_ledger/worm.py` (`verify_decoded_batch`), `src/dapr_ledger/reference/auth.py`, `src/dapr_ledger/reference/config.py`, `tools/ledger-cli/ledger_cli/{client,attacks,cli}.py`.

Problem:

Several constructors/methods accept `NaN`, `inf`, or `bool` numeric arguments; secret dataclass fields lack `repr=False`; `ledger-cli` accepts blank `--app-id`/`--allowed-key-id`, can leak ambient `RECEIVER_HTTP_TIMEOUT_SECONDS`, and accepts `bool` in `attacks.py`; and `verify_decoded_batch` drops `batch.stream_issues` for streams absent from `report.streams`.

Fix:

Apply strict finite/non-bool numeric validation across the listed modules, add `repr=False` on secret dataclass fields, harden `ledger-cli` flag and env validation, and emit invalid `StreamVerificationResult` entries for orphan `batch.stream_issues` in `verify_decoded_batch` without exceeding `worm.py`'s SLOC cap.

### 15. Playground scripts, dashboard fetch cancellation/validation, and local healthcheck proxy bypass hardening

Location: `playground/loadtest/{coordinator,check_gaps,worker}.py`, `playground/loadtest_dapr_store_combined/{coordinator,check_gaps,worker_test_harness}.py`, `playground/loadtest_direct_worm/dashboard_app.py`, `playground/privacy/demo.py`, `src/dapr_ledger/reference/dashboard.html`, playground `docker-compose.yml` healthchecks, and shell polling scripts.

Problem:

Coordinator POST handlers and `summary.json`/`write-config` loaders leak `RecursionError` or accept non-dicts; `playground/privacy/demo.py` targets the base stream key on `cutover` and misses `finally` cleanup in `_async_main`; `check_gaps.py`/`dashboard_app.py` miss init failure cleanup; worker signal handlers do not wake sleeping rate limiters; `dashboard.html` lacks `AbortController` and integer checks; and local healthchecks/polls honor ambient HTTP proxies.

Fix:

Catch `RecursionError` and validate dict JSON payloads across playground scripts, target `rec.active_stream_key` and clean up resources on exit in `demo.py`, call `rate.wake()` in worker signal handlers, add `AbortController` and integer validation in `dashboard.html`, and bypass proxies on localhost healthchecks and shell polls.
