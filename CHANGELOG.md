# Changelog

All notable changes to `dapr-ledger` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> Note: `dapr-ledger` is beta software. Interfaces and storage layouts can change before `1.0.0`.

## [Unreleased]

## [0.8.0] - 2027-01-02

### Added

- Added `CachingSubjectStore` (opt-in bounded LRU + finite load-time TTL wrapper with no negative caching, immediate local eviction/update on mutations, generation guard against stale in-flight reads, and sync `clear_cache()`) and opt-in `cache_ttl_seconds` (default `None`) / `cache_max_entries` arguments on `create_subject_store()` and `create_privacy_manager()`.
- Added direct DB query and bulk-decryption helpers: `SubjectRecord.epoch_stream_keys()`, `Ledger.lookup_stream_keys()`, `Ledger.decrypt_raw_entries()`, `normalize_raw_entry()`, and `normalize_stored_entry_mapping()`.
- Added privacy benchmark playground in `playground/benchmark_privacy/` (Docker Compose + MongoDB 8.0 comparing raw, uncached private, and cached private ledgers across `--policy fields` and `--policy payload`, with offline unit tests in `tests/test_playground_benchmark_privacy.py`).

### Changed

- Reused a single `SubjectRecord` lookup across single-stream `Ledger` reads (`PrivacyManager.unprotect_entries()`), reducing warm uncached private reads from 3 to 2 DB round-trips (and cached warm reads to 1).
- Extracted internal privacy codec helpers into `dapr_ledger._privacy_codec` and updated ADR 0006, `docs/privacy-and-crypto-shredding.md`, `docs/operations-and-failure-modes.md`, and `docs/library-classes-and-usage.md`.

## [0.7.0] - 2027-01-01

### Added

- Added personal data and GDPR crypto-shredding classes: `PrivacyManager`, `PrivacyPolicy` (`.config_ledger()`, `.user_ledger(...)`), `KeyWrapper`, `LocalAesKeyWrapper` (RFC 3394 AES-256-KW with `kw:v1:<key_id>:` rotation), `NoopKeyWrapper`, `SubjectRecord`, `SubjectStore`, `InMemorySubjectStore`, `PostgresSubjectStore`, `MongoSubjectStore`, `DaprStateSubjectStore`, `create_subject_store()`, `create_privacy_manager()`, `PrivacyError`, and `SubjectShreddedError` (exported from `dapr_ledger`).
- Added `Ledger` and `LedgerRuntime` privacy integration: `privacy` on `LedgerRuntime.configure()`, `.create()`, and `LedgerRuntime.privacy`, `privacy` (`PrivacyPolicy | None`) on `LedgerRuntime.get_ledger()`, `privacy` and `privacy_policy` on `Ledger`, and `decrypt: bool = True` and `by_subject_id: bool = False` keyword arguments across read, snapshot, flush, and inspect methods.
- Added scoped policy-only decryption, store-only `rename_subject()`, `commit_epoch_cutover()`, `BackgroundWorker` wake-flush support for pseudonymized stream keys, and per-ledger `stream_epochs` epoch cutover in `StreamInspection.cutover(new_stream_key=None)`.
- Added `PostgresLedgerStorage.get_pool()`, `MongoLedgerStorage.database`, and `DaprClientMixin.http_client` so `SubjectStore` adapters reuse shared resources.
- Added the `playground/privacy/` Docker Compose demo (including MongoDB testing) and live `SubjectStore` backend verification in `scripts/verify_live_backends.py`.
- Added [docs/privacy-and-crypto-shredding.md](docs/privacy-and-crypto-shredding.md), added the `Personal data, GDPR erasure, and crypto-shredding` section to `docs/operations-and-failure-modes.md`, and documented all privacy classes, stores, and helpers in `docs/library-classes-and-usage.md`.

### Changed

- Raised `MAX_NOTES_LENGTH` from `500` to `4096` (exported from `dapr_ledger`) across `LedgerEntryData`, `LedgerEntry`, `Ledger`, and `verify_chain`. About 3,000 UTF-8 plaintext bytes fit after encryption overhead, and post-encryption overflow raises `ValueError`. Upgrade all producer replicas and outbox workers sharing storage, along with `CheckpointReceiver`, `Reconciler`, and WORM verifier tools, before writing `notes` longer than 500 characters or enabling encrypted notes whose stored ciphertext (`enc:v1:...`) can exceed 500 characters. The legacy 500-character limit applies to the stored `notes` string, so even plaintexts over about 314 UTF-8 bytes exceed 500 characters after encryption. Older producer replicas reject those stream heads with `LedgerTamperedError` (`notes_missing_or_invalid`) and block their next append, older outbox workers fail to publish them because `LedgerEntryData.notes` enforces the 500-character limit, older `CheckpointReceiver` instances drop those events with `invalid_event_schema`, older chain verifiers report `notes_missing_or_invalid`, and older `verify_worm_dapr_state` callers raise `StorageUnavailableError` (`Corrupted direct-WORM state event`) while decoding the event.
- Rewrote documentation across `docs/`, `README.md`, and `playground/` in simplified English.

### Security

- Completed twelfth-pass security review (`sec_reviews/security_review_12.md`) and landed 15 fixes:
  - Checked authoritative WORM checkpoints (`has_ledger_checkpoints`) in `WormStreamCoordinator.is_ledger_empty`.
  - Hardened `ReferenceConfig` direct-construction validation, `insecure_settings` normalization, and environment isolation.
  - Validated all decrypted entries in a single pass in `Ledger.verify_all(decrypt=True)`.
  - Guarded `DaprStateSubjectStore` deletes with ETag CAS and strict decoding.
  - Hardened `Reconciler` and `StreamVerifier` chain-reset, unversioned document preservation, inspect head checks, rollback/prefix gaps, and `iter_history_unverified` pagination guards.
  - Fixed `DaprStateLedgerStorage.list_unpublished` binary-search probing and empty-wave continuation.
  - Hardened `PrivacyPolicy` (overlapping `encrypt_fields`, non-finite JSON values, deep nesting), `IndexedJsonlLog.append` (unterminated EOF lines and encoded incident keys), `AllowlistPolicy`/receiver client/decoders (`RecursionError` and `ValidationError`), FastAPI `max_event_bytes`/`Content-Length`, and `LiveStatsCollector` inputs and lock ordering.
  - Closed CI/release gate gaps (adding `mypy` to publish workflows) and PR diff/SLOC ratchet bypasses, and hardened numeric validation, secret `repr`, CLI flags, orphan batch stream issues, playground scripts, dashboard fetches, and local healthchecks.
  - Hardened `.dockerignore`, `DirectWormWriter` startup cleanup, and Terraform dashboard ingress defaults.

## [0.6.0] - 2026-12-31

### Added

- **Memory bounds:** Added optional LRU-bounded stream tracking (`max_tracked_streams`) to `StreamVerifier`, `Ledger`, and `LedgerRuntime` via shared `BoundedLRUMap`, and bounded `IncidentTracker._gap_states` with LRU eviction (`max_gap_states` / `MAX_GAP_STATES`, default `10000`) and idle TTL pruning (`gap_state_ttl_seconds` / `GAP_STATE_TTL_SECONDS`, default `3600.0`) on `IncidentTracker`, `CheckpointReceiver`, and `ReferenceConfig`.
- **Bulk stream-head reads:** Added `LedgerStorage.list_stream_heads()` with bulk/single-query overrides in `PostgresLedgerStorage`, `MongoLedgerStorage`, `DaprStateLedgerStorage`, and `InMemoryLedgerStorage`, and updated `Ledger.publish_head_attestation()` and `Ledger.list_streams()` to use it instead of N+1 `get_latest()` loops. Added `@overload` signatures to `extract_stored_head()`.
- **Incident filtering & pagination:** Added `SecurityIncidentPage`, `encode_incident_cursor()`, `decode_incident_cursor()`, and `validate_incident_query()`, added `app_id`/`ledger_id`/`stream_key`/`halted` filters plus offset and keyset cursor pagination to `CheckpointReceiver.list_incidents()`, `GET /incidents`, `CheckpointReceiverClient.list_incidents()`, the dashboard Incidents view, and `dapr-ledger-cli receiver incidents` (`--filter-app-id`, `--filter-ledger-id`, `--stream`, `--halted`, `--offset`, `--cursor`). Updated `CheckpointStorage.list_incidents(limit=None)` across all 4 adapters to allow unbounded reads for filtering/pagination, and updated `CheckpointReceiverClient.get_halt()` to request `halted=true`.
- **Generic OIDC auth mode:** Added `AUTH_MODE=oidc` (`OIDC_JWKS_URL`, `OIDC_ISSUER`, `OIDC_AUDIENCE`, `OIDC_ROLES_CLAIM`) to `AuthConfig`, `Authenticator`, and `PRODUCTION_AUTH_MODES`, reusing `_CooldownJWKClient` with strict HTTPS JWKS URL validation, asymmetric-only algorithm allowlist (`RS*`, `ES*`, `PS*`, `EdDSA`), top-level/namespaced and dot-separated nested role claim extraction, and Bearer-only header authentication (ignoring `X-MS-CLIENT-PRINCIPAL`).
- **Zero-restart producer key rotation:** Added `AzureKeyVaultSigner.reload(*, force=False)`, `refresh_interval_seconds`, `crypto_client_factory`, and `sign_with_metadata(digest)` with fail-safe retention of the last known-good key and deferred close of in-flight retired `CryptographyClient` instances. Added `sign_digest()` in `dapr_ledger.signing` and switched `Ledger._append_prepared()`, `Ledger._build_attestation()`, and `sign_stream_snapshot()` to use it so concurrent key rotation cannot tear a signature from its stamped `key_id`.

### Changed

- **Breaking:** `CheckpointReceiver.list_incidents()`, `CheckpointReceiverClient.list_incidents()`, and `GET /incidents` now return `SecurityIncidentPage` instead of a bare list (and reject `limit < 1`, including `limit=0`). On `CheckpointReceiver.list_incidents()`, `limit` is now keyword-only (pass `list_incidents(limit=10)` instead of `list_incidents(10)`). `op_receiver(action="incidents", ...)` in `dapr-ledger-cli` now returns a `SecurityIncidentPage`-shaped dictionary (replacing `count` with `total` and adding `limit`, `offset`, `cursor`, `next_cursor`, and `has_more`) instead of `{"count": ..., "items": ...}`, and also rejects `limit < 1`. `CheckpointStorage.list_incidents(limit=0)` continues to return `[]`.
- `SecurityIncident` now requires non-empty `incident_id` and `detected_at` whose JSON cursor tuple fits within 384 UTF-8 bytes (`<= 512` cursor chars): oversized legacy incident records are skipped as invalid during incident listing, while oversized legacy halt records cause `get_halt()` to raise `StorageUnavailableError` (and receiver processing for that stream to return `RETRY`). `DaprStateCheckpointStorage` and `InMemoryCheckpointStorage` now also enforce first-write-wins immutability on `put_incident()`.

## [0.5.2] - 2026-12-30

### Added

- **CLI:** Added `--dapr-worm-statestore`, `--worm-key-prefix`, and repeatable `--stream` to `dapr-ledger-cli verify-worm` for direct-to-WORM Dapr state store parity with `dapr-ledger-reconcile`, and added `timeout_seconds` to `verify_worm_dapr_state`.

### Changed

- **Packaging:** Updated `pyproject.toml` classifier from `Development Status :: 3 - Alpha` to `Development Status :: 4 - Beta` (matching `README.md`), and included `CHANGELOG.md` in sdist builds.
- **CI:** Added `mypy` static type checking (`dev` extra, `[tool.mypy]`, `Dockerfile.test`, `.github/workflows/ci.yml`, and `scripts/check.sh typecheck`) and added `'mypy'` to distroless image forbidden-package checks.
- **Typing:** Made `Signer` protocol attributes (`key_id`, `algorithm`, `public_key`) covariant read-only properties and typed `Reconciler.__init__`'s `worm_reader` as `WormReader | WormStreamReader | None`.
- **Benchmark:** Switched the `playground/benchmark` MongoDB micro-phase to the 2-RTT `read_latest_for_append` + `commit_append_entry` path, dropped scratch collections in `_setup()`, and made benchmark MongoDB storage ephemeral in `docker-compose.yml`.

### Documentation

- Refreshed `docs/benchmark-results.md` with `0.5.2` 2-RTT MongoDB 8 `bulk_write` benchmark results (`1.904 ms` End-to-End, `0.696 ms` MongoDB).

## [0.5.1] - 2026-12-30

### Changed

- **Performance:** Keep multi-replica `Ledger.append()` at 2 RTTs via bounded tail reads (`LedgerStorage.read_tail_for_append`, implemented in `DaprStateLedgerStorage`, `MongoLedgerStorage`, and `StreamVerifier`), falling back to a full tail read only when a replica lags by more than 64 versions.

### Documentation

- Started `CHANGELOG.md` and expanded `NICE_TO_HAVE.md` into a checkable post-`0.5` roadmap checklist.

## [0.5.0] - 2026-12-29

### Added

- **Direct-to-WORM publishing (Mode B):** Added write-once WORM publishers (`AzureBlobWormPublisher`, `DaprStateWormPublisher`, `FileWormPublisher`, `InMemoryWormPublisher`) and readers (`AzureBlobWormReader`, `DaprStateWormReader`, `FileWormReader`, `verify_worm_dapr_state`), along with the Direct-to-WORM load-test playground and decoupled Terraform WORM retention config.
- **Incremental watermarked cron verification:** Added persistent verification watermarks (`AzureBlobWatermarkStore`, `FileWatermarkStore`, `DaprStateWatermarkStore`, `InMemoryWatermarkStore`) and anchored incremental stream verification in `dapr-ledger-reconcile` with `--full-verify` sweep support.
- **Optional keyless unsigned mode (Direct-to-WORM):** Added `NoopSigner`, `NoopKeyResolver`, `KEY_RESOLVER_BACKEND=none`, `signer=None` shorthand on `Ledger`/`LedgerRuntime.create`/`configure`, `AppAllowlistEntry.allow_unsigned`, and `dapr-ledger-cli verify-worm --unsigned`.
- **Quality gates:** Added tier SLOC budgets, Ruff complexity lints, and the PR diff-size CI gate.

### Changed

- **Breaking:** Renamed `StreamReconciliation` to `StreamInspection`.
- **Breaking:** Replaced flat `ReconcileGateConfig` fields with self-validating typed specs (`StorageSpec`, `PublisherSpec`, `WormSourceSpec`, `WatermarkSpec`, `DaprSidecarSpec`, `AzureBlobSpec`); replaced `build_key_resolver` and `build_allowlist_policy` with `resolve_key_resolver_spec` and `AllowlistPolicy.from_source`.
- **Breaking:** Merged `dapr_ledger.reference.dashboard` into `dapr_ledger.reference.app` and updated `ReferenceConfig` to typed `auth` and allowlist fields.
- **Breaking:** Moved WORM readers (`verify_worm_jsonl`, `verify_worm_azure_blob`) to `dapr_ledger.worm_readers` (still re-exported from top-level `dapr_ledger`) and unified on `WormReader`.
- **Breaking:** Converted `LedgerStorage` to an `ABC` (`iter_unpublished_batches`), `CheckpointStorage` adapters to `BaseCheckpointStorage`, and deepened `WormStreamView`, `WormStreamCoordinator`, and `IncidentTracker` seams.
- **Performance:** Cut append round-trips across MongoDB 8, PostgreSQL, and Dapr State.

### Security

- Completed security review passes 9, 10, and 11 (`sec_reviews/`).
- Enforced production receiver restrictions (forbidding `allow_unsigned` on Mode A Pub/Sub receivers, including on hot-reload).
- Hardened watermark downgrade and corruption handling, historical WORM reset validation, and bounded JSON / receiver response decoding.
