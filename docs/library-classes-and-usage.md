# Library classes and usage

`dapr-ledger` provides producer, subscriber, receiver, storage, key, and audit classes for Python microservices. A ledger is a named group of streams for one app. A stream is one ordered sequence of entries under a key. An entry is one versioned and signed record in a stream.

An outbox is a local queue of entries waiting to publish. A checkpoint is an immutable write-once record of one inspected entry. WORM means storage that prevents edits or deletes after a write. An allowlist is a policy that lists permitted apps, ledgers, and keys.

Part 1 lists all user classes and their public methods like a table of contents. Part 2 explains each class in the same order with Python usage examples. Read [Operations and failure modes](operations-and-failure-modes.md) for deployment steps and incident response. Read [GLOSSARY.md](../GLOSSARY.md) for domain terms.

## Class and method overview

The library splits its classes across core modules, optional integration modules, and test doubles. Core classes live in `dapr_ledger`. Optional adapters live in `dapr_ledger.mongo`, `dapr_ledger.postgres`, `dapr_ledger.azure`, and `dapr_ledger.fastapi`. In-memory test doubles live in `dapr_ledger.testing`.

### Class directory

Use this table as a table of contents for the library classes. Each row links to the detailed guide and usage example in Part 2. Select any class name to jump to its section.

| Class | Import path | Summary |
|---|---|---|
| [LedgerRuntime](#ledgerruntime-and-module-functions) | `dapr_ledger.LedgerRuntime` | Holds producer configuration, cached ledgers, and the background worker. |
| [Ledger](#ledger) | `dapr_ledger.Ledger` | Appends signed entries, replays hash chains on safe reads, and manages snapshots. |
| [BackgroundWorker](#backgroundworker-and-backgroundworkerstats) | `dapr_ledger.BackgroundWorker` | Runs periodic asyncio tasks for outbox retries and head attestations. |
| [BackgroundWorkerStats](#backgroundworker-and-backgroundworkerstats) | `dapr_ledger.BackgroundWorkerStats` | Counts outbox ticks, attestation ticks, published attestations, and errors. |
| [Outbox](#backgroundworker-and-backgroundworkerstats) | `dapr_ledger.Outbox` | Lease-cached, FIFO-per-stream outbox drainer between `LedgerStorage` and `EventPublisher`. |
| [LedgerStorage](#producer-storage-protocol-and-daprstateledgerstorage) | `dapr_ledger.storage.LedgerStorage` | Abstract base class (`ABC`) implemented by all producer storage adapters. |
| [DaprStateLedgerStorage](#producer-storage-protocol-and-daprstateledgerstorage) | `dapr_ledger.DaprStateLedgerStorage` | Stores producer entries and snapshots in a transactional Dapr State Store. |
| [MongoLedgerStorage](#mongoledgerstorage) | `dapr_ledger.mongo.MongoLedgerStorage` | Stores append-only producer entries, snapshots, write heads, and publish cursors in MongoDB (`dapr-ledger[mongo]`). |
| [PostgresLedgerStorage](#postgresledgerstorage) | `dapr_ledger.postgres.PostgresLedgerStorage` | Stores producer entries, snapshots, write heads, and publish cursors in PostgreSQL (`dapr-ledger[postgres]`). |
| [DaprEventPublisher](#dapreventpublisher-and-nullpublisher) | `dapr_ledger.DaprEventPublisher` | Publishes entry and head-attestation events over HTTP to a Dapr sidecar. |
| [NullPublisher](#dapreventpublisher-and-nullpublisher) | `dapr_ledger.NullPublisher` | Drops outbound publish calls for standalone or local ledgers without Dapr Pub/Sub. |
| [AzureBlobWormPublisher](#direct-to-worm-publishers-and-readers) | `dapr_ledger.worm_publisher.AzureBlobWormPublisher` | Writes immutable signed events straight to Azure Blob Storage (`dapr-ledger[azure]`). |
| [DaprStateWormPublisher](#direct-to-worm-publishers-and-readers) | `dapr_ledger.worm_publisher.DaprStateWormPublisher` | Writes immutable signed events straight to a Dapr state store. |
| [FileWormPublisher](#direct-to-worm-publishers-and-readers) | `dapr_ledger.worm_publisher.FileWormPublisher` | Appends signed events straight to a local append-only JSONL file. |
| [AzureBlobWormReader](#direct-to-worm-publishers-and-readers) | `dapr_ledger.AzureBlobWormReader` | Reads targeted Azure Blob WORM records for incremental cron runs (`dapr-ledger[azure]`). |
| [DaprStateWormReader](#direct-to-worm-publishers-and-readers) | `dapr_ledger.DaprStateWormReader` | Reads Direct-to-WORM events from a Dapr state store. |
| [InMemoryWormPublisher](#direct-to-worm-publishers-and-readers) | `dapr_ledger.worm_publisher.InMemoryWormPublisher` | Provides an in-memory Direct-to-WORM publisher and reader for unit tests. |
| [WatermarkStore](#verification-watermark-stores) | `dapr_ledger.watermark.WatermarkStore` | Structural protocol for persisting incremental verification watermarks. |
| [VerificationWatermark](#verification-watermark-stores) | `dapr_ledger.watermark.VerificationWatermark` | Pydantic model holding the newest inspected version and hash per stream. |
| [AzureBlobWatermarkStore](#verification-watermark-stores) | `dapr_ledger.watermark.AzureBlobWatermarkStore` | Stores verification watermarks in a mutable Azure Blob container (`dapr-ledger[azure]`). |
| [FileWatermarkStore](#verification-watermark-stores) | `dapr_ledger.watermark.FileWatermarkStore` | Stores verification watermarks in an atomic local JSON file. |
| [DaprStateWatermarkStore](#verification-watermark-stores) | `dapr_ledger.watermark.DaprStateWatermarkStore` | Stores verification watermarks in a Dapr state store with ETag concurrency. |
| [InMemoryWatermarkStore](#verification-watermark-stores) | `dapr_ledger.watermark.InMemoryWatermarkStore` | Provides an in-memory verification watermark store for unit tests. |
| [LocalSigner](#localsigner-and-localpemkeyresolver) | `dapr_ledger.LocalSigner` | Signs digests with ES256 using a local P-256 PEM private key file. |
| [LocalPemKeyResolver](#localsigner-and-localpemkeyresolver) | `dapr_ledger.LocalPemKeyResolver` | Loads ES256 public keys from local PEM files, directories, or inline bytes. |
| [SignerKeyResolver](#localsigner-and-localpemkeyresolver) | `dapr_ledger.signing.SignerKeyResolver` | Resolves only the active public key held by one `Signer` instance. |
| [AzureKeyVaultSigner](#azurekeyvaultsigner-and-azurekeyvaultkeyresolver) | `dapr_ledger.azure.AzureKeyVaultSigner` | Signs digests with ES256 through Azure Key Vault (`dapr-ledger[azure]`). |
| [AzureKeyVaultKeyResolver](#azurekeyvaultsigner-and-azurekeyvaultkeyresolver) | `dapr_ledger.azure.AzureKeyVaultKeyResolver` | Resolves versioned ES256 public keys from allowlisted Azure Key Vault hosts (`dapr-ledger[azure]`). |
| [NoopSigner](#noopsigner-and-noopkeyresolver) | `dapr_ledger.NoopSigner` | Produces unsigned hash-chain entries (`algorithm="none"`) for RBAC-protected Direct-to-WORM. |
| [NoopKeyResolver](#noopsigner-and-noopkeyresolver) | `dapr_ledger.NoopKeyResolver` | Enables unsigned hash-chain inspection when `KEY_RESOLVER_BACKEND=none`. |
| [LedgerSubscriber](#ledgersubscriber-and-daprpubsubroute) | `dapr_ledger.LedgerSubscriber` | Consumes ledger topic events using public keys and dispatches typed payloads. |
| [DaprPubSubRoute](#ledgersubscriber-and-daprpubsubroute) | `dapr_ledger.fastapi.DaprPubSubRoute` | Binds a Dapr Pub/Sub topic route to a `LedgerSubscriber` or `CheckpointReceiver` (`dapr-ledger[fastapi]`). |
| [AllowlistPolicy](#allowlistpolicy-and-allowlistconfig) | `dapr_ledger.AllowlistPolicy` | Authorizes apps, ledgers, signing keys, and stream start-version pins. |
| [AllowlistDecision](#allowlistpolicy-and-allowlistconfig) | `dapr_ledger.AllowlistDecision` | Reports whether an allowlist lookup succeeded or failed with an `AllowlistDenialReason`. |
| [CheckpointReceiver](#checkpointreceiver) | `dapr_ledger.CheckpointReceiver` | Inspects incoming entry and attestation events and writes immutable WORM checkpoints. |
| [CheckpointStorage](#checkpoint-storage-adapters) | `dapr_ledger.storage.CheckpointStorage` | Structural protocol implemented by all checkpoint, cursor, and incident storage adapters. |
| [AzureBlobCheckpointStorage](#checkpoint-storage-adapters) | `dapr_ledger.azure.AzureBlobCheckpointStorage` | Stores checkpoints, incidents, and mutable cursors across three Azure Blob containers (`dapr-ledger[azure]`). |
| [FileCheckpointStorage](#checkpoint-storage-adapters) | `dapr_ledger.FileCheckpointStorage` | Appends checkpoints and incidents to local JSONL files and writes atomic cursor files. |
| [DaprStateCheckpointStorage](#checkpoint-storage-adapters) | `dapr_ledger.DaprStateCheckpointStorage` | Stores checkpoints, incidents, and cursors in a Dapr State Store with ETag concurrency. |
| [InMemoryLedgerStorage](#in-memory-testing-classes) | `dapr_ledger.testing.InMemoryLedgerStorage` | Provides an in-memory `LedgerStorage` double for unit tests. |
| [InMemoryCheckpointStorage](#in-memory-testing-classes) | `dapr_ledger.testing.InMemoryCheckpointStorage` | Provides an in-memory `CheckpointStorage` double for unit tests. |
| [InMemoryEventPublisher](#in-memory-testing-classes) | `dapr_ledger.testing.InMemoryEventPublisher` | Records published entry and head-attestation events in memory for unit tests. |
| [PrivacyManager](#privacy-crypto-shredding-and-subject-stores) | `dapr_ledger.PrivacyManager` | Stateless, cache-free pseudonymization, AES-256-GCM encryption, and crypto-shredding engine. |
| [PrivacyPolicy](#privacy-crypto-shredding-and-subject-stores) | `dapr_ledger.PrivacyPolicy` | Per-ledger pseudonymization and encryption policy (`.config_ledger()`, `.user_ledger(...)`). |
| [SubjectRecord](#privacy-crypto-shredding-and-subject-stores) | `dapr_ledger.SubjectRecord` | Immutable mapping of `external_id`, `subject_id`, wrapped DEK, and per-ledger `stream_epochs`. |
| [SubjectStore](#privacy-crypto-shredding-and-subject-stores) | `dapr_ledger.SubjectStore` | Structural protocol for mutable subject mappings and wrapped DEKs. |
| [KeyWrapper](#privacy-crypto-shredding-and-subject-stores) | `dapr_ledger.KeyWrapper` | Structural 2-method async protocol for wrapping and unwrapping DEKs. |
| [LocalAesKeyWrapper](#privacy-crypto-shredding-and-subject-stores) | `dapr_ledger.LocalAesKeyWrapper` | Production RFC 3394 AES-256-KW key wrapper with multi-key rotation (`kw:v1:<key_id>:`). |
| [NoopKeyWrapper](#privacy-crypto-shredding-and-subject-stores) | `dapr_ledger.NoopKeyWrapper` | Dev/test key wrapper that logs a warning and stores plaintext DEKs unchanged. |
| [InMemorySubjectStore](#privacy-crypto-shredding-and-subject-stores) | `dapr_ledger.InMemorySubjectStore` | Async-safe in-memory `SubjectStore` for tests and local development. |
| [CachingSubjectStore](#privacy-crypto-shredding-and-subject-stores) | `dapr_ledger.CachingSubjectStore` | Opt-in `SubjectStore` wrapper caching `SubjectRecord` objects with load-time TTL and LRU eviction. |
| [PostgresSubjectStore](#privacy-crypto-shredding-and-subject-stores) | `dapr_ledger.PostgresSubjectStore` | Mutable PostgreSQL `SubjectStore` (`{table_prefix}_subjects`) reusing or owning a pool (`dapr-ledger[postgres]`). |
| [MongoSubjectStore](#privacy-crypto-shredding-and-subject-stores) | `dapr_ledger.MongoSubjectStore` | Mutable MongoDB `SubjectStore` (`dapr_ledger_subjects`) reusing or taking a database (`dapr-ledger[mongo]`). |
| [DaprStateSubjectStore](#privacy-crypto-shredding-and-subject-stores) | `dapr_ledger.DaprStateSubjectStore` | Transactional Dapr State Store `SubjectStore` partitioned under `{key_prefix}:subjects`. |
| [create_subject_store / create_privacy_manager](#privacy-crypto-shredding-and-subject-stores) | `dapr_ledger` | Factory helpers creating a matching `SubjectStore` or `PrivacyManager` from any `LedgerStorage`. |
| [Models, WORM audit, reconciliation, and errors](#offline-worm-auditing-reconciliation-models-and-errors) | `dapr_ledger` | Provides offline WORM audit functions, stream reconciliation helpers, Pydantic models, `MAX_NOTES_LENGTH`, and `LedgerError` / `PrivacyError` classes. |

### Runtime, ledger, and worker methods

`LedgerRuntime` manages producer configuration, registered `Ledger` objects, and the `BackgroundWorker`. Top-level functions `dapr_ledger.configure`, `get_ledger`, `flush`, `start_background_worker`, `stop_background_worker`, `get_background_worker`, `close`, and `reset` delegate to one default `LedgerRuntime`. Use this table to look up every public method and property on these classes.

| Class | Method or property | Description |
|---|---|---|
| `LedgerRuntime` | `create(*, storage, signer, ...)` | Create and configure an isolated runtime instance. |
| `LedgerRuntime` | `configure(*, storage, signer, ..., privacy=None)` | Set storage, signer, publisher, worker, and optional `PrivacyManager` parameters on this runtime. |
| `LedgerRuntime` | `get_ledger(ledger_id, schema=None, *, schema_version=None, stream_key=None, topic=None, on_tamper=None, privacy=None)` | Return a cached `Ledger` or register a new one with an optional `PrivacyPolicy`. |
| `LedgerRuntime` | `flush(*, ledger_ids=None, stream_keys=None, by_subject_id=False, use_lease=False)` | Drain unpublished outbox entries for target ledgers. Returns `True` if clean. |
| `LedgerRuntime` | `start_background_worker(*, outbox_interval=5.0, attest_interval=300.0, ...)` | Start background outbox retry and head attestation loops. |
| `LedgerRuntime` | `stop_background_worker()` | Stop the active background worker and await task shutdown. |
| `LedgerRuntime` | `close(*, drain=False)` | Stop the worker, optionally drain the outbox, close runtime-owned publishers, and reset state. |
| `LedgerRuntime` | `reset()` | Cancel worker tasks and clear configuration and cached ledgers. |
| `LedgerRuntime` | `ledgers` | Read-only mapping of registered `Ledger` objects on this runtime. |
| `LedgerRuntime` | `privacy` | Configured `PrivacyManager` on this runtime, or `None`. |
| `LedgerRuntime` | `background_worker` | Active `BackgroundWorker` on this runtime, or `None`. |
| `Ledger` | `append(payload, *, actor, notes, stream_key=None, require_empty=False)` | Sign and append an entry, and wake the outbox background worker (outbox-only publishing). |
| `Ledger` | `best_effort_append(payload, *, actor, notes, ..., on_error=None)` | Attempt `append`, log `LedgerError` or I/O errors, and return `None`. |
| `Ledger` | `commit_epoch_cutover(payload, *, raw_stream_key, base_subject_id, actor, notes)` | Append a `v1` epoch cutover genesis entry, flush it, and update `stream_epochs` when pseudonymized. |
| `Ledger` | `get_latest(stream_key, *, decrypt=True, by_subject_id=False)` | Replay the stream chain and return the newest entry or `None`. |
| `Ledger` | `get_latest_unverified(stream_key, *, decrypt=True, by_subject_id=False)` | Return the newest stored entry without replaying the hash chain. |
| `Ledger` | `get_history(stream_key, *, decrypt=True, by_subject_id=False)` | Replay and return the full entry list for one stream. |
| `Ledger` | `get_history_unverified(stream_key, *, decrypt=True, by_subject_id=False)` | Return all stored entries for one stream without chain replay. |
| `Ledger` | `iter_history(stream_key, *, min_version=1, page_size=500, decrypt=True, by_subject_id=False)` | Async iterator that replays pages and cross-page links. |
| `Ledger` | `iter_history_unverified(stream_key, *, min_version=1, page_size=500, decrypt=True, by_subject_id=False)` | Async iterator that yields stored pages without chain replay. |
| `Ledger` | `create_snapshot(stream_key, *, by_subject_id=False)` | Replay a stream and save a signed `StreamSnapshot` anchor under the resolved stored stream key. |
| `Ledger` | `flush(*, stream_keys=None, by_subject_id=False, batch_size=50, stream_batch_size=25, publish_concurrency=16, lease_ttl=None, use_lease=False)` | Publish queued outbox entries in FIFO waves. Returns `True` if clean. |
| `Ledger` | `publish_head_attestation(*, max_streams_per_event=500)` | Publish signed stream head summaries for rollback detection. |
| `Ledger` | `verify_stream(stream_key, *, decrypt=True, by_subject_id=False)` | Inspect one stream and return per-entry `VerifiedLedgerEntry` results. |
| `Ledger` | `verify_all(*, decrypt=True)` | Inspect every stream in the ledger and return `StreamSummary` items. |
| `Ledger` | `list_streams(*, decrypt=True)` | List unverified `StreamSummary` items for all streams in storage. |
| `Ledger` | `lookup_stream_keys(external_id)` | Read-only lookup returning stored stream keys across all epochs for `external_id`. |
| `Ledger` | `decrypt_raw_entries(docs)` | Decrypt raw DB query or aggregation documents without inspecting hash chains or signatures. |
| `Ledger` | `ensure_indexes()` | Ask the storage backend (and configured `PrivacyManager`) to create indexes or tables. |
| `Ledger` | `validate_payload(payload)` | Parse a payload against `schema` and return a model and dictionary. |
| `Ledger` | `reconcile_registration(*, topic=None, schema=None, schema_version=None, stream_key=None, on_tamper=None, privacy_policy=None)` | Make sure that repeated `get_ledger` calls match existing registration. |
| `Ledger` | `schema` | Active Pydantic model class registered with this ledger, or `None`. |
| `Ledger` | `schema_version` | Integer schema version stamped onto newly appended entries. |
| `Ledger` | `schema_for_version(schema_version)` | Return the registered payload model class for `schema_version`. |
| `Ledger` | `privacy` | Configured `PrivacyManager` bound to this ledger, or `None`. |
| `Ledger` | `privacy_policy` | Configured `PrivacyPolicy` bound to this ledger, or `None`. |
| `Ledger` | `allowed_key_ids` | Frozenset of accepted signing key IDs, or `None`. |
| `Ledger` | `max_tracked_streams` | Maximum streams retained in-memory for HWM rollback tracking, or `None` if unbounded. |
| `Ledger` | `on_tamper` | Policy on tampering or rollback (`"halt"` or `"continue"`, new ledgers only). |
| `BackgroundWorker` | `start()` | Start the configured outbox and attestation asyncio tasks. |
| `BackgroundWorker` | `stop()` | Stop the loops and await clean task termination. |
| `BackgroundWorker` | `cancel_nowait()` | Set the stop event and cancel running tasks immediately. |
| `BackgroundWorker` | `notify_ledger_registered(ledger)` | Run startup drain and attestation once for a newly registered ledger. |
| `BackgroundWorker` | `is_running` | `True` when any worker or startup task is active. |
| `BackgroundWorker` | `stats` | `BackgroundWorkerStats` counters for this worker. |
| `BackgroundWorkerStats` | `outbox_ticks` | Number of completed outbox retry ticks. |
| `BackgroundWorkerStats` | `attest_ticks` | Number of completed head attestation ticks. |
| `BackgroundWorkerStats` | `attestations_published` | Total head attestation events published by the worker. |
| `BackgroundWorkerStats` | `errors` | Count of errors caught during background worker ticks. |

### Producer storage and publisher methods

Every producer storage adapter implements the `LedgerStorage` protocol. `DaprStateLedgerStorage`, `MongoLedgerStorage`, and `PostgresLedgerStorage` add backend-specific lifecycle or database-role methods. `DaprEventPublisher` and `NullPublisher` implement the `EventPublisher` protocol.

| Class | Method or property | Description |
|---|---|---|
| `LedgerStorage` | `ensure_indexes(ledger_id)` | Create required indexes or tables for `ledger_id`. |
| `LedgerStorage` | `append_entry(ledger_id, record)` | Atomically persist one entry and advance the stream write head. |
| `LedgerStorage` | `mark_published(ledger_id, stream_key, versions)` | Advance the stream publish cursor for one or more published versions. |
| `LedgerStorage` | `list_unpublished(ledger_id, *, limit=None, stream_keys=None, exclude_streams=None)` | Return stored entries whose version is ahead of the stream publish cursor. |
| `LedgerStorage` | `iter_unpublished_batches(ledger_id, *, limit, stream_keys=None, exclude_streams=None)` | Async generator yielding unpublished entry batches across streams. |
| `LedgerStorage` | `try_acquire_stream_lease(ledger_id, stream_key, owner, *, ttl_seconds)` | Try to claim a time-bounded lease on one stream for outbox draining. |
| `LedgerStorage` | `get_latest(ledger_id, stream_key)` | Return the newest stored entry for one stream, or `None`. |
| `LedgerStorage` | `get_history(ledger_id, stream_key, *, min_version=1, max_version=None, limit=None)` | Return ordered entries for one stream within optional bounds. |
| `LedgerStorage` | `put_snapshot(ledger_id, snapshot)` | Persist a signed `StreamSnapshot` for cold-start reads. |
| `LedgerStorage` | `get_latest_snapshot(ledger_id, stream_key)` | Return the newest `StreamSnapshot` for one stream, or `None`. |
| `LedgerStorage` | `list_stream_keys(ledger_id)` | Return sorted stream keys stored in `ledger_id`. |
| `LedgerStorage` | `list_stream_heads(ledger_id)` | Return a mapping of sorted stream keys to their latest stored entry, using bulk head reads where supported. |
| `DaprStateLedgerStorage` | `http_client` | Underlying `DaprHttpClient` instance (reused by `DaprStateSubjectStore`). |
| `DaprStateLedgerStorage` | `close()` | Close the internally owned `httpx2.AsyncClient`. |
| `DaprStateLedgerStorage` | `close_nowait()` | Schedule client closure without awaiting. |
| `MongoLedgerStorage` | `database` | Underlying MongoDB database handle (reused by `MongoSubjectStore`). |
| `MongoLedgerStorage` | `grant_append_only_role_js(role_name, *, database, ledger_ids, ...)` | Return a `mongosh` script for a `find` and `insert` role. |
| `PostgresLedgerStorage` | `get_pool()` | Return the active connection pool, opening it on first use (reused by `PostgresSubjectStore`). |
| `PostgresLedgerStorage` | `schema_ddl(*, schema="public", table_prefix="dapr_ledger")` | Return idempotent SQL DDL for entries, stream heads, publish cursors, and snapshots tables. |
| `PostgresLedgerStorage` | `grant_append_only_role_sql(role_name, *, schema="public", table_prefix="dapr_ledger")` | Return SQL granting `SELECT` and `INSERT` on entries/snapshots, plus `UPDATE` on heads/cursors. |
| `PostgresLedgerStorage` | `close()` | Close the internally owned connection pool. |
| `DaprEventPublisher` | `publish(topic, event)` | Publish an entry or head-attestation event to Dapr Pub/Sub. |
| `DaprEventPublisher` | `close()` | Close the internally owned `httpx2.AsyncClient`. |
| `DaprEventPublisher` | `close_nowait()` | Schedule client closure without awaiting. |
| `NullPublisher` | `publish(topic, event)` | Accept and discard an event without network calls. |
| `AzureBlobWormPublisher` | `publish(topic, event)`, `close()` | Write a signed event once to Azure Blob Storage with `if_none_match="*"`. |
| `DaprStateWormPublisher` | `publish(topic, event)`, `close()` | Write a signed event once to a Dapr state store with `first-write`. |
| `FileWormPublisher` | `publish(topic, event)` | Append a signed event to a local JSONL file with `flock` and `fsync`. |
| `AzureBlobWormReader` | `discover_streams(...)`, `load_stream(...)`, `load_stream_tail(...)`, `get_halt(...)`, `close()` | Read targeted Azure Blob WORM records without downloading full history. |
| `DaprStateWormReader` | `discover_streams(...)`, `load_stream(...)`, `load_stream_tail(...)`, `close()` | Read Direct-to-WORM events from a Dapr state store. |

### Signer and key resolver methods

Signers implement the `Signer` protocol to produce 64-byte ES256 (`IEEE P1363`) signatures. Key resolvers implement the `KeyResolver` protocol to fetch ECDSA P-256 public keys by `key_id`. Separate your signing key from your key resolver in production so old key versions stay readable after rotation.

| Class | Method or property | Description |
|---|---|---|
| `LocalSigner` | `sign(digest)` | Sign a 32-byte SHA-256 digest using the local P-256 key. |
| `LocalSigner` | `key_id` | Deterministic `local-es256-<sha256>` key identifier. |
| `LocalSigner` | `algorithm` | Signature algorithm string (`"ES256"`). |
| `LocalSigner` | `public_key` | Loaded `EllipticCurvePublicKey` instance. |
| `LocalSigner` | `public_pem` | SubjectPublicKeyInfo PEM bytes for export or distribution. |
| `LocalPemKeyResolver` | `get_public_key(key_id)` | Return the P-256 public key for `key_id` or raise `KeyNotFoundError`. |
| `LocalPemKeyResolver` | `reload(*, force=False)` | Reload PEM files from disk and fail closed on errors. |
| `SignerKeyResolver` | `get_public_key(key_id)` | Return the active key of one `Signer` if `key_id` matches. |
| `AzureKeyVaultSigner` | `sign(digest)` | Sign a 32-byte SHA-256 digest via Azure Key Vault. |
| `AzureKeyVaultSigner` | `sign_with_metadata(digest)` | Sign a digest and atomically return `(signature_bytes, key_id, algorithm)`. |
| `AzureKeyVaultSigner` | `reload(*, force=False)` | Refresh the active Key Vault key version when changed, keeping the last known-good key on failure. |
| `AzureKeyVaultSigner` | `close()` | Close owned Azure Key Vault clients and credentials. |
| `AzureKeyVaultSigner` | `key_id` | Full versioned Azure Key Vault key URL. |
| `AzureKeyVaultSigner` | `algorithm` | Signature algorithm string (`"ES256"`). |
| `AzureKeyVaultSigner` | `public_key` | Public P-256 key retrieved from Azure Key Vault. |
| `AzureKeyVaultSigner` | `refresh_interval_seconds` | Optional automatic refresh interval in seconds, or `None` when manual-only. |
| `AzureKeyVaultKeyResolver` | `get_public_key(key_id)` | Fetch and cache a P-256 public key from an allowlisted vault. |
| `AzureKeyVaultKeyResolver` | `create_unsafe(*, key_client_factory=None, allowed_key_names=None)` | Build a resolver that accepts any HTTPS host (tests only). |
| `AzureKeyVaultKeyResolver` | `close()` | Close cached Key Vault clients and credentials. |
| `NoopSigner` | `sign(digest)` | Return empty bytes (`b""`) for unsigned hash-chain entries. |
| `NoopKeyResolver` | `get_public_key(key_id)` | Always raise `KeyNotFoundError`. Enables unsigned mode via type identity. |

### Subscriber, allowlist, receiver, and FastAPI methods

`LedgerSubscriber` consumes ledger events in downstream microservices. `CheckpointReceiver` enforces `AllowlistPolicy` rules and writes immutable WORM checkpoints. `DaprPubSubRoute` and `mount_dapr_pubsub` connect either handler to FastAPI.

| Class | Method or property | Description |
|---|---|---|
| `LedgerSubscriber` | `handle_bytes(raw)` | Decode raw JSON bytes and dispatch a `LedgerEntryAppendedEvent`. |
| `LedgerSubscriber` | `handle_event(payload)` | Process a CloudEvent envelope or unwrapped event dictionary. |
| `LedgerSubscriber` | `process_raw_event(raw_event)` | Inspect and dispatch an unwrapped `LedgerEntryAppendedEvent` dictionary. |
| `LedgerSubscriber` | `policy` | Optional `AllowlistPolicy` bound to this subscriber. |
| `LedgerSubscriber` | `schema_for_version(schema_version)` | Return the registered payload model class for `schema_version`. |
| `DaprPubSubRoute` | `subscription_config()` | Return the Dapr `/dapr/subscribe` dictionary for this route. |
| `AllowlistPolicy` | `from_env(environ=None, *, reload_interval_seconds=None, clock=...)` | Load policy from `ALLOWLIST_JSON` or `ALLOWLIST_PATH` (fail-closed). |
| `AllowlistPolicy` | `from_env_insecure_dev(environ=None, *, reload_interval_seconds=None, clock=...)` | Accept any producer when no allowlist is set (local dev only). |
| `AllowlistPolicy` | `is_authorized(app_id, ledger_id, key_id)` | Return an `AllowlistDecision` for one producer and key. |
| `AllowlistPolicy` | `expected_start_version(app_id, ledger_id, stream_key)` | Return the configured start version pin or `None` for `"any"`. |
| `AllowlistPolicy` | `reload(*, force=False)` | Reload allowlist JSON from disk and fail closed on errors. |
| `AllowlistPolicy` | `allows_chain_reset(app_id, ledger_id)` | Return whether `chain_reset_ledgers` permits chain resets for this ledger. |
| `AllowlistPolicy` | `allows_direct_reset(app_id, ledger_id, entry_hash)` | Return whether `chain_reset_ledgers` or pinned `historical_reset_hashes` permits a Direct-to-WORM reset. |
| `AllowlistPolicy` | `enforce_receiver_restrictions()` | Atomically inspect and permanently enable strict and `forbid_unsigned` rules on this policy and future reloads. |
| `AllowlistPolicy` | `active_config()` | Return the active `AllowlistConfig`, triggering hot-reload if due. |
| `AllowlistDecision` | `allow()` | Construct an allowed `AllowlistDecision`. |
| `AllowlistDecision` | `deny(reason, detail)` | Construct a denied `AllowlistDecision` with reason and detail. |
| `CheckpointReceiver` | `handle_bytes(raw)` | Decode raw JSON bytes and route entry or attestation events. |
| `CheckpointReceiver` | `handle_event(payload)` | Process a CloudEvent envelope or unwrapped event dictionary. |
| `CheckpointReceiver` | `process_raw_event(raw_event)` | Process an unwrapped `LedgerEntryAppendedEvent` dictionary. |
| `CheckpointReceiver` | `process_head_attestation(raw_event)` | Compare a signed head attestation against stored checkpoints. |
| `CheckpointReceiver` | `get_checkpoint(app_id, ledger_id, stream_key, version)` | Return one `CheckpointRecord` from WORM storage, or `None`. |
| `CheckpointReceiver` | `get_cursor(app_id, ledger_id, stream_key)` | Return the `StreamCursor` with WORM halt markers applied. |
| `CheckpointReceiver` | `list_cursors(*, app_id=None, ledger_id=None, status=None, limit=100, offset=0)` | Return a paginated `StreamCursorPage` of stream cursors. |
| `CheckpointReceiver` | `list_incidents(*, app_id=None, ledger_id=None, stream_key=None, halted=None, limit=100, offset=0, cursor=None)` | Return a filtered, paginated `SecurityIncidentPage` of `SecurityIncident` records. |
| `CheckpointReceiver` | `get_metrics()` | Return a `MetricsSummary` snapshot of stream and event counters. |

### Checkpoint storage, testing, audit, and reconciliation methods

Every checkpoint storage adapter implements the `CheckpointStorage` protocol. In-memory test doubles in `dapr_ledger.testing` mirror the same protocols. Top-level functions in `dapr_ledger` support offline WORM audits, JCS canonicalization, and stream reconciliation.

| Class or function | Method or property | Description |
|---|---|---|
| `CheckpointStorage` | `ensure_containers()` | Initialize target containers, directories, or append-only logs. |
| `CheckpointStorage` | `get_checkpoint(app_id, ledger_id, stream_key, version)` | Return one `CheckpointRecord` or `None`. |
| `CheckpointStorage` | `get_latest_checkpoint(app_id, ledger_id, stream_key)` | Return the newest `CheckpointRecord` for one stream, or `None`. |
| `CheckpointStorage` | `put_checkpoint_if_absent(record)` | Write a `CheckpointRecord` once, and raise `BlobAlreadyExistsError` if present. |
| `CheckpointStorage` | `get_cursor(app_id, ledger_id, stream_key)` | Return `(StreamCursor, etag)` or `(None, None)`. |
| `CheckpointStorage` | `put_cursor(cursor, etag)` | Write or update a `StreamCursor` using conditional ETag comparisons. |
| `CheckpointStorage` | `list_cursors()` | Return all stored `StreamCursor` records. |
| `CheckpointStorage` | `put_incident(incident)` | Persist a `SecurityIncident` and a halt marker when `halted=True`. |
| `CheckpointStorage` | `list_incidents(limit=100)` | Return newest `SecurityIncident` records up to `limit` (or all when `limit=None`). |
| `CheckpointStorage` | `get_halt(app_id, ledger_id, stream_key)` | Return the WORM halt `SecurityIncident` for a stream, or `None`. |
| `CheckpointStorage` | `list_halts()` | Return all WORM halt `SecurityIncident` records. |
| `CheckpointStorage` | `put_ledger_policy_if_absent(record)` | Persist an immutable `LedgerPolicyRecord` marker for a ledger. |
| `CheckpointStorage` | `get_ledger_policy(app_id, ledger_id)` | Return persisted `LedgerPolicyMarker` flags for a ledger. |
| `AzureBlobCheckpointStorage` | `close()` | Close owned Azure Blob clients and credentials. |
| `FileCheckpointStorage` | `close()` | Async close hook for interface compatibility. |
| `DaprStateCheckpointStorage` | `close()` | Close the internally owned `httpx2.AsyncClient`. |
| `DaprStateCheckpointStorage` | `close_nowait()` | Schedule client closure without awaiting. |
| `InMemoryEventPublisher` | `publish(topic, event)` | Append `(topic, event)` to `records`. |
| `InMemoryEventPublisher` | `clear()` | Clear all recorded events and attestations. |
| `InMemoryEventPublisher` | `events` | List of published `LedgerEntryAppendedEvent` objects. |
| `InMemoryEventPublisher` | `attestations` | List of published `HeadAttestationEvent` objects. |
| `canonicalize(value)` | Function | Serialize JSON-compatible data to RFC 8785 JCS UTF-8 bytes. |
| `verify_worm_jsonl(path, ...)` | Function | Audit a `FileCheckpointStorage` JSONL log offline with public keys. |
| `verify_worm_azure_blob(...)` | Function | Audit an Azure Blob checkpoints container offline with public keys. |
| `dapr_ledger.verify_worm_dapr_state(...)` | Function | Audit Direct-to-WORM events in a Dapr state store with public keys. |
| `WatermarkStore` | `get_watermark(...)`, `put_watermark(...)`, `list_watermarks(...)` | Read, advance, and list persisted verification watermarks. |
| `verify_checkpoint_chain(records, ...)` | Function | Audit an in-memory sequence of `CheckpointRecord` items. |
| `verify_stream_checkpoints(records, ...)` | Function | Audit all WORM checkpoints for a single stream. |
| `Reconciler` | Class | Stateful reconciler providing `verify(...)`, `restore(...)`, `inspect(...)`, and optional `watermark_store`. |
| `StreamInspection` | Class | Verified snapshot handle supporting `require_intact_worm()`, `restore()`, `replay_ahead()`, and `cutover(new_stream_key=None, ...)`. |

### Privacy, crypto-shredding, and subject store methods

`PrivacyManager` is a stateless, cache-free pseudonymization and AES-256-GCM encryption engine backed by a mutable `SubjectStore` and an explicit `KeyWrapper`. Pair it with `PrivacyPolicy` on `LedgerRuntime` / `Ledger` for transparent protection, or call its standalone helpers directly using the same per-subject DEKs.

| Class or function | Method or property | Description |
|---|---|---|
| `PrivacyPolicy` | `config_ledger(*, encrypt_notes=True, redacted_text="[REDACTED]")` | Preset pseudonymizing `actor`, encrypting `notes` under actor DEK, keeping payload readable. |
| `PrivacyPolicy` | `user_ledger(*, encrypt_notes=True, encrypt_fields=(), encrypt_payload=False, redacted_text="[REDACTED]", redacted_value="[REDACTED]")` | Preset pseudonymizing `actor` and `stream_key`, encrypting `notes` and fields or full payload. |
| `PrivacyPolicy` | `transforms_payload`, `resolved_notes_subject`, `resolved_payload_subject` | Properties summarizing payload mutation and `"auto"` ownership resolution. |
| `SubjectRecord` | `active_stream_key(ledger_id)` | Return `stream_epochs[ledger_id]` when cut over, else base `subject_id`. |
| `KeyWrapper` | `wrap(plaintext_dek)`, `unwrap(wrapped_dek)` | Async protocol for wrapping and unwrapping 32-byte DEKs. |
| `LocalAesKeyWrapper` | `wrap(plaintext_dek)`, `unwrap(wrapped_dek)` | RFC 3394 AES-256-KW with single `key` or `keys` + `active_key_id` (`kw:v1:<key_id>:`). |
| `NoopKeyWrapper` | `wrap(plaintext_dek)`, `unwrap(wrapped_dek)` | Dev/test wrapper logging a warning and returning DEKs unchanged. |
| `SubjectStore` | `ensure_indexes()`, `get_or_create(...)`, `get_by_external_id(...)`, `get_by_subject_id(...)`, `get_many_by_subject_ids(...)`, `set_stream_epoch(...)`, `rename_external_id(...)`, `delete_by_external_id(...)`, `delete_by_subject_id(...)`, `close()` | Protocol implemented by `InMemorySubjectStore`, `PostgresSubjectStore`, `MongoSubjectStore`, and `DaprStateSubjectStore`. |
| `PostgresSubjectStore` | `schema_ddl(...)`, `grant_role_sql(role_name, ...)` | Return SQL DDL and least-privilege `SELECT`/`INSERT`/`UPDATE`/`DELETE` grant on `{table_prefix}_subjects` only. |
| `MongoSubjectStore` | `grant_role_js(role_name, *, database, collection=...)` | Return `mongosh` script granting `find`/`insert`/`update`/`remove` on the subjects collection only. |
| `PrivacyManager` | `resolve_subject(ext)`, `resolve_subject_id(ext)`, `lookup_subject(ext)`, `lookup_subject_id(ext)`, `lookup_external_id(sid)` | Get-or-create and read-only subject lookup methods (case-sensitive, stripped `external_id`). |
| `PrivacyManager` | `erase(external_id)`, `erase_by_subject_id(subject_id)` | Destroy a `SubjectRecord` and DEK across all ledgers and epochs. |
| `PrivacyManager` | `rename_subject(old_external_id, new_external_id)` | Store-only `external_id` rename preserving `subject_id`, DEK, and `stream_epochs` (writes no entry). |
| `PrivacyManager` | `set_stream_epoch(subject_id, ledger_id, stream_key)` | Persist the active cutover epoch stream key for `ledger_id`. |
| `PrivacyManager` | `encrypt_text` / `decrypt_text` | Encrypt/decrypt `enc:v1:` text tokens (plain strings pass through on decrypt). |
| `PrivacyManager` | `encrypt_value` / `decrypt_value` | Encrypt/decrypt typed JSON `enc:v1j:` tokens preserving Python types. |
| `PrivacyManager` | `encrypt_fields` / `decrypt_fields` | Encrypt/decrypt explicit top-level and dotted nested field paths (`fields` required on decrypt). |
| `PrivacyManager` | `encrypt_payload` / `decrypt_payload` | Encrypt/decrypt full payloads into `{"_enc": token}`, keeping `"epoch_cutover"` unencrypted as a sibling. |
| `create_subject_store(storage, **kwargs)` | Function | Build a matching `SubjectStore` for any built-in `LedgerStorage` (fresh `InMemorySubjectStore` per call). |
| `create_privacy_manager(storage, *, key_wrapper, **kwargs)` | Function | Build a `PrivacyManager` wrapping `create_subject_store(storage, **kwargs)`. |

## Detailed class guides and usage examples

Each section below matches one row or group in the class directory above. Read each section on its own to see constructor arguments, lifecycle rules, and runnable Python examples. Every async example assumes an `async def` context.

### LedgerRuntime and module functions

`LedgerRuntime` owns producer configuration, registered `Ledger` instances, and the `BackgroundWorker`. Call `dapr_ledger.configure(...)` once at startup to configure the global default runtime, or call `LedgerRuntime.create(...)` for an isolated runtime per test or tenant. Both support `app_id` (falling back to `DAPR_APP_ID` or `APP_ID`), `storage`, `signer`, `key_resolver`, `allowed_key_ids`, `pubsub`, `topic`, `snapshot_interval`, `max_tracked_streams`, and `on_tamper` (which can also be overridden per ledger on `get_ledger(..., on_tamper=...)`).

Call `await runtime.close()` (or `await dapr_ledger.close()`) during shutdown to stop the background worker and close runtime-owned publishers. Calling `configure()` again also cancels the previous background worker and closes the previous owned publisher.

```python
import dapr_ledger
from dapr_ledger import LedgerRuntime, LocalPemKeyResolver, LocalSigner
from dapr_ledger.testing import InMemoryEventPublisher, InMemoryLedgerStorage
from pydantic import BaseModel


class OrderEvent(BaseModel):
    order_id: str
    total_cents: int


signer = LocalSigner("/tmp/order-key.pem", "/tmp/order-key.pub.pem")
resolver = LocalPemKeyResolver("/tmp/order-key.pub.pem")

# Isolated runtime (recommended when you avoid process-global state)
async with LedgerRuntime.create(
    app_id="orders-service",
    storage=InMemoryLedgerStorage(),
    signer=signer,
    key_resolver=resolver,
    publisher=InMemoryEventPublisher(),
    snapshot_interval=100,
) as runtime:
    orders = runtime.get_ledger("orders", schema=OrderEvent, stream_key="order_id")
    await orders.append(
        OrderEvent(order_id="ord-101", total_cents=4200),
        actor="checkout@example.com",
        notes="create order",
    )

# Process-global runtime alternative
dapr_ledger.configure(
    app_id="orders-service",
    storage=InMemoryLedgerStorage(),
    signer=signer,
    key_resolver=resolver,
)
await dapr_ledger.close()
```

### Ledger

`Ledger` appends entries signed with ES256 (an elliptic-curve digital signature algorithm). It signs digests built with RFC 8785 JCS (a formatter that turns JSON into one exact byte sequence). Pass `schema=MyModel` for a single schema, `schema=[(5, ModelV2), (0, ModelV1)]` (plus optional `schema_version=N`) for versioned schema evolution, or omit `schema` to use raw dictionaries. Pass `stream_key` when registering the ledger so `append()` extracts the stream key from each payload automatically.

Safe reads (`get_latest()`, `get_history()`, `iter_history()`) replay the hash chain and raise `LedgerTamperedError` or `LedgerRollbackError` on tampering. A high-water mark is the newest version and hash that a process remembers in memory. Pass `max_tracked_streams` on `Ledger` or `LedgerRuntime` to cap the in-memory high-water-mark maps (`_known_heads` and `_verified_heads`) with LRU eviction (`None` leaves them unbounded). Evicted streams lose their in-process rollback anchor until seen again. The receiver or reconciler catches rollbacks that happen while a stream is evicted. The next `get_latest()` call inspects the stream again from the latest signed snapshot anchor (or `v1` if no snapshot exists). Pair `max_tracked_streams` with `snapshot_interval` in high-cardinality workloads. Fast reads (`get_latest_unverified()`, `get_history_unverified()`, `iter_history_unverified()`) return stored entries without chain replay. A stream snapshot is a signed anchor at one stream version that speeds up cold-start reads. Use `best_effort_append()` when audit failures must not block business requests, and use `verify_stream()` or `verify_all()` to inspect streams without raising.

```python
from dapr_ledger import LedgerRuntime, LocalPemKeyResolver, LocalSigner
from dapr_ledger.testing import InMemoryEventPublisher, InMemoryLedgerStorage
from pydantic import BaseModel


class AuditPayload(BaseModel):
    account_id: str
    delta: int


signer = LocalSigner("/tmp/ledger-key.pem", "/tmp/ledger-key.pub.pem")
resolver = LocalPemKeyResolver("/tmp/ledger-key.pub.pem")

async with LedgerRuntime.create(
    app_id="billing",
    storage=InMemoryLedgerStorage(),
    signer=signer,
    key_resolver=resolver,
    publisher=InMemoryEventPublisher(),
) as runtime:
    ledger = runtime.get_ledger("balances", schema=AuditPayload, stream_key="account_id")

    # Strict append (raises on tampering, rollback, or storage failure)
    await ledger.append(
        AuditPayload(account_id="acct-1", delta=100),
        actor="billing@example.com",
        notes="initial credit",
    )

    # Best-effort append (logs LedgerError or I/O failure and returns None)
    await ledger.best_effort_append(
        AuditPayload(account_id="acct-1", delta=-25),
        actor="billing@example.com",
        notes="debit fee",
        on_error=lambda exc: print("audit failed:", exc),
    )

    latest = await ledger.get_latest("acct-1")
    fast = await ledger.get_latest_unverified("acct-1")
    snap = await ledger.create_snapshot("acct-1")

    # Bounded paginated replay for large streams
    async for entry in ledger.iter_history("acct-1", min_version=1, page_size=100):
        print(entry.version, entry.payload.delta)

    stream_report = await ledger.verify_stream("acct-1")
    all_summaries = await ledger.verify_all()
    ok = await ledger.flush(batch_size=50)
```

### BackgroundWorker and BackgroundWorkerStats

A head attestation is a signed summary of the newest entry per stream. `LedgerRuntime` starts `BackgroundWorker` automatically when `background_worker=True` (the default) inside a running asyncio event loop. On startup or on the first append / async runtime entry, the worker drains the outbox via `Outbox.drain(..., use_lease=True)` and runs `publish_head_attestation()` once per ledger when `run_on_start=True`.

Read `worker.stats` (`BackgroundWorkerStats`) to monitor `outbox_ticks`, `attest_ticks`, `attestations_published`, and `errors`. Pass `background_worker=False` (or pass `None` for intervals) if you prefer to call `start_background_worker(...)` and `await stop_background_worker()` manually.

```python
import dapr_ledger
from dapr_ledger import LocalPemKeyResolver, LocalSigner
from dapr_ledger.testing import InMemoryEventPublisher, InMemoryLedgerStorage

signer = LocalSigner("/tmp/worker-key.pem", "/tmp/worker-key.pub.pem")

dapr_ledger.configure(
    app_id="worker-demo",
    storage=InMemoryLedgerStorage(),
    signer=signer,
    key_resolver=LocalPemKeyResolver("/tmp/worker-key.pub.pem"),
    publisher=InMemoryEventPublisher(),
    outbox_interval=5.0,
    attest_interval=300.0,
    run_on_start=True,
    worker_on_error=lambda op, lid, exc: print(op, lid, exc),
)

events = dapr_ledger.get_ledger("events", stream_key="id")
await events.append({"id": "s1", "ok": True}, actor="svc@example.com", notes="boot")

worker = dapr_ledger.get_background_worker()
if worker is not None:
    print("running:", worker.is_running, "ticks:", worker.stats.outbox_ticks)

await dapr_ledger.close()
```

### Producer storage protocol and DaprStateLedgerStorage

All producer storage backends implement the `LedgerStorage` protocol with atomic `first-write` entry commits. `DaprStateLedgerStorage` ships in the base `dapr-ledger` package and uses the Dapr `/v1.0/state/{store}/transaction` and ETag APIs. Use a transaction-capable Dapr State Store such as Postgres or Cosmos DB.

Do not use `state.redis`. It ignores `first-write` without an ETag inside `/transaction`. Close `DaprStateLedgerStorage` with `async with storage:` or `await storage.close()` when your app shuts down.

```python
import dapr_ledger
from dapr_ledger import DaprStateLedgerStorage, LocalSigner

signer = LocalSigner("/tmp/dapr-state-key.pem")

async with DaprStateLedgerStorage(
    store_name="statestore",
    dapr_http_url="http://localhost:3500",
    key_prefix="dapr-ledger",
) as storage:
    dapr_ledger.configure(
        app_id="state-producer",
        storage=storage,
        signer=signer,
    )
    items = dapr_ledger.get_ledger("items", stream_key="item_id")
    await items.append({"item_id": "i-1", "qty": 3}, actor="api@example.com", notes="add item")
    await dapr_ledger.close()
```

### MongoLedgerStorage

Install `dapr-ledger[mongo]` to use `MongoLedgerStorage` from `dapr_ledger.mongo`. It writes immutable entries to `{ledger_id}` and snapshots to `{ledger_id}__snapshots` using `insert_one` only. It tracks per-stream write heads in `heads_collection` (default `dapr_ledger_stream_heads`, write-ahead `$max`) and publisher watermarks/leases in `cursors_collection` (default `dapr_ledger_pub_cursors`) so concurrent writes stay race-safe without multi-document transactions.

Use `MongoLedgerStorage.grant_append_only_role_js(...)` to generate a custom `mongosh` role with `find` and `insert` on ledger/snapshot collections and `find`, `insert`, and `update` (no `remove`) on the heads and cursors collections. Run `await storage.ensure_indexes(...)` with an admin account, then set `auto_create_indexes=False` for the runtime role.

```python
from pymongo import AsyncMongoClient
from dapr_ledger.mongo import MongoLedgerStorage

admin_client = AsyncMongoClient("mongodb://admin:pass@localhost:27017")
admin_db = admin_client["time_tracker_db"]
await MongoLedgerStorage(admin_db).ensure_indexes("work_types")
await MongoLedgerStorage(admin_db).ensure_indexes("verified_days")

role_js = MongoLedgerStorage.grant_append_only_role_js(
    "ledger_app",
    database="time_tracker_db",
    ledger_ids=["work_types", "verified_days"],
)
print(role_js)

app_client = AsyncMongoClient("mongodb://ledger_app:pass@localhost:27017")
storage = MongoLedgerStorage(app_client["time_tracker_db"], auto_create_indexes=False)
```

### PostgresLedgerStorage

Install `dapr-ledger[postgres]` to use `PostgresLedgerStorage` from `dapr_ledger.postgres`. It writes immutable entries to `{schema}.{table_prefix}_entries` and snapshots to `{table_prefix}_snapshots` using `INSERT` statements only, while updating operational write heads in `{table_prefix}_stream_heads` and publish cursors/leases in `{table_prefix}_pub_cursors`. The runtime database role needs only `SELECT` and `INSERT` on ledger/snapshot tables and `SELECT`, `INSERT`, and `UPDATE` (no `DELETE`) on the head and cursor tables.

Run `PostgresLedgerStorage.schema_ddl(...)` and `PostgresLedgerStorage.grant_append_only_role_sql(...)` as a database administrator, then set `auto_create_tables=False` for the runtime role. Pass `pool=...` to reuse an existing pool, or use `async with PostgresLedgerStorage(...) as storage:` to manage its internal pool.

```python
from dapr_ledger.postgres import PostgresLedgerStorage

admin_ddl = PostgresLedgerStorage.schema_ddl(schema="public", table_prefix="dapr_ledger")
role_sql = PostgresLedgerStorage.grant_append_only_role_sql(
    "ledger_app", schema="public", table_prefix="dapr_ledger"
)
print(admin_ddl)
print(role_sql)

async with PostgresLedgerStorage(
    "postgresql://ledger_app@db.example.com:5432/time_tracker_db",
    auto_create_tables=False,
) as storage:
    print("Postgres storage ready:", storage.entries_table)
```

### DaprEventPublisher and NullPublisher

`DaprEventPublisher` publishes `LedgerEntryAppendedEvent` and `HeadAttestationEvent` messages to a Dapr sidecar over HTTP. A sidecar is a helper process that runs beside your app. It pools one `httpx2.AsyncClient` per event loop, sends `dapr-api-token` when configured, and injects OpenTelemetry W3C `traceparent` and `tracestate` headers when `opentelemetry` is loaded.

Pass `ordering_metadata_key="SessionId"` for session-enabled Azure Service Bus or `ordering_metadata_key="partitionKey"` for Kafka so all events for one stream or attestation batch keep order. Use `NullPublisher` when you run `Ledger` locally or offline without a Dapr sidecar.

```python
from dapr_ledger import DaprEventPublisher, LedgerRuntime, LocalSigner, NullPublisher
from dapr_ledger.testing import InMemoryLedgerStorage

# Production Dapr publisher with broker ordering metadata
publisher = DaprEventPublisher(
    dapr_http_url="http://localhost:3500",
    pubsub_name="pubsub",
    api_token="my-dapr-token",
    ordering_metadata_key="SessionId",
)
await publisher.close()

# Local offline runtime without Dapr Pub/Sub
async with LedgerRuntime.create(
    app_id="offline-audit",
    storage=InMemoryLedgerStorage(),
    signer=LocalSigner("/tmp/offline-key.pem"),
    publisher=NullPublisher(),
) as runtime:
    audit = runtime.get_ledger("audit", stream_key="id")
    await audit.append({"id": "rec-1"}, actor="batch@example.com", notes="local write")
```

### Direct-to-WORM publishers and readers

Use Direct-to-WORM publishers in Mode B when you do not run a message broker or `CheckpointReceiver`. `AzureBlobWormPublisher` (`container_name="checkpoints"`), `DaprStateWormPublisher` (`store_name="worm-statestore"`), and `FileWormPublisher` (`path`) implement `EventPublisher`. Set `attest_interval=None` on the runtime so producers skip head attestations.

When a write collides with an existing record, each publisher reads the existing record back. Identical signed content succeeds, and differing content raises `LedgerTamperedError` without advancing `mark_published`. Pair these publishers with `AzureBlobWormReader` (`checkpoints_container="checkpoints"`), `DaprStateWormReader` (`store_name="worm-statestore"`), or `FileWormReader(...)` during scheduled cron runs. Use `InMemoryWormPublisher` in unit tests.

```python
from dapr_ledger import LedgerRuntime, LocalSigner
from dapr_ledger.testing import InMemoryLedgerStorage
from dapr_ledger import AzureBlobWormReader, DaprStateWormReader
from dapr_ledger.worm_publisher import (
    AzureBlobWormPublisher,
    DaprStateWormPublisher,
    FileWormPublisher,
)

# Azure Blob Direct-to-WORM publisher (requires dapr-ledger[azure])
publisher = AzureBlobWormPublisher(
    account_url="https://mywormaccount.blob.core.windows.net",
    container_name="checkpoints",
)
reader = AzureBlobWormReader(
    account_url="https://mywormaccount.blob.core.windows.net",
    checkpoints_container="checkpoints",
)

async with LedgerRuntime.create(
    app_id="orders-service",
    storage=InMemoryLedgerStorage(),
    signer=LocalSigner("/tmp/orders-key.pem"),
    publisher=publisher,
    attest_interval=None,
) as runtime:
    orders = runtime.get_ledger("orders", stream_key="order_id")
    await orders.append({"order_id": "o-1"}, actor="api@example.com", notes="create")
    if not await runtime.flush():
        raise RuntimeError("Outbox did not drain; check WORM publication")

await reader.close()
await publisher.close()

# Alternatives:
# dapr_pub = DaprStateWormPublisher(store_name="worm-statestore")
# dapr_reader = DaprStateWormReader(store_name="worm-statestore")
# file_pub = FileWormPublisher("/var/lib/dapr-ledger/worm/events.jsonl")
```

### Verification watermark stores

A verification watermark is a mutable record (`VerificationWatermark`) of the newest version and hash inspected by the cron verifier. All `WatermarkStore` implementations enforce monotonic advancement and raise `LedgerTamperedError` on regression, forks, or invalid data. Choose from four implementations:

- `AzureBlobWatermarkStore(account_url=..., container_name="reconcile-state")`: stores one JSON blob per stream in a separate non-WORM container.
- `FileWatermarkStore(path)`: writes one atomic JSON file with a thread lock and companion file lock.
- `DaprStateWatermarkStore(store_name="statestore")`: stores per-stream keys and an index with ETag concurrency.
- `InMemoryWatermarkStore()`: stores watermarks in memory for unit tests.

Pass `watermark_store=...` to `Reconciler(...)` so routine `verify(...)` calls inspect the watermarked WORM record, read new entries after the watermark, and issue one rollback probe.

```python
from dapr_ledger import Reconciler
from dapr_ledger.watermark import AzureBlobWatermarkStore, FileWatermarkStore

wm_store = AzureBlobWatermarkStore(
    account_url="https://mywormaccount.blob.core.windows.net",
    container_name="reconcile-state",
)

reconciler = Reconciler(
    app_id="orders-service",
    producer_storage=prod_storage,
    worm_reader=reader,
    key_resolver=resolver,
    watermark_store=wm_store,
)
report = await reconciler.verify(
    ["orders"],
    replay_ahead=False,
    max_ahead_age_seconds=600.0,
)
await wm_store.close()

# Local file alternative:
# wm_store = FileWatermarkStore("/var/lib/dapr-ledger/watermarks.json")
```

### LocalSigner and LocalPemKeyResolver

`LocalSigner` loads an ECDSA P-256 private key from `key_path` or creates a new `0600` PKCS8 PEM file if missing. It computes a deterministic `local-es256-<sha256>` identifier and can export the public key PEM to `public_key_export_path`. `LocalPemKeyResolver` loads public keys from a file, a directory of `*.pem` files, a `keys_by_id` map, or `inline_pems`.

Pass `reload_interval_seconds=5.0` (or set `LOCAL_PUBLIC_KEY_RELOAD_INTERVAL_SECONDS`) to hot-reload changed public keys from disk without restarting. If a reloaded file fails to parse, `LocalPemKeyResolver` keeps the last known-good keys. Do not rely on the default `SignerKeyResolver` in production because it only knows the active signing key and fails safe reads after key rotation.

```python
from dapr_ledger import LocalPemKeyResolver, LocalSigner

signer = LocalSigner(
    "/tmp/keys/producer-private.pem",
    public_key_export_path="/tmp/keys/public/producer.pem",
)
resolver = LocalPemKeyResolver(
    key_path="/tmp/keys/public",
    reload_interval_seconds=5.0,
)

pub_key = await resolver.get_public_key(signer.key_id)
reloaded = resolver.reload(force=True)
print("key_id:", signer.key_id, "reloaded:", reloaded, "curve:", pub_key.curve.name)
```

### AzureKeyVaultSigner and AzureKeyVaultKeyResolver

Install `dapr-ledger[azure]` to sign and resolve keys through Azure Key Vault. `AzureKeyVaultSigner` reads the active key version at startup and calls `CryptographyClient.sign` in a worker thread. `AzureKeyVaultKeyResolver` resolves versioned key URLs and caches public keys in memory.

For optional zero-restart key rotation, pass `refresh_interval_seconds=...` to inspect Key Vault automatically before signing (throttled and coalesced across concurrent callers), or call `await signer.reload(*, force=False)` explicitly. Always add the new versioned `key_id` to the receiver/verifier allowlist (and producer `allowed_key_ids`) before rotating, and configure `AzureKeyVaultKeyResolver` alongside rotating signers so historical key versions remain readable. `sign_with_metadata(digest)` (used automatically by `Ledger` and `sign_stream_snapshot`) returns `(signature_bytes, key_id, algorithm)` atomically so concurrent rotation cannot tear a signature from its stamped `key_id`. On refresh failure, `AzureKeyVaultSigner` logs a warning and keeps the last known-good key. Retired `CryptographyClient` instances close only after in-flight signatures finish.

Pass `allowed_vault_hosts` (hostnames without `https://`) and `allowed_key_names` to `AzureKeyVaultKeyResolver` so untrusted events cannot redirect key lookups to arbitrary hosts. Use `create_unsafe()` only in local tests. Always disable retired key versions in Key Vault rather than deleting them so old entries remain readable, and call `await signer.close()` and `await resolver.close()` on shutdown.

```python
from dapr_ledger.azure import AzureKeyVaultKeyResolver, AzureKeyVaultSigner

signer = AzureKeyVaultSigner(
    vault_url="https://my-vault.vault.azure.net/",
    key_name="time-tracker-signing",
    refresh_interval_seconds=60.0,
)
resolver = AzureKeyVaultKeyResolver(
    allowed_vault_hosts=["my-vault.vault.azure.net"],
    allowed_key_names=["time-tracker-signing"],
)

pub_key = await resolver.get_public_key(signer.key_id)
rotated = await signer.reload()
print("resolved Key Vault key:", signer.key_id, pub_key.curve.name, "rotated:", rotated)

await signer.close()
await resolver.close()
```

### NoopSigner and NoopKeyResolver

Use `NoopSigner` and `NoopKeyResolver` only in Mode B (Direct-to-WORM) when cloud RBAC locks who can write to each WORM container. Producers can pass `signer=NoopSigner()` or `signer=None` to `Ledger`, `LedgerRuntime.create`, or `dapr_ledger.configure`. Omitting `signer` still raises `TypeError`.

In the allowlist, set `"allow_unsigned": true` on the app entry instead of putting `"none"` inside `key_ids`. Non-`NoopKeyResolver` instances always reject `algorithm="none"` with `unsupported_algorithm`. The Mode A reference server refuses to start with `NoopKeyResolver`, `KEY_RESOLVER_BACKEND=none`, or `allow_unsigned: true` unless `DAPR_LEDGER_INSECURE_DEV=1` is set. When embedding `CheckpointReceiver`, supply a signing-key resolver and build the policy with `strict=True, forbid_unsigned=True` to enforce these allowlist checks at startup and on reload.

```python
from dapr_ledger import LedgerRuntime, NoopKeyResolver, NoopSigner
from dapr_ledger.models import AllowlistConfig, AppAllowlistEntry

policy_cfg = AllowlistConfig(
    apps={"orders-api": AppAllowlistEntry(ledgers=["orders"], allow_unsigned=True)}
)
rt = LedgerRuntime.create(
    storage=storage,
    signer=NoopSigner(),
    publisher=worm_publisher,
    attest_interval=None,
)
resolver = NoopKeyResolver()
```

### LedgerSubscriber and DaprPubSubRoute

Use `LedgerSubscriber` in any Python app to consume a ledger topic using public keys only. It inspects each incoming event, filters by `ledger_id`, enforces `policy` or `expected_app_id` and `allowed_key_ids`, and builds your Pydantic `schema` before calling `on_entry`. Events that fail these rules call your optional `on_drop` handler with a `DroppedEvent` (`DropReason`) and return `DeliveryResult(action="DROP", ...)`.

Feed raw bytes to `await subscriber.handle_bytes(raw)` or decoded dictionaries to `await subscriber.handle_event(payload)`. With `dapr-ledger[fastapi]`, wrap one or more handlers in `DaprPubSubRoute` and mount them with `mount_dapr_pubsub(app, ..., app_api_token=...)`. To embed or customize the reference checkpoint receiver FastAPI server itself, import `create_app` from `dapr_ledger.reference.app`.

```python
from dapr_ledger import DropReason, LedgerSubscriber, LocalPemKeyResolver
from dapr_ledger.fastapi import DaprPubSubRoute, mount_dapr_pubsub
from fastapi import FastAPI
from pydantic import BaseModel


class WorkType(BaseModel):
    type: str
    label: str
    color: str


def handle_entry(event, work_type: WorkType) -> None:
    print(event.entry.stream_key, event.entry.version, work_type.label)


def handle_drop(dropped) -> None:
    if dropped.reason == DropReason.SIGNATURE_INVALID:
        print("bad proof:", dropped.event_id)


subscriber = LedgerSubscriber(
    key_resolver=LocalPemKeyResolver("/etc/dapr-ledger/keys"),
    schema=WorkType,
    expected_app_id="time-tracker",
    ledger_id="work_types",
    on_entry=handle_entry,
    on_drop=handle_drop,
)

app = FastAPI()
mount_dapr_pubsub(
    app,
    DaprPubSubRoute(handler=subscriber, topic="ledger-entries"),
    app_api_token="dapr-token",
)
```

### AllowlistPolicy and AllowlistConfig

`AllowlistPolicy` enforces which `app_id`, `ledger_id`, and `key_id` values a receiver or subscriber accepts. `AllowlistConfig` maps each app in `apps` to an `AppAllowlistEntry` (`ledgers` and `key_ids`) and supports `expected_start_versions` pins such as `"app/ledger/stream"`, `"app/ledger/*"`, or `"any"`.

Call `AllowlistPolicy.from_env(reload_interval_seconds=5.0)` to load `ALLOWLIST_JSON` or `ALLOWLIST_PATH` with automatic hot-reload and fail-closed fallback on parse errors. `AllowlistPolicy.is_authorized(...)` returns an `AllowlistDecision` with `allowed`, `reason` (`AllowlistDenialReason`), and `detail`. Use `AllowlistPolicy.from_env_insecure_dev()` only in local development because it accepts any producer.

```python
from dapr_ledger import AllowlistPolicy
from dapr_ledger.models import AllowlistConfig, AppAllowlistEntry

config = AllowlistConfig(
    apps={
        "time-tracker": AppAllowlistEntry(
            ledgers=["work_types", "verified_days"],
            key_ids=["local-es256-abc123"],
        )
    },
    expected_start_versions={"time-tracker/verified_days/*": 1},
)
policy = AllowlistPolicy(config)

decision = policy.is_authorized("time-tracker", "verified_days", "local-es256-abc123")
assert bool(decision) is True
start_pin = policy.expected_start_version("time-tracker", "verified_days", "alice")
print("allowed:", decision.allowed, "start_pin:", start_pin)
```

### CheckpointReceiver

`CheckpointReceiver` inspects incoming entry events and head attestations against `AllowlistPolicy` and `KeyResolver`, then writes immutable checkpoints to `CheckpointStorage`. A stream cursor is the mutable receiver record of the newest accepted version for one stream. A fork is two different entries that share one version. A rollback is deleting the newest entries from producer storage.

Pass `handle_bytes(raw)` or `handle_event(payload)` to receive a `ProcessResult` with `action` (`"SUCCESS"`, `"RETRY"`, or `"DROP"`), `detail`, and an optional `SecurityIncident`. Pending version-gap tracking is bounded in memory by `max_gap_states` (default `10000`, LRU eviction) and idle TTL `gap_state_ttl_seconds` (default `3600.0`, or `None` to disable TTL pruning). When `gap_timeout_seconds` is enabled, idle TTL pruning reclaims reported gap states while unreported timers stay bounded by `max_gap_states`. Query receiver state with `get_checkpoint`, `get_cursor`, `list_cursors` (returning a paginated `StreamCursorPage`), `list_incidents` (returning a filtered, paginated `SecurityIncidentPage`), and `get_metrics` (returning `MetricsSummary`).

```python
from dapr_ledger import (
    AllowlistPolicy,
    CheckpointReceiver,
    FileCheckpointStorage,
    LocalPemKeyResolver,
)

receiver = CheckpointReceiver(
    storage=FileCheckpointStorage("/var/lib/dapr-ledger"),
    key_resolver=LocalPemKeyResolver(key_path="/etc/dapr-ledger/keys"),
    policy=AllowlistPolicy.from_env(),
    attestation_clock_skew_seconds=60.0,
    gap_timeout_seconds=60.0,
    max_gap_states=10_000,
    gap_state_ttl_seconds=3600.0,
)

# Pass a Dapr CloudEvent or unwrapped event dict (entry or head attestation)
result = await receiver.handle_event(cloudevent_body)
print(result.action, result.detail)

page = await receiver.list_cursors(app_id="time-tracker", status="active", limit=50, offset=0)
incidents_page = await receiver.list_incidents(app_id="time-tracker", halted=True, limit=20)
next_page = (
    await receiver.list_incidents(app_id="time-tracker", halted=True, limit=20, cursor=incidents_page.next_cursor)
    if incidents_page.next_cursor
    else None
)
metrics = await receiver.get_metrics()
print("streams:", metrics.total_streams, "halted:", metrics.halted_streams)
```

### Checkpoint storage adapters

All checkpoint storage adapters implement the `CheckpointStorage` protocol. `AzureBlobCheckpointStorage` (`dapr-ledger[azure]`) uses three distinct containers (`checkpoints`, `incidents`, and `receiver-state`) and supports immutable time-based WORM policies. `FileCheckpointStorage` appends checkpoints and incidents to local JSONL files (`O_WRONLY | O_APPEND` with `fsync`) and writes atomic cursor files.

`DaprStateCheckpointStorage` uses application-level `first-write` and ETag comparisons in a Dapr State Store rather than hardware or cloud WORM locks. Close `AzureBlobCheckpointStorage` and `DaprStateCheckpointStorage` on shutdown with `await storage.close()`.

```python
from dapr_ledger import DaprStateCheckpointStorage, FileCheckpointStorage
from dapr_ledger.azure import AzureBlobCheckpointStorage

# 1. Production cloud WORM storage (Azure Blob)
azure_cp = AzureBlobCheckpointStorage(
    account_url="https://mywormaccount.blob.core.windows.net",
    checkpoints_container="checkpoints",
    incidents_container="incidents",
    state_container="receiver-state",
)
await azure_cp.ensure_containers()
await azure_cp.close()

# 2. Standalone Linux host with chattr +a append-only JSONL files
file_cp = FileCheckpointStorage(
    root_dir="/var/lib/dapr-ledger/state",
    checkpoints_path="/var/lib/dapr-ledger/worm/checkpoints.jsonl",
    incidents_path="/var/lib/dapr-ledger/worm/incidents.jsonl",
    policies_path="/var/lib/dapr-ledger/worm/policies.jsonl",
)
await file_cp.ensure_containers()

# 3. Dapr State Store (application-level ETag immutability only)
dapr_cp = DaprStateCheckpointStorage(store_name="statestore")
await dapr_cp.close()
```

### In-memory testing classes

`InMemoryLedgerStorage`, `InMemoryCheckpointStorage`, and `InMemoryEventPublisher` in `dapr_ledger.testing` run full producer-to-receiver tests without databases or Dapr sidecars. `InMemoryEventPublisher` exposes `events`, `attestations`, `records`, and `clear()`. `InMemoryLedgerStorage` and `InMemoryCheckpointStorage` enforce the same concurrency and ETag rules as production backends.

```python
from dapr_ledger import (
    AllowlistPolicy,
    CheckpointReceiver,
    LedgerRuntime,
    LocalPemKeyResolver,
    LocalSigner,
)
from dapr_ledger.models import AllowlistConfig, AppAllowlistEntry
from dapr_ledger.testing import (
    InMemoryCheckpointStorage,
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)

signer = LocalSigner("/tmp/test-key.pem")
resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
publisher = InMemoryEventPublisher()
cp_storage = InMemoryCheckpointStorage()

policy = AllowlistPolicy(
    AllowlistConfig(
        apps={"test-app": AppAllowlistEntry(ledgers=["orders"], key_ids=[signer.key_id])}
    )
)
receiver = CheckpointReceiver(storage=cp_storage, key_resolver=resolver, policy=policy)

async with LedgerRuntime.create(
    app_id="test-app",
    storage=InMemoryLedgerStorage(),
    signer=signer,
    key_resolver=resolver,
    publisher=publisher,
) as runtime:
    orders = runtime.get_ledger("orders", stream_key="order_id")
    await orders.append({"order_id": "o-1", "amount": 10}, actor="test", notes="create")

result = await receiver.handle_event(publisher.events[0].model_dump(mode="json"))
assert result.action == "SUCCESS"
```

### Privacy, crypto-shredding, and subject stores

Crypto-shredding destroys a subject encryption key so stored personal data becomes unreadable. A subject is a person or account mapped to a random UUID and a dedicated encryption key. Pseudonymization replaces real identifiers with random UUIDs before hashing and signing. A DEK (data encryption key) encrypts personal data for one subject with AES-256-GCM. A KEK (key-encryption key) wraps each DEK before storage. Read [Privacy and crypto-shredding](privacy-and-crypto-shredding.md) for architecture diagrams and Azure Key Vault KEK setup.

Configure `PrivacyManager(store, *, key_wrapper=...)` once on `LedgerRuntime.configure(..., privacy=...)` or `LedgerRuntime.create(..., privacy=...)`. Opt in for each ledger with `get_ledger(..., privacy=PrivacyPolicy.config_ledger())` or `PrivacyPolicy.user_ledger(...)`. You can also construct `Ledger(..., privacy=..., privacy_policy=...)` directly. Setting `privacy_policy` requires `privacy`.

`PrivacyManager` is stateless and has no cache. By default, calling `erase()` or `erase_by_subject_id()` takes effect immediately across every replica. Single-stream reads reuse the `SubjectRecord` fetched during stream-key resolution for that single call. You can opt in to `CachingSubjectStore` by passing `cache_ttl_seconds` (finite positive float, default `None` for off) and `cache_max_entries` (default `10_000`) to `create_subject_store()` or `create_privacy_manager()`. `CachingSubjectStore` caches `SubjectRecord` objects only (never plaintext DEKs or `None` misses). It uses load-time TTL expiry with LRU eviction, updates or evicts locally on mutations, and exposes a sync `clear_cache()` method. The `key_wrapper` argument is required so plaintext DEKs are not stored by accident. Use `LocalAesKeyWrapper` in production with a single 32-byte `key=...` or multi-key `keys={"v1": old_kek, "v2": new_kek}` and `active_key_id="v2"`. Wrapped DEKs carry a `kw:v1:<key_id>:` prefix for rotation. Use `NoopKeyWrapper` only in local development and tests.

`SubjectStore` adapters reuse an existing `LedgerStorage` connection through `create_subject_store(storage, **kwargs)` or `create_privacy_manager(storage, key_wrapper=..., **kwargs)`. Wrapped adapters do not own the storage lifecycle, so `close()` is a no-op. `PostgresSubjectStore` and `DaprStateSubjectStore` also accept standalone connection arguments and close resources that they create:

- `InMemorySubjectStore`: async-safe in-memory double. `create_subject_store(InMemoryLedgerStorage())` returns a fresh store on each call.
- `PostgresSubjectStore`: `{schema}.{table_prefix}_subjects` table with `schema_ddl(...)` and `grant_role_sql(...)`. It reuses `PostgresLedgerStorage.get_pool()`.
- `MongoSubjectStore`: `dapr_ledger_subjects` collection with `grant_role_js(...)`. It reuses `MongoLedgerStorage.database` and stores `stream_epochs` as an array safe for dotted `ledger_id` values.
- `DaprStateSubjectStore`: transactional Dapr state store under `{key_prefix}:subjects`. It reuses `DaprStateLedgerStorage.http_client` and hashes `external_id` with SHA-256 hex for lookup keys.

On pseudonymized ledgers (`pseudonymize_stream_key=True`), read, snapshot, flush, and inspect methods on `Ledger` accept `by_subject_id: bool = False`. Read and inspect methods also accept `decrypt: bool = True`:

- Normal reads (`by_subject_id=False`) look up `external_id` read-only. After erasure, they return `None` or `[]` without querying storage.
- Audit reads (`by_subject_id=True`) inspect stored ciphertext and redact missing-DEK fields. If a typed `Ledger[TModel]` rejects the redacted dict, the read raises `SubjectShreddedError` with `.entry`, `.stream_key`, `.version`, and `.shredded_subject_ids`.
- If an existing DEK fails AES-GCM decryption or AAD fails to match, safe reads raise `PrivacyError`. `verify_stream()` and `verify_all()` record `"privacy_decryption_failed"` with `status="tampered"` and continue scanning.
- Unverified reads (`*_unverified`) fall back to the raw stored dict on decryption failure. Passing `decrypt=False` always skips decryption.
- Decryption applies only to `PrivacyPolicy` targets and to explicit `fields` in `decrypt_fields(data, fields, ...)`. Fake `"enc:v1j:..."` strings in unencrypted fields do not raise `PrivacyError`.
- `StreamInspection.cutover(ledger=..., new_stream_key=None, ...)` generates `<subject_id>.e<N>` under the same `<subject_id>` DEK. With `encrypt_payload=True`, `"epoch_cutover"` stays unencrypted next to `"_enc"`. `commit_epoch_cutover(...)` records the active epoch per ledger.
- `Ledger.lookup_stream_keys(external_id)` returns stored stream keys in oldest-to-newest epoch order (`()` when unknown or erased) for direct SQL or MongoDB aggregations. `Ledger.decrypt_raw_entries(docs)` normalizes MongoDB compact documents, PostgreSQL dicts, or `StoredLedgerEntry` objects and bulk-decrypts policy fields without inspecting hash chains or signatures. When `bind_aad=True`, partial projections must include `stream_key` (or `sk`).

`PrivacyManager` also provides standalone helpers that use the same per-subject DEKs. Each `encrypt_*` helper accepts `by_subject_id=False`:

- `encrypt_text` and `decrypt_text`: encrypt and decrypt `enc:v1:` text tokens.
- `encrypt_value` and `decrypt_value`: encrypt and decrypt typed JSON `enc:v1j:` tokens.
- `encrypt_fields` and `decrypt_fields`: encrypt and decrypt top-level and dotted nested paths. `None` leaves stay unencrypted, missing keys and `None` intermediates are skipped, and non-dict intermediates raise `ValueError`.
- `encrypt_payload` and `decrypt_payload`: encrypt and decrypt full payloads as `{"_enc": ...}` while keeping `"epoch_cutover"` unencrypted.
- `rename_subject(old, new)`: update `external_id` in `SubjectStore` only without writing a ledger entry.
- `erase(external_id)` and `erase_by_subject_id(subject_id)`: destroy the `SubjectRecord` and DEK across all ledgers and epochs.

```python
import os
from dapr_ledger import (
    LedgerRuntime,
    LocalAesKeyWrapper,
    LocalPemKeyResolver,
    LocalSigner,
    PrivacyPolicy,
    SubjectShreddedError,
    create_privacy_manager,
)
from dapr_ledger.testing import InMemoryEventPublisher, InMemoryLedgerStorage
from pydantic import BaseModel


class Profile(BaseModel):
    user_id: str
    email: str


storage = InMemoryLedgerStorage()
wrapper = LocalAesKeyWrapper(keys={"v1": os.urandom(32)}, active_key_id="v1")
privacy = create_privacy_manager(storage, key_wrapper=wrapper)
signer = LocalSigner("/tmp/privacy-key.pem")
resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})

async with LedgerRuntime.create(
    app_id="accounts",
    storage=storage,
    signer=signer,
    key_resolver=resolver,
    publisher=InMemoryEventPublisher(),
    privacy=privacy,
) as runtime:
    profiles = runtime.get_ledger(
        "profiles",
        schema=Profile,
        stream_key="user_id",
        privacy=PrivacyPolicy.user_ledger(encrypt_fields=["email"]),
    )
    await profiles.append(
        Profile(user_id="alice@example.com", email="alice@example.com"),
        actor="admin@example.com",
        notes="initial profile",
    )
    subject_id = await privacy.lookup_subject_id("alice@example.com")

    # Standalone same-DEK helpers
    tok = await privacy.encrypt_text("alice@example.com", "secret note", aad="profile:note")
    plain = await privacy.decrypt_text(tok, aad="profile:note")
    doc = await privacy.encrypt_fields(
        "alice@example.com", {"contact": {"email": "alice@example.com"}}, ["contact.email"]
    )
    restored = await privacy.decrypt_fields(doc, ["contact.email"])

    # Rename in SubjectStore only (no ledger entry written)
    await privacy.rename_subject("alice@example.com", "alice.new@example.com")

    # Crypto-shredding takes effect immediately across all replicas
    await privacy.erase("alice.new@example.com")
    assert await profiles.get_latest("alice.new@example.com") is None
    assert subject_id is not None
    # Typed reads succeed if fields allow "[REDACTED]"; otherwise raise SubjectShreddedError
    try:
        shredded = await profiles.get_latest(subject_id, by_subject_id=True)
        print("redacted entry:", shredded.notes if shredded else None)
    except SubjectShreddedError as exc:
        print("verified redacted dict:", exc.entry, "shredded:", exc.shredded_subject_ids)
    raw = await profiles.get_latest(subject_id, decrypt=False, by_subject_id=True)
    print("raw ciphertext version:", raw.version if raw else None, plain, restored)

await privacy.close()
```

### Offline WORM auditing, reconciliation, models, and errors

Use `verify_checkpoint_chain`, `verify_stream_checkpoints`, `verify_worm_jsonl`, `verify_worm_azure_blob`, and `verify_worm_dapr_state` to audit WORM records offline with public keys only. They ignore mutable cursors and return a `WormVerificationReport` with `valid`, `total_records`, `total_streams`, `corrupted_records`, `streams`, and `global_issues`. Use `canonicalize(value)` when external tools must compute matching RFC 8785 JCS bytes. `MAX_NOTES_LENGTH` (`4096`) defines the maximum stored `notes` character length across `LedgerEntryData`, `LedgerEntry`, `Ledger`, and `verify_chain`.

Reconciliation compares producer storage against WORM checkpoints to detect rollbacks, forks, or tampering. Construct a `Reconciler` and call `await reconciler.inspect(ledger_id, stream_key)` to get a `StreamInspection` handle. Its `.report` holds `status`, `ok`, `problems`, `missing_worm_versions`, `is_lagging`, and `worm_intact`. Call `await rec.restore()`, `await rec.replay_ahead()`, or `await rec.cutover(ledger=..., new_stream_key=None, ...)` without reading producer history again. Passing `new_stream_key=None` generates `<subject_id>.e<N>` on pseudonymized ledgers. On non-pseudonymized ledgers, `new_stream_key` is required. For scheduled or pre-start runs, call `await reconciler.verify(ledger_ids, fail_on_ahead=..., max_ahead_age_seconds=..., full_verify=...)` or `await reconciler.restore(ledger_ids, dry_run=...)`. All library exceptions inherit from `LedgerError`. These classes include `LedgerNotConfiguredError`, `ConcurrentWriteError`, `LedgerTamperedError`, `LedgerRollbackError`, `KeyNotFoundError`, `KeyResolutionTransientError`, `StorageUnavailableError`, `BlobAlreadyExistsError`, `PreconditionFailedError`, `PrivacyError`, and `SubjectShreddedError`.

```python
from dapr_ledger import (
    AllowlistPolicy,
    LedgerRollbackError,
    LedgerTamperedError,
    LocalPemKeyResolver,
    Reconciler,
    canonicalize,
    verify_worm_jsonl,
)

raw_jcs = canonicalize({"b": 2, "a": 1})

report = await verify_worm_jsonl(
    "/var/lib/dapr-ledger/worm/checkpoints.jsonl",
    key_resolver=LocalPemKeyResolver("/etc/dapr-ledger/keys"),
    policy=AllowlistPolicy.from_env(),
)
print("worm valid:", report.valid, "streams:", report.total_streams)

reconciler = Reconciler(
    app_id="time-tracker",
    producer_storage=prod_storage,
    worm_reader=cp_storage,
    key_resolver=resolver,
)
rec = await reconciler.inspect("verified_days", "alice")
if rec.report.recommended_action == "restore_from_worm":
    await rec.restore()
elif rec.report.recommended_action == "cutover_new_epoch":
    await rec.cutover(
        ledger=verified_days,
        new_stream_key="alice-v2",
        actor="ops@example.com",
        notes="recover halted stream",
    )

try:
    await verified_days.get_latest("alice")
except LedgerRollbackError as exc:
    print("rollback detected:", exc.reasons)
except LedgerTamperedError as exc:
    print("tamper detected:", exc.reasons)
```
