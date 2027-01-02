# Operations and failure modes

`dapr-ledger` records business changes so that nobody can alter or erase history without leaving proof. It supports two deployment modes. Mode A uses a message bus with one independent `CheckpointReceiver`. Mode B (Direct-to-WORM) writes signed (or optional unsigned hash-chained) entries straight from producer outboxes to locked WORM storage and inspects them with a scheduled cron job. WORM storage is write-once storage where nobody can edit or delete saved files. You can read any section of this guide on its own when an alarm fires or when you plan maintenance.

## Why this system exists

A standard database lets an administrator edit or delete any row in place. If an attacker steals database administrator credentials, or if an operator edits a table by mistake, the original numbers disappear. Normal application logs also fail as legal or financial proof because the same administrator can delete or rewrite log files. Auditors and security teams need independent proof that the history in the database matches what the application originally wrote.

`dapr-ledger` protects that history by storing signed records inside locked WORM storage. In the producer zone, each application signs every record with a private key (a secret mathematical stamp held in Key Vault). Each new record also embeds a hash (a unique digital fingerprint) of the previous record to form a chain. Even if someone gains full control over the producer database, they cannot rewrite the locked WORM files.

The table below compares the two deployment modes:

| Attribute | Mode A: Pub/Sub + `CheckpointReceiver` | Mode B: Direct-to-WORM + Cron Verifier |
|---|---|---|
| Message broker | Required (for example Azure Service Bus or Kafka) | None |
| Always-on receiver | `CheckpointReceiver` | None |
| WORM writer | `CheckpointReceiver` | Producer `BackgroundWorker` via Direct-to-WORM publisher |
| Tamper and rollback detection timing | Real time on writes and every 5 minutes on attestations | On the next scheduled `dapr-ledger-reconcile` run |
| Stream halt markers | Written to WORM by `CheckpointReceiver` | None (cron job exits with code `2` on conflicts) |
| Read API and dashboard | Included (`/checkpoints`, `/incidents`, `/metrics`, `/dashboard`) | None (use cron job JSON output or `verify-worm`) |
| Typical use | Shared multi-app platforms that need live APIs | Small or low-cost private deployments |

## How normal operations work

A business history is organized by ledger (one category, such as `orders`) and stream (the numbered history for one item, such as `alice`).

### Mode A: Pub/Sub and CheckpointReceiver

In Mode A, every write passes through five stages from the producer to WORM storage:

![Producers sign entries locally, then send them over the message bus to CheckpointReceiver and locked WORM storage.](images/01-normal-operations.svg)

- The producer service creates the next numbered entry (for example version 5) on the stream for `alice`.
- The producer computes the entry fingerprint (including the version 4 fingerprint) and signs it with its private key.
- The producer inserts the signed entry into its database and updates the stream write head (a small pointer to the newest stored version).
- The producer wakes `BackgroundWorker`, which drains unpublished entries via the outbox (comparing the stream write head against its publish cursor), publishes them over Dapr Pub/Sub (the message bus) to `CheckpointReceiver`, and advances the publish cursor.
- `CheckpointReceiver` makes sure that the signature and version 4 fingerprint match, then writes a permanent checkpoint (receipt) into WORM storage.

Producers never wait for `CheckpointReceiver` during a write. If the message bus or receiver is busy, the entry stays in the producer outbox and a background timer sends it later. Every five minutes by default, each producer also sends a signed head attestation (a summary of the newest version per stream). `CheckpointReceiver` compares that summary against WORM storage so that it can detect deleted database rows even on quiet streams.

### Mode B: Direct-to-WORM and cron verifier

In Mode B, producers write signed (or optional unsigned hash-chained) events straight to locked WORM storage without a message bus or receiver. A scheduled `dapr-ledger-reconcile` container inspects the producer database against WORM storage on a timer:

- The producer hashes (and optionally signs) the next numbered entry and inserts it into its database.
- The producer `BackgroundWorker` drains its outbox and calls `AzureBlobWormPublisher`, `DaprStateWormPublisher`, or `FileWormPublisher`.
- The publisher writes the event once to locked WORM storage and refuses to overwrite differing content.
- The producer runs with `attest_interval=None` because no live receiver processes head attestations.
- A scheduled `dapr-ledger-reconcile` job reads producer storage, WORM storage, and (when signed) public keys to detect tampering or rollbacks.

A verification watermark stores the newest inspected version and hash per stream. With it, routine cron runs inspect the watermarked WORM record, read new entries after the watermark, and probe past the producer head. Run a periodic `--full-verify` sweep (for example once per month) to inspect every historical record in WORM storage and cross-match the watermark.

## Guarantees and limits

When the database uses append-only permissions and WORM storage is locked, the system provides four integrity guarantees:

![Four integrity guarantees compared with four explicit limits of dapr-ledger.](images/02-guarantees-and-limits.svg)

- Content integrity: Any change to a saved entry breaks its digital fingerprint and signature during safe reads (`get_latest` and `get_history`).
- Rollback detection: Deleting the newest entries from the producer database triggers alarms in pod memory, on the next write, or during head attestation.
- Application isolation: Each producer application holds its own signing key, so one compromised application cannot sign entries for another application.
- Independent auditability: Auditors can inspect WORM receipts offline with public keys alone without trusting the producer database or the live receiver.

The system also has four explicit limits that operators and product owners must plan around:

- Unverified fast reads (`get_latest_unverified` and `get_history_unverified`) skip fingerprint replay for speed and do not detect altered database rows.
- A signature proves which service wrote an entry, not whether business logic calculated the right price or trusted the right user.
- If an attacker deletes a brand-new database row (and its write head) before delivery to WORM, WORM has no copy.
- When a stream fails an integrity test, that stream stops accepting writes until an operator repairs it or cuts over.

In Mode B, rollback and tamper alarms fire on the next cron run instead of within seconds. Each producer identity also holds create permission on its own locked WORM container instead of sending messages through a separate receiver process. The locked WORM retention policy still blocks edits or deletes after a write.

For high-cardinality deployments, configure `max_tracked_streams` on `Ledger` or `LedgerRuntime` to bound producer in-memory high-water-mark maps (`_known_heads` and `_verified_heads`) with LRU eviction. Evicted streams lose their local in-process rollback anchor until seen again. The receiver or reconciler catches rollbacks that happen while a stream is evicted. The next `get_latest()` call inspects the stream again from the latest signed snapshot anchor (or `v1` if no snapshot exists). Pair `max_tracked_streams` with `snapshot_interval`. On `CheckpointReceiver`, pending version-gap tracking (`_gap_states`) is bounded by `max_gap_states` (`MAX_GAP_STATES`, default `10000`) and idle TTL `gap_state_ttl_seconds` (`GAP_STATE_TTL_SECONDS`, default `3600.0`). When `gap_timeout_seconds` is enabled, idle TTL pruning reclaims reported gap states while unreported timers stay bounded by `max_gap_states`.

## Day-to-day operations

Daily operation of `dapr-ledger` requires no manual database edits or receiver maintenance. Teams handle business corrections with new entries, run an automated pre-start gate on each deploy, and keep historical public keys readable during key rotation. Database permissions and two health metrics protect the system between deployments.

![Four routine practices: compensating entries, pre-start deploy gate, key rotation, and append-only database permissions.](images/03-day-to-day-overview.svg)

### Fixing a wrong business number with a compensating entry

People and applications sometimes record a wrong business number, such as 500 hours instead of 50 hours. In an append-only ledger, you never edit or delete the old entry in the database. Instead, the application appends a new compensating entry (sometimes called a storno booking) on the same stream with the corrected state or reversal. Tamper detection never fires on a compensating entry because both the original entry and the correction carry valid signatures and fingerprints.

![Editing a row breaks the fingerprint chain, while appending a compensating entry keeps WORM intact.](images/04-compensating-entry.svg)

### Routine deployments and scheduled verification

#### Mode A: Pre-start gate

Hands-off environments run `python -m dapr_ledger.reconcile` (or `dapr-ledger-reconcile`) from the producer container image before new producer pods start. In default `RECONCILE_MODE=verify` mode, this pre-start container compares the newest versions in the producer database against the receiver over `RECEIVER_URL`. If the producer database holds valid newer entries that never reached WORM, the gate publishes them to Dapr Pub/Sub automatically. If the producer database is missing entries that WORM already holds, the gate exits with an error and blocks pod startup. Blocking pod startup prevents a live pod from sending an incomplete startup summary that permanently locks streams in WORM.

![The pre-start gate compares producer database heads against CheckpointReceiver and blocks startup on missing rows.](images/05-pre-start-gate.svg)

#### Mode B: Scheduled cron verifier and watermarks

In Mode B, you run `/app/.venv/bin/dapr-ledger-reconcile` from the `dapr-ledger-checkpoint` container image on a schedule (for example every 10 minutes). The default `Dockerfile` builds with `EXTRAS=azure,fastapi`. If the cron container connects directly to PostgreSQL or MongoDB, build with `--build-arg EXTRAS=azure,fastapi,postgres` or `--build-arg EXTRAS=azure,fastapi,mongo`.

Set `RECONCILE_WATERMARK_BACKEND` to `azure`, `file`, or `dapr`. Routine runs then inspect the watermarked WORM record, read new entries (`version > watermark`), and probe `prod_head + 1`. Pass `--max-ahead-age` (for example `600` seconds) so a stuck producer outbox triggers an alarm. Run a periodic sweep with `--full-verify` (for example monthly) to inspect every historical record in WORM storage and cross-match the saved watermark.

The cron command uses three exit codes:

- Exit code `0`: Every stream matches WORM storage, or the producer is ahead within `--max-ahead-age`.
- Exit code `1`: Configuration failed, or a transient storage or key error stopped the run.
- Exit code `2`: An integrity failure, watermark mismatch, or `--max-ahead-age` breach occurred.

### Rotating signing keys

Security teams rotate signing keys on a regular schedule in Key Vault or local key directories. Historical entries still carry signatures from older key versions, so readers and verifiers must keep read access to old public keys.

![Five ordered steps for rotating producer signing keys without deleting older key versions.](images/06-key-rotation.svg)

In Mode A, follow these steps in order:

1. Create the new key version in Key Vault or your public-key directory.
2. Add the new key identifier to the receiver allowlist file while keeping all historical key identifiers in that list.
3. Wait five seconds for the receiver allowlist hot-reload, or restart the receiver.
4. Deploy the producer pods configured to sign new entries with the new key version.
5. Set retired Key Vault key versions to disabled rather than deleted so that historical public keys remain readable.

In Mode B, follow these steps in order:

1. Create the new key version in Key Vault or your public-key directory.
2. Add the new key identifier to the cron job allowlist file or `ALLOWED_KEY_IDS`.
3. Deploy the producer pods configured to sign new entries with the new key version.
4. Set retired Key Vault key versions to disabled rather than deleted so that historical public keys remain readable.

For optional zero-restart producer rotation with Azure Key Vault, allowlists (`AllowlistPolicy` or `allowed_key_ids`) pin exact versioned `key_id` URLs. If you enable automatic `refresh_interval_seconds` on live producers while creating a new key version, signing can switch before the allowlist reloads. Valid events then return `DROP`. Use one of two safe sequences:

- Manual-only reload (recommended for zero-downtime zero-restart rotation): leave `refresh_interval_seconds=None` and create the new key version. Add its versioned `key_id` to the receiver or verifier allowlist (and producer `allowed_key_ids` if set). Wait for propagation (5 seconds for receiver hot-reload, or restart). Then call `await signer.reload(force=True)` so signing switches after authorization is ready.
- Automatic periodic refresh (`refresh_interval_seconds=...`): pause producer signing before you create the new key version. Add the new versioned `key_id` to the receiver or verifier allowlist (and producer `allowed_key_ids` if set). Wait for propagation. Then resume producer signing.

Pair rotating signers with `AzureKeyVaultKeyResolver` (not the default `SignerKeyResolver`) so older key versions stay verifiable. Failed refreshes keep the last known-good signing key. In-flight signatures finish on their original key version before its client closes.

In Mode B, you can also omit signing keys and Key Vault when Azure RBAC strictly controls write access to each WORM container. Pass `signer=NoopSigner()` or `signer=None` on producers, set `KEY_RESOLVER_BACKEND=none` on the cron job, and set `allow_unsigned: true` in the allowlist. This keeps hash-chain tamper detection without cryptographic signatures. Do not use unsigned mode in Mode A Pub/Sub.

### Database roles, WORM permissions, and daily monitoring

Producer services never update or delete ledger rows during normal operation. Database administrators must create the runtime database account with `SELECT` and `INSERT` (or MongoDB `find` and `insert`) permissions on ledger tables only. Operational head and cursor tables accept `SELECT`, `INSERT`, and `UPDATE` without `DELETE`.

![Producer database accounts allow only SELECT and INSERT while operations monitor receiver health and incident metrics.](images/07-roles-and-monitoring.svg)

In Mode A, monitor `GET /readyz` and `GET /metrics/prometheus` on `CheckpointReceiver`. Alert on any increase in `dapr_ledger_streams_halted` (`halted_streams`) or `dapr_ledger_incidents_recorded_total` (`incidents_recorded`).

In Mode B, assign separate permissions to the producer and the cron job:

- Producer identity: grant blob create and read permissions on its dedicated locked WORM container (for example, container-scoped `Storage Blob Data Contributor`). Retries read existing blobs to make sure that the content matches before advancing the publish cursor. Signed producers also need Key Vault sign permission.
- Cron job identity: grant read-only access on the WORM container and the producer database. When signed, grant read-only access to Key Vault public keys. Omit key access in unsigned mode.
- Watermark container: grant read and write access on the separate non-WORM `reconcile-state` container to the cron job identity only.
- Monitoring: alert on cron exit code `2`, cron exit code `1`, and missed scheduled runs.

## Migrations and database replacements

Teams occasionally replace a producer database during cloud migrations, disaster recovery, test-environment refreshes, or major version upgrades. Before you start pods against a replacement database, you must decide whether WORM history or the replacement database holds the desired state. Each choice uses a different procedure because WORM storage never allows files to be overwritten or deleted.

![Scale producer pods to zero first, then either restore from WORM or start a new WORM generation.](images/08-migration-decision.svg)

### Restoring a replaced database from WORM (WORM holds the truth)

Use this procedure when a producer database fails or loses disk data and you want to recover every entry from WORM. Do not start live producer pods against the empty or older database before the restore completes. Live pods send a head attestation that locks every missing stream in WORM. Run these steps in your deployment pipeline to hydrate the database from WORM:

![With pods at zero, RECONCILE_MODE=restore downloads WORM receipts and writes them into the replacement database.](images/09-restore-from-worm.svg)

In Mode B, scale producers to zero even though no live head attestation runs. This stops pods from writing conflicting versions during the restore.

1. Scale all live producer pods for the application to zero replicas.
2. In Mode A, make sure that `CheckpointReceiver` is healthy, or select `WORM_SOURCE=azure` or `WORM_SOURCE=jsonl`. In Mode B, set `WORM_SOURCE=azure`, `WORM_SOURCE=dapr`, or `WORM_SOURCE=jsonl`.
3. Run the pre-start container with `RECONCILE_MODE=restore` (or `--restore`) so that it downloads, inspects, and inserts all missing entries.
4. Switch the container back to `RECONCILE_MODE=verify`.
5. Start the producer pods.

### Resetting or rolling back a database on purpose (replacement database holds the truth)

Use this procedure when you wipe a staging database or intentionally restore an older backup and discard newer WORM entries. Existing WORM receipts cannot be overwritten. Reusing the old WORM container causes version collisions and immediate stream halts. Instead, you start a new WORM generation while leaving the previous WORM container locked as a permanent historical archive:

![Keep the first WORM generation sealed and point CheckpointReceiver at a new WORM generation.](images/10-new-worm-generation.svg)

In Mode A, follow these steps:

1. Scale all producer pods for the application to zero replicas.
2. Point `CheckpointReceiver` at new WORM storage locations (`CHECKPOINTS_CONTAINER`, `INCIDENTS_CONTAINER`, and `RECEIVER_STATE_CONTAINER`, or new JSONL file paths including `CHECKPOINT_POLICIES_FILE`).
3. If the replacement database is a non-empty backup, set `expected_start_versions` to `"any"` in the receiver allowlist.
4. Restart `CheckpointReceiver`.
5. Start the producer pods against the replacement database.

In Mode B, follow these steps:

1. Scale all producer pods for the application to zero replicas.
2. Create a new WORM container, key prefix, or JSONL file path for the new WORM generation.
3. Clear or replace the verification watermark container, prefix, or file.
4. If the replacement database is a non-empty backup, set `expected_start_versions` to `"any"` in the cron job allowlist.
5. Update producer and cron job configuration to use the new WORM location.
6. For a non-empty backup, keep producers stopped and run a one-off audit job for all ledgers with `RECONCILE_REPLAY_AHEAD=true`, `--full-verify`, and the matching `--publisher-backend` (`azure-blob`, `dapr-state`, or `file`). Omit `--no-replay-ahead` and `--dry-run`. Use an identity that can read producer history, update publication cursors, read and create WORM records, and access the signing keys and watermark store. Changing start pins does not queue entries already marked published, so idle streams need this replay.
7. Run verification with `--full-verify --no-replay-ahead --fail-on-ahead` and make sure that all streams are in sync before you restart producers and resume the normal cron schedule.

## Keeping critical writes open during tampering

When a producer detects tampering or missing rows on stream `alice`, `Ledger.append` raises `LedgerTamperedError` and blocks writes to `alice`. First, note that tampering on `alice` blocks only `alice`, while `bob`, `carol`, and every other stream in the ledger keep working. Second, if you force the producer to ignore the error and write version 6 onto a damaged `alice` stream, the write still fails. `CheckpointReceiver` detects the broken fingerprint chain on `alice`, locks `alice` in WORM, and drops version 6 and every later entry. Appending onto a damaged stream also signs altered data with your real key and prevents clean restoration from WORM.

![Healthy streams keep running while writes for damaged stream alice route to a separate quarantine ledger.](images/11-quarantine-ledger.svg)

If your application runs live queries or aggregation pipelines on one new collection, configure `on_tamper="continue"` on that `Ledger` and list its `ledger_id` in `chain_reset_ledgers` inside `AllowlistConfig` on `CheckpointReceiver`. When tampering or row loss occurs on an active stream `alice`, the producer writes the next highest version in place with `prev_hash=null` and `allow_chain_reset=true`. The receiver logs a non-halting `chain_reset_detected` security incident in WORM and keeps saving every new receipt in WORM under `alice`. Switching a ledger from allowed back to disallowed (`on_tamper="halt"` or removing it from `chain_reset_ledgers`) writes an irreversible seal, so historical resets remain verifiable while future resets are permanently blocked.

In Mode B, there is no live `CheckpointReceiver` halt marker. You can still set `on_tamper="continue"` with `chain_reset_ledgers` in the cron job allowlist, or use a separate quarantine ledger to isolate damaged streams. Before you remove a ledger from `chain_reset_ledgers`, inspect its WORM history. Save the `entry_hash` of each accepted reset in the app `historical_reset_hashes` list. Direct events lack a receiver seal record. These pins let the verifier accept those exact resets after sealing without authorizing new ones.

If you evaluate `dapr-ledger` in shadow mode without `on_tamper="continue"`, call `best_effort_append` as a drop-in replacement for `append`. It logs `LedgerError` or storage and signer failures, runs an optional `on_error` callback, and returns `None` without writing onto a damaged stream.

If a user-facing action for `alice` must never fail and must still leave a WORM receipt during an investigation, use a separate quarantine ledger. Because each quarantine stream starts cleanly at version 1, `CheckpointReceiver` accepts it and writes a permanent WORM receipt. A quarantine ledger records the pending business action in WORM without touching the damaged stream:

1. Catch `LedgerTamperedError` around the append call in your service endpoint.
2. Append the pending request as version 1 of a fresh incident stream in a dedicated quarantine ledger.
3. Return an accepted response to the user.
4. Alert the security team about the stream halt.
5. After operators repair or cut over `alice` on the main ledger, replay the quarantined items onto the healthy stream.

## Personal data, GDPR erasure, and crypto-shredding

Immutable WORM streams cannot be edited or deleted when a GDPR deletion request arrives. `dapr-ledger` solves this with opt-in crypto-shredding. Crypto-shredding destroys a subject encryption key so stored personal data becomes unreadable. A subject is a person or account mapped to a random UUID and a dedicated encryption key. Read [Privacy and crypto-shredding](privacy-and-crypto-shredding.md) for diagrams, step-by-step decryption details, and Azure Key Vault KEK setup.

Pseudonymization replaces real identifiers with random UUIDs before entries are hashed and signed. A DEK (data encryption key) encrypts personal data for one subject with AES-256-GCM. A separate mutable `SubjectStore` holds the `external_id` to `subject_id` mapping and the wrapped DEK. When you delete that single `SubjectRecord`, the encrypted personal data becomes unreadable in every entry and WORM stream, while unselected plaintext fields remain readable in immutable ledger and WORM records. All signatures and hash chains stay valid.

### Three data zones

Crypto-shredding separates data into three distinct zones:

| Data zone | Storage | Mutability | What lives there |
|---|---|---|---|
| Mutable app and `SubjectStore` zone | `*_subjects` table or collection (`PostgresSubjectStore`, `MongoSubjectStore`, `DaprStateSubjectStore`) | `SELECT`, `INSERT`, `UPDATE`, `DELETE` | `subject_id`, `external_id`, KEK-wrapped DEK, per-ledger `stream_epochs`, and normal mutable app tables |
| Append-only ledger zone | `ledger_entries` (and snapshots) | `SELECT`, `INSERT` only | Signed entries with opaque UUIDs, encrypted `notes`, fields, or payloads, hashes, and signatures |
| Immutable WORM stream zone | Locked Azure Blob container, `chattr +a` JSONL, or write-once Dapr state | Write-once (no edits, no deletes) | Checkpoints (Mode A) or Direct-to-WORM `LedgerEntryAppendedEvent` records (Mode B) with the same UUIDs and ciphertext |

### Database roles and backup retention

Keep the runtime database role append-only on ledger storage. Grant `DELETE` and `UPDATE` only on the mutable `*_subjects` table or collection:

- PostgreSQL: run `PostgresLedgerStorage.grant_append_only_role_sql(role_name, schema=..., table_prefix=...)` for ledger tables. That grants `SELECT` and `INSERT` on entries and snapshots, and `UPDATE` without `DELETE` on heads and cursors. Run `PostgresSubjectStore.grant_role_sql(role_name, schema=..., table_prefix=...)` to grant `SELECT`, `INSERT`, `UPDATE`, and `DELETE` only on `"{schema}"."{table_prefix}_subjects"`.
- MongoDB: run `MongoLedgerStorage.grant_append_only_role_js(role_name, database=..., ledger_ids=...)` for ledger collections. Run `MongoSubjectStore.grant_role_js(role_name, database=..., collection=...)` to grant `find`, `insert`, `update`, and `remove` only on the subjects collection.

Deleting a `SubjectRecord` finishes GDPR crypto-shredding only after every backup copy also expires. A WAL (write-ahead log) is a database log of recent changes used for recovery. PITR (point-in-time recovery) restores a database from backups and WAL files to an earlier time. Match `SubjectStore` backups, WAL archives, and PITR windows to your erasure SLA. If audit backups must stay longer than your erasure window, isolate `SubjectStore` in its own schema, database, or table prefix with shorter retention.

### Privacy policies and ownership rules

Choose a `PrivacyPolicy` preset for each ledger based on what identifies a subject:

- Configuration ledgers (`PrivacyPolicy.config_ledger()`): this preset pseudonymizes `actor` to an opaque `subject_id` UUID. It encrypts `notes` under the `actor` subject DEK and keeps the configuration payload readable. Erasing the operator leaves the UUID in `actor` and redacts `notes`. Configuration history stays readable and valid.
- User ledgers (`PrivacyPolicy.user_ledger(...)`): this preset pseudonymizes both `actor` and `stream_key`. It encrypts `notes` and either `encrypt_fields` (top-level or dotted paths) or `encrypt_payload=True`. Those two arguments are mutually exclusive. Because `PrivacyPolicy.user_ledger(...)` defaults to `encrypt_fields=()` and `encrypt_payload=False`, unselected payload fields remain plaintext and readable in immutable ledger and WORM records after subject erasure. List every personal field in `encrypt_fields` or set `encrypt_payload=True`. Before hashing and signing, it replaces `payload[stream_key]` with `subject_id`. With `encrypt_payload=True`, it stores `{"_enc": "enc:v1j:<subject_id>:<b64url>"}`.

Each encrypted value uses one subject DEK. With default `notes_subject="auto"` and `payload_subject="auto"`, ownership uses `"stream"` when `pseudonymize_stream_key=True`. Otherwise, ownership uses `"actor"`.

Do not write a second person's personal data into `notes` on a single-owner stream. For example, do not put an administrator email or another customer name in one customer's `notes`. Erasing the owning subject shreds all of `notes`. Erasing the other person does not shred it.

The `SubjectStore` strips leading and trailing whitespace from `external_id` and rejects empty values. It keeps `external_id` case-sensitive inside one flat namespace. If you have multiple tenants or overlapping IDs (such as customer `42` and staff `42`), add prefixes like `"customer:42"` and `"staff:42"`. You can also use separate `SubjectStore` instances or table prefixes.

### Key encryption and rotation

`PrivacyManager` requires an explicit `key_wrapper` so plaintext DEKs are not stored by accident. A KEK (key-encryption key) wraps each subject DEK before storage. In production, use `LocalAesKeyWrapper` and load 32-byte AES-256 KEKs from a secret store at startup (Azure Key Vault Secret, Kubernetes Secret, or Dapr Secret Store).

To rotate KEKs with no downtime, run a two-phase rolling deploy. Wrapped DEKs carry a `kw:v1:<key_id>:` prefix:

1. Deploy all replicas with both keys (`LocalAesKeyWrapper(keys={"v1": old_kek, "v2": new_kek}, active_key_id="v1")`).
2. Only after every replica has both keys loaded, switch `active_key_id="v2"` and redeploy or restart so new subjects wrap under `v2`.
3. Keep `v1` in `keys` until all `v1`-wrapped subjects are erased or re-wrapped.

Do not use `NoopKeyWrapper` in production. It logs a warning and stores plaintext DEKs without encryption.

`PrivacyManager` is stateless and has no cache. By default, every read queries `SubjectStore` before it unwraps a DEK. Erasure takes effect immediately across all replicas with no cache invalidation (reads already in progress can still return plaintext if they fetched the record before erasure completed). Single-stream reads reuse the `SubjectRecord` fetched during stream-key resolution for that single call, so uncached self-service reads take 2 database round-trips.

If you opt in to `CachingSubjectStore` via `cache_ttl_seconds` on `create_subject_store()` or `create_privacy_manager()`, warm reads drop to 1 database round-trip. `clear_cache()` applies only to the local replica. After a batch delete, rename, or epoch cutover, restart every process that holds a `CachingSubjectStore`, call `clear_cache()` on every replica (coordinated invalidation), or wait `ttl_seconds` after pre-change in-flight loads and pending record-returning mutations (such as remote `set_stream_epoch()` or `rename_external_id()`) on other replicas have finished. During that TTL window, retrying a cutover for a superseded epoch on a replica with a stale cache may report success without raising `ValueError` (no epoch is changed or re-activated).

### Epoch cutover, renaming, and tamper detection

An epoch cutover starts a new stream at version 1 anchored to the last valid WORM checkpoint of a halted stream. To cut over a halted pseudonymized stream (`pseudonymize_stream_key=True`), call `StreamInspection.cutover(...)`. Passing `new_stream_key=None` generates `<subject_id>.e<N>` (starting at `.e2` and increasing past existing epochs). The new stream uses the same `<subject_id>` DEK.

When `encrypt_payload=True`, `"epoch_cutover"` stays unencrypted next to `"_enc"` so offline WORM tools can read the anchor. `commit_epoch_cutover(...)` records the active epoch per ledger in `stream_epochs`. Healthy streams for that subject in other ledgers stay untouched.

Calling `erase()` once deletes the `SubjectRecord` and shreds every epoch across every ledger. On `list_streams()` and `verify_all()`, the active epoch shows `external_id`. Retired epochs stay visible under `<subject_id>` or `<subject_id>.e<k>`. Cutting over an erased or unknown subject raises `PrivacyError`.

`PrivacyManager.rename_subject(old_external_id, new_external_id)` changes only `external_id` in `SubjectStore`. It writes no ledger entry. It keeps the same `subject_id`, DEK, `stream_epochs`, and continuous WORM stream chain. It returns `None` if `old_external_id` is missing and raises `ValueError` if `new_external_id` already exists.

A missing DEK in `SubjectStore` means the subject was erased by crypto-shredding:

- Reads by `external_id` return `None` or `[]`.
- Reads with `by_subject_id=True` redact the erased fields. On a typed `Ledger[TModel]`, if the model rejects the redacted dict, the read raises `SubjectShreddedError` with the redacted dict on `.entry`.
- `verify_stream()` and `verify_all()` keep the stream status `"valid"`.

An existing DEK with an AES-GCM failure or AAD mismatch means tampering or corruption. AAD (additional authenticated data) binds ciphertext to its app, ledger, stored stream, and field—not an individual entry version. On verified reads, the signed hash chain checks per-entry integrity separately. In that case, safe reads raise `PrivacyError`. `verify_stream()` and `verify_all()` record `"privacy_decryption_failed"` with `status="tampered"` and continue scanning.

### Rolling out longer notes

`MAX_NOTES_LENGTH` is `4096` characters across `LedgerEntryData`, `LedgerEntry`, `Ledger`, and `verify_chain`. About 3,000 UTF-8 plaintext bytes fit in `notes` after AES-256-GCM encryption, base64url encoding, and the `enc:v1:<subject_id>:` prefix. If encrypted `notes` exceed `4096` characters, the append raises `ValueError`, even through `best_effort_append`.

Upgrade all producer replicas and outbox workers sharing storage, along with `CheckpointReceiver`, `Reconciler`, and WORM verifier tools, before writing `notes` longer than 500 characters or enabling encrypted notes whose stored ciphertext (`enc:v1:...`) can exceed 500 characters. The legacy 500-character limit applies to the stored `notes` string, so even plaintexts over about 314 UTF-8 bytes exceed 500 characters after encryption. Older producer replicas reject those stream heads with `LedgerTamperedError` (`notes_missing_or_invalid`) and block their next append, older outbox workers fail to publish them because `LedgerEntryData.notes` enforces the 500-character limit, older `CheckpointReceiver` instances drop those events with `invalid_event_schema`, older chain verifiers report `notes_missing_or_invalid`, and older `verify_worm_dapr_state` callers raise `StorageUnavailableError` (`Corrupted direct-WORM state event`) while decoding the event.

## Failure modes

Every section below describes one failure mode on its own. You do not need to read earlier chapters to diagnose an incident here. Remember only the three parts of the system: producer services write to a working database, one receiver inspects messages, and WORM storage holds permanent receipts.

![The three system parts and three severity levels across all nine failure modes.](images/12-failure-modes-map.svg)

### Failure mode 1: Unauthenticated or forged message on the message bus

`CheckpointReceiver` records a warning `SecurityIncident` (such as `signature_invalid`, `unauthorized_app_id`, `unauthorized_key_id`, or malformed JSON) with `halted=False` and drops the message. Every real producer signs messages with a private key, and the receiver accepts only keys listed on its allowlist (permitted apps and keys). This alarm means a message arrived on the bus without a valid signature from a permitted key for that application. Two causes produce this alarm: an unauthorized actor sent fake messages to the bus, or an operator rotated keys before updating the allowlist.

![CheckpointReceiver drops forged or unlisted-key messages with a 4 KB warning incident without locking any stream.](images/13-fm1-unauthenticated-message.svg)

No stream locks in WORM, and normal producer services do not stop writing. The receiver caps untrusted incident payloads at 4 KB so that junk traffic cannot fill WORM storage. If a real key rotation caused the drop, the producer entry still sits safely in the producer database.

Take these steps when an unauthenticated or unauthorized incident appears:

1. If you recently rotated a signing key, add the new key identifier to the receiver allowlist file.
2. If a key rotation caused the drop, run `python -m dapr_ledger.reconcile` in `RECONCILE_MODE=verify` mode to re-send unsent entries.
3. If no key rotation occurred, inspect Dapr Pub/Sub permissions and `APP_API_TOKEN` on the receiver.

### Failure mode 2: Message bus delay or lost messages between producer and receiver

`CheckpointReceiver` logs a warning `version_gap_timeout` incident (`halted=False`) and returns `RETRY`, or reconciliation reports `producer_ahead`. In this state, the producer working database holds newer numbered entries (for example up to version 5000) while WORM stops at version 4954. Because WORM receipts form an unbroken chain, the receiver waits for version 4955 before it accepts version 4956 or version 5000. This gap happens when the message bus delays or reorders messages, or when the bus acknowledges messages 4955 to 5000 and crashes before delivery.

![When messages 4955 to 4999 lag or disappear, the receiver requests RETRY until the outbox or pre-start gate re-sends them.](images/14-fm2-message-bus-gap.svg)

Producer services keep accepting new writes normally, and the receiver does not lock the stream in WORM. WORM storage lags behind the producer database until the missing middle versions arrive. If entries failed before reaching the bus, the producer outbox (local send queue) retries them automatically every five seconds.

If the gap remains after one minute, close the gap with these steps:

1. Make sure that the Dapr Pub/Sub broker and `CheckpointReceiver` are running and reachable.
2. Wait one minute for the producer background worker to drain unsent entries from the producer outbox.
3. If the outbox is empty because the broker lost acknowledged messages, run `python -m dapr_ledger.reconcile` to re-publish missing versions.

### Failure mode 3: Recent rows deleted from the producer database before WORM halts

A producer pod raises `LedgerRollbackError`, or the pre-start gate fails with `rollback_detected` while the receiver stream status is still `active`. A stream is the numbered history for one item (such as `alice`), and active pods remember the newest version that they saw. This error means the producer database now ends at an older version (such as version 3) when version 5 already existed. Common causes include an administrator deleting recent database rows, an uncoordinated backup restore, or database reads hitting a lagging replica.

![Pod memory catches missing rows before WORM halts so operators can restore the same stream.](images/15-fm3-unhalted-rollback.svg)

Pods that remember version 5 refuse new writes to `alice` so that they do not create a conflicting version 4. Other streams in the producer database continue working unless the entire database rolled back. Because the receiver has not locked `alice` in WORM yet, you can restore the missing rows cleanly under the same stream name.

Do not start fresh producer pods before restoring, or their startup summary will permanently lock the stream in WORM. Recover the missing rows with these steps:

1. Scale all producer pods for the application to zero replicas immediately.
2. Make sure that the producer database connection reads from the primary node rather than a read replica.
3. Run `python -m dapr_ledger.reconcile` with `RECONCILE_MODE=restore` to copy the missing signed entries from WORM into the producer database.
4. Set the pre-start container back to `RECONCILE_MODE=verify`.
5. Start the producer pods.
6. Audit database administrator logs to find why rows disappeared.

### Failure mode 4: Deleted database rows locked by the receiver (`rollback_detected` halt)

`CheckpointReceiver` logs a critical `rollback_detected` incident (`halted=True`) and writes a halt marker (a permanent lock file) in WORM storage. Every few minutes, live producers send the receiver a signed summary of the newest version stored in the producer database for each stream. The receiver compares that summary against WORM and sees that versions already saved in WORM are now missing from the producer database. This lock fires when someone deletes rows or restores an older database backup while live producer pods are still running.

![A head summary missing saved WORM versions triggers a permanent halt marker in WORM storage.](images/16-fm4-halted-rollback.svg)

The receiver permanently locks that stream name in the current WORM container and drops all future messages for that stream name. Even if you copy the missing rows back into the producer database later, WORM will never unlock a halted stream in place. Other streams that did not lose rows keep working normally.

Recover either the single halted stream or the whole database depending on what rolled back:

1. If an entire database backup was restored, scale all producer pods to zero replicas.
2. Inspect database audit logs to find who deleted rows or restored an older backup.
3. If only one stream halted, run `Reconciler.inspect()` and `StreamInspection.cutover()` to start a new stream name anchored to the last WORM receipt.
4. If you intentionally restored a whole-database backup, rotate `CheckpointReceiver` to new WORM containers with `expected_start_versions` set to `"any"`.

### Failure mode 5: Two different entries exist for the same version (`fork_detected`)

`CheckpointReceiver` logs a critical `fork_detected` incident (`halted=True`) and writes a permanent lock file in WORM, or a producer raises `LedgerRollbackError`. In an intact history, version 4 of stream `alice` can have only one exact content and one digital fingerprint. A fork means WORM holds one valid signed version 4, and a producer signed a different valid version 4 for `alice`. This split happens when rows are deleted from the producer database and a restarted pod writes a new entry reusing the old version. It also happens if two separate deployments share the same application name, stream name, and signing key against one receiver.

![Conflicting entries at version 4 trigger a permanent fork halt and require cutting over to alice-v2.](images/17-fm5-fork-detected.svg)

The receiver permanently locks `alice` in WORM and drops the conflicting entry and every future entry on `alice`. Automated WORM restoration refuses to run on `alice` because overwriting the conflicting database row destroys evidence of the second branch. All other streams in the ledger continue operating without interruption.

Resolve a forked stream by retiring the conflicted stream name and anchoring a new one:

1. If a duplicate deployment shares your production signing key, stop that duplicate deployment immediately.
2. Run `Reconciler.inspect()` (or `dapr-ledger-cli reconcile`) to compare the database entry against the WORM receipt at the forked version.
3. Run `StreamInspection.cutover()` to start a fresh stream name (such as `alice-v2`) anchored to the last accepted WORM receipt.
4. Point application lookups for `alice` to `alice-v2`.
5. Append any needed compensating entries on `alice-v2`.

### Failure mode 6: Existing database row edited in place (`LedgerTamperedError` or `prev_hash_mismatch`)

Safe reads (`get_latest` and `get_history`) or writes (`append`) raise `LedgerTamperedError`, or `CheckpointReceiver` halts the stream with `prev_hash_mismatch`. Every saved entry in the producer database carries a signature and a fingerprint chain linking back to version 1. This error means stored bytes inside the producer database no longer match the signature that the producer originally created. Because the application runtime role has no `UPDATE` permission, this indicates either a privileged administrator edit or storage corruption.

![An edited row in the producer database fails verification while the original receipt stays intact in WORM.](images/18-fm6-edited-row.svg)

The producer refuses safe reads and new writes on that single damaged stream so that it never trusts altered state. All other streams in the database continue serving reads and writes normally. The original, unmodified receipt for that entry remains intact inside WORM storage on the receiver.

Treat in-place database modification as a security or hardware-corruption incident and follow these steps:

1. Revoke all `UPDATE` and `DELETE` permissions on ledger tables so that the runtime role holds only `SELECT` and `INSERT`.
2. Run `Reconciler.inspect()` against WORM to identify the exact version and payload fields that changed in the database.
3. If the receiver stream is halted, run `StreamInspection.cutover()` to move that record to a new stream name.
4. If the receiver stream is still active, scale pods to zero and restore a clean database instance with `RECONCILE_MODE=restore`.

### Failure mode 7: False tamper alarm after key rotation or data-model change

Producer reads or writes raise `LedgerTamperedError` with `unknown_signing_key` or `schema_violation`, while WORM shows zero tampering incidents. When a producer performs a safe read, it inspects every historical signature with public keys and parses entries against its data schema. `unknown_signing_key` happens when a key rotated (or was deleted in Key Vault) and the producer lacks a multi-version key resolver. By default, `SignerKeyResolver` knows only the newest signing key, so pods forget the previous key after a restart. `schema_violation` happens when a new code release adds a required field to the Pydantic model that older saved entries do not have.

![Missing old key resolvers or strict schema changes trigger false tamper alarms even when both databases are intact.](images/19-fm7-false-positive-config.svg)

Neither the producer database nor WORM storage suffered any corruption or data loss, and no stream halted in WORM. Producer pods fail to read or extend older streams until you deploy the missing key resolver or compatible model. Appending new streams that use only the newest key and newest model can still succeed with this wrong configuration.

Do not wipe the database or cut over stream names. Fix the deployment configuration with these steps:

1. For `unknown_signing_key`, pass `AzureKeyVaultKeyResolver` or `LocalPemKeyResolver` to `dapr_ledger.configure()`.
2. If an old Key Vault key was soft-deleted, recover it and set it to disabled instead of deleted.
3. For `schema_violation`, make new fields optional with defaults on the Pydantic model or register versioned schemas (`schema=[(1, ModelV1), (0, ModelV0)]`) so that historical entries parse cleanly.
4. Redeploy the producer pods.

### Failure mode 8: Receiver offline or WORM storage temporarily unreachable

`CheckpointReceiver` returns HTTP 503 on `GET /readyz`, logs `StorageUnavailableError`, and tells Dapr Pub/Sub to `RETRY` incoming messages. The receiver saves permanent receipts in cloud blob storage or locked disk files and fetches public keys to inspect signatures. This outage happens when the receiver restarts, loses network access to WORM storage, or cannot reach Key Vault during a key lookup.

![Producers stay available and queue events in their outbox and message bus while CheckpointReceiver is offline.](images/20-fm8-receiver-offline.svg)

Producer services do not fail, slow down, or block user requests when the receiver is offline. Producers keep signing entries into their own working database and queuing events on the message bus or in their local outbox. No stream halts in WORM because transient storage and key-lookup errors always request a later retry rather than dropping events.

Restore receiver checkpointing without stopping producer traffic:

1. Inspect receiver container logs for cloud storage, filesystem mount, or Key Vault network errors.
2. Restore network or storage access until `GET /readyz` on `CheckpointReceiver` returns HTTP 200.
3. Watch `dapr_ledger_checkpoints_written_total` increase as Dapr Pub/Sub and producer outboxes deliver the queued backlog.

### Failure mode 9: Receiver cursor cache lost or WORM storage altered

Either the receiver loses its mutable cursor folder (`receiver-state`), or offline WORM auditing (`dapr-ledger-cli verify-worm`) reports `valid=False`. The receiver keeps two kinds of data: locked WORM receipts (checkpoints and incidents) and a fast mutable cursor bookmark per stream. Losing the mutable cursor folder is a harmless cache loss as long as the locked WORM receipts survive. By contrast, `valid=False` during `verify-worm` means a saved WORM receipt itself was modified or truncated after the receiver wrote it. WORM alteration can happen only if write-once storage locks (Azure immutability policy or Linux `chattr +a`) were never enabled.

![Offline `verify-worm` separates harmless cursor cache loss from missing write-once storage locks.](images/21-fm9-cursors-vs-worm.svg)

When only mutable cursors disappear, `CheckpointReceiver` automatically rebuilds a deleted stream cursor from WORM the next time an event arrives for that stream or on a single-stream `get_cursor` read (while `list_cursors` still relies on cursor listings and halt markers). If both the producer database and mutable cursors disappear together, HTTP cursor listings look empty even though WORM receipts still exist. If WORM receipts themselves fail signature inspection, auditors can no longer trust the damaged WORM container as intact legal evidence.

Separate a harmless cursor-cache loss from real WORM corruption with these steps:

1. Run `dapr-ledger-cli verify-worm` directly against the WORM blob container or JSONL file using public keys.
2. If `verify-worm` passes and both producer storage and cursors were lost, run reconciliation with `WORM_SOURCE=azure` or `WORM_SOURCE=jsonl`.
3. If `verify-worm` fails, enable write-once retention on new WORM containers and rotate `CheckpointReceiver` to the new generation.

### Mode B (Direct-to-WORM) failure mode mapping and cron alarms

Mode B removes the message broker and `CheckpointReceiver`, so some Mode A failure modes do not apply. The table below maps Failure Modes 1 through 9 to Mode B:

| Failure mode | Behavior in Mode B (Direct-to-WORM) |
|---|---|
| 1. Unauthenticated message on bus | Does not apply (no message bus). WORM container IAM limits who can write blobs. |
| 2. Message bus delay or lost messages | Appears as `producer_ahead` in the cron report. Use `--max-ahead-age` to catch stuck outboxes. |
| 3. Recent rows deleted before WORM halts | Pod memory raises `LedgerRollbackError`, or the next cron run exits with code `2` and `rollback_detected`. |
| 4. Deleted rows locked by receiver | No live halt marker exists. The next cron run exits with code `2` and `rollback_detected`. |
| 5. Fork (`fork_detected`) | The Direct-to-WORM publisher raises `LedgerTamperedError` on conflict. The cron run also exits with code `2`. |
| 6. Edited database row | Safe reads raise `LedgerTamperedError`. The next cron run exits with code `2`. |
| 7. False alarm after key rotation or schema change | Fix the producer key resolver, cron job allowlist, or Pydantic model. Do not wipe storage. |
| 8. Receiver offline or WORM unreachable | Producers keep writing to the database and retry WORM from the outbox. Cron runs return exit code `1` during WORM outages. |
| 9. Cursor cache lost or WORM altered | A lost watermark rebuilds on the next cron run. An altered WORM record causes `--full-verify` to exit with code `2`. |

Three alarms are specific to Mode B scheduled cron jobs.

#### Producer ahead too long (`producer_ahead` past `--max-ahead-age`)

The cron job exits with code `2` when an un-checkpointed producer entry is older than `--max-ahead-age`. Common causes include a WORM outage, invalid producer WORM credentials, or a stopped `BackgroundWorker`. Take these steps:

1. Inspect producer logs for Direct-to-WORM write errors or permission denials.
2. Make sure that `BackgroundWorker` is running in the producer pods.
3. Make sure that the producer can reach the WORM storage account or Dapr state store.
4. Wait for the outbox to drain, then run `dapr-ledger-reconcile` again.

#### Verification watermark missing or cleared

A deleted watermark container, prefix, or file is a harmless cache loss. The next cron run reads each stream from version `1`, inspects the full chain, and writes a new watermark. Take these steps:

1. Allow the next scheduled cron run to finish.
2. If the stream is large, increase the job timeout for that single catch-up run.
3. Restore IAM permissions on the watermark container so that only the cron job identity can delete or overwrite files.

#### Watermark mismatch (`watermark_regression`, `watermark_fork`, or `corrupted_watermark`)

The cron job exits with code `2` when the saved watermark disagrees with WORM storage or fails parsing. Someone altered the watermark store, or someone replaced the WORM container without rotating the watermark. Take these steps:

1. Run `dapr-ledger-reconcile` with `--full-verify` to inspect the full WORM chain.
2. Inspect audit logs for the watermark container or file to identify who changed it.
3. Restrict write access on the watermark store to the cron job identity only.
4. If you intentionally started a new WORM generation, rotate or clear the watermark store for that generation.

### Using `dapr-ledger-ops` (Command Center) for Mode B Day-2 operations

For multi-app Mode B deployments where operators should not use `az` CLI or database shells, run the `dapr-ledger-ops` Command Center alongside (or instead of) external cron jobs. See [Command Center (`dapr-ledger-ops`)](command-center.md) for configuration, RBAC roles, and step-by-step playbooks.

- **Surface external cron runs in the UI**: set `RECONCILE_SAVE_REPORTS=1` on `dapr-ledger-reconcile` jobs (and optionally `RECONCILE_REPORT_CONTAINER` or `RECONCILE_REPORT_DIR`). Run reports persist to the shared `reconcile-state` container (or report directory) and show up alongside optional built-in `OpsScheduler` runs.
- **No-restart cache invalidation (`cache_epoch`)**: after subject rename, GDPR erasure, KEK re-wrap, or pseudonymized epoch cutover, `dapr-ledger-ops` bumps `cache_epoch` in `subjects_meta`. Producer apps configured with `cache_epoch_poll_interval_seconds` (on `create_privacy_manager` / `create_subject_store`) or `epoch_poll_interval_seconds` (on `CachingSubjectStore`) evict stale cached records automatically without restarting pods.
- **Dual-approval subject workflows**: with `OPS_REQUIRE_DUAL_APPROVAL=true` (default), rename, erasure, and KEK re-wrap mutations require a second distinct admin to approve a pending change request (`403` on self-approval/self-rejection). Omit `scheduled_for` to execute immediately on approval, or set a future UTC timestamp for grace periods. All recovery mutations (`restore`, `replay-ahead`, `cutover`, `watermarks/reset`) use plan-then-execute single-use HMAC confirmation tokens and append to the WORM-flushed `ops_audit` trail.

