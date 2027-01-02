# Privacy and crypto-shredding

Immutable WORM streams cannot be edited or deleted when a GDPR deletion request arrives. `dapr-ledger` handles these requests with opt-in crypto-shredding.

Crypto-shredding destroys a subject encryption key so stored personal data becomes unreadable. A subject is a person or account mapped to a random UUID and a dedicated encryption key. Pseudonymization replaces real identifiers with random UUIDs before hashing and signing. A DEK (data encryption key) encrypts personal data for one subject. A KEK (key-encryption key) wraps each DEK before storage.

Use these related guides for deeper reference:

- [Library classes and usage](library-classes-and-usage.md#privacy-crypto-shredding-and-subject-stores): class tables, method names, and a runnable Python example.
- [Operations and failure modes](operations-and-failure-modes.md#personal-data-gdpr-erasure-and-crypto-shredding): operational runbook notes for erasure, roles, and upgrades.
- [ADR 0006](adr/0006-crypto-shredding-via-mutable-subject-store.md): design decisions behind `SubjectStore` and `LocalAesKeyWrapper`.
- [Privacy playground](../playground/privacy/README.md): local MongoDB 8.0 and Dapr Compose walkthrough.

## Key hierarchy and three data zones

`LocalAesKeyWrapper` keeps only KEK bytes in RAM after loading them once at startup. Privacy uses no other key files. ES256 signing keys are separate and only sign ledger entries.

Each subject has its own random 32-byte DEK generated with `os.urandom(32)`. The active KEK wraps that DEK before `SubjectStore` saves it. `PrivacyManager` has no long-lived DEK cache. It queries `SubjectStore` on every read and unwraps DEKs in a temporary dictionary for that single call. After the call finishes, the dictionary is discarded.

The Python `cryptography` library performs all encryption and key wrapping. It uses RFC 3394 AES-256-KW (`aes_key_wrap` and `aes_key_unwrap`) to wrap DEKs. It uses AES-256-GCM (`AESGCM` with 12-byte random nonces and optional AAD) to encrypt personal data.

```mermaid
flowchart LR
    SecretStore["External Secret Store (32-byte KEKs)"] -->|"Loaded once at startup"| RAM["App RAM: LocalAesKeyWrapper (KEKs only)"]
    RAM -->|"AES-256-KW wrap/unwrap"| SubjectStore["Mutable SubjectStore (external_id, subject_id, wrapped DEK, stream_epochs)"]
    SubjectStore -->|"Temporary per-call DEK"| App["PrivacyManager (AES-256-GCM)"]
    App -->|"Opaque UUIDs + ciphertext"| Ledger["Append-only Ledger (ES256 signed)"]
    Ledger -->|"Same UUIDs + ciphertext"| WORM["Immutable WORM Stream (Write-once)"]
```

Crypto-shredding separates data into three distinct zones:

| Data zone | Storage | Mutability | What lives there |
|---|---|---|---|
| Mutable app and `SubjectStore` zone | `*_subjects` table or collection (`PostgresSubjectStore`, `MongoSubjectStore`, `DaprStateSubjectStore`) | `SELECT`, `INSERT`, `UPDATE`, `DELETE` | `subject_id`, `external_id`, KEK-wrapped DEK, per-ledger `stream_epochs`, and normal mutable app tables |
| Append-only ledger zone | `ledger_entries` (and snapshots) | `SELECT`, `INSERT` only | Signed entries with opaque UUIDs, encrypted `notes`, fields, or payloads, hashes, and signatures |
| Immutable WORM stream zone | Locked Azure Blob container, `chattr +a` JSONL, or write-once Dapr state | Write-once (no edits, no deletes) | Checkpoints (Mode A) or Direct-to-WORM `LedgerEntryAppendedEvent` records (Mode B) with the same UUIDs and ciphertext |

## How writing and policies work

Choose a `PrivacyPolicy` preset for each ledger based on what identifies a subject:

- Configuration ledgers (`PrivacyPolicy.config_ledger()`): this preset replaces `actor` with an opaque `subject_id` UUID. It encrypts `notes` under the `actor` subject DEK and keeps the payload readable.
- User ledgers (`PrivacyPolicy.user_ledger(...)`): this preset replaces both `actor` and `stream_key` with opaque UUIDs. It encrypts `notes` and either `encrypt_fields` (top-level or dotted paths) or `encrypt_payload=True`. Those two arguments are mutually exclusive. Because `PrivacyPolicy.user_ledger(...)` defaults to `encrypt_fields=()` and `encrypt_payload=False`, unselected payload fields remain plaintext and readable in immutable ledger and WORM records after subject erasure. List every personal field in `encrypt_fields` or set `encrypt_payload=True`. Before hashing and signing, it replaces `payload[stream_key]` with `subject_id`. With `encrypt_payload=True`, it stores `{"_enc": "enc:v1j:<subject_id>:<b64url>"}`.

Each encrypted value uses one subject DEK. With default `notes_subject="auto"` and `payload_subject="auto"`, ownership uses `"stream"` when `pseudonymize_stream_key=True`. Otherwise, ownership uses `"actor"`.

Do not write a second person's personal data into `notes` on a single-owner stream. Erasing the stream owner shreds all of `notes`. Erasing the other person does not shred it.

`SubjectStore` strips leading and trailing whitespace from `external_id` and rejects empty values. It keeps `external_id` case-sensitive inside one flat namespace. If you have multiple tenants or overlapping IDs (such as customer `42` and staff `42`), add prefixes like `"customer:42"` and `"staff:42"`. You can also use separate `SubjectStore` instances or table prefixes.

## How reading and decryption work

When your app reads an encrypted entry (for example `await ledger.get_latest("alice@example.com")`), decryption runs in six steps. AAD (additional authenticated data) binds ciphertext to its app, ledger, stored stream, and field.

```mermaid
flowchart TD
    Read["get_latest('alice@example.com')"] --> Lookup{"Lookup external_id in SubjectStore"}
    Lookup -->|"Missing (erased)"| ReturnNone["Return None (no ledger read)"]
    Lookup -->|"Found subject_id"| Load["Load entries & verify hash chain + ES256"]
    Load --> Batch["Bulk-fetch SubjectRecords for token IDs (no cache)"]
    Batch --> Unwrap["Unwrap 32-byte DEK in RAM using KEK"]
    Unwrap --> Decrypt["Decrypt AES-256-GCM + inspect AAD"]
    Decrypt -->|"Valid"| Plain["Return plaintext entry"]
    Decrypt -->|"Missing DEK (by_subject_id=True)"| Redact["Return '[REDACTED]' (stream stays valid)"]
    Decrypt -->|"GCM or AAD failure"| Tamper["Raise PrivacyError / mark tampered"]
```

Follow the flow in this order:

1. Look up the stream key. On a pseudonymized ledger, `Ledger` queries `SubjectStore` for `external_id`. If no record exists, a normal read returns `None` (or `[]` for history) without touching ledger storage. Otherwise, `Ledger` reads the active stored key (`subject_id` or `<subject_id>.e<N>`).
2. Read the encrypted entries and inspect integrity first. On safe reads, `Ledger` replays the hash chain and inspects ES256 signatures over the encrypted stored bytes. Hashing and signing happened after encryption.
3. Collect all `subject_id` values in one batch. When `decrypt=True`, `PrivacyManager.unprotect_entries()` inspects only the fields listed in `PrivacyPolicy`. Each token embeds its owner ID (`enc:v1:<subject_id>:<data>` for text or `enc:v1j:<subject_id>:<data>` for JSON). It fetches all needed `SubjectRecord` entries in one bulk query with no cache.
4. Unwrap each DEK in RAM. `LocalAesKeyWrapper.unwrap()` reads the `kw:v1:<key_id>:` prefix, picks the matching KEK in RAM, and unwraps the 32-byte DEK. The unwrapped DEK stays in a temporary dictionary only for this call.
5. Decrypt each token with AES-256-GCM and AAD. When `bind_aad=True` (the default), `PrivacyManager` rebuilds `dapr-ledger:v1:<app_id>:<ledger_id>:<stored_stream_key>:notes`, `:payload`, or `:payload.<field>`. AAD binds ciphertext to the app, ledger, stored stream, and field—not an individual entry version. Ciphertext moved from another app, ledger, stored stream, or field fails decryption. On verified reads, the signed hash chain checks per-entry integrity separately. It also maps `actor`, `stream_key`, and `payload[stream_key]` back to `external_id`.
6. Handle erased records or decryption failures. A missing DEK means crypto-shredding. Auditor reads (`by_subject_id=True`) replace erased fields with `"[REDACTED]"`, and `verify_stream()` and `verify_all()` keep status `"valid"`. On a typed `Ledger[TModel]`, if the model rejects the redacted dict, the read raises `SubjectShreddedError` with the redacted dict on `.entry`. An existing DEK with an AES-GCM or AAD failure means tampering. Safe reads raise `PrivacyError`, and `verify_stream()` and `verify_all()` record `"privacy_decryption_failed"` with `status="tampered"`. Passing `decrypt=False` skips decryption and returns raw ciphertext.

## Optional subject caching with CachingSubjectStore

By default, `create_subject_store()` and `create_privacy_manager()` use no cache. Single-stream reads reuse the `SubjectRecord` fetched during stream-key resolution for that single call. When the stream owner is also the actor, a warm uncached `get_latest()` takes 2 database round-trips instead of 3.

Apps that want fewer `SubjectStore` round-trips can opt in to `CachingSubjectStore`. Pass `cache_ttl_seconds` and optional `cache_max_entries` to `create_subject_store()` or `create_privacy_manager()`. You can also wrap any `SubjectStore` directly with `CachingSubjectStore(inner, ttl_seconds=300.0, max_entries=10_000)`.

`CachingSubjectStore` caches `SubjectRecord` objects, not plaintext DEKs. `PrivacyManager` stays stateless and `LocalAesKeyWrapper` unwraps each wrapped DEK in RAM for each call. These rules apply:

- `ttl_seconds` is finite and positive (default `300.0`). Expiry happens lazily on read from load time with no sliding refresh.
- `max_entries` bounds memory with LRU eviction (default `10_000`).
- Negative lookups (`None` misses) are never cached.
- `get_or_create()` returns fresh cache hits without querying the inner store.
- `get_many_by_subject_ids()` fetches only missing or expired IDs.
- Local calls to `delete_by_external_id()`, `delete_by_subject_id()`, `rename_external_id()`, and `set_stream_epoch()` evict or update the local cache at once.
- Call `clear_cache()` to drop all cached entries and prevent in-flight reads from repopulating the cache. It does not cancel those reads or discard records returned to their callers.

After a batch delete, rename, or epoch cutover, other replicas can still serve stale `SubjectRecord` entries unless cross-replica invalidation is enabled. Pass `cache_epoch_poll_interval_seconds=5.0` (with `cache_ttl_seconds`) to `create_subject_store()` or `create_privacy_manager()`, or pass `epoch_poll_interval_seconds=5.0` directly to `CachingSubjectStore(...)`. The store polls the monotonic `cache_epoch` counter in `subjects_meta` (`<subjects_collection>_meta` on MongoDB, `<table_prefix>_subjects_meta` on PostgreSQL) and calls `clear_cache()` automatically whenever a remote admin action or `dapr-ledger-ops` calls `bump_cache_epoch()`. Without epoch polling, restart every process that holds a `CachingSubjectStore`, call `clear_cache()` on each replica after the change commits, or wait `ttl_seconds` after pre-change reads and pending record-returning mutations finish.

## Rich queries and aggregations on encrypted ledgers

Ledgers are built for tamper-evident append and per-stream replay. When your app needs rich queries or aggregations, choose one of two patterns:

1. Mutable read model: for queries that filter or sort by personal data, project decrypted fields into a normal mutable table or collection. Delete the user row during GDPR erasure.
2. Direct aggregation on `encrypt_fields` ledgers: for sums and counts over non-personal fields, query the ledger table or collection directly. Use `await ledger.lookup_stream_keys(external_id)` to resolve every stored epoch key for a user. On pseudonymized streams (`pseudonymize_stream_key=True`), it returns `()` if unknown or erased, or `(subject_id, f"{subject_id}.e2", ...)` in oldest-to-newest order (after explicit forward epoch skips, candidate intermediate `.e<k>` keys are included and safely match zero rows). Without stream-key pseudonymization—including policies that encrypt fields under the actor—it returns `(clean_stream_key(external_id),)` without querying `SubjectStore`. Pass those keys to SQL `ANY(%s)` or MongoDB `$in`.

When you also need encrypted fields in the query results, pass the returned rows, MongoDB compact documents (`sk`, `v`, `p`, `act`, `n`), or `StoredLedgerEntry` objects to `await ledger.decrypt_raw_entries(docs)`. The helper normalizes compact keys, bulk-decrypts policy fields in one `SubjectStore` batch, redacts erased subjects, and raises `PrivacyError` on AES-GCM or AAD corruption.

When `bind_aad=True`, partial projections must include `stream_key` (or `sk`). On multi-epoch results, active epoch documents restore `stream_key` to `external_id`, while retired epoch documents keep their full stored stream key including any epoch suffix (for example, `<subject_id>` or `<subject_id>.e2`) so consumers can distinguish epochs. `decrypt_raw_entries()` does not inspect hash chains or ES256 signatures.

## Erasing, renaming, and epoch cutover

Crypto-shredding deletes only one subject row in `SubjectStore`. KEK rotation adds a new KEK in RAM without touching old ledger entries or WORM checkpoints.

```mermaid
flowchart LR
    subgraph Shred["Crypto-Shredding (Alice)"]
        DelAlice["Delete Alice row in SubjectStore"] --> AliceGone["Alice DEK gone forever"]
        AliceGone --> AliceUnreadable["Alice ledger + WORM unreadable"]
        AliceGone --> BobOK["Bob stays readable"]
        AliceGone --> ChainOK["All hash chains stay valid"]
    end
    subgraph Rotate["KEK Rotation (v1 to v2)"]
        RAM2["RAM holds v1 and v2 (active=v2)"] --> NewSub["New subjects: kw:v1:v2:"]
        RAM2 --> OldSub["Old subjects: kw:v1:v1: still unwrap"]
    end
```

Three operations manage the subject lifecycle:

- Erasure: `erase(external_id)` and `erase_by_subject_id(subject_id)` delete the `SubjectRecord` and DEK from `SubjectStore`, shredding every ledger and epoch for that subject. With the default uncached store, erasure takes effect immediately across all replicas because `PrivacyManager` has no cache (reads already in progress can still return plaintext if they fetched the record before erasure completed). With opt-in `CachingSubjectStore`, other replicas can retain the erased subject's wrapped DEK until invalidation (via `cache_epoch` polling) or expiry; see [Optional subject caching with CachingSubjectStore](#optional-subject-caching-with-cachingsubjectstore).
- Renaming: `rename_subject(old_external_id, new_external_id)` updates only `external_id` in `SubjectStore`. It writes no ledger entry and preserves the same `subject_id`, DEK, `stream_epochs`, and continuous WORM stream chain. It returns `None` if `old_external_id` is missing and raises `ValueError` if `new_external_id` already exists.
- Epoch cutover: an epoch cutover starts a new stream at version 1 anchored to the last valid WORM checkpoint of a halted stream. Call `StreamInspection.cutover(new_stream_key=None)` on a halted pseudonymized stream to generate `<subject_id>.e<N>` under the same DEK. With `encrypt_payload=True`, `"epoch_cutover"` stays unencrypted next to `"_enc"` so offline WORM tools can read the anchor. `commit_epoch_cutover(...)` updates `stream_epochs` for that ledger only. Cutting over an erased or unknown subject raises `PrivacyError`.

On `list_streams()` and `verify_all()`, the active epoch shows `external_id`. Retired epochs stay visible under `<subject_id>` or `<subject_id>.e<k>`.

For production teams that want rename, erasure, and KEK re-wrapping removed from business apps, run [`dapr-ledger-ops`](command-center.md). With `OPS_REQUIRE_DUAL_APPROVAL=true` (default), operators submit immediate or scheduled change requests (`scheduled_for`) that require a second distinct admin to approve. Pending rename requests encrypt `new_external_id` under the subject's own DEK (`by_subject_id=True`, AAD-bound to `app_id` and `request_id`), hide it from API responses, and scrub it on every terminal state (`executed`, `failed`, `rejected`, `cancelled`, `expired`), while `ops_audit` logs only opaque `subject_id` UUIDs.

## Storing KEKs in Azure Key Vault and rotating them

Each KEK is 32 cryptographically random bytes (256 bits) for AES-256. Because Azure Key Vault Secrets stores UTF-8 text instead of raw binary, encode those 32 bytes as base64 (44 characters) when you save the secret. Decode them back to 32 bytes when your app starts.

Generate and store the secret with Azure CLI:

```bash
KEK_V1=$(openssl rand -base64 32)
az keyvault secret set \
  --vault-name my-vault \
  --name privacy-kek-v1 \
  --value "$KEK_V1"
```

You can load that secret into `LocalAesKeyWrapper` at startup in three ways:

- Azure Container Apps secret references: point an app secret at `privacy-kek-v1` using Managed Identity and expose it as an environment variable such as `PRIVACY_KEK_V1`. Pass `base64.b64decode(os.environ["PRIVACY_KEK_V1"])` to `LocalAesKeyWrapper`. This needs no extra Python package.
- Dapr Secret Store: configure the `secretstores.azure.keyvault` component, which is stable since Dapr 1.0 and supported on Azure Container Apps. Fetch `privacy-kek-v1` from the local Dapr sidecar at startup and base64-decode it.
- Python SDK (`azure-keyvault-secrets`): `dapr-ledger[azure]` installs `azure-identity` and `azure-keyvault-keys` for ES256 signing, not `azure-keyvault-secrets`. Install `azure-keyvault-secrets` separately and load the secrets at startup:

```python
import base64
from azure.identity import DefaultAzureCredential
from azure.keyvault.secrets import SecretClient
from dapr_ledger import LocalAesKeyWrapper

credential = DefaultAzureCredential()
client = SecretClient(vault_url="https://my-vault.vault.azure.net/", credential=credential)

keys = {
    "v1": base64.b64decode(client.get_secret("privacy-kek-v1").value),
    # Add "v2" here during rotation:
    # "v2": base64.b64decode(client.get_secret("privacy-kek-v2").value),
}
wrapper = LocalAesKeyWrapper(keys=keys, active_key_id="v1")
```

Do not use `NoopKeyWrapper` in production. It logs a warning and stores plaintext DEKs without encryption.

### Rotating a KEK from `v1` to `v2`

Every wrapped DEK in `SubjectStore` starts with `kw:v1:<key_id>:`. Rotate from `v1` to `v2` with these steps:

1. Create a new 32-byte base64 secret (`privacy-kek-v2`) in Azure Key Vault.
2. First deploy all replicas with both keys (`LocalAesKeyWrapper(keys={"v1": old_kek, "v2": new_kek}, active_key_id="v1")`) while keeping `active_key_id="v1"`.
3. Only after every replica has both keys loaded, switch `active_key_id="v2"` and redeploy or restart your pods so new subjects wrap under `v2`.
4. Inventory existing subjects and run resumable CAS batch re-wrapping with `dapr_ledger.privacy_admin` (or via the `dapr-ledger-ops` Command Center UI/API):
   - `await get_kek_inventory(store)` counts wrapped DEKs per `key_id` prefix without unwrapping.
   - `await rewrap_subject_deks(store, wrapper, source_key_id="v1", batch_size=200, dry_run=False)` re-wraps one batch to `wrapper.active_key_id` using CAS conflict detection and reports `remaining_source_count`.
   - Call `await bump_cache_epoch(store)` after re-wrapping batches (handled automatically by `dapr-ledger-ops`) so polling `CachingSubjectStore` replicas refresh.
5. Keep `v1` in `keys` until `get_kek_inventory()` reports zero `v1`-wrapped subjects (all erased or re-wrapped).

You never re-encrypt ledger entries or WORM checkpoints during KEK rotation. Those records use each subject DEK, not the KEK. Changing `active_key_id` wraps only newly created subjects under `v2`. `dapr-ledger` does not re-wrap existing `v1` rows automatically and does not hot-reload KEKs at runtime. Remove `v1` from `keys` only after every `v1` subject is erased or re-wrapped. Removing `v1` early causes `PrivacyError` (`Unknown KEK key_id: 'v1'`).

### Hardening Azure Key Vault and offline KEK backups

Azure replicates Key Vault across availability zones and a paired region. Protect your KEK secrets with these five settings:

1. Set soft-delete retention to 90 days.
2. Turn on purge protection so nobody can permanently delete a secret early.
3. Add a `CanNotDelete` Azure resource lock on the vault.
4. Grant application identities only the `Key Vault Secrets User` role.
5. Alert on every `SecretDelete` event in Azure Monitor.

Three risks remain even with those settings: an unnoticed deletion expires after 90 days, an Azure subscription can close, or you can migrate off Azure. Store one encrypted offline copy of each 32-byte KEK outside Azure. Keeping an offline KEK backup does not weaken GDPR crypto-shredding. Crypto-shredding deletes each subject DEK from `SubjectStore`, not the KEK.

## Database roles, backup retention, and rollout

Keep your runtime database role append-only on ledger tables and collections. Grant `DELETE` and `UPDATE` only on the mutable `*_subjects` table or collection:

- PostgreSQL: run `PostgresLedgerStorage.grant_append_only_role_sql(role_name, schema=..., table_prefix=...)` for ledger tables. That grants `SELECT` and `INSERT` on entries and snapshots, and `UPDATE` without `DELETE` on heads and cursors. Run `PostgresSubjectStore.grant_role_sql(role_name, schema=..., table_prefix=...)` to grant `SELECT`, `INSERT`, `UPDATE`, and `DELETE` only on `"{schema}"."{table_prefix}_subjects"`.
- MongoDB: run `MongoLedgerStorage.grant_append_only_role_js(role_name, database=..., ledger_ids=...)` for ledger collections. Run `MongoSubjectStore.grant_role_js(role_name, database=..., collection=...)` to grant `find`, `insert`, `update`, and `remove` only on the subjects collection.

Deleting a `SubjectRecord` finishes GDPR erasure only after every backup copy expires. A WAL (write-ahead log) is a database log of recent changes used for recovery. PITR (point-in-time recovery) restores a database from backups and WAL files to an earlier time. Match `SubjectStore` backups, WAL archives, and PITR windows to your erasure SLA. If audit backups must stay longer than your erasure window, isolate `SubjectStore` in its own schema, database, or table prefix with shorter retention.

`MAX_NOTES_LENGTH` is `4096` characters across `LedgerEntryData`, `LedgerEntry`, `Ledger`, and `verify_chain`. About 3,000 UTF-8 plaintext bytes fit in `notes` after AES-256-GCM encryption, base64url encoding, and the `enc:v1:<subject_id>:` prefix. If encrypted `notes` exceed `4096` characters, the append raises `ValueError`, even through `best_effort_append`.

Upgrade all producer replicas and outbox workers sharing storage, along with `CheckpointReceiver`, `Reconciler`, and WORM verifier tools, before writing `notes` longer than 500 characters or enabling encrypted notes whose stored ciphertext (`enc:v1:...`) can exceed 500 characters. The legacy 500-character limit applies to the stored `notes` string, so even plaintexts over about 314 UTF-8 bytes exceed 500 characters after encryption. Older producer replicas reject those stream heads with `LedgerTamperedError` (`notes_missing_or_invalid`) and block their next append, older outbox workers fail to publish them because `LedgerEntryData.notes` enforces the 500-character limit, older `CheckpointReceiver` instances drop those events with `invalid_event_schema`, older chain verifiers report `notes_missing_or_invalid`, and older `verify_worm_dapr_state` callers raise `StorageUnavailableError` (`Corrupted direct-WORM state event`) while decoding the event.
