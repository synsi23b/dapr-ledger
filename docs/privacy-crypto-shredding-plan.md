# PII / GDPR Crypto-Shredding Implementation Plan

> **Starting repo state:** branch `dev`, clean working tree at `HEAD == origin/dev == 11abbab`.
> **Status:** Design approved; **not yet implemented**. Pick up from Step 1 below after confirming whether to include optional Step 3b (`AzureKeyVaultKeyWrapper`).

---

## KEK Wrapping: `AzureKeyVaultKeyWrapper` vs. `LocalAesKeyWrapper`

Because `dapr-ledger[azure]` already includes `azure-keyvault-keys` and `azure-identity` (`pyproject.toml`), adding an `AzureKeyVaultKeyWrapper` requires **zero new dependencies**. However, there are concrete operational trade-offs compared to wrapping DEKs locally with a KEK loaded from a secret store:

| Aspect | **Option A: `LocalAesKeyWrapper` + KEK loaded from Key Vault Secret / Dapr Secret at startup** | **Option B: `AzureKeyVaultKeyWrapper` (`RSA-OAEP-256` `wrap_key` / `unwrap_key`)** |
|---|---|---|
| **Key Vault key needed** | Just a 32-byte secret in Key Vault / Kubernetes / Dapr Secret Store | Requires a **dedicated RSA key** (`RSA-2048/3072/4096`) in Key Vault — **you cannot reuse the EC P-256 signing key** (EC keys don't wrap), and AES `A256KW` is Managed-HSM-only (~$4+/hr), not Standard Key Vault |
| **Where KEK lives** | In pod RAM (same trust boundary as DB credentials) | Private KEK **never leaves Key Vault**; every wrap/unwrap is RBAC-gated (`Key Vault Crypto User`) and logged in Key Vault audit logs |
| **Latency & throughput** | Sub-microsecond local AES-256-KW, 0 network RTT, immune to Key Vault rate limits | **20–100 ms HTTP RTT per cache miss**; subject to Key Vault throttling (~2,000 RSA ops / 10s per vault) and per-operation pricing. High-cardinality `list_streams()` or cold starts require a **bounded TTL DEK cache** (e.g. 1,024 entries / 300s TTL) |
| **Availability** | Reads/writes keep working even if Key Vault has a brief outage | Cache misses fail if Key Vault is unreachable |
| **KEK rotation** | Supported via keyring (`active_key_id` + historical `keys` map); re-wrap optional | Native via Key Vault key versions: embed the wrapping `key_id` URL in each wrapped blob so new subjects use the latest version while old blobs unwrap against their original version |
| **GDPR erasure vs. cache** | No cache needed (unwrap is instant), so erasure is immediate across all replicas | With a 60–300s DEK cache, other pod replicas may retain a shredded DEK in RAM until TTL expires (negligible vs. GDPR's 30-day SLA; calling pod evicts immediately) |

**Open decision / recommendation:** Implement `KeyWrapper` + `LocalAesKeyWrapper` (with multi-key rotation support) in core `src/dapr_ledger/privacy.py` regardless. Add `AzureKeyVaultKeyWrapper` in a small optional adapter module (`src/dapr_ledger/privacy_azure.py`, since `src/dapr_ledger/azure.py` is already at 770/800 SLOC) **only if** your threat model specifically requires the KEK private key to stay inside the Key Vault HSM/software boundary and you're happy provisioning a separate RSA KEK + using the bounded TTL DEK cache. Both implement the exact same 2-method `KeyWrapper` protocol, so you can start with Option A and swap to Option B with zero code changes to your app.

---

## Locked-in Design Decisions

1. **`MAX_NOTES_LENGTH = 4096`** (raised from `500`), shared as one constant across validation, writes, and verification (~3,000 UTF-8 plaintext bytes fit comfortably after AES-256-GCM + base64url + envelope overhead).
2. **Transparent, opt-in per-ledger privacy** via `PrivacyManager` (configured once on `LedgerRuntime` / `Ledger`) + per-ledger `PrivacyPolicy` (`.config_ledger()`, `.user_ledger(...)`, or explicit knobs). App code passes plaintext and receives plaintext; `ledger_entries`, Pub/Sub, `SecurityIncident.raw_event`, and WORM store only pseudonymous UUIDs + authenticated ciphertext.
3. **Storage reuse:** Dedicated mutable `SubjectStore` adapters for all four `LedgerStorage` backends (`PostgresLedgerStorage`, `MongoLedgerStorage`, `DaprStateLedgerStorage`, `InMemoryLedgerStorage`) via `create_subject_store(storage)` / `create_privacy_manager(storage, ...)` so the app needs no extra infrastructure, while preserving strict least-privilege DB permissions (`DELETE` granted *only* on the subjects table/collection).
4. **Same-DEK external helpers:** `PrivacyManager` exposes standalone `encrypt_text` / `decrypt_text`, `encrypt_value` / `decrypt_value`, `encrypt_fields` / `decrypt_fields`, `encrypt_payload` / `decrypt_payload`, `erase` / `erase_by_subject_id`, and `rename_subject` using the exact same per-subject DEKs.
5. **Typed `Ledger[TModel]` on shredded entries:** Normal app reads by username return `None` once erased. Direct reads by raw UUID verify the chain on stored ciphertext, attempt `model_validate` on the redacted dict (succeeds if shredded fields are `str` or `Optional`), and otherwise raise `SubjectShreddedError` carrying the verified redacted dict on `.entry`. `verify_stream()`, `list_streams()`, `verify_all()`, and `decrypt=False` reads always succeed without raising.
6. **Erased `actor` / `stream_key`:** No extra redaction string—keep the opaque `subject_id` UUID directly once the mapping is deleted.

---

## Step 1: Raise `MAX_NOTES_LENGTH` to `4096` and add privacy errors

- **`src/dapr_ledger/models.py`:**
  - Export `MAX_NOTES_LENGTH: Final = 4096`.
  - Replace hardcoded `max_length=500` on `LedgerEntryData.notes` (line 65) and `LedgerEntry.notes` (line 178) with `max_length=MAX_NOTES_LENGTH`.
- **`src/dapr_ledger/ledger.py`:**
  - Import `MAX_NOTES_LENGTH` from `dapr_ledger.models` and use it in `Ledger._prepare_append_inputs` (line 365; both for plaintext non-empty check and final post-encryption length check).
- **`src/dapr_ledger/verification.py`:**
  - Import `MAX_NOTES_LENGTH` and replace `len(raw_notes) > 500` (line 420) with `len(raw_notes) > MAX_NOTES_LENGTH`.
- **`src/dapr_ledger/errors.py`:**
  - Add `PrivacyError(LedgerError)` (invalid key wrapper output, corrupted ciphertext, AAD mismatch, or invalid privacy configuration).
  - Add `SubjectShreddedError(PrivacyError)` storing `stream_key: str`, `version: int | None`, `shredded_subject_ids: tuple[str, ...]`, and `entry: dict[str, Any]` (the verified entry with redacted fields), raised only when a typed `Ledger[TModel]` cannot `model_validate` a verified shredded entry.
- Update any existing tests asserting `500`-char rejection on `notes` (search with `rg "501|500" tests/`).

---

## Step 2: Core privacy engine — `src/dapr_ledger/privacy.py` (`CORE_MODULES`)

*(Must NOT import any adapter or reference modules — see `tests/test_imports.py`.)*

### 1. Data models & policy
- `SubjectRecord` (`@dataclass(frozen=True, slots=True)`): `subject_id: str`, `external_id: str`, `wrapped_dek: bytes`.
- `PrivacyPolicy` (`@dataclass(frozen=True, slots=True)`):
  - `pseudonymize_actor: bool = True`
  - `pseudonymize_stream_key: bool = False`
  - `encrypt_notes: bool = True`
  - `notes_subject: Literal["auto", "actor", "stream"] = "auto"` (`"auto"` resolves to `"stream"` when `pseudonymize_stream_key=True`, else `"actor"`)
  - `encrypt_fields: tuple[str, ...] = ()` (supports exact top-level keys and dotted nested paths like `"contact.email"`)
  - `encrypt_payload: bool = False` (mutually exclusive with non-empty `encrypt_fields`; encrypts entire payload into `{"_enc": "enc:v1j:<subject_id>:<b64url>"}`)
  - `payload_subject: Literal["auto", "actor", "stream"] = "auto"` (`"auto"` resolves to `"stream"` when `pseudonymize_stream_key=True`, else `"actor"`)
  - `redacted_text: str = "[REDACTED]"`
  - `redacted_value: Any = "[REDACTED]"`
  - `bind_aad: bool = True`
  - Validation in `__post_init__`: reject `encrypt_payload=True` together with `encrypt_fields`; reject `notes_subject="stream"` or `payload_subject="stream"` when `pseudonymize_stream_key=False`; reject empty/invalid field paths; normalize `encrypt_fields` to `tuple[str, ...]`.
  - Convenience constructors:
    - `PrivacyPolicy.config_ledger(*, encrypt_notes: bool = True, redacted_text: str = "[REDACTED]") -> PrivacyPolicy`
    - `PrivacyPolicy.user_ledger(*, encrypt_notes: bool = True, encrypt_fields: Sequence[str] = (), encrypt_payload: bool = False, redacted_text: str = "[REDACTED]", redacted_value: Any = "[REDACTED]") -> PrivacyPolicy`
  - Helper property `transforms_payload -> bool` (`pseudonymize_stream_key or encrypt_payload or bool(encrypt_fields)`).

### 2. Key wrapping (`KeyWrapper` protocol + `LocalAesKeyWrapper`)
- `KeyWrapper` (`Protocol`):
  - `async def wrap(self, plaintext_dek: bytes) -> bytes`
  - `async def unwrap(self, wrapped_dek: bytes) -> bytes`
- `LocalAesKeyWrapper`:
  - Accepts `key: bytes | None = None` (single 32-byte AES-256 KEK, default `key_id="default"`) OR `keys: Mapping[str, bytes]` + `active_key_id: str` for zero-downtime KEK rotation.
  - Uses `cryptography.hazmat.primitives.keywrap.aes_key_wrap` / `aes_key_unwrap` (RFC 3394, zero new deps).
  - Stores wrapped bytes as `b"kw:v1:" + active_key_id.encode("ascii") + b":" + wrapped_bytes` (validating `key_id` matches `[A-Za-z0-9._-]{1,64}`), so `unwrap()` looks up the exact wrapping KEK by `key_id`.

### 3. Storage protocol (`SubjectStore`) + `InMemorySubjectStore`
- `SubjectStore` (`Protocol`):
  - `async def ensure_indexes(self) -> None`
  - `async def get_or_create(self, external_id: str, make_record: Callable[[], Awaitable[SubjectRecord]]) -> SubjectRecord` *(Concurrency-safe: only persists if `external_id` does not yet exist; on race, returns the winning existing record.)*
  - `async def get_by_external_id(self, external_id: str) -> SubjectRecord | None`
  - `async def get_by_subject_id(self, subject_id: str) -> SubjectRecord | None`
  - `async def get_many_by_subject_ids(self, subject_ids: Collection[str]) -> dict[str, SubjectRecord]` *(Bulk read to prevent N+1 in `get_history`, `list_streams`, `verify_all`.)*
  - `async def rename_external_id(self, old_external_id: str, new_external_id: str) -> SubjectRecord | None` *(Atomic update preserving `subject_id` + `wrapped_dek`; raises `ValueError` if `new_external_id` already exists.)*
  - `async def delete_by_external_id(self, external_id: str) -> str | None` *(Returns deleted `subject_id` or `None`.)*
  - `async def delete_by_subject_id(self, subject_id: str) -> bool`
- `InMemorySubjectStore`: implements `SubjectStore` with `asyncio.Lock` and dual dicts (`_by_subject_id`, `_by_external_id`), usable directly in unit tests and dev.

### 4. Ciphertext token format & `PrivacyManager`
- **AES-256-GCM** (`cryptography.hazmat.primitives.ciphers.aead.AESGCM`) with random 12-byte `os.urandom(12)` nonce and 16-byte auth tag:
  - Text token (for `notes` and `encrypt_text`): `enc:v1:<subject_id>:<b64url_nopad(nonce || ct || tag)>`
  - JSON-typed value token (for `encrypt_value`, `encrypt_fields`, `encrypt_payload`): `enc:v1j:<subject_id>:<b64url_nopad(nonce || ct || tag)>` (uses compact UTF-8 JSON `json.dumps(val, separators=(",", ":"), ensure_ascii=False)` so `int`/`bool`/`float`/`list`/`dict`/`None`/`str` round-trip with exact Python types).
  - Helpers: `is_encrypted_token(value: Any) -> bool` and `parse_token_subject_id(token: str) -> str | None`.
- **AAD construction:**
  - Inside `Ledger`: `f"dapr-ledger:v1:{app_id}:{ledger_id}:{stored_stream_key}:{field_path}".encode("utf-8")` (never includes `version` or plaintext username).
  - Outside `Ledger`: optional `aad: str | bytes | None = None`.
  - If DEK exists but GCM decryption/tag verification fails (wrong AAD or corrupted ciphertext), raise `PrivacyError` (do NOT silently redact — distinguish tamper/corruption from erasure).
- **`PrivacyManager`:**
  - `__init__(self, store: SubjectStore, *, key_wrapper: KeyWrapper | None = None, dek_cache_size: int | None = 1024, dek_cache_ttl_seconds: float | None = 300.0, clock: Callable[[], float] = time.monotonic)`
  - Logs a warning if `key_wrapper is None`.
  - Optional bounded TTL DEK cache (`BoundedLRUMap` from `src/dapr_ledger/_internal.py`, storing `(plaintext_dek, expires_at)`), evicted immediately on `erase()` / `erase_by_subject_id()`.
  - **Subject lifecycle methods:**
    - `ensure_indexes()`
    - `resolve_subject_id(external_id: str) -> str` (get-or-create UUIDv4 + 32-byte DEK)
    - `lookup_subject_id(external_id: str) -> str | None` (read-only, never creates)
    - `lookup_external_id(subject_id: str) -> str | None` (read-only)
    - `erase(external_id: str) -> bool`
    - `erase_by_subject_id(subject_id: str) -> bool`
    - `rename_subject(old_external_id: str, new_external_id: str) -> str | None`
  - **External & internal crypto helpers** (all accept `subject: str` as external ID by default, or `by_subject_id=True` for raw UUIDs):
    - `encrypt_text(subject, plaintext, *, by_subject_id=False, aad=None) -> str`
    - `decrypt_text(token, *, aad=None, redacted="[REDACTED]") -> str` *(Passes through non-token strings unchanged so plain and encrypted values coexist cleanly.)*
    - `encrypt_value(subject, value, *, by_subject_id=False, aad=None) -> str`
    - `decrypt_value(token, *, aad=None, redacted="[REDACTED]") -> Any`
    - `encrypt_fields(subject, data, fields, *, by_subject_id=False, aad_prefix=None) -> dict[str, Any]`
    - `decrypt_fields(data, fields=None, *, aad_prefix=None, redacted="[REDACTED]") -> dict[str, Any]` *(Deep-copies/clones only mutated branches; uses bulk `get_many_by_subject_ids` across all tokens found in the dict.)*
    - `encrypt_payload(subject, payload, *, by_subject_id=False, aad=None) -> dict[str, Any]` (`{"_enc": token}`)
    - `decrypt_payload(envelope, *, aad=None, redacted="[REDACTED]") -> dict[str, Any] | Any`
  - **Internal batch helpers for `Ledger`:**
    - `protect_entry_inputs(...)` (single write transform: resolves actor/stream UUIDs, rewrites `payload[stream_key]` if pseudonymized, encrypts `notes` & payload/fields with bound AAD)
    - `unprotect_entries(...)` (batch-fetches all unique `subject_id`s referenced in `stream_key`, `actor`, `notes`, and payload tokens via **one** `store.get_many_by_subject_ids(...)` call, unwraps needed DEKs with cache, decrypts/reverse-maps, and tracks `shredded_subject_ids` per entry).

---

## Step 3: Storage-backed `SubjectStore` adapters — `src/dapr_ledger/privacy_stores.py` (`ADAPTER_MODULES`)

Keep existing storage modules (`src/dapr_ledger/postgres.py`, `src/dapr_ledger/mongo.py`, `src/dapr_ledger/dapr_state.py`, `src/dapr_ledger/testing.py`) untouched or near-zero diff so all stay well below `MAX_FILE_SLOC = 800`.

### 1. `PostgresSubjectStore`
- Accepts `storage: PostgresLedgerStorage | None = None`, or standalone `conninfo` / `pool`, plus `schema="public"`, `table_prefix="dapr_ledger"`, `auto_create_tables=True`.
- Static `schema_ddl(schema=..., table_prefix=...)` creating:
  ```sql
  CREATE TABLE IF NOT EXISTS "{schema}"."{table_prefix}_subjects" (
    subject_id TEXT PRIMARY KEY,
    external_id TEXT UNIQUE NOT NULL,
    wrapped_dek BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );
  ```
- `get_or_create`: `INSERT INTO ... VALUES (%s, %s, %s) ON CONFLICT (external_id) DO NOTHING RETURNING subject_id, external_id, wrapped_dek`; if 0 rows returned, `SELECT ... WHERE external_id = %s` (concurrency-safe under concurrent first writes).
- `get_many_by_subject_ids`: `SELECT subject_id, external_id, wrapped_dek FROM ... WHERE subject_id = ANY(%s)`.
- `rename_external_id`: `UPDATE ... SET external_id = %s WHERE external_id = %s RETURNING ...` (mapping `UniqueViolation` → `ValueError`).
- `delete_by_external_id` / `delete_by_subject_id`: `DELETE FROM ... WHERE ... RETURNING subject_id`.
- Note on lazy DEK creation: pass `make_record` so `wrap()` isn't called unnecessarily if a quick `SELECT` hits first, or only runs on cache/DB miss.

### 2. `MongoSubjectStore`
- Accepts `storage: MongoLedgerStorage | None = None` (reusing `storage._db` and `storage._auto_create_indexes`) or standalone `database: Any`, plus `collection: str = "dapr_ledger_subjects"`.
- `ensure_indexes()`: creates unique indexes on `external_id` and `subject_id`.
- `get_or_create`: fast `find_one({"external_id": external_id})`, and on miss atomic `find_one_and_update({"external_id": external_id}, {"$setOnInsert": {...}}, upsert=True, return_document=ReturnDocument.AFTER)` (storing `wrapped_dek` as `bytes` / BSON Binary).
- `get_many_by_subject_ids`: `find({"subject_id": {"$in": list(ids)}}).to_list()`.
- `rename_external_id`: `find_one_and_update({"external_id": old}, {"$set": {"external_id": new}}, return_document=ReturnDocument.AFTER)` (mapping `DuplicateKeyError` → `ValueError`).
- `delete_by_external_id` / `delete_by_subject_id`: `find_one_and_delete` / `delete_one`.

### 3. `DaprStateSubjectStore`
- Accepts `storage: DaprStateLedgerStorage | None = None` (reusing `storage._http`, `storage.store_name`, `storage.key_prefix`) or standalone Dapr HTTP params.
- Uses a dedicated shared partition metadata `{"partitionKey": f"{key_prefix}:subjects"}` so `/transaction` works across single-partition transactional state stores (CosmosDB, Postgres, Redis).
- Key scheme:
  - Forward key: `{key_prefix}:subject-ext:{sha256(external_id.encode()).hexdigest()}` → `{"subject_id": uuid}` *(SHA-256 hex keeps keys fixed-length, safe for arbitrary UTF-8 emails/usernames, and avoids leaking plaintext usernames into Dapr HTTP URLs/logs.)*
  - Primary key: `{key_prefix}:subject-id:{subject_id}` → `{"external_id": external_id, "wrapped_dek": b64}`
- `get_or_create`: fast `state_get(ext_key)` → `state_get(id_key)`; on miss, calls `state_transaction` with two `first_write_item` upserts (`etag=""`); on `PreconditionFailedError`, re-reads `ext_key` + `id_key` to return the winning record.
- `get_many_by_subject_ids`: single `state_bulk_get` on `{key_prefix}:subject-id:{sid}` keys.
- `rename_external_id`: reads old `ext_key` (with ETag) + `id_key` (with ETag), then atomically commits `state_transaction` deleting old `ext_key`, creating new `ext_key` (`etag=""` first-write), and updating `id_key` (with ETag).
- `delete_by_external_id` / `delete_by_subject_id`: single `state_transaction` deleting BOTH `ext_key` and `id_key` atomically.

### 4. Factory helpers (in `src/dapr_ledger/privacy_stores.py`, re-exported in `src/dapr_ledger/__init__.py`)
- `create_subject_store(storage: LedgerStorage, **kwargs) -> SubjectStore` — dispatches on `PostgresLedgerStorage`, `MongoLedgerStorage`, `DaprStateLedgerStorage`, `InMemoryLedgerStorage` (for `InMemoryLedgerStorage`, attaches/reuses a store instance per storage object or creates one cleanly), raising `TypeError` for unknown custom `LedgerStorage` implementations.
- `create_privacy_manager(storage: LedgerStorage, *, key_wrapper: KeyWrapper | None = None, **kwargs) -> PrivacyManager`.

### 5. Optional Step 3b (only if selecting Option B for Azure KEK wrapping): `src/dapr_ledger/privacy_azure.py` (`ADAPTER_MODULES`)
- `AzureKeyVaultKeyWrapper` implementing `KeyWrapper` using `CryptographyClient.wrap_key(KeyWrapAlgorithm.rsa_oaep_256, dek)` / `unwrap_key(...)`.
- Embeds wrapping `key_id` URL in wrapped bytes (`b"kv:v1:" + key_id.encode("ascii") + b":" + result`) and caches `CryptographyClient` per `key_id` version (closed via `close()` / async context manager) so KEK version rotation works seamlessly.

---

## Step 4: Integrate transparently into `Ledger` and `LedgerRuntime`

### `src/dapr_ledger/ledger.py`
- Add optional constructor params: `privacy: PrivacyManager | None = None`, `privacy_policy: PrivacyPolicy | None = None`.
  - Validate: if `privacy_policy is not None` and `privacy is None`, raise `ValueError("privacy_policy requires a PrivacyManager")`.
  - When `privacy_policy is not None and privacy_policy.transforms_payload`: pass `schema=None` to `StreamVerifier` so `StreamVerifier` verifies hashes, chain continuity, signatures, and metadata on the **raw stored ciphertext/UUIDs** without rejecting encrypted fields against `TModel`. (`Ledger` itself performs `self._schemas.validate_write` before encryption on writes and `self._schemas.parse_payload` after decryption on reads.)
- Update `reconcile_registration(...)`: check `privacy_policy` conflict (raise `ValueError` if a second `get_ledger` call passes a conflicting `PrivacyPolicy`).
- Update `ensure_indexes()`: also `await self._privacy.ensure_indexes()` when configured.
- **Write path (`append` & `best_effort_append`):**
  1. Validate plaintext `payload` (`self.validate_payload(payload)`), non-empty `actor`, non-empty `notes`, and raw `stream_key` (note: when `pseudonymize_stream_key=True`, do **not** run `validate_identifier` on the raw username — only check non-empty string, since usernames like `alice@co.com` translate to a UUIDv4 which *does* pass `validate_identifier`).
  2. Call `await self._privacy.protect_entry_inputs(...)` to get `(stored_actor, stored_notes, stored_payload_dict, stored_stream_key)`.
  3. Validate `len(stored_notes) <= MAX_NOTES_LENGTH` and `validate_identifier(stored_stream_key, disallow_system=True)` and `canonicalize(stored_payload_dict)`.
  4. Sign & commit the protected record via `_append_prepared(...)`.
  5. Return a `LedgerEntry[TPayload]` containing the plaintext `actor`, `notes`, `stream_key`, and `validated_payload` (while `entry_hash` / `signature` remain the true cryptographic values of the stored record).
- **Read path (`get_latest`, `get_latest_unverified`, `get_history`, `get_history_unverified`, `iter_history`, `iter_history_unverified`, `verify_stream`, `list_streams`, `verify_all`, `create_snapshot`, `flush`):**
  - Add optional `*, decrypt: bool = True` keyword argument on read methods (`get_latest`, `get_latest_unverified`, `get_history`, `get_history_unverified`, `iter_history`, `iter_history_unverified`, `verify_stream`, `list_streams`, `verify_all`).
  - Stream key resolution helper `_resolve_read_stream_key(stream_key: str) -> str | None`:
    - If `pseudonymize_stream_key=False`: return `self._clean_stream_key(stream_key)`.
    - If `pseudonymize_stream_key=True`: call `await self._privacy.lookup_subject_id(stream_key.strip())` (read-only). If found, return that UUID. If not found, check whether `stream_key.strip()` is already a valid identifier (e.g. an auditor passed a raw UUID); if so return it (erased usernames like `"alice"` simply find no stream in storage and return `None`/`[]`; usernames with `@` that fail `validate_identifier` return `None`/`[]` immediately without hitting storage).
  - Decoding verified entries when `decrypt=True`:
    - Batch-unprotect via `self._privacy.unprotect_entries(...)` (1 bulk store lookup per call/page).
    - For `get_latest` / `get_history` / `iter_history` on a typed ledger (`self._schemas.is_typed`):
      - Run `self._schemas.parse_payload(entry.schema_version, unprotected_payload)`.
      - If `ValidationError` is raised AND `shredded_subject_ids` is non-empty → raise `SubjectShreddedError(stream_key=..., version=..., shredded_subject_ids=..., entry=unprotected_entry_dict)`.
      - If `ValidationError` is raised AND NOT shredded → raise `LedgerTamperedError` (preserves tamper detection on corrupted decrypted payloads).
    - For `verify_stream`, `list_streams`, `verify_all`, and `_unverified` reads: fall back cleanly to the unprotected redacted `dict` if `parse_payload` fails on a shredded entry (never raise `SubjectShreddedError` in audit/listing calls).
  - `publish_head_attestation()` and `Outbox`: **untouched** — they always emit stored UUID stream keys and ciphertext.

### `src/dapr_ledger/registry.py`
- Add `privacy: PrivacyManager | None = None` to `_ConfigureOptions`, `_RuntimeConfig`, and `LedgerRuntime.configure(...)`, plus `@property def privacy(self) -> PrivacyManager | None`.
- Add `privacy: PrivacyPolicy | None = None` parameter to all `get_ledger(...)` overloads and implementation, forwarding `privacy=self._config.privacy, privacy_policy=privacy` to `Ledger(...)` and `reconcile_registration(...)`.

### `src/dapr_ledger/__init__.py`
- Export `MAX_NOTES_LENGTH`, `PrivacyError`, `SubjectShreddedError`, `KeyWrapper`, `LocalAesKeyWrapper`, `PrivacyManager`, `PrivacyPolicy`, `SubjectRecord`, `SubjectStore`, `InMemorySubjectStore`, `PostgresSubjectStore`, `MongoSubjectStore`, `DaprStateSubjectStore`, `create_subject_store`, `create_privacy_manager` (and `AzureKeyVaultKeyWrapper` if Step 3b is included).

---

## Step 5: Guardrails, Tests, Docs, & Verification

### 1. Repo guardrails to update
- `tests/test_imports.py`: register `"privacy.py"` in `CORE_MODULES`, `"privacy_stores.py"` (and `"privacy_azure.py"` if included) in `ADAPTER_MODULES`.
- `tests/test_sloc.py`: keep every file `<= 800` SLOC; raise `MAX_CORE_SLOC` (currently `8800`, used `8204`) and `MAX_ADAPTER_SLOC` (currently `11200`, used `10590`) cleanly with ~10% headroom if the new modules exceed the current tier caps (pre-approved for new features).
- `scripts/coverage_ratchet.json`: add new module entries at their measured high coverage (`>= 99%`, never lowering existing floors).

### 2. Unit tests to add (`tests/test_privacy.py` and `tests/test_privacy_stores.py`)
- `MAX_NOTES_LENGTH = 4096`: notes > 500 chars and <= 4096 chars accepted end-to-end across `Ledger`, `CheckpointReceiver`, `Reconciler`, and `verify_checkpoint_chain`; notes > 4096 rejected.
- `LocalAesKeyWrapper`: single-key wrap/unwrap, multi-key rotation (wrap under v2, unwrap legacy v1), wrong key / corrupted blob raises `PrivacyError`.
- `PrivacyManager` standalone external helpers: `encrypt_text`/`decrypt_text`, `encrypt_value`/`decrypt_value` (round-tripping `int`, `float`, `bool`, `list`, `dict`, `None`, `str`), `encrypt_fields`/`decrypt_fields` (top-level + dotted nested paths + mixed plain/encrypted), `encrypt_payload`/`decrypt_payload`, AAD mismatch raises `PrivacyError`, post-`erase()` returns redacted sentinels, DEK cache hit + TTL expiry + immediate invalidation on `erase()`.
- End-to-end `Ledger` + `LedgerRuntime` + `CheckpointReceiver` + `Reconciler` + `verify-worm`:
  - Config ledger preset (`actor` pseudonymized, `notes` encrypted under actor DEK, `payload` plaintext; erasing actor keeps opaque UUID as `actor`, redacts `notes`, leaves config `payload` readable, and keeps WORM + `verify_stream` + `verify_all` 100% valid).
  - User ledger preset with `encrypt_fields` and with `encrypt_payload=True`, including email usernames (`alice@example.com`), admin `actor` vs user `stream_key`, `payload[stream_key]` rewritten to UUID on storage and restored on read, zero plaintext in `StoredLedgerEntry` / `Outbox` / `CheckpointRecord` / `SecurityIncident.raw_event`.
  - Post-erasure behavior: `get_latest("alice@example.com") -> None` (no phantom row created); direct read by raw UUID on untyped ledger returns redacted fields + opaque UUID; direct read by raw UUID on typed `Ledger[UserModel]` succeeds when fields allow sentinel and raises `SubjectShreddedError` (with `.entry`) when incompatible (e.g. `int`); `verify_stream`, `list_streams`, `verify_all`, and `decrypt=False` all succeed; re-registering `"alice@example.com"` after erasure creates a brand-new isolated UUID + DEK.
  - `rename_subject`: preserves continuous WORM hash chain under new username, rejects duplicate target username.
  - Concurrency race test on `get_or_create` for all 4 `SubjectStore` adapters (`InMemory`, mocked `Postgres`, mocked `Mongo`, mocked `DaprState` with 412 conflict retry + `state_bulk_get` + atomic transaction delete/rename).

### 3. Documentation updates
- `docs/operations-and-failure-modes.md`: add a dedicated **PII, GDPR Erasure & Crypto-Shredding** section covering the three data zones (mutable app/subjects DB, append-only `ledger_entries`, immutable WORM), config vs. user ledgers, DB role grants (`DELETE` only on `*_subjects`), backup/WAL retention warning for DEK tables, KEK wrapping options, and `MAX_NOTES_LENGTH` rollout order (upgrade receiver/reconciler before producers write `notes > 500` chars).
- `docs/library-classes-and-usage.md`: document `PrivacyManager`, `PrivacyPolicy`, `KeyWrapper`, `SubjectStore` adapters, and external encryption helpers.
- `NICE_TO_HAVE.md`: check off *"Document PII / GDPR erasure guidance"* (keep multi-cloud adapters unchecked).
- `CHANGELOG.md`: record the new privacy/crypto-shredding subsystem and `MAX_NOTES_LENGTH = 4096`.

### 4. Verification & Commit
- Run `./scripts/check.sh tests lint typecheck` (via Docker test image) and confirm:
  - All core + CLI tests pass, including `tests/test_imports.py`, `tests/test_sloc.py`, and coverage ratchet (core total >= `99.6%`, new files >= `99%`).
  - `ruff check`, `ruff format --check`, and `mypy` pass with zero errors.
- Commit cleanly and push to `origin/dev`.

---

## Pitfalls & Re-plan Triggers

- **Core vs. Adapter import boundary:** `src/dapr_ledger/privacy.py` (`CORE_MODULES`) must never import `privacy_stores.py`, `postgres.py`, `mongo.py`, `dapr_state.py`, or `testing.py` (even under `TYPE_CHECKING` or local imports). Keep `create_subject_store` / `create_privacy_manager` in `src/dapr_ledger/privacy_stores.py` and re-export from `src/dapr_ledger/__init__.py`.
- **Never leak plaintext `stream_key` inside `payload`:** When `pseudonymize_stream_key=True`, always replace `payload_dict[self.stream_key]` with the `subject_id` UUID before hashing/signing, and reverse-map it on read.
- **AAD must exclude `version` and plaintext usernames:** `version` is assigned inside `commit_append` after encryption; bind AAD only to `(app_id, ledger_id, stored_stream_key, field_path)`.
- **Distinguish tampering from shredding:** Missing DEK (`store.get_by_subject_id(...) is None`) → redact (or `SubjectShreddedError` on incompatible typed schema). Existing DEK + AES-GCM `InvalidTag` → raise `PrivacyError` (tampering/AAD mismatch/corruption).
- **Re-plan if:**
  - Any `LedgerStorage` backend's internal client/pool attributes cannot be safely reused by `src/dapr_ledger/privacy_stores.py` without exposing a clean public accessor on the storage adapter.
  - `StreamVerifier` incremental verification or snapshot caching assumes `schema` is non-None in ways not bypassed cleanly when `privacy_policy.transforms_payload` is `True`.
  - You decide to add `AzureKeyVaultKeyWrapper` (Step 3b) or want separate per-ledger DEK isolation instead of one shared per-subject DEK across ledgers.
