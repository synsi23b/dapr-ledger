# PII / GDPR Crypto-Shredding Implementation Plan

> **Starting repo state:** branch `dev`, clean working tree at `HEAD == origin/dev == 11abbab`.
> **Status:** Design finalized via `/grill-with-docs` (see [GLOSSARY.md](../GLOSSARY.md) and [ADR 0006](adr/0006-crypto-shredding-via-mutable-subject-store.md)); **not yet implemented**. Ready to pick up from Step 1 below.

---

## KEK Wrapping Decision

Ship a minimal 2-method async `KeyWrapper` protocol alongside:

- **`LocalAesKeyWrapper`** (primary production wrapper): RFC 3394 AES-256-KW with multi-key rotation (`active_key_id` + historical `keys` map), loading a 32-byte KEK from a Key Vault Secret / Kubernetes / Dapr Secret Store at startup. Sub-microsecond local unwrap, zero network RTT, immune to KMS throttling, and reads/writes keep working during brief Key Vault outages.
- **`NoopKeyWrapper`** (explicit dev/test wrapper): logs a warning on init and returns plaintext DEKs unchanged.

`PrivacyManager(store, *, key_wrapper=...)` **requires** `key_wrapper` explicitly (no `None` default) to prevent accidental plaintext DEK storage in production.

Remote KMS adapters (e.g., `RSA-OAEP-256` against Azure Key Vault / AWS KMS / GCP KMS) and any optional `CachingKeyWrapper` decorator (caching `wrapped_dek -> plaintext_dek` behind `SubjectStore` lookups so cross-replica erasure stays immediate) are **deferred** to a future follow-up. Because `KeyWrapper` is a 2-method protocol, adding a remote wrapper later requires zero app or `PrivacyManager` changes.

---

## Locked-in Design Decisions

1. **`MAX_NOTES_LENGTH = 4096`** (raised from `500`), shared as one constant across validation, writes, and verification (~3,000 UTF-8 plaintext bytes fit comfortably after AES-256-GCM + base64url + envelope overhead). Post-encryption overflow raises `ValueError` so `best_effort_append` re-raises it as a caller input error.
2. **Transparent, opt-in per-ledger privacy** via `PrivacyManager` (configured once on `LedgerRuntime` / `Ledger`) + per-ledger `PrivacyPolicy` (`.config_ledger()`, `.user_ledger(...)`, or explicit knobs). App code passes plaintext and receives plaintext; `ledger_entries`, Pub/Sub, `SecurityIncident.raw_event`, and WORM store only pseudonymous UUIDs + authenticated ciphertext.
3. **Stateless, cache-free `PrivacyManager`:** Always queries `SubjectStore` before unwrapping DEKs so **Crypto-Shredding** takes effect immediately across all replicas. No `dek_cache_size`, `dek_cache_ttl_seconds`, or `clock` parameters on `PrivacyManager`.
4. **Single flat `external_id` space:** `external_id` is stripped of leading/trailing whitespace, rejected if empty, and kept **case-sensitive**. Document that colliding ID spaces or multi-tenant deployments should either prefix `external_id` (e.g. `"customer:42"`) or use separate `SubjectStore` instances / table prefixes.
5. **Single-DEK `notes` ownership:** `notes_subject="auto"` resolves to `"stream"` when `pseudonymize_stream_key=True`, else `"actor"`. Each encrypted field has one owning **Subject** DEK; operations docs explicitly warn apps not to place a second party's PII into `notes` on single-owner streams.
6. **Storage reuse & least-privilege DB roles:** Dedicated mutable `SubjectStore` adapters for all four `LedgerStorage` backends (`PostgresLedgerStorage`, `MongoLedgerStorage`, `DaprStateLedgerStorage`, `InMemoryLedgerStorage`) via `create_subject_store(storage)` / `create_privacy_manager(storage, key_wrapper=...)`, reusing storage connections via clean public accessors without owning their lifecycle. `DELETE`/`UPDATE` are granted *only* on the subjects table/collection.
7. **Same-DEK external helpers:** `PrivacyManager` exposes standalone `encrypt_text` / `decrypt_text`, `encrypt_value` / `decrypt_value`, `encrypt_fields` / `decrypt_fields`, `encrypt_payload` / `decrypt_payload`, `erase` / `erase_by_subject_id`, and `rename_subject` (store-only; no ledger entry written) using the exact same per-**Subject** DEKs.
8. **Scoped decryption:** `Ledger` reads decrypt strictly the targets declared in `PrivacyPolicy` (`notes` when `encrypt_notes=True`, `payload["_enc"]` when `encrypt_payload=True`, and configured `encrypt_fields` paths), and standalone `PrivacyManager.decrypt_fields(data, fields, ...)` requires an explicit `fields` sequence. This prevents untrusted input containing fake `"enc:v1j:..."` prefixes in unencrypted fields from causing DoS `PrivacyError`s or spoofed redaction.
9. **Explicit `by_subject_id: bool = False`:** `Ledger` read/verify/snapshot/flush methods take an explicit `by_subject_id: bool = False` flag rather than silently falling back to guessing whether an unknown identifier is a raw UUID. Erased external IDs return `None`/`[]` immediately without hitting storage; auditors pass `by_subject_id=True` explicitly.
10. **Per-ledger `stream_epochs` for Epoch Cutover:** `SubjectRecord` remains 1-to-1 (`external_id <-> subject_id` + single DEK) and carries `stream_epochs: Mapping[str, str]` (empty by default). On `pseudonymize_stream_key=True` ledgers, `ReconcileResult.cutover(...)` creates `<subject_id>.e<N>` encrypted with the same `<subject_id>` DEK, preserves `epoch_cutover` unencrypted as a top-level sibling alongside `_enc` when `encrypt_payload=True`, and records the new active epoch per `ledger_id`. Healthy streams in other ledgers are unaffected, and one `erase()` deletes the `SubjectRecord` and shreds every epoch across every ledger. **Chain Reset** (`on_tamper="continue"` / ADR 0004) stays untouched and out of scope.
11. **Typed `Ledger[TModel]` & error handling on reads:**
    - Normal app reads by username return `None` once erased.
    - Direct reads (`by_subject_id=True`) verify the chain on stored ciphertext, attempt `model_validate` on the redacted dict (succeeds if shredded fields are `str` or `Optional`), and otherwise raise `SubjectShreddedError` carrying the verified redacted dict on `.entry` (on the first incompatible entry in `get_history` / `iter_history`).
    - Safe reads (`get_latest`, `get_history`, `iter_history` with `decrypt=True`) raise `PrivacyError` on existing-DEK GCM failure / AAD mismatch.
    - `verify_stream()` and `verify_all()` (with `decrypt=True`) record `"privacy_decryption_failed"` (`status="tampered"`) instead of aborting the scan, and fall back to the redacted dict on shredded schema mismatch.
    - `*_unverified` reads fall back to the raw stored dict on `PrivacyError` or shredded schema mismatch.
    - `decrypt=False` reads always succeed without decrypting or raising privacy/shredded errors.
12. **Erased `actor` / `stream_key`:** No extra redaction string — keep the opaque `subject_id` UUID (or `<subject_id>.e<N>` for cutover epochs) directly once the mapping is deleted.

---

## Step 1: Raise `MAX_NOTES_LENGTH` to `4096` and add privacy errors

- **`src/dapr_ledger/models.py`:**
  - Export `MAX_NOTES_LENGTH: Final = 4096`.
  - Replace hardcoded `max_length=500` on `LedgerEntryData.notes` (line 66) and `LedgerEntry.notes` (line 179) with `max_length=MAX_NOTES_LENGTH`.
- **`src/dapr_ledger/ledger.py`:**
  - Import `MAX_NOTES_LENGTH` from `dapr_ledger.models` and use it in `Ledger._prepare_append_inputs` (line 365; both for plaintext non-empty check and final post-encryption length check).
- **`src/dapr_ledger/verification.py`:**
  - Import `MAX_NOTES_LENGTH` and replace `len(raw_notes) > 500` (line 420) with `len(raw_notes) > MAX_NOTES_LENGTH`.
- **`src/dapr_ledger/errors.py`:**
  - Add `PrivacyError(LedgerError)` (invalid key wrapper output, corrupted ciphertext, AAD mismatch, missing/erased subject on `by_subject_id=True` encrypt, or invalid privacy configuration).
  - Add `SubjectShreddedError(PrivacyError)` storing `stream_key: str`, `version: int | None`, `shredded_subject_ids: tuple[str, ...]`, and `entry: dict[str, Any]` (the verified entry with redacted fields), raised only when a typed `Ledger[TModel]` cannot `model_validate` a verified shredded entry.
- Update any existing tests asserting `500`-char rejection on `notes` (search with `grep -rn "501\|500" tests/`).

---

## Step 2: Core privacy engine — `src/dapr_ledger/privacy.py` (`CORE_MODULES`)

*(Must NOT import any adapter or reference modules — see `tests/test_imports.py`.)*

### 1. Data models & policy
- `SubjectRecord` (`@dataclass(frozen=True, slots=True)`):
  - `subject_id: str`
  - `external_id: str`
  - `wrapped_dek: bytes`
  - `stream_epochs: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))`
  - Helper method `active_stream_key(ledger_id: str) -> str` returning `self.stream_epochs.get(ledger_id, self.subject_id)`.
- Helper `parse_epoch_subject_id(stream_key: str) -> str` stripping an optional `.e<N>` suffix (positive integer `N >= 2`) so epoch keys resolve to their owning `subject_id` without extra DB lookups.
- Helper `normalize_external_id(external_id: str) -> str` stripping leading/trailing whitespace, rejecting non-strings or empty/whitespace-only values with `ValueError`, and preserving case sensitivity.
- `PrivacyPolicy` (`@dataclass(frozen=True, slots=True)`):
  - `pseudonymize_actor: bool = True`
  - `pseudonymize_stream_key: bool = False`
  - `encrypt_notes: bool = True`
  - `notes_subject: Literal["auto", "actor", "stream"] = "auto"` (`"auto"` resolves to `"stream"` when `pseudonymize_stream_key=True`, else `"actor"`)
  - `encrypt_fields: tuple[str, ...] = ()` (exact top-level keys and dotted nested paths like `"contact.email"`)
  - `encrypt_payload: bool = False` (mutually exclusive with non-empty `encrypt_fields`; encrypts payload into `{"_enc": "enc:v1j:<subject_id>:<b64url>"}`, preserving unencrypted `"epoch_cutover"` as a top-level sibling when present)
  - `payload_subject: Literal["auto", "actor", "stream"] = "auto"` (`"auto"` resolves to `"stream"` when `pseudonymize_stream_key=True`, else `"actor"`)
  - `redacted_text: str = "[REDACTED]"`
  - `redacted_value: Any = "[REDACTED]"`
  - `bind_aad: bool = True`
  - Validation in `__post_init__`:
    - Reject `encrypt_payload=True` together with non-empty `encrypt_fields`.
    - Reject resolving `notes_subject` or `payload_subject` to `"stream"` when `pseudonymize_stream_key=False`.
    - Reject resolving `notes_subject` or `payload_subject` to `"actor"` when `pseudonymize_actor=False` (symmetric guard).
    - Reject a no-op policy where all protections are disabled (`not pseudonymize_actor and not pseudonymize_stream_key and not encrypt_notes and not encrypt_payload and not encrypt_fields`).
    - Reject empty/invalid field paths; normalize `encrypt_fields` to `tuple[str, ...]`.
  - Convenience constructors:
    - `PrivacyPolicy.config_ledger(*, encrypt_notes: bool = True, redacted_text: str = "[REDACTED]") -> PrivacyPolicy`
    - `PrivacyPolicy.user_ledger(*, encrypt_notes: bool = True, encrypt_fields: Sequence[str] = (), encrypt_payload: bool = False, redacted_text: str = "[REDACTED]", redacted_value: Any = "[REDACTED]") -> PrivacyPolicy`
  - Helper properties:
    - `transforms_payload -> bool` (`pseudonymize_stream_key or encrypt_payload or bool(encrypt_fields)`)
    - `resolved_notes_subject -> Literal["actor", "stream"]`
    - `resolved_payload_subject -> Literal["actor", "stream"]`

### 2. Key wrapping (`KeyWrapper` protocol + `LocalAesKeyWrapper` + `NoopKeyWrapper`)
- `KeyWrapper` (`Protocol`):
  - `async def wrap(self, plaintext_dek: bytes) -> bytes`
  - `async def unwrap(self, wrapped_dek: bytes) -> bytes`
- `LocalAesKeyWrapper`:
  - Accepts `key: bytes | None = None` (single 32-byte AES-256 KEK, default `key_id="default"`) OR `keys: Mapping[str, bytes]` + `active_key_id: str` for zero-downtime KEK rotation.
  - Uses `cryptography.hazmat.primitives.keywrap.aes_key_wrap` / `aes_key_unwrap` (RFC 3394, zero new deps).
  - Stores wrapped bytes as `b"kw:v1:" + active_key_id.encode("ascii") + b":" + wrapped_bytes` (validating `key_id` matches `[A-Za-z0-9._-]{1,64}`), so `unwrap()` looks up the exact wrapping KEK by `key_id`. Raises `PrivacyError` on unknown `key_id` or corrupted blob.
- `NoopKeyWrapper`:
  - Logs a warning on initialization and returns `plaintext_dek` / `wrapped_dek` unchanged (for local dev and unit tests only; mirrors `NoopSigner`).

### 3. Storage protocol (`SubjectStore`) + `InMemorySubjectStore`
- `SubjectStore` (`Protocol`):
  - `async def ensure_indexes(self) -> None`
  - `async def get_or_create(self, external_id: str, make_record: Callable[[], Awaitable[SubjectRecord]]) -> SubjectRecord` *(Concurrency-safe: only persists if `external_id` does not yet exist; on race, returns the winning existing record.)*
  - `async def get_by_external_id(self, external_id: str) -> SubjectRecord | None`
  - `async def get_by_subject_id(self, subject_id: str) -> SubjectRecord | None`
  - `async def get_many_by_subject_ids(self, subject_ids: Collection[str]) -> dict[str, SubjectRecord]` *(Bulk read to prevent N+1 in `get_history`, `list_streams`, `verify_all`.)*
  - `async def set_stream_epoch(self, subject_id: str, ledger_id: str, stream_key: str) -> SubjectRecord` *(Updates `stream_epochs[ledger_id] = stream_key` on the existing record; raises `PrivacyError` if `subject_id` is missing/erased.)*
  - `async def rename_external_id(self, old_external_id: str, new_external_id: str) -> SubjectRecord | None` *(Atomic update preserving `subject_id`, `wrapped_dek`, and `stream_epochs`; raises `ValueError` if `new_external_id` already exists.)*
  - `async def delete_by_external_id(self, external_id: str) -> str | None` *(Returns deleted `subject_id` or `None`.)*
  - `async def delete_by_subject_id(self, subject_id: str) -> bool`
  - `async def close(self) -> None`
- `InMemorySubjectStore`: implements `SubjectStore` with `asyncio.Lock` and dual dicts (`_by_subject_id`, `_by_external_id`), usable directly in unit tests and dev.

### 4. Ciphertext token format & `PrivacyManager`
- **AES-256-GCM** (`cryptography.hazmat.primitives.ciphers.aead.AESGCM`) with random 12-byte `os.urandom(12)` nonce and 16-byte auth tag:
  - Text token (for `notes` and `encrypt_text`): `enc:v1:<subject_id>:<b64url_nopad(nonce || ct || tag)>`
  - JSON-typed value token (for `encrypt_value`, `encrypt_fields`, `encrypt_payload`): `enc:v1j:<subject_id>:<b64url_nopad(nonce || ct || tag)>` (uses compact UTF-8 JSON `json.dumps(val, separators=(",", ":"), ensure_ascii=False)` so `int`/`bool`/`float`/`list`/`dict`/`None`/`str` round-trip with exact Python types).
  - Helpers: `is_encrypted_token(value: Any) -> bool` and `parse_token_subject_id(token: str) -> str | None`.
- **AAD construction:**
  - Inside `Ledger`: `f"dapr-ledger:v1:{app_id}:{ledger_id}:{stored_stream_key}:{field_path}".encode("utf-8")` (never includes `version` or plaintext username).
  - Outside `Ledger`: optional `aad: str | bytes | None = None`.
  - Missing DEK (`store.get_by_subject_id(...) is None`) → redact. Existing DEK + GCM decryption/tag failure (wrong AAD or corrupted ciphertext) → raise `PrivacyError` (never silently redact).
- **`PrivacyManager`:**
  - `__init__(self, store: SubjectStore, *, key_wrapper: KeyWrapper)` *(stateless, cache-free; `key_wrapper` is required).*
  - **Subject lifecycle methods** (all normalize `external_id` with `normalize_external_id`):
    - `ensure_indexes()`
    - `resolve_subject(external_id: str) -> SubjectRecord` (get-or-create UUIDv4 + 32-byte DEK)
    - `resolve_subject_id(external_id: str) -> str`
    - `lookup_subject(external_id: str) -> SubjectRecord | None` (read-only, never creates)
    - `lookup_subject_id(external_id: str) -> str | None` (read-only, never creates)
    - `lookup_external_id(subject_id: str) -> str | None` (read-only; strips `.e<N>` epoch suffix via `parse_epoch_subject_id`)
    - `set_stream_epoch(subject_id: str, ledger_id: str, stream_key: str) -> SubjectRecord`
    - `erase(external_id: str) -> bool`
    - `erase_by_subject_id(subject_id: str) -> bool`
    - `rename_subject(old_external_id: str, new_external_id: str) -> str | None` *(Store-only; writes no ledger entry. If `old == new`, returns existing `subject_id` or `None` if missing; if `old` is missing, returns `None`; if `new` already exists, raises `ValueError`.)*
  - **External & internal crypto helpers** (all accept `subject: str` as external ID by default, or `by_subject_id=True` for raw UUIDs — raising `PrivacyError` if `subject_id` does not exist / was erased):
    - `encrypt_text(subject, plaintext, *, by_subject_id=False, aad=None) -> str`
    - `decrypt_text(token, *, aad=None, redacted="[REDACTED]") -> str` *(Passes through non-token strings unchanged so plain and encrypted values coexist cleanly.)*
    - `encrypt_value(subject, value, *, by_subject_id=False, aad=None) -> str`
    - `decrypt_value(token, *, aad=None, redacted="[REDACTED]") -> Any`
    - `encrypt_fields(subject, data, fields, *, by_subject_id=False, aad_prefix=None) -> dict[str, Any]`
      - Missing key or `None` intermediate → skip (no-op).
      - Leaf value is `None` → leave as `None` unencrypted.
      - Non-dict, non-`None` intermediate → raise `ValueError`.
    - `decrypt_fields(data, fields, *, aad_prefix=None, redacted="[REDACTED]") -> dict[str, Any]` *(Requires explicit `fields: Sequence[str]` — no global `fields=None` scan. Clones only mutated branches; uses one bulk `get_many_by_subject_ids` across all tokens at the specified paths.)*
    - `encrypt_payload(subject, payload, *, by_subject_id=False, aad=None) -> dict[str, Any]` *(Returns `{"_enc": token}`, keeping top-level `"epoch_cutover"` unencrypted alongside `"_enc"` if present in `payload`.)*
    - `decrypt_payload(envelope, *, aad=None, redacted="[REDACTED]") -> dict[str, Any] | Any` *(Decrypts `"_enc"` and re-attaches unencrypted `"epoch_cutover"` if present.)*
  - **Internal batch helpers for `Ledger`:**
    - `protect_entry_inputs(...)` (single write transform: resolves actor/stream UUIDs and active epoch key, rewrites `payload[stream_key]` when equal to pseudonymized stream key, encrypts `notes` & payload/fields with bound AAD)
    - `unprotect_entries(...)` (batch-fetches all unique `subject_id`s referenced via `parse_epoch_subject_id(stream_key)`, `actor`, `notes`, and policy-scoped payload tokens via **one** `store.get_many_by_subject_ids(...)` call; unwraps needed DEKs; decrypts strictly policy-configured fields; reverse-maps `actor`, `payload[stream_key]`, and active-epoch `stream_key` while keeping retired cutover epochs as their stored key; tracks `shredded_subject_ids` per entry).

---

## Step 3: Storage-backed `SubjectStore` adapters — `src/dapr_ledger/privacy_stores.py` (`ADAPTER_MODULES`)

Keep existing storage modules (`src/dapr_ledger/postgres.py`, `src/dapr_ledger/mongo.py`, `src/dapr_ledger/dapr_state.py`, `src/dapr_ledger/testing.py`) near-zero diff — add only small clean public accessors for the underlying pool/db/http client (instead of reaching into private `_pool`/`_db`/`_http`) so all modules stay well below `MAX_FILE_SLOC = 800`. When a `SubjectStore` wraps an existing `LedgerStorage`, its `close()` is a **no-op** (only closes resources it created in standalone mode).

### 1. `PostgresSubjectStore`
- Accepts `storage: PostgresLedgerStorage | None = None`, or standalone `conninfo` / `pool`, plus `schema="public"`, `table_prefix="dapr_ledger"`, `auto_create_tables=True`.
- Static `schema_ddl(schema=..., table_prefix=...)` creating:
  ```sql
  CREATE TABLE IF NOT EXISTS "{schema}"."{table_prefix}_subjects" (
    subject_id TEXT PRIMARY KEY,
    external_id TEXT UNIQUE NOT NULL,
    wrapped_dek BYTEA NOT NULL,
    stream_epochs JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );
  ```
- Static `grant_role_sql(role_name, *, schema=..., table_prefix=...)` granting `SELECT, INSERT, UPDATE, DELETE` *only* on `"{schema}"."{table_prefix}_subjects"`.
- `get_or_create`: fast `SELECT ... WHERE external_id = %s`; on miss, `INSERT INTO ... VALUES (%s, %s, %s) ON CONFLICT (external_id) DO NOTHING RETURNING ...`; if 0 rows returned, re-`SELECT`.
- `get_many_by_subject_ids`: `SELECT subject_id, external_id, wrapped_dek, stream_epochs FROM ... WHERE subject_id = ANY(%s)`.
- `set_stream_epoch`: `UPDATE ... SET stream_epochs = jsonb_set(stream_epochs, ARRAY[%s], to_jsonb(%s::text), true) WHERE subject_id = %s RETURNING ...` (raises `PrivacyError` if 0 rows updated).
- `rename_external_id`: `UPDATE ... SET external_id = %s WHERE external_id = %s RETURNING ...` (mapping `UniqueViolation` → `ValueError`).
- `delete_by_external_id` / `delete_by_subject_id`: `DELETE FROM ... WHERE ... RETURNING subject_id`.

### 2. `MongoSubjectStore`
- Accepts `storage: MongoLedgerStorage | None = None` or standalone `database: Any`, plus `collection: str = "dapr_ledger_subjects"`.
- Static `grant_role_js(role_name, *, database, collection=...)` returning a mongosh snippet granting `find, insert, update, remove` *only* on the subjects collection.
- `ensure_indexes()`: creates unique indexes on `external_id` and `subject_id`.
- Stores `stream_epochs` as a list of `{"ledger_id": ..., "stream_key": ...}` subdocuments (safe for dotted `ledger_id`s — avoids Mongo dot-path key issues).
- `get_or_create`: fast `find_one({"external_id": external_id})`, and on miss atomic `find_one_and_update({"external_id": external_id}, {"$setOnInsert": {...}}, upsert=True, return_document=ReturnDocument.AFTER)` (storing `wrapped_dek` as `bytes` / BSON Binary).
- `get_many_by_subject_ids`: `find({"subject_id": {"$in": list(ids)}}).to_list()`.
- `set_stream_epoch`: updates matching entry in `stream_epochs` array (or pushes a new one) atomically; raises `PrivacyError` if `subject_id` is missing.
- `rename_external_id`: `find_one_and_update({"external_id": old}, {"$set": {"external_id": new}}, return_document=ReturnDocument.AFTER)` (mapping `DuplicateKeyError` → `ValueError`).
- `delete_by_external_id` / `delete_by_subject_id`: `find_one_and_delete` / `delete_one`.

### 3. `DaprStateSubjectStore`
- Accepts `storage: DaprStateLedgerStorage | None = None` or standalone Dapr HTTP params.
- Uses a dedicated shared partition metadata `{"partitionKey": f"{key_prefix}:subjects"}` so `/transaction` works across single-partition transactional state stores (CosmosDB, Postgres, Redis).
- Key scheme:
  - Forward key: `{key_prefix}:subject-ext:{sha256(external_id.encode()).hexdigest()}` → `{"subject_id": uuid}` *(SHA-256 hex keeps keys fixed-length, safe for arbitrary UTF-8 emails/usernames, and avoids leaking plaintext usernames into Dapr HTTP URLs/logs.)*
  - Primary key: `{key_prefix}:subject-id:{subject_id}` → `{"external_id": external_id, "wrapped_dek": b64, "stream_epochs": {...}}`
- `get_or_create`: fast `state_get(ext_key)` → `state_get(id_key)`; on miss, calls `state_transaction` with two `first_write_item` upserts (`etag=""`); on `PreconditionFailedError`, re-reads `ext_key` + `id_key` to return the winning record.
- `get_many_by_subject_ids`: single `state_bulk_get` on `{key_prefix}:subject-id:{sid}` keys.
- `set_stream_epoch`: ETag CAS loop on `id_key` updating `stream_epochs[ledger_id] = stream_key`; raises `PrivacyError` if `id_key` is missing.
- `rename_external_id`: reads old `ext_key` (with ETag) + `id_key` (with ETag), then atomically commits `state_transaction` deleting old `ext_key`, creating new `ext_key` (`etag=""` first-write), and updating `id_key` (with ETag).
- `delete_by_external_id` / `delete_by_subject_id`: single `state_transaction` deleting BOTH `ext_key` and `id_key` atomically.

### 4. Factory helpers (in `src/dapr_ledger/privacy_stores.py`, re-exported in `src/dapr_ledger/__init__.py`)
- `create_subject_store(storage: LedgerStorage, **kwargs) -> SubjectStore` — dispatches on `PostgresLedgerStorage`, `MongoLedgerStorage`, `DaprStateLedgerStorage`, `InMemoryLedgerStorage` (returning a fresh `InMemorySubjectStore()` each call), raising `TypeError` for unknown custom `LedgerStorage` implementations.
- `create_privacy_manager(storage: LedgerStorage, *, key_wrapper: KeyWrapper, **kwargs) -> PrivacyManager` (`key_wrapper` required).

---

## Step 4: Integrate transparently into `Ledger`, `LedgerRuntime`, and `ReconcileResult.cutover`

### `src/dapr_ledger/ledger.py`
- Add optional constructor params: `privacy: PrivacyManager | None = None`, `privacy_policy: PrivacyPolicy | None = None`.
  - Validate: if `privacy_policy is not None` and `privacy is None`, raise `ValueError("privacy_policy requires a PrivacyManager")`.
  - When `privacy_policy is not None and privacy_policy.transforms_payload`: pass `schema=None` to `StreamVerifier` so `StreamVerifier` verifies hashes, chain continuity, signatures, and metadata on the **raw stored ciphertext/UUIDs** without rejecting encrypted fields against `TModel`. (`Ledger` itself performs `self._schemas.validate_write` before encryption on writes and `self._schemas.parse_payload` after decryption on reads.)
- Expose read-only properties `privacy` and `privacy_policy` (used by `ReconcileResult.cutover`).
- Update `reconcile_registration(...)`:
  - `privacy=None` keeps the existing `PrivacyPolicy`.
  - Passing a conflicting `PrivacyPolicy` — OR attempting to late-attach a `PrivacyPolicy` onto an already-registered non-privacy ledger — raises `ValueError`.
- Update `ensure_indexes()`: also `await self._privacy.ensure_indexes()` when configured.
- **Write path (`append` & `best_effort_append`):**
  1. Validate plaintext `payload` (`self.validate_payload(payload)`), non-empty `actor`, non-empty `notes`, and raw `stream_key` (when `pseudonymize_stream_key=True`, do **not** run `validate_identifier` on the raw username — only check non-empty string).
  2. If `pseudonymize_stream_key=True` and explicit `stream_key` was provided: if `self.stream_key` is present in `payload_dict` and differs from explicit `stream_key`, raise `ValueError`; if equal, rewrite `payload_dict[self.stream_key]` to the `subject_id`; if absent, leave absent.
  3. Call `await self._privacy.protect_entry_inputs(...)` to get `(stored_actor, stored_notes, stored_payload_dict, stored_stream_key)` (where `stored_stream_key` is `record.active_stream_key(self.ledger_id)`).
  4. Validate `len(stored_notes) <= MAX_NOTES_LENGTH` (raising `ValueError` on overflow so `best_effort_append` re-raises it as a caller input bug), `validate_identifier(stored_stream_key, disallow_system=True)`, and `canonicalize(stored_payload_dict)`.
  5. Sign & commit the protected record via `_append_prepared(...)`.
  6. Return a `LedgerEntry[TPayload]` containing the plaintext `actor`, `notes`, `stream_key`, and `validated_payload` (while `entry_hash` / `signature` remain the true cryptographic values of the stored record).
- **Read / verify / snapshot / flush paths:**
  - Add optional `*, decrypt: bool = True, by_subject_id: bool = False` keyword arguments on `get_latest`, `get_latest_unverified`, `get_history`, `get_history_unverified`, `iter_history`, `iter_history_unverified`, `verify_stream`.
  - Add `*, decrypt: bool = True` on `list_streams` and `verify_all`.
  - Add `*, by_subject_id: bool = False` on `create_snapshot` and `flush`.
  - Stream key resolution helper `_resolve_read_stream_key(stream_key: str, *, by_subject_id: bool) -> str | None`:
    - If `not pseudonymize_stream_key`: return `self._clean_stream_key(stream_key)`.
    - If `by_subject_id=True`: return `self._clean_stream_key(stream_key)` (explicit raw UUID or `<uuid>.e<N>`).
    - If `by_subject_id=False`: call `await self._privacy.lookup_subject(normalize_external_id(stream_key))` (read-only); if `None`, return `None` immediately without hitting storage; otherwise return `record.active_stream_key(self.ledger_id)`.
  - Fix **`create_snapshot`**: always sign and store the **resolved stored `stream_key`** (never the plaintext username returned in `latest.stream_key`).
  - Fix **`flush(stream_keys=...)`**: when `stream_keys` is provided and `by_subject_id=False`, resolve each external ID via `_resolve_read_stream_key` (skipping erased/unknown ones).
  - Decoding entries when `decrypt=True`:
    - Batch-unprotect via `self._privacy.unprotect_entries(...)` (1 bulk store lookup per call/page, decrypting strictly `PrivacyPolicy` targets).
    - For `get_latest` / `get_history` / `iter_history`:
      - `PrivacyError` (existing DEK + GCM failure / AAD mismatch) propagates.
      - On typed ledger (`self._schemas.is_typed`), run `self._schemas.parse_payload(entry.schema_version, unprotected_payload)`. If `ValidationError` and `shredded_subject_ids` is non-empty → raise `SubjectShreddedError(stream_key=..., version=..., shredded_subject_ids=..., entry=unprotected_entry_dict)`. Otherwise → raise `LedgerTamperedError`.
    - For `verify_stream`, `list_streams`, and `verify_all`:
      - Catch `PrivacyError` and mark that entry/stream `status="tampered"` with reason `"privacy_decryption_failed"` (never abort the scan).
      - Fall back cleanly to the unprotected redacted `dict` if `parse_payload` fails on a shredded entry (never raise `SubjectShreddedError`).
      - Display the **active epoch** as `external_id` and **retired cutover epochs** by their stored key (`<subject_id>` or `<subject_id>.e<k>`) while still decrypting their `actor`/`notes`/`payload`.
    - For `*_unverified` reads: fall back cleanly to the raw stored `dict` on `PrivacyError` or shredded schema mismatch.
  - `publish_head_attestation()` and `Outbox`: **untouched** — they always emit stored UUID / epoch stream keys and ciphertext.

### `src/dapr_ledger/reconcile.py`
- Update `ReconcileResult.cutover(...)`:
  - Change signature to `new_stream_key: str | None = None`.
  - On `pseudonymize_stream_key=True` ledgers:
    - Derive `base_subject_id = parse_epoch_subject_id(sk)`.
    - Look up the `SubjectRecord` via `ledger.privacy.lookup_external_id` / `store.get_by_subject_id(base_subject_id)`; if missing/erased, raise `PrivacyError` (cannot cut over an erased subject).
    - If `new_stream_key is None`, auto-increment `<base_subject_id>.e<N>` (e.g. `.e2`, `.e3`, … based on current epoch); if explicitly provided, validate it matches `<base_subject_id>.e<N>` (or `<base_subject_id>.*` valid identifier).
    - Write the `v1` cutover genesis entry directly to that raw epoch key, encrypting under `base_subject_id`'s DEK while preserving `"epoch_cutover"` unencrypted alongside `"_enc"` when `encrypt_payload=True`.
    - Flush the new epoch stream, then call `await ledger.privacy.set_stream_epoch(base_subject_id, ledger.ledger_id, new_stream_key)`.
  - On `pseudonymize_stream_key=False` ledgers:
    - `new_stream_key` remains required (`ValueError` if `None`).
    - When `encrypt_payload=True`, `"epoch_cutover"` stays unencrypted as a top-level sibling alongside `"_enc"` so WORM tools can inspect the anchor.

### `src/dapr_ledger/registry.py`
- Add `privacy: PrivacyManager | None = None` to `_ConfigureOptions`, `_RuntimeConfig`, and `LedgerRuntime.configure(...)`, plus `@property def privacy(self) -> PrivacyManager | None`.
- `LedgerRuntime.close()` does **not** close the caller-owned `PrivacyManager` (same as `storage` and `signer`).
- Add `privacy: PrivacyPolicy | None = None` parameter to all `get_ledger(...)` overloads and implementation, forwarding `privacy=self._config.privacy, privacy_policy=privacy` to `Ledger(...)` and `reconcile_registration(...)`.

### `src/dapr_ledger/__init__.py`
- Export `MAX_NOTES_LENGTH`, `PrivacyError`, `SubjectShreddedError`, `KeyWrapper`, `LocalAesKeyWrapper`, `NoopKeyWrapper`, `PrivacyManager`, `PrivacyPolicy`, `SubjectRecord`, `SubjectStore`, `InMemorySubjectStore`, `PostgresSubjectStore`, `MongoSubjectStore`, `DaprStateSubjectStore`, `create_subject_store`, `create_privacy_manager`.

---

## Step 5: Guardrails, Tests, Docs, & Verification

### 1. Repo guardrails to update
- `tests/test_imports.py`: register `"privacy.py"` in `CORE_MODULES` and `"privacy_stores.py"` in `ADAPTER_MODULES`.
- `tests/test_sloc.py`: keep every file `<= 800` SLOC; raise `MAX_CORE_SLOC` (currently `8800`) and `MAX_ADAPTER_SLOC` (currently `11200`) cleanly with ~10% headroom if the new modules exceed the current tier caps.
- `scripts/coverage_ratchet.json`: add new module entries at their measured high coverage (`>= 99%`, never lowering existing floors).

### 2. Unit tests to add (`tests/test_privacy.py` and `tests/test_privacy_stores.py`)
- `MAX_NOTES_LENGTH = 4096`: notes > 500 chars and <= 4096 chars accepted end-to-end across `Ledger`, `CheckpointReceiver`, `Reconciler`, and `verify_checkpoint_chain`; notes > 4096 rejected; post-encryption overflow raises `ValueError` even through `best_effort_append`.
- `LocalAesKeyWrapper` & `NoopKeyWrapper`: single-key wrap/unwrap, multi-key rotation (wrap under v2, unwrap legacy v1), wrong key / corrupted blob raises `PrivacyError`; `NoopKeyWrapper` logs warning and round-trips; `PrivacyManager` requires explicit `key_wrapper`.
- `PrivacyPolicy` validation: symmetric actor/stream guards, no-op policy rejection, `encrypt_payload` + `encrypt_fields` mutual exclusion, invalid field path rejection.
- `PrivacyManager` standalone helpers: `encrypt_text`/`decrypt_text`, `encrypt_value`/`decrypt_value` (round-tripping `int`, `float`, `bool`, `list`, `dict`, `None`, `str`), `encrypt_fields`/`decrypt_fields` (top-level + dotted nested paths, missing keys/`None` intermediates skipped, `None` leaves left unencrypted, non-dict intermediates raise `ValueError`, explicit `fields` required), `encrypt_payload`/`decrypt_payload` (preserving `"epoch_cutover"` unencrypted alongside `"_enc"`), `external_id` strip/empty/case-sensitivity, `by_subject_id=True` raising `PrivacyError` on unknown/erased UUID, AAD mismatch raising `PrivacyError`, post-`erase()` returning redacted sentinels, immediate cross-replica erasure (no DEK cache).
- Token-spoofing DoS guard: literal `"enc:v1j:<uuid>:garbage"` in an unencrypted field does NOT trigger `PrivacyError` or redaction on `Ledger` reads.
- End-to-end `Ledger` + `LedgerRuntime` + `CheckpointReceiver` + `Reconciler` + `verify-worm`:
  - Config ledger preset (`actor` pseudonymized, `notes` encrypted under actor DEK, `payload` plaintext; erasing actor keeps opaque UUID as `actor`, redacts `notes`, leaves config `payload` readable, and keeps WORM + `verify_stream` + `verify_all` valid).
  - User ledger preset with `encrypt_fields` and with `encrypt_payload=True`, including email usernames (`alice@example.com`), admin `actor` vs user `stream_key`, `payload[stream_key]` rewritten to UUID on storage (and mismatch rejected with `ValueError`), zero plaintext in `StoredLedgerEntry` / `Outbox` / `CheckpointRecord` / `SecurityIncident.raw_event`.
  - `create_snapshot` signs/stores the resolved stored UUID (never plaintext username); `flush(stream_keys=[...])` resolves external IDs (and accepts `by_subject_id=True`).
  - `reconcile_registration`: `privacy=None` keeps existing policy; conflicting policy or late-attaching policy onto non-privacy ledger raises `ValueError`.
  - Post-erasure behavior: `get_latest("alice@example.com") -> None` without hitting storage; `by_subject_id=True` on untyped ledger returns redacted fields + opaque UUID; `by_subject_id=True` on typed `Ledger[UserModel]` succeeds when fields allow sentinel and raises `SubjectShreddedError` (with `.entry`) when incompatible (first incompatible entry in `get_history`/`iter_history`); `verify_stream`/`verify_all` record `"privacy_decryption_failed"` on GCM failures without aborting; `*_unverified` falls back to raw dict on `PrivacyError`; `decrypt=False` always succeeds; re-registering `"alice@example.com"` after erasure creates a brand-new isolated UUID + DEK.
  - `ReconcileResult.cutover`:
    - Plaintext ledger (`pseudonymize_stream_key=False`): keeps `epoch_cutover` unencrypted alongside `_enc`.
    - Pseudonymized ledger (`pseudonymize_stream_key=True`): auto-generates `<subject_id>.e2` (and `.e3`), keeps healthy streams for the same subject in other ledgers untouched, preserves `epoch_cutover` unencrypted alongside `_enc`, displays active epoch as `external_id` and retired epoch as stored key in `list_streams()`/`verify_all()`, rejects cutover on erased subject with `PrivacyError`, and one `erase()` shreds all epochs across all ledgers.
  - `rename_subject`: store-only (no ledger entry), `old == new` returns existing ID or `None`, missing `old` returns `None`, duplicate `new` raises `ValueError`, preserves continuous WORM hash chain under new username.
  - `SubjectStore` adapters (`InMemory`, mocked `Postgres`, mocked `Mongo`, mocked `DaprState`): concurrency race on `get_or_create`, `set_stream_epoch` (including dotted `ledger_id` in Mongo), `state_bulk_get` + atomic transaction delete/rename in DaprState, `close()` no-op when wrapping shared storage, `grant_role_sql` / `grant_role_js` least-privilege output, `create_subject_store(InMemoryLedgerStorage)` returns fresh store per call.

### 3. Documentation updates
- `docs/operations-and-failure-modes.md`: add a dedicated **PII, GDPR Erasure & Crypto-Shredding** section covering the three data zones (mutable app/subjects DB, append-only `ledger_entries`, immutable WORM), config vs. user ledgers, single-owner `notes` PII rule, DB role grants (`DELETE`/`UPDATE` only on `*_subjects`), backup/WAL retention warning for DEK tables, flat `external_id` prefixing for multi-tenancy, `LocalAesKeyWrapper` KEK management, **Epoch Cutover** on pseudonymized streams, and `MAX_NOTES_LENGTH` rollout order (upgrade receiver/reconciler before producers write `notes > 500` chars).
- `docs/library-classes-and-usage.md`: document `PrivacyManager`, `PrivacyPolicy`, `KeyWrapper`, `LocalAesKeyWrapper`, `NoopKeyWrapper`, `SubjectStore` adapters, `by_subject_id`, and external encryption helpers.
- `NICE_TO_HAVE.md`: check off *"Document PII / GDPR erasure guidance"* (keep multi-cloud adapters unchecked).
- `CHANGELOG.md`: record the new privacy/crypto-shredding subsystem and `MAX_NOTES_LENGTH = 4096`.

### 4. Verification & Commit
- Run `./scripts/check.sh tests lint typecheck` (via container test image) and confirm:
  - All core + CLI tests pass, including `tests/test_imports.py`, `tests/test_sloc.py`, and coverage ratchet (core total >= `99.6%`, new files >= `99%`).
  - `ruff check`, `ruff format --check`, and `mypy` pass with zero errors.
- Commit cleanly and push to `origin/dev`.

---

## Pitfalls & Re-plan Triggers

- **Core vs. Adapter import boundary:** `src/dapr_ledger/privacy.py` (`CORE_MODULES`) must never import `privacy_stores.py`, `postgres.py`, `mongo.py`, `dapr_state.py`, or `testing.py` (even under `TYPE_CHECKING` or local imports). Keep `create_subject_store` / `create_privacy_manager` in `src/dapr_ledger/privacy_stores.py` and re-export from `src/dapr_ledger/__init__.py`.
- **Never leak plaintext `stream_key` inside `payload` or `StreamSnapshot`:** When `pseudonymize_stream_key=True`, always replace `payload_dict[self.stream_key]` with the `subject_id` UUID (or reject mismatch) before hashing/signing, reverse-map it on read, and pass the resolved stored key to `create_snapshot`.
- **Never scan unencrypted fields for ciphertext tokens:** Restrict decryption strictly to `PrivacyPolicy` targets (and explicit `fields` in standalone `decrypt_fields`).
- **AAD must exclude `version` and plaintext usernames:** `version` is assigned inside `commit_append` after encryption; bind AAD only to `(app_id, ledger_id, stored_stream_key, field_path)`.
- **Distinguish tampering from shredding:** Missing DEK (`store.get_by_subject_id(...) is None`) → redact (or `SubjectShreddedError` on incompatible typed schema). Existing DEK + AES-GCM `InvalidTag` → raise `PrivacyError` on safe reads / mark `"privacy_decryption_failed"` in `verify_stream`/`verify_all` / raw dict fallback in `*_unverified`.
- **Re-plan if:**
  - `StreamVerifier` incremental verification or snapshot caching assumes `schema` is non-None in ways not bypassed cleanly when `privacy_policy.transforms_payload` is `True`.
  - Any `LedgerStorage` backend needs non-trivial changes beyond a small public connection/client accessor for `privacy_stores.py`.
