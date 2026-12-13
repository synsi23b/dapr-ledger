# dapr-ledger: second-pass security review & bug audit

**Scope:** `src/dapr_ledger`, the reference FastAPI server, Dapr component configs, `Dockerfile`, and GitHub workflows at commit `c646c5e` (excluding findings already addressed in [security_review.md](security_review.md)).

## Summary

| # | Sev | Finding |
|---|-----|---------|
| 1 | High | Producer safe reads trust arbitrary Key Vault hosts/keys (DB attacker can forge entries that pass `get_latest()`) |
| 2 | High | `Ledger.append()` does not verify the stored head before signing (DB attacker can poison chains and halt streams) |
| 3 | High | `AzureBlobCheckpointStorage` writes security incidents to the mutable `receiver-state` container instead of WORM storage |
| 4 | High | Head Attestation silently skips rollbacks below `cursor.start_version` |
| 5 | High | `DaprStateLedgerStorage` `partitionKey` mismatch breaks reads on partitioned Dapr stores + missing read strong consistency + Redis genesis race |
| 6 | Med | Non-string `event_id` crashes `CheckpointReceiver` (HTTP 500 retry loop) and unbounded `event_id` / `key_id` bypasses the 4 KB incident cap |
| 7 | Med | Multi-chunk Head Attestation: cross-pod batch collision causes false-positive stream halts, and early pop drops missing-stream checks on transient errors |
| 8 | Med | WORM cursor recovery degrades on large streams (ascending probe + 10k scan cap) and still allows silent re-genesis on `"any"`-pinned streams |
| 9 | Med | Reference FastAPI server DoS vectors: chunked-body OOM bypass of `MAX_EVENT_BYTES` and unauthenticated JWKS refresh amplification under global lock |
| 10 | Med | `FileCheckpointStorage.list_cursors()` silently omits valid dot-prefixed `stream_key`s |
| 11 | Med | `Ledger._guard_head()` can swallow a detected fork if the forked chain advances before its re-read |
| 12 | Low | One corrupted stream aborts `Ledger.publish_head_attestation()` for the entire ledger |
| 13 | Low | Missing P-256 curve checks, fragile PEM directory scanning, and key-creation race |
| 14 | Low | `DaprStateCheckpointStorage` cursor index loss, unchunked bulk gets, unhandled `ValidationError`, and unclosed Azure credential |
| 15 | Low | Minor auth, HTTP, and CI defects (JWT `exp`, empty env var overrides, TestPyPI smoke import, URL quoting / malformed JSON / error mapping) |

---

## High

### 1. Producer safe reads trust arbitrary Key Vault hosts/keys (DB attacker can forge entries that pass `get_latest()`)

- **Where:** [src/dapr_ledger/azure.py](src/dapr_ledger/azure.py#L125-L151), [src/dapr_ledger/ledger.py](src/dapr_ledger/ledger.py#L75), [src/dapr_ledger/ledger.py](src/dapr_ledger/ledger.py#L624-L639), [src/dapr_ledger/verification.py](src/dapr_ledger/verification.py#L208-L217)
- **Issue:** Unlike `CheckpointReceiver`, `Ledger` has no producer-side `key_id` allowlist — safe reads (`get_latest()`, `get_history()`, `verify_stream()`, `verify_all()`) resolve whatever `doc["key_id"]` is stored in untrusted producer storage.
  - `AzureKeyVaultKeyResolver` defaults to `allowed_vault_hosts=None` (fail-open). Without it, a DB attacker can replace stored entries with entries signed by their own P-256 key and point `key_id` to an attacker-controlled HTTPS URL (`https://<attacker>/keys/k/v1`). `KeyClient.get_key()` performs the outbound HTTPS request (SSRF) and accepts an HTTP 200 JWK response without an Entra 401 challenge, so **`get_latest()` accepts forged data as `"valid"`**.
  - Even with `allowed_vault_hosts` set (as in [README.md](README.md#L82)), neither `AzureKeyVaultKeyResolver` nor `Ledger` restricts `key_name` or allowed `key_id`s. Any other EC key in a shared Key Vault (or shared `LocalPemKeyResolver` directory) is accepted as a valid signer for the ledger.
  - `_parse_key_id()` does not reject query strings, fragments, userinfo, or extra slashes (`//keys//k//v1?x=1`), and `_cache` is keyed on the raw `key_id`, enabling cache-busting and unbounded cache growth.
- **Fix:** Fail closed in `AzureKeyVaultKeyResolver` (require `allowed_vault_hosts` unless explicitly opted out), add producer-side `allowed_key_names` / `allowed_key_ids` constraints on `Ledger` / `verify_chain`, and strictly validate `key_id` URLs (reject query, fragment, userinfo, non-canonical paths, and cache by `(vault_url, key_name, key_version)`).

### 2. `Ledger.append()` does not verify the stored head before signing (DB attacker can poison chains and halt streams)

- **Where:** [src/dapr_ledger/ledger.py](src/dapr_ledger/ledger.py#L109-L139), [src/dapr_ledger/ledger.py](src/dapr_ledger/ledger.py#L226-L276), [src/dapr_ledger/mongo.py](src/dapr_ledger/mongo.py#L65-L66)
- **Issue:** `_append_internal()` fetches `latest = await self._storage.get_latest(...)` and checks only `_guard_head()`, which only flags `version < known_version` or `version == known_version and entry_hash != known_hash`. It never verifies `latest`'s canonical hash, ES256 signature, or context binding before signing the next entry:
  - A DB attacker (no signing key) can alter `entry_hash` on the head entry (affecting any cold/restarted pod) or inject an unsigned fake `vN+1` with an arbitrary `entry_hash` (affecting even **warm** pods since `N+1 > known_version`).
  - The next `append()` blindly chains onto the attacker's `entry_hash`, signs it with the legitimate key, advances `_known_heads`, and publishes it to `CheckpointReceiver` — permanently corrupting the stream history and, in the altered-`entry_hash` case, triggering a **validly signed `prev_hash_mismatch` that halts the stream on the receiver**.
  - Additionally, if `latest` is corrupted (missing `entry_hash`, non-int `version`, or `DaprStateLedgerStorage.get_latest()`'s own sentinel dicts at [src/dapr_ledger/dapr_state.py](src/dapr_ledger/dapr_state.py#L279-L285)), `_head_of()` and `MongoLedgerStorage.append_entry()` raise unhandled `KeyError`/`ValueError`/`TypeError` instead of `LedgerTamperedError`; if `version <= 0`, `append()` even signs an invalid version before `_build_event()` fails.
- **Fix:** Verify `latest` (hash, ES256 signature, context binding, `version >= 1`, and chain continuity from `_verified_heads` / `_known_heads`) inside `_append_internal()` before signing, raising `LedgerTamperedError` on any corruption or mismatch.

### 3. `AzureBlobCheckpointStorage` writes security incidents to the mutable `receiver-state` container instead of WORM storage

- **Where:** [src/dapr_ledger/azure.py](src/dapr_ledger/azure.py#L345-L373) (contrast with [README.md](README.md#L29) and `FileCheckpointStorage`'s `chattr +a` `incidents.jsonl`)
- **Issue:** `self._state_container` (`receiver-state`) must stay mutable because `put_cursor()` updates cursor blobs in place (`overwrite=True`), so it cannot carry a locked Azure Blob immutability policy. Storing `incidents/*` blobs in `self._state_container` means a receiver-state attacker (in scope per [security_review.md](security_review.md#L9)) can delete or alter `fork_detected` / `rollback_detected` incidents and un-halt cursors, erasing forensic evidence in Azure Storage.
- **Fix:** Add a dedicated WORM-eligible `incidents_container` (avoiding name collisions if an `app_id` is `"incidents"` inside `checkpoints`) and expose `INCIDENTS_CONTAINER` in [src/dapr_ledger/reference/config.py](src/dapr_ledger/reference/config.py#L52-L53).

### 4. Head Attestation silently skips rollbacks below `cursor.start_version`

- **Where:** [src/dapr_ledger/checkpoint.py](src/dapr_ledger/checkpoint.py#L990-L991)
- **Issue:** In `_check_attested_head()`:
  ```python
  if head.version < cursor.start_version:
      return "skipped"
  ```
  For any stream onboarded mid-history (`expected_start_versions` > `1` or `"any"`, e.g. `start_version=50`, `last_version=55`), rolling producer storage back to `v49` (or `v1`) causes `_check_attested_head()` to return `"skipped"`. Because the stream key is present in `complete_keys`, `_check_missing_attested_stream()` does not run either. Rollback below `start_version` is never detected.
- **Fix:** When `head.version < cursor.start_version`, fetch the checkpoint at `cursor.start_version` and apply the same clock-skew check as `_check_missing_attested_stream()` (recording `rollback_detected` and halting if `first_cp.entry.timestamp + skew <= attested_at`, otherwise returning `"stale"`).

### 5. `DaprStateLedgerStorage` `partitionKey` mismatch breaks reads on partitioned Dapr stores (e.g., Cosmos DB) + missing read strong consistency + Redis genesis race

- **Where:** [src/dapr_ledger/_dapr_http.py](src/dapr_ledger/_dapr_http.py#L153-L166), [src/dapr_ledger/_dapr_http.py](src/dapr_ledger/_dapr_http.py#L200-L229), [src/dapr_ledger/dapr_state.py](src/dapr_ledger/dapr_state.py#L51-L62), [src/dapr_ledger/dapr_state.py](src/dapr_ledger/dapr_state.py#L136-L233), [src/dapr_ledger/dapr_state.py](src/dapr_ledger/dapr_state.py#L334-L364)
- **Issue:**
  - `DaprStateLedgerStorage.append_entry()` and `mark_published()` pass `metadata={"partitionKey": ledger_id}` on writes, but `state_get()`, `state_bulk_get()`, and `_update_index_list()`'s GET **never pass `metadata.partitionKey`**. On Cosmos DB (listed in [README.md](README.md#L148)) or any store that partitions by `partitionKey`, writes go to partition `ledger_id` while reads query the default key partition and return `204 Not Found` (`None`). (`FakeDaprSidecar` in [tests/_fake_dapr.py](tests/_fake_dapr.py) ignores `partitionKey`, masking this.) Similarly, `UnsafeDaprStateLedgerStorage.append_entry()` omits `partitionKey` while its inherited `mark_published()` sends it.
  - `state_get()` and `state_bulk_get()` also never pass `consistency=strong`, despite [README.md](README.md#L162) relying on strong reads to prevent false rollback alerts.
  - `DaprStateLedgerStorage.append_entry()` sends `etag=None` for `entry_key` and for initial `hkey`/`ukey`/`skey`. As noted at [src/dapr_ledger/dapr_state.py](src/dapr_ledger/dapr_state.py#L442-L443), `state.redis` ignores `concurrency="first-write"` without an ETag, so two pods racing to create `v1` on `state.redis` can both succeed, clobbering `v1` and emitting conflicting signed `v1` events that trigger `fork_detected:v1` and halt the stream (and clobbering `streams`/`unpublished` on initial ledger creation).
- **Fix:** Support `metadata` and `consistency="strong"` on `state_get()` and `state_bulk_get()`, pass `metadata={"partitionKey": ledger_id}` consistently across all reads and writes (including `UnsafeDaprStateLedgerStorage`), and document/guard against stores like `state.redis` that do not enforce `first-write` on `etag=None` inside `/transaction`.

---

## Medium

### 6. Non-string `event_id` crashes `CheckpointReceiver` (HTTP 500 retry loop) and unbounded `event_id` / `key_id` bypasses the 4 KB incident cap

- **Where:** [src/dapr_ledger/checkpoint.py](src/dapr_ledger/checkpoint.py#L71), [src/dapr_ledger/checkpoint.py](src/dapr_ledger/checkpoint.py#L322-L333), [src/dapr_ledger/checkpoint.py](src/dapr_ledger/checkpoint.py#L466-L473), [src/dapr_ledger/checkpoint.py](src/dapr_ledger/checkpoint.py#L829-L836), [src/dapr_ledger/models.py](src/dapr_ledger/models.py#L52-L55)
- **Issue:**
  - On schema-validation failure (`invalid_event_schema` / `invalid_attestation_schema`), `event_id=raw_event.get("event_id")` is passed directly into `SecurityIncident(event_id=...)` without checking `isinstance(..., str)`. Any malformed event with a non-string `event_id` (e.g., int, dict, list) raises an unhandled `pydantic.ValidationError` -> HTTP 500 -> Dapr retries the poison message 10x with zero incident logged.
  - Although `_cap_raw_event()` caps `raw_event` at 4 KB for unauthenticated incidents, `event_id` and `key_id` have no `max_length`, and `is_authorized()` embeds `key_id` into `reason = f"unauthorized_key_id:{key_id}"`. An unauthenticated ~1 MiB event with a large `key_id` persists ~2 MiB per incident (duplicated in `key_id` and `reason`) and emits ~2 MiB log lines.
- **Fix:** Guard `event_id` with `isinstance(val, str)` and enforce length caps (e.g., `max_length=512`, or truncate untrusted `event_id`/`key_id`/`reason` inside `_record_incident()` and `is_authorized()`).

### 7. Multi-chunk Head Attestation: cross-pod batch collision causes false-positive stream halts, and early pop drops missing-stream checks on transient errors

- **Where:** [src/dapr_ledger/checkpoint.py](src/dapr_ledger/checkpoint.py#L894-L935), [src/dapr_ledger/ledger.py](src/dapr_ledger/ledger.py#L402-L468)
- **Issue:**
  - `batch_key` is `(app_id, ledger_id, attested_at_iso, eff_total)` where `attested_at` has 1-second resolution (`utc_now_iso()` truncates microseconds). Because multiple pods may attest concurrently ("Every node can attest; no leader is needed"), two pods attesting in the same second with the same `total_chunks` collide on `batch_key`. If a new stream is created between their `list_stream_keys()` calls, alphabetical chunk boundaries shift and merging chunk 0 from Pod 2 with chunk 1 from Pod 1 omits an existing old stream from `complete_keys`, **permanently halting a healthy stream with a false-positive `rollback_detected`**.
  - Line 911 pops `batch_key` from `self._attestation_chunks` **before** `await self._storage.list_cursors()` and `_check_missing_attested_stream()`. If a transient `StorageUnavailableError`/`PreconditionFailedError` triggers `RETRY`, the earlier chunks are already discarded (and ACKed by Dapr), so the retry cannot reassemble the batch and the deleted-stream check is silently lost.
  - With multiple receiver replicas and no session/partition ordering, chunks land on different pods and never complete in process-local `_attestation_chunks`.
- **Fix:** Add a signed `batch_id` (UUID) to `HeadAttestationData` for chunk correlation, only pop `batch_key` after the missing-stream check succeeds, and document/require per-ledger ordering metadata (`ordering_metadata_key`) or shared state for multi-replica receivers.

### 8. WORM cursor recovery degrades on large streams (ascending probe + 10k scan cap) and still allows silent re-genesis on `"any"`-pinned streams

- **Where:** [src/dapr_ledger/checkpoint.py](src/dapr_ledger/checkpoint.py#L526-L536), [src/dapr_ledger/checkpoint.py](src/dapr_ledger/checkpoint.py#L575-L608), [src/dapr_ledger/checkpoint.py](src/dapr_ledger/checkpoint.py#L957-L966)
- **Issue:**
  - `_recover_cursor_if_worm_exists()` iterates `sorted(probe_versions)` **ascending**, so `1` is always checked before `entry.version - 1` and `entry.version`. On a stream with >10,000 checkpoints whose cursor is lost, probing `v1` triggers 10,000 sequential remote GETs in `_scan_worm_tip()` instead of finding `entry.version - 1` in 1-2 calls, risking handler timeouts, retry storms, and truncated recovery (leaving the cursor behind the true tip if >20,000 versions exist or if an older replay/attestation triggers recovery).
  - For an `"any"`-pinned stream that started mid-history (e.g. WORM has `v50..v52`), if the cursor is deleted and `v54` arrives out of order, probes `[1, 53, 54]` all miss; `_handle_empty_stream()` then performs a **silent re-genesis at `v54`** (`start_version=54`, `prev_checkpoint_hash=None`), splitting the WORM chain.
- **Fix:** Probe `probe_versions` in descending order, use exponential + binary search in `_scan_worm_tip()` (`O(log N)` instead of linear 10k cap), and add a storage-level prefix/tip lookup for cursor recovery when `expected_start_version` is `"any"`.

### 9. Reference FastAPI server DoS vectors: chunked-body OOM bypass of `MAX_EVENT_BYTES` and unauthenticated JWKS refresh amplification under global lock

- **Where:** [src/dapr_ledger/reference/app.py](src/dapr_ledger/reference/app.py#L233-L240), [src/dapr_ledger/reference/auth.py](src/dapr_ledger/reference/auth.py#L79-L85), [src/dapr_ledger/reference/auth.py](src/dapr_ledger/reference/auth.py#L147-L148)
- **Issue:**
  - `on_ledger_entry()` checks `Content-Length` if present, then calls `raw = await request.body()` before checking `len(raw) > MAX_EVENT_BYTES`. Requests sent with `Transfer-Encoding: chunked` (no `Content-Length`) buffer the entire unbounded body in memory before 413 is raised.
  - In `AUTH_MODE=entra`, `PyJWKClient.get_signing_key_from_jwt()` is called while holding `self._jwks_lock`. In PyJWT 2.10.1, any JWT header with an unknown `kid` triggers an immediate synchronous `get_signing_keys(refresh=True)` HTTPS fetch to Entra (10s timeout, bypassing the 300s `lifespan` cache). Unauthenticated requests to `/metrics`, `/checkpoints/...`, or `/incidents` with random `kid` values continuously hammer the JWKS endpoint and stall all legitimate authenticated requests behind `_jwks_lock` and the worker threadpool.
- **Fix:** Read `request.stream()` incrementally and abort with 413 as soon as accumulated bytes exceed `MAX_EVENT_BYTES`. Add a cooldown/rate-limit around forced JWKS refreshes on unknown `kid` (e.g., refuse refresh if the last refresh succeeded within the past N seconds).

### 10. `FileCheckpointStorage.list_cursors()` silently omits valid dot-prefixed `stream_key`s

- **Where:** [src/dapr_ledger/file_storage.py](src/dapr_ledger/file_storage.py#L396), [src/dapr_ledger/models.py](src/dapr_ledger/models.py#L11-L24)
- **Issue:** `validate_identifier()` permits stream keys starting with `.` (e.g., `".config"`), and `_cursor_path()` stores them as `.config.json`. `_list_cursors_sync()` filters `if not p.name.startswith(".")`, silently excluding those streams from `list_cursors()`. This hides them (including halted ones) from `/metrics` and **completely disables deleted-stream rollback detection via Head Attestation** for those streams.
- **Fix:** Drop the `not p.name.startswith(".")` check (temporary files end in `.tmp` and the lock file ends in `.lock`, so neither matches `rglob("*.json")`), or disallow/percent-encode leading `.`.

### 11. `Ledger._guard_head()` can swallow a detected fork if the forked chain advances before its re-read

- **Where:** [src/dapr_ledger/ledger.py](src/dapr_ledger/ledger.py#L130-L153)
- **Issue:** `_guard_head()` re-reads `storage.get_latest()` once on any regression reason to tolerate benign stale reads (`version < known_version`). However, it also re-reads on `fork:known_vN_hash_changed` (`version == known_version and entry_hash != known_hash`), which a legitimate concurrent append can never cause. If a forked chain advances to `vN+1` before the re-read, `_regression_reason(stream_key, fresh)` sees `N+1 > N` and returns `None`, **suppressing `LedgerRollbackError` and returning the forked `vN'` entry as valid**.
- **Fix:** Immediately raise `LedgerRollbackError` on any `fork:` reason without re-reading; on `rollback:`, if the re-read succeeds, verify/return the fresher chain rather than returning a stale/unverified result.

---

## Low / Reliability & CI

### 12. One corrupted stream aborts `Ledger.publish_head_attestation()` for the entire ledger

- **Where:** [src/dapr_ledger/ledger.py](src/dapr_ledger/ledger.py#L406-L413)
- **Issue:** `StreamHead(stream_key=..., version=head[0], entry_hash=head[1])` is outside the `try/except (KeyError, TypeError, ValueError)` block. If a single stream's latest doc has `version=0`, `entry_hash=""`, or an invalid `stream_key`, `ValidationError` aborts attestation before any chunk is published, blinding the receiver for all other streams in the ledger.
- **Fix:** Move `StreamHead(...)` construction inside the `try` block.

### 13. Missing P-256 curve checks, fragile PEM directory scanning, and key-creation race

- **Where:** [src/dapr_ledger/signing.py](src/dapr_ledger/signing.py#L57-L74), [src/dapr_ledger/signing.py](src/dapr_ledger/signing.py#L113-L134), [src/dapr_ledger/verification.py](src/dapr_ledger/verification.py#L99-L116), [src/dapr_ledger/azure.py](src/dapr_ledger/azure.py#L57-L63)
- **Issue:**
  - `LocalSigner`, `LocalPemKeyResolver`, and `verify_es256_signature()` check `EllipticCurvePrivateKey`/`EllipticCurvePublicKey` without checking `isinstance(key.curve, ec.SECP256R1)`. A `SECP256K1` PEM key is silently used as `"ES256"`, while P-384/P-521 fails with `OverflowError` at sign time.
  - `_jwk_to_ec_public_key()` ignores `jwk.crv`/`jwk.kty`; a non-P-256 EC key from Key Vault raises an unhandled `ValueError` (HTTP 500 retry loop) instead of `KeyNotFoundError`.
  - `LocalPemKeyResolver._scan_path()` fails with an unhandled `ValueError` (or aborts scanning early on `KeyNotFoundError`) if any `.pem` file in the directory is a private key, non-EC key, or malformed file.
  - `LocalSigner` opens a missing key path with `O_CREAT | O_TRUNC` instead of `O_CREAT | O_EXCL`, so concurrent startup of two processes can overwrite a freshly generated key.
- **Fix:** Enforce `isinstance(key.curve, ec.SECP256R1)` across signer/resolver/verifier and check `jwk.crv == "P-256"` (converting `ValueError` to `KeyNotFoundError`); log and skip non-public/invalid `.pem` files in `_scan_path()`; use `O_CREAT | O_EXCL` with `FileExistsError` fallback to read.

### 14. `DaprStateCheckpointStorage` cursor index loss, unchunked bulk gets, unhandled `ValidationError`, and unclosed Azure credential

- **Where:** [src/dapr_ledger/dapr_state.py](src/dapr_ledger/dapr_state.py#L433), [src/dapr_ledger/dapr_state.py](src/dapr_ledger/dapr_state.py#L464-L527), [src/dapr_ledger/azure.py](src/dapr_ledger/azure.py#L213-L228), [src/dapr_ledger/azure.py](src/dapr_ledger/azure.py#L253-L373)
- **Issue:**
  - In `DaprStateCheckpointStorage.put_cursor()`, if `state_save()` succeeds for a new `v1` cursor and `_update_index_list()` subsequently fails (`PreconditionFailedError` / `StorageUnavailableError`), Dapr's retry sees `cursor.last_version == 1` and returns `duplicate_accepted` without re-calling `put_cursor()`, permanently leaving the stream missing from `cursors:index`. Also `list_cursors()` and `list_incidents()` issue unchunked `state_bulk_get` calls (unlike `DaprStateLedgerStorage`).
  - Both `DaprStateCheckpointStorage` and `AzureBlobCheckpointStorage` validate deserialized records outside `try/except`, so a single corrupted cursor/incident blob turns `list_cursors()`, `list_incidents()`, `get_metrics()`, and `process_head_attestation()` into HTTP 500s.
  - `AzureBlobCheckpointStorage` instantiates `azure.identity.aio.DefaultAzureCredential()` when `account_url` is set, but `close()` only closes `self._service`, leaking the credential's aiohttp session.
- **Fix:** Index before or reconcile cursor indexing idempotently; chunk `state_bulk_get` in `DaprStateCheckpointStorage`; wrap `ValidationError` into `StorageUnavailableError` (or isolate corrupted items during listings); save and close the `DefaultAzureCredential` in `AzureBlobCheckpointStorage.close()`.

### 15. Minor auth, HTTP, and CI defects

- **JWT `exp` not required ([src/dapr_ledger/reference/auth.py](src/dapr_ledger/reference/auth.py#L137-L155)):** `jwt.decode()` omits `options={"require": ["exp"]}`, accepting tokens without an expiration claim indefinitely.
- **Empty env vars override defaults ([src/dapr_ledger/reference/auth.py](src/dapr_ledger/reference/auth.py#L114-L129)):** `ENTRA_ISSUER=""` (or `DEV_JWT_AUDIENCE=""` / `DEV_JWT_ISSUER=""`) overrides the default with `""` instead of falling back (missing `.strip() or default`), rejecting all valid tokens with `InvalidIssuerError`.
- **Broken TestPyPI smoke test ([.github/workflows/publish-testpypi.yml](.github/workflows/publish-testpypi.yml#L160)):** Imports `InMemoryLedgerStorage` from `dapr_ledger`, which will fail with `ImportError` because it is only exported from `dapr_ledger.testing` (not [src/dapr_ledger/__init__.py](src/dapr_ledger/__init__.py)).
- **URL/HTTP edge cases ([src/dapr_ledger/_dapr_http.py](src/dapr_ledger/_dapr_http.py#L114), [src/dapr_ledger/_dapr_http.py](src/dapr_ledger/_dapr_http.py#L151), [src/dapr_ledger/reference/app.py](src/dapr_ledger/reference/app.py#L241-L245), [src/dapr_ledger/reference/app.py](src/dapr_ledger/reference/app.py#L292)):** `pubsub_name`, `topic`, and `store_name` are interpolated into URLs without `quote(..., safe="")`; malformed JSON on `/events/ledger-entries` drops silently without logging or recording an incident; `/checkpoints/{app_id}/{ledger_id}/{stream_key}/{version}` lacks `Path(..., ge=1)` validation; and read endpoints do not map `StorageUnavailableError` to HTTP 503.
