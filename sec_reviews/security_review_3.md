# Third-pass security review and bug report

Scope: `src/dapr_ledger`, `src/dapr_ledger/reference`, Dockerfile configuration, Dapr component configuration, and GitHub workflows after commit `7a88577`.

## Summary

| # | Priority | Problem |
|---|----------|---------|
| 1 | High | Mutable cursor storage can clear a stream halt, and mid-history streams skip WORM recovery on version 1 |
| 2 | High | Concurrent reads raise false rollback errors, tail forks misclassify errors, and `verify_stream` skips checks |
| 3 | High | Unchecked `DAPR_HTTP_PORT`, `DAPR_HTTP_URL`, and `ENTRA_TENANT_ID` values allow URL injection and token leaks |
| 4 | Medium | Reference server startup guards omit injected parameters, and failed JWKS fetches lock out logins |
| 5 | Medium | Corrupted records crash `FileCheckpointStorage` and `InMemoryCheckpointStorage` list calls |
| 6 | Medium | Wire models accept coerced numbers and unbounded fields, and control characters enter logs |
| 7 | Medium | `LocalSigner` key creation and public key export are not atomic on disk |
| 8 | Medium | Malformed Vault host names disable reads silently, and Key Vault clients stay open |
| 9 | Low | `InMemoryLedgerStorage.get_history` drops corrupted version records, and stream listings can duplicate keys |
| 10 | Low | `AllowlistConfig` accepts invalid app names, ledger names, and start version patterns |
| 11 | Low | Release workflows publish packages and container images without running tests, lint, or image hardening |

## High priority findings

### 1. Mutable cursor storage can clear a stream halt and mid-history streams skip recovery

Location: `src/dapr_ledger/checkpoint.py`, `src/dapr_ledger/models.py`, `src/dapr_ledger/storage.py`, `src/dapr_ledger/azure.py`, `src/dapr_ledger/file_storage.py`, `src/dapr_ledger/dapr_state.py`, `src/dapr_ledger/testing.py`.

Problem:

The checkpoint receiver stores `status="halted"` only in mutable cursor storage. WORM (write-once, read-many) incident records do not mark whether an incident halted the stream. A receiver-state attacker can reset a cursor to `active` or delete it. If the cursor is deleted, WORM recovery recreates an active cursor.

In addition, `_apply_state_machine` runs WORM recovery only when `entry.version > 1`. If a mid-history stream loses its cursor and receives `version=1`, recovery does not run. Under an `any` start-version pin, the receiver creates a conflicting `v1` checkpoint in WORM storage.

Fix:

1. Add a `halted` boolean field to `SecurityIncident` and write immutable halt markers in `incidents` storage.
2. Make sure that `_enforce_worm_halt` restores the halted cursor state from the immutable halt marker before processing events or attestations.
3. Run `_recover_cursor_if_worm_exists` on empty cursors whenever `entry.version > 1` or the start-version pin is not `1`.

### 2. Concurrent reads raise false rollback errors and skip verification checks

Location: `src/dapr_ledger/ledger.py`.

Problem:

`Ledger.get_latest` and `Ledger.get_history` run without the per-stream lock. If a concurrent `append` call finishes during a read, `_known_heads` advances past the read snapshot. The read then raises a false `LedgerRollbackError`.

In `_verify_incremental_tail`, `_collect_verified_entries` runs before the anchor hash check. A tampered fork at the anchor version raises `LedgerTamperedError` instead of `LedgerRollbackError`. Also, `verify_stream` skips `_known_heads` rollback checks, and `_wrap_verified_docs` leaves `status="valid"` when envelope conversion fails.

Fix:

1. Snapshot `_known_heads` at the start of `get_latest` and `get_history`, retry when a local write advances `_known_heads`, and keep real rollback checks.
2. Inspect the anchor hash in `_verify_incremental_tail` before calling `_collect_verified_entries`.
3. Update `verify_stream` to flag `_known_heads` rollbacks or forks and make sure that `_wrap_verified_docs` marks envelope errors as `tampered`.

### 3. Unchecked Dapr and Entra configuration values allow URL injection

Location: `src/dapr_ledger/_dapr_http.py`, `src/dapr_ledger/reference/config.py`, `src/dapr_ledger/reference/auth.py`.

Problem:

`resolve_dapr_http_url` and `ReferenceConfig.from_env` insert `DAPR_HTTP_PORT` and `DAPR_HTTP_URL` without validation. A malformed port string like `80@attacker:8080#` redirects sidecar requests and leaks `dapr-api-token`. In addition, `build_headers` uses `setdefault`, so custom headers can override or duplicate `dapr-api-token`.

`Authenticator` does not make sure that `ENTRA_TENANT_ID` contains only safe identifier characters, which permits URL path injection. Direct calls to `Authenticator(mode="entra", tenant_id=...)` without an `audience` also fall back to the local development audience.

Fix:

1. Reject `DAPR_HTTP_PORT` values outside `1..65535` and `DAPR_HTTP_URL` values with userinfo, queries, fragments, or unsupported schemes.
2. Overwrite any case variant of `dapr-api-token` in `build_headers` when `api_token` is configured.
3. Require a non-empty `audience` in `entra` mode and restrict `tenant_id` against safe identifier characters.

## Medium priority findings

### 4. Reference server guards omit injected arguments and JWKS failures lock out logins

Location: `src/dapr_ledger/reference/app.py`, `src/dapr_ledger/reference/config.py`, `src/dapr_ledger/reference/auth.py`.

Problem:

`insecure_settings` does not inspect injected `policy` or `key_resolver` objects. Production startup can accept a permissive `allow_all_local` policy or an unsafe Vault resolver without `DAPR_LEDGER_INSECURE_DEV=1`. `ReferenceConfig.from_env` also skips range checks on `PORT` and `STARTUP_RETRY_DELAY_SECONDS` and exposes no `KEY_VAULT_ALLOWED_KEY_NAMES` variable.

In `_CooldownJWKClient.get_jwk_set`, `_last_fetch_at` updates before the network fetch runs. If an initial JWKS (JSON Web Key Set) request fails, legitimate tokens fail for the full cooldown period. `_parse_easy_auth_principal` also accepts unbounded inputs and skips strict base64 validation.

Fix:

1. Pass `policy` to `insecure_settings`, reject permissive injected objects outside development mode, limit port and retry delay ranges, and wire `KEY_VAULT_ALLOWED_KEY_NAMES`.
2. Record `_last_fetch_at` in `_CooldownJWKClient.get_jwk_set` only after the fetch succeeds.
3. Cap `X-MS-CLIENT-PRINCIPAL` header length and parse it with strict base64 decoding.

### 5. Corrupted records crash FileCheckpointStorage and InMemoryCheckpointStorage listings

Location: `src/dapr_ledger/file_storage.py`, `src/dapr_ledger/testing.py`.

Problem:

`FileCheckpointStorage._list_cursors_sync` and `_list_incidents_sync` raise `StorageUnavailableError` if a single JSON record fails schema validation. A concurrent file delete during `list_cursors` also raises `StorageUnavailableError` on `FileNotFoundError`. `InMemoryCheckpointStorage.list_cursors` and `list_incidents` fail on any single corrupted record.

Fix:

1. Catch `ValidationError` per record in `FileCheckpointStorage` and `InMemoryCheckpointStorage` list methods, log a warning, and skip the corrupted entry.
2. Skip cursor files in `FileCheckpointStorage._list_cursors_sync` when `FileNotFoundError` occurs during listing.

### 6. Wire models accept coerced numbers and unbounded fields and allow log injection

Location: `src/dapr_ledger/models.py`, `src/dapr_ledger/ledger.py`, `src/dapr_ledger/verification.py`, `src/dapr_ledger/checkpoint.py`.

Problem:

Wire event models accept booleans, floats, and strings for version and chunk integer fields. Strings such as `actor`, `signature`, `entry_hash`, `timestamp`, and `algorithm` lack `max_length` limits.

`process_head_attestation` accepts multi-chunk batches with `batch_id=None`, which collides across concurrent batches. Untrusted strings in incidents can inject newline or terminal control characters into logs, and deeply nested events can raise `RecursionError` in `_cap_raw_event`.

Fix:

1. Set `strict=True` on wire integer fields and add explicit `max_length` limits to wire string fields.
2. Enforce the actor length limit during `Ledger.append` and `verify_chain`.
3. Reject multi-chunk attestations when `batch_id` is missing, replace control characters in `_cap_str`, and catch `RecursionError` in `_cap_raw_event`.

### 7. LocalSigner key creation and public key export are not atomic

Location: `src/dapr_ledger/signing.py`.

Problem:

`LocalSigner` creates an empty key file with `os.open` before writing private key bytes. A concurrent reader can read the empty or partial file. Writing the exported public key with `Path.write_bytes` can also expose partial PEM bytes to `LocalPemKeyResolver`.

Fix:

1. Write the generated private key to a temporary file with `0o600` permissions and link it atomically with `os.link`.
2. Write the exported public key to a temporary file and rename it with `os.replace`.

### 8. Malformed Vault hosts disable reads silently and Key Vault clients stay open

Location: `src/dapr_ledger/azure.py`, `src/dapr_ledger/ledger.py`, `src/dapr_ledger/reference/app.py`.

Problem:

`AzureKeyVaultKeyResolver` accepts URL strings like `https://vault.vault.azure.net` in `allowed_vault_hosts`, causing every runtime key lookup to fail. `AzureKeyVaultKeyResolver` and `AzureKeyVaultSigner` create Azure clients and credentials with no `close` method, so the server never closes them.

On the producer side, `Ledger.__init__` accepts an empty `allowed_key_ids` collection. `_append_internal` can also cache an unauthorized key in `_verified_heads` before returning. `AzureKeyVaultSigner` does not make sure that injected keys use curve `SECP256R1` or return 64-byte signatures.

Fix:

1. Reject malformed hosts in `AzureKeyVaultKeyResolver`, implement `close` on Azure Key Vault adapters, and close owned resolvers on server shutdown.
2. Make sure that `AzureKeyVaultSigner` uses `SECP256R1` keys and produces 64-byte signatures.
3. Reject empty `allowed_key_ids` in `Ledger.__init__` and cache `_verified_heads` only for authorized `ES256` entries.

## Low priority findings

### 9. InMemoryLedgerStorage drops corrupted history versions and adapters duplicate keys

Location: `src/dapr_ledger/testing.py`, `src/dapr_ledger/dapr_state.py`, `src/dapr_ledger/mongo.py`.

Problem:

When `min_version > 1`, `InMemoryLedgerStorage.get_history` silently drops documents that contain a non-integer or negative `version`. Warm incremental `get_latest` reads then miss stored corruption. `DaprStateLedgerStorage.list_stream_keys` and `MongoLedgerStorage.list_stream_keys` can also return duplicate stream keys if index data contains duplicates.

Fix:

1. Keep documents with invalid `version` values when `InMemoryLedgerStorage.get_history` filters with `min_version`.
2. Deduplicate keys in `DaprStateLedgerStorage.list_stream_keys` and `MongoLedgerStorage.list_stream_keys`.

### 10. AllowlistConfig accepts invalid identifiers and start version patterns

Location: `src/dapr_ledger/models.py`.

Problem:

`AllowlistConfig` does not apply `validate_identifier` to keys in `apps`, entries in `ledgers`, or `expected_start_versions` patterns. Malformed configuration patterns fail silently or never match runtime events.

Fix:

1. Add a model validator on `AllowlistConfig` to make sure that every `app_id`, `ledger_id`, and `expected_start_versions` pattern uses valid segments.

### 11. Release workflows omit test, lint, and image hardening gates

Location: `.github/workflows/ci.yml`, `.github/workflows/publish-pypi.yml`, `.github/workflows/publish-testpypi.yml`, `.github/workflows/publish-ghcr.yml`, `.dockerignore`.

Problem:

`publish-pypi.yml`, `publish-testpypi.yml`, and `publish-ghcr.yml` build and publish artifacts on tags or manual dispatch without running tests, Ruff lint, or container checks. `.github/workflows/ci.yml` does not include new security test modules automatically, and `.dockerignore` excludes only `security_review.md`.

Fix:

1. Add Ruff lint, format, and unit test gates to `publish-pypi.yml`, `publish-testpypi.yml`, and `publish-ghcr.yml`.
2. Add the container hardening and fail-closed smoke test to `publish-ghcr.yml` before pushing images.
3. Add `tests/test_security_review_3.py` to `.github/workflows/ci.yml` and ignore `security_review*.md` in `.dockerignore`.
