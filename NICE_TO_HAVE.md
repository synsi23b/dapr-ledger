# Nice-to-Have Roadmap (`dapr-ledger`)

Checkable roadmap of post-`0.5` improvements deferred after the core library, container hardening, and local/CI test infrastructure.

---

## High-Assurance Extensions

- [ ] **Periodic cross-stream Merkle root & external transparency anchoring**
  - Periodically sign a Merkle root over all `(app_id, ledger_id, stream_key, last_version, checkpoint_hash)` heads—and optionally anchor that 32-byte digest externally (RFC 3161 TSA, Sigstore Rekor, or an external webhook/log)—to prove no entire quiet stream was excised together with its cursor and blobs.

## High-Cardinality Scaling & Memory Bounds

- [x] **Bound in-memory stream maps (`StreamVerifier` and `IncidentTracker`)**
  - Add an optional LRU cap to `StreamVerifier._known_heads` and `_verified_heads` (documenting rollback-detection trade-offs for evicted streams), and bound/evict stale entries in `IncidentTracker._gap_states`.
- [ ] **Add bulk `list_stream_heads()` on `LedgerStorage`**
  - Expose a bulk read backed by the `stream_heads` tables/collections (PostgreSQL, MongoDB, etc.) to eliminate N+1 `get_latest()` loops in `Ledger.publish_head_attestation()` and `Ledger.list_streams()`.
- [ ] **Add filtering and pagination to `GET /incidents`**
  - Support `app_id`, `ledger_id`, `stream_key`, and `halted` filters plus offset/cursor pagination on the reference `CheckpointReceiver` API.

## Operational Ergonomics

- [ ] **Add generic `AUTH_MODE=oidc` authentication mode**
  - Support `OIDC_JWKS_URL`, `OIDC_ISSUER`, and `OIDC_AUDIENCE` in `dapr_ledger.reference.auth.Authenticator`, reusing `_CooldownJWKClient` for non-Azure IdPs (Keycloak, Okta, Auth0, Cognito, Dex).
- [ ] **Support optional zero-restart producer key rotation**
  - Add an optional `refresh_interval` or `reload()` hook on `AzureKeyVaultSigner` so producers can rotate signing keys without a pod restart once the new `key_id` is allowlisted.
- [ ] **Document PII / GDPR erasure guidance**
  - Add a section to `docs/operations-and-failure-modes.md` covering crypto-shredding and pseudonymized payload patterns for immutable WORM ledgers.
- [ ] **Optional multi-cloud WORM/KMS extras (if targeting beyond Azure)**
  - Add optional `aws` (`S3 Object Lock` + `KMS`) and/or `gcp` (`GCS Bucket Lock` + `Cloud KMS`) extras.

## CI, Packaging & Documentation Polish

- [x] **Add static type-checking in CI**
  - Run `mypy` or `pyright` in `.github/workflows/ci.yml` and `scripts/check.sh` to enforce the `Typing :: Typed` / `py.typed` contract.
- [x] **Refresh `docs/benchmark-results.md`**
  - Re-run and update recorded benchmark numbers (currently from `0.3.0`) to reflect the 2-RTT append optimizations.
- [x] **Align `pyproject.toml` development status classifier**
  - Update `Development Status :: 3 - Alpha` to Beta to match `README.md`.
- [x] **Add `--dapr-worm-statestore` to `dapr-ledger-cli verify-worm`**
  - Match `dapr-ledger-reconcile` backend parity for inspecting direct-to-WORM Dapr state stores.
- [x] **Start and maintain `CHANGELOG.md`**
