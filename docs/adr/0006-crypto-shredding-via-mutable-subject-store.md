# Protect personal data in WORM Streams via Crypto-Shredding over a mutable SubjectStore

Personal data in immutable **Entries** and **WORM Streams** is pseudonymized and AES-256-GCM encrypted before hashing and signing, backed by a separate mutable `SubjectStore` that holds each **Subject**'s opaque `subject_id`, wrapped per-**Subject** DEK, and optional per-**Ledger** `stream_epochs` overrides. **Crypto-Shredding** deletes only the **Subject** record while keeping hash chains, signatures, and WORM immutability intact. `PrivacyManager` stays stateless and cache-free behind `SubjectStore` lookups for immediate cross-replica erasure, with `LocalAesKeyWrapper` (KEK loaded from a secret store) as the primary wrapper behind a 2-method `KeyWrapper` protocol (`NoopKeyWrapper` for local dev/tests).

## Considered alternatives

- **Mandatory remote KMS / Azure Key Vault HSM wrapping with an in-process DEK cache**: AES key-wrap (`A256KW`) requires expensive Managed HSM, remote `RSA-OAEP-256` wrapping adds 20–100 ms RTT and throttling limits, and caching `subject_id -> DEK` in front of `SubjectStore` delays cross-replica erasure until TTL expiry. Keeping the 2-method `KeyWrapper` protocol leaves remote KMS (with an opt-in `wrapped_dek -> plaintext_dek` wrapper decorator) possible later without burdening `PrivacyManager`.
- **Global `subject_id` rotation for Epoch Cutover**: Rotating a **Subject**'s active `subject_id` globally would orphan healthy **Streams** for that same **Subject** in other pseudonymized **Ledgers**. Storing per-**Ledger** `stream_epochs` (`<subject_id>.e<N>`) on the single `SubjectRecord` keeps `SubjectStore` 1-to-1, isolates cutovers per **Ledger**, and shreds all epochs in one delete.
- **Replacing Chain Reset (ADR 0004) with `SubjectStore` indirection**: `SubjectStore` is opt-in for privacy **Ledgers** only; non-privacy **Ledgers** intentionally avoid a mutable stream-alias table per [ADR 0001](0001-fail-closed-stream-appends.md), and **Chain Reset** serves unattended in-place continuation rather than operator-driven **Epoch Cutover**.
- **Deleting or rewriting rows in `ledger_entries` / WORM**: Violates append-only hash chaining and WORM immutability.

## Consequences

- Producer DB roles grant `DELETE` / `UPDATE` *only* on the subjects table/collection while `ledger_entries` stays append-only; operators must align backup/WAL retention of the subjects store with GDPR erasure SLAs.
- Cross-replica **Crypto-Shredding** is immediate because every read queries `SubjectStore` before unwrapping DEKs.
- A compromised mutable `SubjectStore` can remap or erase **Subjects** (inherent to mutable GDPR erasure), so high-assurance deployments may isolate `SubjectStore` in a dedicated database/schema with stricter access controls.
- Each encrypted value (`notes` or payload fields) has a single owning **Subject** DEK; apps must not mix a second party's PII into `notes` on single-owner streams.
- **Epoch Cutover** works on both plaintext and pseudonymized **Ledgers** (`<subject_id>.e<N>`, preserving `epoch_cutover` unencrypted alongside `_enc`).
