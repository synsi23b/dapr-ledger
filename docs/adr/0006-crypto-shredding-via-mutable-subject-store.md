# Protect personal data in WORM streams with crypto-shredding and a mutable SubjectStore

`dapr-ledger` pseudonymizes and encrypts personal data in immutable entries and WORM streams before hashing and signing. A subject is a person or account mapped to an opaque `subject_id` UUID and a dedicated encryption key. A separate mutable `SubjectStore` holds each subject's `subject_id`, wrapped DEK (data encryption key), and optional per-ledger `stream_epochs`. Crypto-shredding deletes only the `SubjectStore` record. Hash chains, signatures, and WORM immutability stay intact. `PrivacyManager` is stateless and has no cache so erasure takes effect immediately across replicas. `LocalAesKeyWrapper` is the primary wrapper behind a two-method `KeyWrapper` protocol (`NoopKeyWrapper` is for local tests only). It loads its KEK (key-encryption key) from a secret store.

## Considered alternatives

We rejected four alternatives:

- Mandatory remote KMS or Azure Key Vault HSM wrapping with an in-process DEK cache: AES key-wrap (`A256KW`) requires Managed HSM. Remote `RSA-OAEP-256` wrapping adds 20 to 100 ms per call and throttling limits. Caching `subject_id` to DEK delays cross-replica erasure until the cache expires. Keeping the two-method `KeyWrapper` protocol lets us add remote KMS later without changing `PrivacyManager`.
- Global `subject_id` rotation for epoch cutover: rotating a subject's active `subject_id` globally orphans healthy streams for that subject in other ledgers. Storing per-ledger `stream_epochs` (`<subject_id>.e<N>`) on one `SubjectRecord` keeps `SubjectStore` one-to-one. It isolates cutovers per ledger and shreds all epochs in one delete.
- Replacing chain reset (ADR 0004) with `SubjectStore` indirection: `SubjectStore` is opt-in for privacy ledgers only. Non-privacy ledgers avoid a mutable stream-alias table per [ADR 0001](0001-fail-closed-stream-appends.md). Chain reset serves unattended in-place continuation rather than operator-driven epoch cutover.
- Deleting or rewriting rows in `ledger_entries` or WORM storage: that breaks append-only hash chaining and WORM immutability.

## Consequences

- Producer database roles grant `DELETE` and `UPDATE` only on the subjects table or collection. `ledger_entries` stays append-only. Operators must align backup and WAL (write-ahead log) retention for the subjects store with GDPR erasure SLAs.
- Cross-replica crypto-shredding is immediate because every read queries `SubjectStore` before it unwraps a DEK.
- A compromised mutable `SubjectStore` can remap or erase subjects. High-assurance deployments can isolate `SubjectStore` in a dedicated database or schema with stricter access rules.
- Each encrypted value (`notes` or payload fields) uses one owning subject DEK. Apps must not mix a second person's personal data into `notes` on single-owner streams.
- Epoch cutover works on both plaintext and pseudonymized ledgers. It uses `<subject_id>.e<N>` and keeps `epoch_cutover` unencrypted next to `_enc`.
