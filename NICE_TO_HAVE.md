# Nice-to-Have Roadmap (`dapr-ledger`)

Future improvements deferred after the core library, container hardening, and local/CI test infrastructure.

---

## High-Assurance Extensions

9. **Periodic cross-stream Merkle root & external transparency anchoring**
   - Periodically sign a Merkle root over all `(app_id, ledger_id, stream_key, last_version, checkpoint_hash)` heads—and optionally anchor that 32-byte digest externally (RFC 3161 TSA, Sigstore Rekor, or an external webhook/log)—to prove no entire quiet stream was excised together with its cursor and blobs.
