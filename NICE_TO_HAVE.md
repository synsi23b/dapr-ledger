# Nice-to-Have Roadmap (`dapr-ledger`)

Future improvements deferred after the core library, container hardening, and local/CI test infrastructure.

---

## Day-2 Operations & Forensics

1. **Independent offline WORM verifier (`dapr-ledger-cli verify-worm` / `verify_checkpoint_chain()`)**
   - `CheckpointReceiver` chains `checkpoint_hash -> prev_checkpoint_hash` on ingest, but nothing currently verifies stored WORM checkpoints offline.
   - Walk an Azure Blob WORM container or `checkpoints.jsonl` directly using only public keys—trusting neither the receiver process nor mutable cursor files.

2. **Producer-vs-WORM reconciler & stream halt recovery (`dapr-ledger-cli reconcile`)**
   - Diff producer storage against WORM checkpoints when a stream halts (`fork_detected` / `rollback_detected`), emit a forensic report, and support restoring rolled-back entries from WORM or cutting over to a new stream epoch.

3. **List cursors & filter halted streams in the Receiver Read API**
   - `CheckpointStorage.list_cursors()` already exists, yet the reference FastAPI app only exposes `GET /checkpoints/{app_id}/{ledger_id}/{stream_key}`.
   - Add `GET /checkpoints` (with optional `app_id`, `ledger_id`, `status=halted` filters and pagination) so operators can locate halted streams directly when `/metrics` reports `halted_streams > 0`.

4. **Zero-downtime hot-reload for `ALLOWLIST_PATH` and `LOCAL_PUBLIC_KEY_PATH`**
   - `AllowlistPolicy` and `LocalPemKeyResolver` currently read disk only once at startup.
   - Add `mtime`/TTL-checked reloading—failing closed to the last known-good policy/keys if a mounted ConfigMap or file is mid-write or invalid—to enable zero-restart key rotations and app onboarding.

---

## Scale & Production Ergonomics

5. **Built-in producer background worker**
   - Provide an opt-in `runtime.start_background_worker(outbox_interval=..., attest_interval=...)` running `retry_unpublished()` and `publish_head_attestation()`, cleanly stopped by `await dapr_ledger.close()`, so producers do not have to hand-roll `asyncio` background loops.

6. **Cold-start chain snapshots / tail anchors & bounded history iterators**
   - Warm `_verified_heads` makes steady-state `get_latest()` `O(1)`/`O(delta)`, but cold reads after a pod restart replay from `v1` to `vN`, and `MongoLedgerStorage.get_history()` / `list_unpublished()` currently load unbounded lists (`length=None`).
   - Add periodic signed seal snapshots (or tail anchors) and bounded/paginated history iterators to keep cold starts `O(delta)` while leaving `verify_stream()` full-chain from `v1`.

7. **First-class PostgreSQL storage adapter (`dapr-ledger[postgres]`)**
   - Add a direct `psycopg` / `asyncpg` adapter alongside `dapr-ledger[mongo]` and `DaprStateLedgerStorage`, unlocking `SELECT, INSERT`-only DB role hardening (`NO UPDATE, NO DELETE`) at the database permission layer.

8. **Zero-dep OpenTelemetry `Meter` hook / Prometheus metrics + `/readyz`**
   - Mirror `_dapr_http.py`'s zero-dep `sys.modules` OpenTelemetry trace hook for receiver metrics (or expose `/metrics/prometheus`), plus a storage-aware `/readyz` probe for Kubernetes/Container Apps alerting on `halted_streams > 0` or `gap_timeouts > 0`.

---

## High-Assurance Extensions

9. **Periodic cross-stream Merkle root & external transparency anchoring**
   - Periodically sign a Merkle root over all `(app_id, ledger_id, stream_key, last_version, checkpoint_hash)` heads—and optionally anchor that 32-byte digest externally (RFC 3161 TSA, Sigstore Rekor, or an external webhook/log)—to prove no entire quiet stream was excised together with its cursor and blobs.
