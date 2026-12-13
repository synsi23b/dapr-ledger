# dapr-ledger

Dapr-first tamper-evident audit ledger and independent WORM checkpoint receiver for Python microservices.

- **Minimal base dependencies**: `cryptography`, `httpx2`, and `pydantic` only (no FastAPI, PyMongo, or Azure SDKs required in the base install).
- **Deterministic cross-language hashing**: Built-in RFC 8785 (JCS) canonicalizer (`dapr_ledger.jcs.canonicalize`) and `ES256` (`IEEE P1363`) signing.
- **Logging-style producer ergonomics**: Configure once at startup (`dapr_ledger.configure(...)`), retrieve ledgers with `dapr_ledger.get_ledger(...)`, append entries, and read the latest verified state.
- **Explicit safe vs unsafe seams**: Non-transactional storage adapters require `configure_unsafe()` and `append_unsafe()`; reads are safe by default (`get_latest()` replays the full chain and raises `LedgerTamperedError` on tampering), with explicit `get_latest_unverified()` / `get_history_unverified()` for fast unverified reads.
- **Checkpoint receiver in the same package**: Embed `CheckpointReceiver` directly in any async worker or run the reference FastAPI server (`dapr-ledger[fastapi,azure]`) and GHCR container image.

## Architecture

```mermaid
flowchart LR
    subgraph ProducerZone["Producer Microservice"]
        App["Service Code"] --> Ledger["dapr-ledger Producer"]
        Ledger -->|"JCS + SHA-256 + ES256"| Signer["Signer (Azure Key Vault / Local PEM)"]
        Ledger -->|"Transactional append + outbox"| ProdStore["Producer Storage (MongoDB / Dapr State)"]
    end

    subgraph Messaging["Dapr Pub/Sub"]
        Topic["Topic: ledger-entries"]
    end

    subgraph ReceiverZone["Independent Checkpoint Receiver"]
        Receiver["CheckpointReceiver / dapr-ledger-checkpoint"]
        Policy["AllowlistPolicy (app_id -> ledgers & key_ids)"]
        Resolver["KeyResolver (Public Keys Only)"]
        WORM["WORM Checkpoints & Incidents (Azure Blob / chattr +a File / Dapr State)"]
        Cursor["Stream Cursors"]
        ReadAPI["Read API (/checkpoints, /incidents, /metrics)"]

        Receiver --> Policy
        Receiver --> Resolver
        Receiver -->|"First-write immutable"| WORM
        Receiver -->|"CAS / ETag"| Cursor
        ReadAPI -->|"Entra ID / Easy Auth"| Receiver
    end

    Ledger -->|"LedgerEntryAppendedEvent & HeadAttestationEvent"| Topic
    Topic -->|"dapr-api-token (APP_API_TOKEN)"| Receiver
```

## Installation

```bash
# Base library (JCS + ES256 + Dapr HTTP publisher + in-memory adapters + CheckpointReceiver)
pip install dapr-ledger

# Optional integrations
pip install "dapr-ledger[mongo]"          # MongoLedgerStorage (PyMongo AsyncMongoClient)
pip install "dapr-ledger[azure]"          # Azure Key Vault + Azure Blob WORM storage
pip install "dapr-ledger[fastapi]"        # Reference FastAPI Checkpoint Receiver + JWT auth
pip install "dapr-ledger[all]"            # Everything
```

## Producer usage (logging style)

```python
import dapr_ledger
from pymongo import AsyncMongoClient
from dapr_ledger.mongo import MongoLedgerStorage
from dapr_ledger.azure import AzureKeyVaultKeyResolver, AzureKeyVaultSigner
from pydantic import BaseModel


class AppConfig(BaseModel):
    enabled: bool = True
    rate_limit_rps: float = 100.0


client = AsyncMongoClient("mongodb://localhost:27017")
db = client["app_db"]

dapr_ledger.configure(
    app_id="config-ledger",  # optional if DAPR_APP_ID / APP_ID is set
    storage=MongoLedgerStorage(db),
    signer=AzureKeyVaultSigner(
        vault_url="https://my-vault.vault.azure.net/",
        key_name="config-ledger-signing",
    ),
    key_resolver=AzureKeyVaultKeyResolver(
        allowed_vault_hosts=["my-vault.vault.azure.net"],
        allowed_key_names=["config-ledger-signing"],
    ),
    pubsub="pubsub",
    topic="ledger-entries",
)

# Typed Pydantic ledger or untyped dict ledger (omit schema=)
ledger = dapr_ledger.get_ledger("app_config_ledger", schema=AppConfig)

await ledger.append(
    "rate-limits",
    AppConfig(rate_limit_rps=250.0),
    actor="alice@example.com",
    notes="raise limit for peak traffic",
)

# Safe read (verifies full chain once, then incrementally from this process's verified head)
latest = await ledger.get_latest("rate-limits")

# Fast unverified read (returns latest stored entry without replaying chain)
fast_latest = await ledger.get_latest_unverified("rate-limits")
```

# Or run with zero extra DB packages using Dapr State Store (base install)
```python
from dapr_ledger import DaprStateLedgerStorage, UnsafeDaprStateLedgerStorage
```

### Append, outbox, and checkpoint flow

```mermaid
sequenceDiagram
    autonumber
    participant Caller as Service Code
    participant Ledger as Ledger (Producer)
    participant Store as Producer Storage
    participant Signer as Key Vault / LocalSigner
    participant PubSub as Dapr Pub/Sub
    participant Recv as CheckpointReceiver
    participant WORM as WORM Storage

    Caller->>Ledger: append(stream_key, payload, actor, notes)
    Ledger->>Store: get_latest(ledger_id, stream_key)
    Ledger->>Ledger: Check high-water mark & JCS SHA-256 hash
    Ledger->>Signer: ES256 sign(entry_hash)
    Signer-->>Ledger: IEEE P1363 signature
    Ledger->>Store: append_entry(published=false)
    Ledger->>PubSub: publish(LedgerEntryAppendedEvent)
    alt Publish succeeds
        Ledger->>Store: mark_published(stream_key, version)
    else Publish fails
        Note over Ledger,Store: Stays published=false; drained via retry_unpublished()
    end
    PubSub->>Recv: POST /events/ledger-entries
    Recv->>Recv: Verify allowlist, JCS hash & ES256 signature
    Recv->>WORM: put_checkpoint_if_absent + CAS put_cursor
    Recv-->>PubSub: SUCCESS / RETRY (gap) / DROP (incident)
```

### Dapr HTTP client behavior (tokens, pooling, tracing)

- **Sidecar authentication**: Set `DAPR_API_TOKEN` (or pass `dapr_api_token=...` / `api_token=...`) to attach `dapr-api-token` to all outbound Dapr Pub/Sub and State Store requests. Set `APP_API_TOKEN` (or `app_api_token=...` on `create_app()`) on the reference FastAPI server to require `dapr-api-token` on `/dapr/subscribe` and `/events/ledger-entries` (`/health` stays open for probes).
- **Connection pooling**: `DaprEventPublisher`, `DaprStateLedgerStorage`, and `DaprStateCheckpointStorage` reuse a pooled `httpx2.AsyncClient` per event loop. `await dapr_ledger.close()` (or `await runtime.close()`) closes runtime-owned publishers, while callers close injected storage/publisher adapters directly (`await storage.close()` or `async with storage:`). For isolated non-global instances, use `LedgerRuntime.create(...)` / `LedgerRuntime.create_unsafe(...)`.
- **W3C trace propagation**: When `opentelemetry` is loaded in the process, `traceparent` / `tracestate` headers are automatically injected into outbound Dapr HTTP requests with no extra package dependencies.

### Safe vs unsafe storage and reads

- `configure(...)` and `ledger.append(...)` require a transactional storage backend (`storage.is_transactional == True`), such as `MongoLedgerStorage`, `DaprStateLedgerStorage`, or `InMemoryLedgerStorage` (from `dapr_ledger.testing`). For `DaprStateLedgerStorage`, use a transaction-capable store that enforces `first-write` on new keys (such as Postgres or Cosmos DB). Use `state.redis` only for single-writer local development, because it ignores `first-write` without an ETag inside `/transaction`. Passing a non-transactional backend (`UnsafeDaprStateLedgerStorage` or `UnsafeInMemoryLedgerStorage`) raises `UnsafeStorageError`.
- To opt in explicitly for a non-transactional backend (for example local tests or a non-transactional Dapr state store), use `configure_unsafe(...)` and `ledger.append_unsafe(...)`.
- `get_latest()` verifies the full stream chain from `v1` on first read and verifies incrementally (`O(1)` / `O(delta)`) from this process's verified head anchor thereafter; `get_history()`, `verify_stream()`, and `verify_all()` always replay the full chain from `v1`. Use `get_latest_unverified()` and `get_history_unverified()` when you explicitly want unverified speed.

### What safe reads guarantee (and what they don't)

`get_latest()` / `get_history()` guarantee **integrity**: every returned entry is signed, hash-chained and unmodified. They do **not** guarantee **freshness**. Someone with write access to producer storage cannot forge entries, but they can delete the newest ones (rollback). The library detects a rollback in three places:

| Where | When | Signal |
|---|---|---|
| In-process high-water mark | Immediately, on any process that already saw the newer head (reads and appends) | `LedgerRollbackError` (a `LedgerTamperedError`); `append()` refuses to write on top of a rolled-back head |
| Checkpoint Receiver, next append | When any node appends to the rolled-back stream again | `fork_detected:vN` incident, stream halted |
| Checkpoint Receiver, Head Attestation | On the next periodic attestation, even if the stream is never written again | `rollback_detected:...` incident, stream halted |

The high-water mark lives in memory: it is per process and is lost on restart. Another node advancing the stream is accepted, as long as the entry at the remembered version still has the remembered hash. Read from the primary (for example Mongo `readPreference=primary`, Dapr `consistency=strong`) so replica lag is not reported as a rollback.

### Head Attestation (periodic, fire-and-forget)

Publish a signed statement of every stream head on a timer. Nothing is read back from the receiver:

```python
async def attest_forever(ledger, interval_seconds: float = 300.0) -> None:
    while True:
        try:
            await ledger.publish_head_attestation()
        except dapr_ledger.LedgerRollbackError:
            logger.exception("Ledger storage rolled back")  # also reported to the receiver
        except Exception:
            logger.exception("Head attestation failed")
        await asyncio.sleep(interval_seconds)
```

The receiver compares each attested head with its checkpoints:

- Same version and hash as the newest checkpoint: in sync.
- Producer ahead (entries not yet delivered) or stream unknown: counted, no incident.
- Different hash at a checkpointed version: `fork_detected`, stream halted.
- Older version than checkpointed: `rollback_detected`, stream halted, but only if the first missing entry was signed more than `attestation_clock_skew_seconds` (default 60) before `attested_at`. Otherwise the attestation is stale or replayed and is ignored. Set the skew larger than producer clock skew plus your worst append latency (including Key Vault signing).

Attestations with a bad signature, an unknown key or an unauthorized producer are recorded as incidents but never halt a stream. Every node can attest; no leader is needed. Use `max_streams_per_event` (default 500) to split large ledgers.

### Production startup & key-rotation checklist

1. **Verify chains and drain the outbox on startup.** Call `await ledger.verify_all()` (or `get_latest()` on critical streams) at startup to verify persisted entries and warm the in-process rollback high-water mark. Run `await ledger.retry_unpublished()` on startup and periodically alongside `publish_head_attestation()` so entries whose publish failed before a crash still reach the receiver.
2. **Configure a multi-version `key_resolver` on producers.** Always pass `key_resolver=AzureKeyVaultKeyResolver(...)` (or `LocalPemKeyResolver`) to `dapr_ledger.configure(...)`. If omitted, `Ledger` defaults to `SignerKeyResolver(signer)`, which only knows the currently active key version and fails safe reads (`unknown_signing_key`) on pre-rotation entries after a rotation and pod restart.
3. **Two-step allowlist rotation.** `AllowlistConfig.apps[app_id].key_ids` pins exact versioned Key Vault `key_id` URLs. Add the new key version URL alongside existing version URLs in the receiver allowlist *before* rolling producer pods, and retain historical version URLs so outbox retries (`retry_unpublished()`) and historical checks stay authorized.
4. **Prevent key deletion in Azure Key Vault.** Enable Soft Delete + Purge Protection with retention at least as long as your WORM retention period, and deny `Microsoft.KeyVault/vaults/keys/delete` via RBAC / Azure Policy. Retire old key versions by disabling signing (`enabled=false`, which still serves the public JWK on `get_key`) rather than soft-deleting them (`404` -> `unknown_signing_key`).

## Checkpoint receiver usage (same library)

Use `CheckpointReceiver` directly without FastAPI (with `AzureBlobCheckpointStorage` for cloud WORM retention, `FileCheckpointStorage` for append-only local JSONL files, or `DaprStateCheckpointStorage` for Dapr-backed state stores):

```python
from dapr_ledger import (
    AllowlistPolicy,
    CheckpointReceiver,
    FileCheckpointStorage,
    LocalPemKeyResolver,
)

# Standalone Linux VM without Azure: pre-create checkpoints.jsonl + incidents.jsonl with
# `chattr +a` in a root-owned 0750 directory so the non-root receiver can append only.
receiver = CheckpointReceiver(
    storage=FileCheckpointStorage("/var/lib/dapr-ledger"),
    key_resolver=LocalPemKeyResolver(key_path="/etc/dapr-ledger/keys"),
    policy=AllowlistPolicy.from_env(),  # requires ALLOWLIST_JSON or ALLOWLIST_PATH
)

# Pass a Dapr CloudEvent or unwrapped event dict
result = await receiver.handle_event(cloudevent_body)
# result.action is "SUCCESS", "RETRY" (for version gaps), or "DROP" (security incident)
# Head Attestations (event_type="head_attestation") arrive on the same topic and are
# routed automatically.
```

### Receiver security model

- **Producers are authenticated by their signing key.** Give every app its own key and list it under that app in the allowlist (`apps.<app_id>.key_ids`). An event is accepted only if it is signed by a key allowlisted for its own `app_id`. A compromised pod can then only write to its own app's streams. A shared key, or `from_env_insecure_dev()`, lets any producer impersonate any app.
- **Only validly signed conflicts halt a stream.** These are a fork, a `prev_hash` mismatch, a version before the start or below the pin, and a bad genesis. Anything not validly signed by a key allowlisted for its `app_id` is recorded as an incident and dropped, but never halts a stream. Examples: bad schema, unknown or unauthorized key, invalid signature. Untrusted events are stored in incidents capped at 4 KB (with size and SHA-256).
- **The allowlist fails closed.** `AllowlistPolicy.from_env()` raises if no allowlist is configured, or if `allow_all_local` is set without apps. `AllowlistPolicy.from_env_insecure_dev()` accepts any producer and is meant for local development only.
- **Key Vault host allowlist.** `AzureKeyVaultKeyResolver(allowed_vault_hosts=...)` requires at least one host and never contacts other hosts. Set `allowed_key_names` to restrict signing keys inside a shared vault, and pass `allowed_key_ids` to `dapr_ledger.configure(...)` or `Ledger(...)` to restrict producer reads.
- **Delivery ordering and gap timeouts.** Unpinned streams require `v1` by default so out-of-order delivery (`v2` before `v1`) returns `RETRY` instead of starting mid-stream. Use `expected_start_versions` with a positive integer or `"any"` to onboard an existing stream mid-history (entries with `version > 1` starting a stream must still carry a non-null `prev_hash`). When a version gap or head-attestation lag stays stuck at the same expected version for `gap_timeout_seconds` (default 60s), the receiver records a non-halting `version_gap_timeout` incident once while continuing to return `RETRY` so late delivery can still recover. For broker-level ordering, pass `ordering_metadata_key="SessionId"` (session-enabled Azure Service Bus) or `ordering_metadata_key="partitionKey"` (Kafka) to `DaprEventPublisher`. Multi-replica receivers require this ordering so all attestation chunks for one ledger reach the same replica.
- **Identifier rules.** `app_id`, `ledger_id`, and `stream_key` must match `^[A-Za-z0-9._-]{1,128}$` (cannot be `.` or `..`; `ledger_id` cannot start with `system.`).
- **Trust boundaries (`actor` and checkpoints).** `actor` is asserted by the calling service and authenticated under that service's signing key, not end-user non-repudiation. `CheckpointRecord` blobs are not re-signed by the receiver and rely on locked WORM storage for post-acceptance immutability.
- **Ingress isolation with Easy Auth.** Setting `AUTH_MODE=easyauth` or `TRUST_EASY_AUTH=true` in `entra` mode requires network/ingress isolation so external callers cannot reach the app directly and spoof `X-MS-CLIENT-PRINCIPAL`.

### Receiver event state machine

```mermaid
flowchart TD
    In["Incoming Event (CloudEvent or JSON)"] --> Route{"event_type?"}
    Route -->|"head_attestation"| Attest["Verify Attestation Signature & Allowlist"]
    Route -->|"ledger_entry_appended"| Auth["Phase 1: Schema, Allowlist & ES256 Check"]

    Auth -->|"Invalid / Unauthorized"| NonHalt["Record 4 KB-Capped Incident (Stream NOT Halted)"] --> Drop1["Return DROP"]
    Auth -->|"Transient Key/Storage Error"| Retry1["Return RETRY"]
    Auth -->|"Validly Signed"| Lock["Phase 2: Per-Stream Lock & Cursor Check"]

    Lock --> Halted{"Cursor Halted?"}
    Halted -->|"Yes"| DropHalted["Record stream_halted Incident & Return DROP"]
    Halted -->|"No"| Ver{"Compare entry.version vs cursor"}

    Ver -->|"== last_version + 1 & prev_hash OK"| Write["Write WORM Checkpoint & Advance Cursor"] --> Ok["Return SUCCESS"]
    Ver -->|"<= last_version & Same Content"| Dup["Duplicate Accepted"] --> Ok
    Ver -->|"<= last_version & Different Hash"| Fork["Record fork_detected & HALT Stream"] --> Drop2["Return DROP"]
    Ver -->|"> last_version + 1 (or missing v1)"| Gap["Defer Version Gap (Non-Halting Timeout After gap_timeout_seconds)"] --> Retry2["Return RETRY"]
    Ver -->|"Bad prev_hash / Bad Genesis / < start"| Conflict["Record Conflict Incident & HALT Stream"] --> Drop2

    Attest -->|"Invalid / Unauthorized"| NonHalt
    Attest -->|"Transient Key/Storage Error"| Retry1
    Attest -->|"Validly Signed"| Cmp{"Compare Attested Head vs Checkpoint"}
    Cmp -->|"In Sync / Producer Ahead / Unknown"| Ok
    Cmp -->|"Hash Differs"| Fork
    Cmp -->|"Older or Missing Stream (Past Clock Skew)"| Rollback["Record rollback_detected & HALT Stream"] --> Drop2
    Cmp -->|"Older But Within Clock Skew"| Stale["Ignore Stale Attestation"] --> Ok
```

> Note: `DaprStateCheckpointStorage` uses application-level `first-write` / ETag checks rather than WORM retention. `FileCheckpointStorage` opens existing `.jsonl` logs with `O_WRONLY | O_APPEND` + `fsync`, so on Linux you can lock them kernel-side against tampering even if the non-root receiver process is compromised:
> ```bash
> sudo mkdir -p /var/lib/dapr-ledger/worm /var/lib/dapr-ledger/state && sudo touch /var/lib/dapr-ledger/worm/{checkpoints,incidents}.jsonl
> sudo chown root:ledger-cp /var/lib/dapr-ledger/worm && sudo chmod 0750 /var/lib/dapr-ledger/worm
> sudo chown ledger-cp:ledger-cp /var/lib/dapr-ledger/state /var/lib/dapr-ledger/worm/*.jsonl && sudo chmod 0640 /var/lib/dapr-ledger/worm/*.jsonl
> sudo chattr +a /var/lib/dapr-ledger/worm/checkpoints.jsonl /var/lib/dapr-ledger/worm/incidents.jsonl
> ```
> Then run with `CHECKPOINT_STORAGE_BACKEND=file`, `CHECKPOINT_DIR=/var/lib/dapr-ledger/state`, `CHECKPOINT_WORM_FILE=/var/lib/dapr-ledger/worm/checkpoints.jsonl`, and `CHECKPOINT_INCIDENTS_FILE=/var/lib/dapr-ledger/worm/incidents.jsonl`.

Or run the reference FastAPI server / container image. It refuses to start with insecure settings unless `DAPR_LEDGER_INSECURE_DEV=1` is set:

| Setting | Production requirement |
|---|---|
| `CHECKPOINT_STORAGE_BACKEND` | `azure`, `file`, or `dapr` (`memory` loses all state on restart) |
| `CHECKPOINT_DIR` | Directory for `FileCheckpointStorage` state/logs (default `/data/checkpoint-store`) |
| `CHECKPOINT_WORM_FILE` / `CHECKPOINT_INCIDENTS_FILE` | Optional separate append-only `.jsonl` paths (e.g. a `chattr +a` mount) |
| `AUTH_MODE` | `entra` or `easyauth` (`local` = HS256 with `DEV_JWT_SECRET` of at least 32 bytes; `insecure-headers` = trusts `X-Actor`; both are dev only) |
| `APP_API_TOKEN` | Required. Dapr must send it as `dapr-api-token` on the event route |
| `ALLOWLIST_JSON` / `ALLOWLIST_PATH` | Required |
| `READ_ROLE` | Optional. If set, the read API (`/metrics`, `/checkpoints`, `/incidents`) requires this role |
| `INCIDENTS_CONTAINER` | Optional, default `incidents`. Dedicated WORM container for `AzureBlobCheckpointStorage` security incidents |
| `KEY_VAULT_ALLOWED_HOSTS` | Required when `KEY_RESOLVER_BACKEND=azure`, comma-separated. Limits the Key Vault hosts the resolver contacts |
| `ATTESTATION_CLOCK_SKEW_SECONDS` | Optional, default `60.0` (`>= 0`). Allowed clock skew + commit latency before missing/older attested heads trigger `rollback_detected` |
| `GAP_TIMEOUT_SECONDS` | Optional, default `60.0` (`none` disables). Seconds before a stuck gap or attestation lag raises a `version_gap_timeout` incident |
| `LOG_FORMAT` | Optional, default `text`. Set to `json` for structured single-line JSON logs on `stderr` (emitting `event="security_incident"`, `halt_stream`, `severity`, `reason`, and stream metadata for Azure Log Analytics / SIEM alerting) |

The event route rejects bodies over 1 MiB. The container uses a two-stage distroless image running as a non-root user (`nonroot`, uid 65532) with read-only application files.

```bash
pip install "dapr-ledger[azure,fastapi]"
dapr-ledger-checkpoint
```

```bash
docker build -t dapr-ledger-checkpoint .
# Or omit Azure SDKs when using file/Dapr storage + local PEM keys:
docker build --build-arg EXTRAS=fastapi -t dapr-ledger-checkpoint .
docker run -p 8000:8000 --read-only --cap-drop=ALL --security-opt=no-new-privileges:true --env-file checkpoint.env dapr-ledger-checkpoint
# local try-out only:
docker run -p 8000:8000 -e DAPR_LEDGER_INSECURE_DEV=1 -e AUTH_MODE=insecure-headers dapr-ledger-checkpoint
```

## Unified plain-JSON event format

```mermaid
flowchart LR
    E1["Entry v1 (prev_hash: null)"] -->|"entry_hash_1"| E2["Entry v2 (prev_hash: entry_hash_1)"]
    E2 -->|"entry_hash_2"| E3["Entry v3 (prev_hash: entry_hash_2)"]
    E1 -.->|"ES256 sig -> WORM"| C1["Checkpoint v1 (prev_cp_hash: null)"]
    E2 -.->|"ES256 sig -> WORM"| C2["Checkpoint v2"]
    E3 -.->|"ES256 sig -> WORM"| C3["Checkpoint v3"]
    C1 -->|"cp_hash_1"| C2 -->|"cp_hash_2"| C3
```

Producers publish `LedgerEntryAppendedEvent` to the unified `ledger-entries` Dapr topic:

```json
{
  "event_type": "ledger_entry_appended",
  "event_version": 1,
  "event_id": "<entry_hash>",
  "entry": {
    "app_id": "config-ledger",
    "ledger_id": "app_config_ledger",
    "ledger_module_version": "0.1.1",
    "stream_key": "rate-limits",
    "version": 1,
    "actor": "alice@example.com",
    "notes": "initial rollout",
    "timestamp": "2026-12-12T15:30:00Z",
    "prev_hash": null,
    "payload": {
      "enabled": true,
      "rate_limit_rps": 100
    }
  },
  "entry_hash": "<sha256-of-rfc8785-jcs(entry)>",
  "key_id": "https://my-vault.vault.azure.net/keys/config-ledger-signing/version",
  "algorithm": "ES256",
  "signature": "<base64-ieee-p1363-64-bytes>"
}
```

## Tools & Playground

- [`tools/ledger-cli`](tools/ledger-cli/README.md) (`dapr-ledger-cli`): Dapr-attached CLI client supporting normal append/read/verify/attest operations, timer-based repeated appends, receiver API queries, and bad-actor simulations (bad signatures, payload/hash tampering, untrusted keys, app spoofing, forks, `prev_hash` mismatches, version gaps, direct state tampering, storage rollbacks, and malformed payloads).
- [`playground`](playground/README.md): Local Compose stack (Docker or Podman) launching Redis, the checkpoint receiver, Dapr sidecars, a simple heartbeat producer, and the `cli` service (built from the local checkout by default, or overridden with `CHECKPOINT_IMAGE` and `DAPR_LEDGER_SPEC`).

## License

MIT — Copyright (c) 2026 Johannes Völker.
