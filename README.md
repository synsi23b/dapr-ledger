# dapr-ledger

> Note: `dapr-ledger` is beta software. Interfaces can change between releases.

`dapr-ledger` is a tamper-evident audit ledger and checkpoint receiver for Dapr Python microservices. Tamper-evident means the ledger shows any change after a write. A checkpoint is an immutable receipt of one ledger entry, and WORM means storage that prevents edits or deletes after a write. The library provides these five core capabilities:

- Minimal base dependencies: the base installation requires only `cryptography`, `httpx2`, and `pydantic`, with no FastAPI, PyMongo, psycopg, or Azure SDK packages.
- Deterministic cross-language hashing: the package includes an RFC 8785 (JCS) canonicalizer (a formatter that turns JSON into one exact byte sequence) and `ES256` (`IEEE P1363`) signing. ES256 is an elliptic-curve digital signature algorithm.
- Logging-style producer API: you call `dapr_ledger.configure(...)` once at startup, get ledgers with `dapr_ledger.get_ledger(...)`, append entries, and read the newest state.
- Safe reads by default: safe reads (`get_latest()`) replay the full hash chain (entries where each hash includes the previous hash) and raise `LedgerTamperedError` on tampering. For fast reads without chain replay, call `get_latest_unverified()`, `get_history_unverified()`, or `iter_history_unverified()`.
- Embedded or standalone checkpoint receiver: you can run `CheckpointReceiver` inside any async worker, or run the FastAPI server (`dapr-ledger[fastapi,azure]`) and GHCR container image.

Read [Library classes and usage](docs/library-classes-and-usage.md) for a class directory, method overview, and usage examples. Read [Operations and failure modes](docs/operations-and-failure-modes.md) for daily operations, migrations, quarantine ledgers, and failure modes. Read [Hardening on Azure Container Apps](docs/aca-hardening-guide.md) for ACA deployment without Easy Auth. Read [GLOSSARY.md](GLOSSARY.md) for domain terms.

## Architecture

A producer microservice appends signed entries to its local storage and writes an outbox (a local record of entries waiting to publish) entry. It publishes events over Dapr Pub/Sub to the `ledger-entries` topic. An independent `CheckpointReceiver` authorizes each event against an allowlist (a list of permitted apps, ledgers, and keys) and writes immutable checkpoints to WORM storage.

```mermaid
flowchart LR
    subgraph ReceiverZone["Independent Checkpoint Receiver"]
        Receiver["CheckpointReceiver / dapr-ledger-checkpoint"]
        Policy["AllowlistPolicy (app_id -> ledgers & key_ids)"]
        Resolver["KeyResolver (Public Keys Only)"]
        WORM["WORM Checkpoints & Incidents (Azure Blob / chattr +a File / Dapr State)"]
        Cursor["Stream Cursors"]
        ReadAPI["Read API (/checkpoints, /incidents, /metrics, /metrics/prometheus)"]

        Receiver --> Policy
        Receiver --> Resolver
        Receiver -->|"First-write immutable"| WORM
        Receiver -->|"CAS / ETag"| Cursor
        ReadAPI -->|"Entra ID / Easy Auth"| Receiver
    end

    subgraph Messaging["Dapr Pub/Sub"]
        Topic["Topic: ledger-entries"]
    end

    subgraph ProducerZone["Producer Microservice"]
        App["Service Code"] --> Ledger["dapr-ledger Producer"]
        Ledger -->|"JCS + SHA-256 + ES256"| Signer["Signer (Azure Key Vault / Local PEM)"]
        Ledger -->|"Transactional append + outbox"| ProdStore["Producer Storage (MongoDB / PostgreSQL / Dapr State)"]
    end

    Ledger -->|"LedgerEntryAppendedEvent & HeadAttestationEvent"| Topic
    Topic -->|"dapr-api-token (APP_API_TOKEN)"| Receiver
```

## Installation

Install the base `dapr-ledger` package in your Python environment. It includes JCS canonicalization, ES256 signing, Dapr HTTP publishing, in-memory adapters, and `CheckpointReceiver`. Add optional extras when you need MongoDB, PostgreSQL, Azure Key Vault and Blob Storage, or the reference FastAPI receiver server. Run one of these commands from your project directory:

```bash
# Base library (JCS + ES256 + Dapr HTTP publisher + in-memory adapters + CheckpointReceiver)
pip install dapr-ledger

# Optional integrations
pip install "dapr-ledger[mongo]"          # MongoLedgerStorage (PyMongo AsyncMongoClient)
pip install "dapr-ledger[postgres]"       # PostgresLedgerStorage (psycopg + psycopg-pool)
pip install "dapr-ledger[azure]"          # Azure Key Vault + Azure Blob WORM storage
pip install "dapr-ledger[fastapi]"        # Reference FastAPI Checkpoint Receiver + JWT auth
pip install "dapr-ledger[all]"            # Everything
```

## Producer usage

Call `dapr_ledger.configure(...)` once when your application starts. Next, call `dapr_ledger.get_ledger(ledger_id, schema=..., stream_key=...)` to set the payload field used as the stream key. Call `await ledger.append(payload, actor=..., notes=...)` to sign and store an entry. Call `await ledger.get_latest(...)` for a safe read, or call `await ledger.get_latest_unverified(...)` for a fast read without chain replay.

```python
import dapr_ledger
from pymongo import AsyncMongoClient
from dapr_ledger.mongo import MongoLedgerStorage
from dapr_ledger.azure import AzureKeyVaultKeyResolver, AzureKeyVaultSigner
from pydantic import BaseModel


class WorkType(BaseModel):
    type: str
    label: str
    color: str


class VerifiedDay(BaseModel):
    user: str
    entries: list[tuple[str, int, int, int]]  # (work_type, version, start_hour, end_hour)


client = AsyncMongoClient("mongodb://localhost:27017")
db = client["time_tracker_db"]

dapr_ledger.configure(
    app_id="time-tracker",  # optional if DAPR_APP_ID / APP_ID is set
    storage=MongoLedgerStorage(db),
    signer=AzureKeyVaultSigner(
        vault_url="https://my-vault.vault.azure.net/",
        key_name="time-tracker-signing",
    ),
    key_resolver=AzureKeyVaultKeyResolver(
        allowed_vault_hosts=["my-vault.vault.azure.net"],
        allowed_key_names=["time-tracker-signing"],
    ),
    pubsub="pubsub",
    topic="ledger-entries",
)

# Register each ledger with its Pydantic schema (or [(min_schema_v, Model), ...] for schema evolution)
work_types = dapr_ledger.get_ledger("work_types", schema=WorkType, stream_key="type")
verified_days = dapr_ledger.get_ledger("verified_days", schema=VerifiedDay, stream_key="user")
# Example multi-version registration:
# orders = dapr_ledger.get_ledger("orders", schema=[(5, OrderV2), (0, OrderV1)], stream_key="order_id")

dev = WorkType(type="dev", label="Development", color="#3b82f6")
await work_types.append(
    dev,
    actor="admin@example.com",
    notes="add dev work type",
)

dev_entry = await work_types.get_latest("dev")
assert dev_entry is not None
day = VerifiedDay(
    user="alice",
    entries=[
        (dev_entry.stream_key, dev_entry.version, 8, 12),
        (dev_entry.stream_key, dev_entry.version, 13, 17),
    ],
)
await verified_days.append(
    day,
    actor="alice@example.com",
    notes="verify monday hours",
)

# Safe read (verifies full chain once, then incrementally from this process's verified head)
latest_day = await verified_days.get_latest("alice")

# Fast unverified read (returns latest stored entry without replaying chain)
fast_day = await verified_days.get_latest_unverified("alice")

# Best-effort append (logs LedgerError or I/O failures and returns None)
entry_or_none = await verified_days.best_effort_append(
    day,
    actor="alice@example.com",
    notes="non-blocking audit write",
)
```

Read [Library classes and usage](docs/library-classes-and-usage.md) for isolated runtimes (`LedgerRuntime.create`), storage adapter examples, snapshots, and paginated history iteration.

### Append, outbox, and checkpoint flow

When service code calls `append`, the producer hashes the entry with JCS SHA-256, signs it with ES256, and queues it in its outbox. If publishing to Dapr Pub/Sub succeeds, the producer calls `mark_published` to clear the outbox item. If publishing fails, `retry_unpublished()` delivers the entry later. The `CheckpointReceiver` inspects the signature and allowlist, writes the WORM checkpoint, and updates its stream cursor (the receiver record of the newest accepted version).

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

    Caller->>Ledger: append(payload, actor, notes)
    Ledger->>Store: get_latest(ledger_id, stream_key)
    Ledger->>Ledger: Check high-water mark & JCS SHA-256 hash
    Ledger->>Signer: ES256 sign(entry_hash)
    Signer-->>Ledger: IEEE P1363 signature
    Ledger->>Store: append_entry (queued in outbox)
    Ledger->>PubSub: publish(LedgerEntryAppendedEvent)
    alt Publish succeeds
        Ledger->>Store: mark_published(stream_key, version)
    else Publish fails
        Note over Ledger,Store: Stays in outbox, drained via retry_unpublished()
    end
    PubSub->>Recv: POST /events/ledger-entries
    Recv->>Recv: Verify allowlist, JCS hash & ES256 signature
    Recv->>WORM: put_checkpoint_if_absent + CAS put_cursor
    Recv-->>PubSub: SUCCESS / RETRY (gap) / DROP (incident)
```

### Storage backends, safe reads, and rollback detection

`dapr-ledger` requires transactional storage (storage that commits writes atomically without race conditions). A stream is one ordered sequence of entries under a key. These adapters and behaviors govern producer storage, reads, and writes:

- MongoDB (`dapr-ledger[mongo]`): `MongoLedgerStorage` uses `insert_one` only on ledger and snapshot collections, and tracks unpublished entries in `outbox_collection` keyed by `entry_hash`. Run `ensure_indexes(...)` and `grant_append_only_role_js(...)` as admin, then set `auto_create_indexes=False`.
- PostgreSQL (`dapr-ledger[postgres]`): `PostgresLedgerStorage` uses `INSERT` statements only, so the runtime database role needs only `SELECT` and `INSERT`. Run `schema_ddl(...)` and `grant_append_only_role_sql(...)` as admin, then set `auto_create_tables=False`.
- Dapr State Store and testing: `DaprStateLedgerStorage` works with transaction-capable stores such as Postgres or Cosmos DB. Do not use `state.redis`. It ignores `first-write` without an ETag inside `/transaction`. Use `InMemoryLedgerStorage` from `dapr_ledger.testing` for unit tests.
- Snapshots and bounded reads: pass `snapshot_interval=100` or call `create_snapshot()` to store signed `StreamSnapshot` anchors for fast cold starts. Use `iter_history()` or `iter_history_unverified()` for bounded page reads, and `retry_unpublished(batch_size=200)` to drain outbox batches.
- Strict, best-effort, and in-place writes: `append()` raises on tampering, rollbacks, concurrency conflicts, and outages, while `best_effort_append()` logs failures and returns `None`. For a brand-new ledger whose live queries require writes to stay in the same stream after an incident, configure `on_tamper="continue"` on the producer and list the ledger under `chain_reset_ledgers` in `AllowlistConfig` (this opt-in is one-way: switching back to strict mode permanently seals the ledger).

`get_latest()` and `get_history()` guarantee integrity: every returned entry is signed, hash-chained, and unmodified. They do not guarantee freshness because an attacker with database write access can delete the newest entries (a rollback). A high-water mark is the newest version and hash a process remembers. A fork is two different entries that share one version. The library detects a rollback in three places:

| Where | When | Signal |
|---|---|---|
| High-water mark in process memory | Immediately, on any process that already saw the newer head during reads or appends | `LedgerRollbackError` (a `LedgerTamperedError`), and `append()` refuses to write on top of a rolled-back head |
| Checkpoint Receiver, next append | When any node appends to the rolled-back stream again | `fork_detected:vN` incident, and the stream halts |
| Checkpoint Receiver, Head Attestation | On the next periodic attestation, even if no node writes to the stream again | `rollback_detected:...` incident, and the stream halts |

The high-water mark lives in memory per process and is lost on restart. Another node advancing the stream is accepted if the entry at the remembered version still has the remembered hash. Read from the primary node, such as Mongo `readPreference=primary` or Dapr `consistency=strong`. Otherwise, replica lag looks like a rollback. Read [Library classes and usage](docs/library-classes-and-usage.md#producer-storage-protocol-and-daprstateledgerstorage) for adapter code examples.

### Background worker, head attestation, and key rotation

A head attestation is a signed summary of the newest entry per stream. `dapr_ledger.configure(...)` and `LedgerRuntime.create(...)` start `BackgroundWorker` by default to drain `retry_unpublished()` (`outbox_interval=5.0`) and send `publish_head_attestation()` (`attest_interval=300.0`). On startup, the worker runs one initial pass when `run_on_start=True`. Pass `background_worker=False` to manage the worker manually, and read [BackgroundWorker and BackgroundWorkerStats](docs/library-classes-and-usage.md#backgroundworker-and-backgroundworkerstats) for examples.

Dapr HTTP clients handle sidecar tokens (`DAPR_API_TOKEN`), pooled `httpx2.AsyncClient` connections, and automatic W3C trace headers when `opentelemetry` is loaded. Call `await dapr_ledger.close()` (or `await runtime.close()`) on shutdown to stop the worker and close owned HTTP clients. Close injected adapters with `await storage.close()` or `async with storage:`.

Follow these steps when you start producer services and rotate keys in production:

1. At startup, call `await ledger.verify_all()` (or `get_latest()` on critical streams) to warm the high-water mark in process memory.
2. Pass `key_resolver=AzureKeyVaultKeyResolver(...)` (or `LocalPemKeyResolver`) to `dapr_ledger.configure(...)`. If you omit `key_resolver`, `Ledger` defaults to `SignerKeyResolver(signer)`, which only knows the active key version.
3. Add the new versioned Key Vault `key_id` URL to `AllowlistConfig.apps[app_id].key_ids` before you roll producer pods. Keep historical version URLs in the allowlist. Both `AllowlistPolicy` and `LocalPemKeyResolver` hot-reload file changes every `5.0`s by default. They fall back to the last known-good state on invalid files.
4. Do not delete keys in Azure Key Vault. Enable Soft Delete and Purge Protection, deny `Microsoft.KeyVault/vaults/keys/delete`, and set `enabled=false` on retired key versions so public JWKs stay readable.

## Topic subscriber

Use `LedgerSubscriber` in any Python application to consume a ledger topic with public keys only. It parses each incoming event, inspects the ES256 signature, JCS hash, and timestamp, and filters by `ledger_id`, `policy`, `expected_app_id`, or `allowed_key_ids`. If you pass a Pydantic `schema`, it builds the model before calling `on_entry`, and calls `on_drop` with a `DropReason` on failures. Wrap handlers in `DaprPubSubRoute` and mount them onto FastAPI with `mount_dapr_pubsub`, as shown in [LedgerSubscriber and DaprPubSubRoute](docs/library-classes-and-usage.md#ledgersubscriber-and-daprpubsubroute).

## Checkpoint receiver

Embed `CheckpointReceiver` in any async Python service with `AzureBlobCheckpointStorage` for cloud WORM retention, `FileCheckpointStorage` for append-only JSONL files, or `DaprStateCheckpointStorage` for Dapr state stores. You can also run the standalone `dapr-ledger-checkpoint` FastAPI server or container image. Read [CheckpointReceiver](docs/library-classes-and-usage.md#checkpointreceiver) for embedded Python examples.

### Receiver security model

The receiver enforces authentication, stream integrity, and trust boundaries for every incoming event. A genesis entry is the first entry in a stream (`v1`). These eight rules define the security model:

- Producer authentication: give every app its own signing key and list it under `apps.<app_id>.key_ids` in the allowlist. The receiver accepts an event only if a key allowlisted for its own `app_id` signed it. A compromised pod can then write only to its own streams. Do not share keys across apps or use `from_env_insecure_dev()` in production. Any producer can impersonate any app when keys are shared.
- Stream-halting conflicts: only validly signed conflicts halt a stream. These conflicts are a fork, a `prev_hash` mismatch, a version before the start or below the pin, and a bad genesis entry. Events without a valid signature from an allowlisted key for that `app_id` are recorded as incidents and dropped, and they never halt a stream. Examples include a bad schema, an unknown or unauthorized key, and an invalid signature. The receiver caps stored untrusted events at 4 KB with their byte size and SHA-256 hash. WORM halt incidents apply across `get_cursor`, `list_cursors`, and `get_metrics()`, so editing mutable cursor state cannot clear a halted stream.
- Fail-closed allowlist: `AllowlistPolicy.from_env()` raises an error if no allowlist is configured or if `allow_all_local` is set without apps. Use `AllowlistPolicy.from_env_insecure_dev()` only for local development because it accepts any producer.
- Key Vault host allowlist: `AzureKeyVaultKeyResolver(allowed_vault_hosts=...)` requires at least one host and never contacts other hosts. Set `allowed_key_names` to restrict signing keys inside a shared vault. Pass `allowed_key_ids` to `dapr_ledger.configure(...)` or `Ledger(...)` to restrict producer reads.
- Delivery ordering and gap timeouts: unpinned streams require `v1` by default, so out-of-order delivery (`v2` before `v1`) returns `RETRY` instead of starting mid-stream. Use `expected_start_versions` with a positive integer or `"any"` to onboard an existing stream mid-history, with a non-null `prev_hash` when `version > 1`. If a gap or attestation lag stays stuck for `gap_timeout_seconds` (default 60s), the receiver records `version_gap_timeout` once and keeps returning `RETRY` without halting. For broker-level ordering, pass `ordering_metadata_key="SessionId"` (session-enabled Azure Service Bus) or `ordering_metadata_key="partitionKey"` (Kafka) to `DaprEventPublisher`. Multi-replica receivers require this ordering so all attestation chunks for one ledger reach the same replica.
- Identifier rules: `app_id`, `ledger_id`, and `stream_key` must match `^[A-Za-z0-9._-]{1,128}$`. They cannot be `.` or `..`, and `ledger_id` and user `stream_key` values cannot start with `system.`.
- Trust boundaries for `actor` and checkpoints: the calling service asserts `actor` under its own signing key. It does not prove which end user sent the request. The receiver does not re-sign `CheckpointRecord` blobs and relies on locked WORM storage to keep accepted records immutable.
- Ingress isolation with Easy Auth: if `AUTH_MODE=easyauth` or `TRUST_EASY_AUTH=true` in `entra` mode is set, block direct external traffic. Direct callers can spoof `X-MS-CLIENT-PRINCIPAL` without network or ingress isolation.

### Receiver event state machine

The receiver routes each incoming event by `event_type` to either entry handling or head-attestation handling. In Phase 1, it inspects the schema, allowlist, and ES256 signature. Validly signed entries then enter Phase 2, where the receiver acquires a per-stream lock and compares the entry version against the cursor.

Entry events (`ledger_entry_appended`):

```mermaid
flowchart TD
    EAuth["Phase 1: Schema, Allowlist & ES256 Check"]
    ENonHalt["Record 4 KB Incident, No Halt - Return DROP"]
    ERetry1["Return RETRY"]
    EHalted{"Phase 2 Lock, Cursor Halted?"}
    EDropHalted["Record stream_halted - Return DROP"]
    EVer{"Compare entry.version vs cursor"}
    EWrite["Write WORM & Advance Cursor - Return SUCCESS"]
    EDup["Accept Duplicate - Return SUCCESS"]
    EFork["Record fork_detected & HALT - Return DROP"]
    EGap["Defer Gap (Timeout After gap_timeout_seconds) - Return RETRY"]
    EConflict["Record Conflict & HALT - Return DROP"]

    EAuth -->|"Invalid / Unauthorized"| ENonHalt
    EAuth -->|"Transient Key/Storage Error"| ERetry1
    EAuth -->|"Validly Signed"| EHalted
    EHalted -->|"Yes"| EDropHalted
    EHalted -->|"No"| EVer
    EVer -->|"== last_version + 1 & prev_hash OK"| EWrite
    EVer -->|"<= last_version & Same Content"| EDup
    EVer -->|"<= last_version & Different Hash"| EFork
    EVer -->|"> last_version + 1 (or missing v1)"| EGap
    EVer -->|"Bad prev_hash / Bad Genesis / < start"| EConflict
```

Head attestations (`head_attestation`):

```mermaid
flowchart TD
    AAttest["Verify Signature & Allowlist"]
    ANonHalt["Record 4 KB Incident, No Halt - Return DROP"]
    ARetry["Return RETRY"]
    ACmp{"Compare Attested Head vs Checkpoint"}
    AOk["Return SUCCESS"]
    AStale["Ignore Stale Attestation - Return SUCCESS"]
    AFork["Record fork_detected & HALT - Return DROP"]
    ARollback["Record rollback_detected & HALT - Return DROP"]

    AAttest -->|"Invalid / Unauthorized"| ANonHalt
    AAttest -->|"Transient Key/Storage Error"| ARetry
    AAttest -->|"Validly Signed"| ACmp
    ACmp -->|"In Sync / Producer Ahead / Unknown"| AOk
    ACmp -->|"Older Within Clock Skew"| AStale
    ACmp -->|"Hash Differs"| AFork
    ACmp -->|"Older or Missing Stream (Past Clock Skew)"| ARollback
```

### Standalone FastAPI server and container

The reference FastAPI server (`dapr-ledger-checkpoint`) refuses to start with insecure configuration unless `DAPR_LEDGER_INSECURE_DEV=1` is set. It rejects event bodies over 1 MiB, emits OpenTelemetry counters and Prometheus metrics (`GET /metrics/prometheus`), and exposes an unauthenticated `GET /readyz` probe. On Linux hosts using `FileCheckpointStorage`, lock the append-only `.jsonl` files as root with `chattr +a` before starting the receiver:

```bash
sudo mkdir -p /var/lib/dapr-ledger/worm /var/lib/dapr-ledger/state && sudo touch /var/lib/dapr-ledger/worm/{checkpoints,incidents}.jsonl
sudo chown root:ledger-cp /var/lib/dapr-ledger/worm && sudo chmod 0750 /var/lib/dapr-ledger/worm
sudo chown ledger-cp:ledger-cp /var/lib/dapr-ledger/state /var/lib/dapr-ledger/worm/*.jsonl && sudo chmod 0640 /var/lib/dapr-ledger/worm/*.jsonl
sudo chattr +a /var/lib/dapr-ledger/worm/checkpoints.jsonl /var/lib/dapr-ledger/worm/incidents.jsonl
```

These environment variables control the FastAPI server:

| Variable | Production requirement |
|---|---|
| `CHECKPOINT_STORAGE_BACKEND` | `azure`, `file`, or `dapr` (`memory` loses all state on restart) |
| `CHECKPOINT_DIR` | Directory for `FileCheckpointStorage` state and logs (default `/data/checkpoint-store`) |
| `CHECKPOINT_WORM_FILE` / `CHECKPOINT_INCIDENTS_FILE` | Separate append-only `.jsonl` paths, such as a `chattr +a` mount |
| `AUTH_MODE` | `entra` or `easyauth` (`local` uses HS256 with a 32-byte `DEV_JWT_SECRET`, and `insecure-headers` trusts `X-Actor` for development only) |
| `APP_API_TOKEN` | Required in all modes (including `DAPR_LEDGER_INSECURE_DEV=1`). Dapr must send it as `dapr-api-token` on the event route. On Azure Container Apps with managed Dapr, leave this unset in your container env config—ACA [automatically injects `APP_API_TOKEN` per revision](https://learn.microsoft.com/en-us/azure/container-apps/dapr-authentication-token), and setting it manually will mismatch the sidecar header |
| `ALLOWLIST_JSON` / `ALLOWLIST_PATH` | Required |
| `DAPR_PUBSUB_NAME` | Dapr pub/sub component name returned by `/dapr/subscribe` (default `pubsub`) |
| `LEDGER_TOPIC` | Dapr pub/sub topic name returned by `/dapr/subscribe` (default `ledger-entries`) |
| `READ_ROLE` | If set, the read API (`/metrics`, `/metrics/live`, `/metrics/prometheus`, `/checkpoints`, `/incidents`) requires this role |
| `INCIDENTS_CONTAINER` | Dedicated WORM container for `AzureBlobCheckpointStorage` security incidents (default `incidents`) |
| `KEY_VAULT_ALLOWED_HOSTS` | Required when `KEY_RESOLVER_BACKEND=azure`, comma-separated. Limits the Key Vault hosts the resolver contacts |
| `KEY_VAULT_ALLOWED_KEY_NAMES` | Comma-separated list of permitted Key Vault key names inside a shared vault |
| `ATTESTATION_CLOCK_SKEW_SECONDS` | Allowed clock skew plus commit latency before missing or older attested heads trigger `rollback_detected` (default `60.0`, `>= 0`) |
| `GAP_TIMEOUT_SECONDS` | Seconds before a stuck gap or attestation lag raises a `version_gap_timeout` incident (default `60.0`, or `none` to disable) |
| `ALLOWLIST_RELOAD_INTERVAL_SECONDS` | Seconds between `ALLOWLIST_PATH` reload polls (default `5.0`, `>= 0`, or `none`, `off`, or `disabled` to turn off) |
| `LOCAL_PUBLIC_KEY_RELOAD_INTERVAL_SECONDS` | Seconds between `LOCAL_PUBLIC_KEY_PATH` reload polls (default `5.0`, `>= 0`, or `none`, `off`, or `disabled` to turn off) |
| `READYZ_FAIL_ON_HALTED` | Set to `1`, `true`, or `yes` so `/readyz` returns HTTP 503 when any stream is halted or has a gap timeout (default false) |
| `DASHBOARD_ENABLED` | Set to `1`, `true`, or `yes` to enable the read-only auto-refreshing SPA dashboard at `GET /dashboard` (default false; data endpoints remain protected by `AUTH_MODE`) |
| `LOG_FORMAT` | Set to `json` for single-line JSON logs on `stderr` with `event="security_incident"`, `halt_stream`, `severity`, `reason`, and stream metadata for SIEM alerting (default `text`) |

The container uses a two-stage distroless image (a minimal container image without a shell) and runs as `nonroot` (uid 65532) with read-only application files. Run the FastAPI server from Python or build and run the container from the repository root:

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
docker run -p 8000:8000 -e DAPR_LEDGER_INSECURE_DEV=1 -e AUTH_MODE=insecure-headers -e APP_API_TOKEN=dev-app-token dapr-ledger-checkpoint
```

### Offline auditing and reconciliation

Use `verify_checkpoint_chain`, `verify_worm_jsonl`, or `verify_worm_azure_blob` (or `dapr-ledger-cli verify-worm`) to audit WORM checkpoints offline with public keys only. Use `reconcile_stream`, `restore_stream_from_worm`, and `cutover_stream_epoch` to inspect differences and recover from rollbacks or halted forks. Read [Offline WORM auditing, reconciliation, models, and errors](docs/library-classes-and-usage.md#offline-worm-auditing-reconciliation-models-and-errors) for Python usage examples.

In hands-off deployments, run `dapr-ledger-reconcile` (or `python -m dapr_ledger.reconcile`) before producer pods start. In default `RECONCILE_MODE=verify` mode, it compares receiver cursors over `RECEIVER_URL` against producer storage, re-publishes `producer_ahead` entries, and exits with code `2` on integrity failures. When live producer pods are scaled to zero, set `RECONCILE_MODE=restore` to restore missing entries from WORM:

```bash
# Routine pre-start gate (exits 0 when in sync or producer ahead, 2 on integrity failure)
python -m dapr_ledger.reconcile --json

# Disaster-recovery hydration (run with live producer replicas scaled to 0)
RECONCILE_MODE=restore python -m dapr_ledger.reconcile --json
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

Each entry stores the hash of the previous entry (`prev_hash: null` on `v1`). Each checkpoint in WORM storage also chains to the previous checkpoint hash (`prev_cp_hash: null` on `v1`). Producers publish `LedgerEntryAppendedEvent` as plain JSON to the `ledger-entries` Dapr topic:

```json
{
  "event_type": "ledger_entry_appended",
  "event_version": 1,
  "event_id": "<entry_hash>",
  "entry": {
    "app_id": "time-tracker",
    "ledger_id": "verified_days",
    "ledger_module_version": "0.4.1",
    "stream_key": "alice",
    "version": 1,
    "actor": "alice@example.com",
    "notes": "verify monday hours",
    "timestamp": "2026-12-12T15:30:00Z",
    "prev_hash": null,
    "payload": {
      "user": "alice",
      "entries": [
        ["dev", 1, 8, 12],
        ["dev", 1, 13, 17]
      ]
    }
  },
  "entry_hash": "<sha256-of-rfc8785-jcs(entry)>",
  "key_id": "https://my-vault.vault.azure.net/keys/time-tracker-signing/version",
  "algorithm": "ES256",
  "signature": "<base64-ieee-p1363-64-bytes>"
}
```

## Tools and playground

Use [`tools/ledger-cli`](tools/ledger-cli/README.md) (`dapr-ledger-cli`) to run append, read, `verify`, and attest operations against a Dapr sidecar. It also supports timer-based repeated appends, `receiver checkpoints` cursor queries, `verify-worm` offline WORM audits, and `reconcile` (`--restore` and `--cutover-to`). You can simulate attacks including bad signatures, payload tampering, untrusted keys, app spoofing, and forks. You can also simulate `prev_hash` mismatches, version gaps, state tampering, storage rollbacks, and malformed payloads.

Run local Docker or Podman Compose projects from [`playground`](playground/README.md). The [basic project](playground/basic/README.md) starts Redis, the receiver, Dapr sidecars, a producer, and `cli`. The [load-test project](playground/loadtest/README.md) runs a Redis-free ramped scale-out (MongoDB, RabbitMQ, Azurite, Lowkey Vault) across multiple worker replicas with p95 ramp reporting, an optional chaos script, and a DB/WORM gap checker. By default, the projects build from your local checkout, and you can override them with `CHECKPOINT_IMAGE` and `DAPR_LEDGER_SPEC`.

## License

This project uses the MIT License. Read [LICENSE](LICENSE) for the full text. Copyright (c) 2026 Johannes Völker.
