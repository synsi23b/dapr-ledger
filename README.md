# dapr-ledger

> Note: `dapr-ledger` is beta software. Interfaces can change between releases.

`dapr-ledger` is a tamper-evident audit ledger and checkpoint receiver for Dapr Python microservices. Tamper-evident means the ledger shows any change after a write. A checkpoint is an immutable receipt of one ledger entry, and WORM means storage that prevents edits or deletes after a write. The library provides these five core capabilities:

- Minimal base dependencies: the base installation requires only `cryptography`, `httpx2`, and `pydantic`, with no FastAPI, PyMongo, psycopg, or Azure SDK packages.
- Deterministic cross-language hashing: the package includes an RFC 8785 (JCS) canonicalizer (a formatter that turns JSON into one exact byte sequence) and `ES256` (`IEEE P1363`) signing. ES256 is an elliptic-curve digital signature algorithm.
- Logging-style producer API: you call `dapr_ledger.configure(...)` once at startup, get ledgers with `dapr_ledger.get_ledger(...)`, append entries, and read the newest state.
- Safe reads by default: safe reads (`get_latest()`) replay the full hash chain (entries where each hash includes the previous hash) and raise `LedgerTamperedError` on tampering. For fast reads without chain replay, call `get_latest_unverified()`, `get_history_unverified()`, or `iter_history_unverified()`.
- Embedded or standalone checkpoint receiver: you can run `CheckpointReceiver` inside any async worker, or run the FastAPI server (`dapr-ledger[fastapi,azure]`) and GHCR container image.

For a plain-English guide to daily operations, database migrations, quarantine ledgers, and all nine failure modes, read [Operations and failure modes](docs/operations-and-failure-modes.md). Read [GLOSSARY.md](GLOSSARY.md) for domain terms.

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

# Register each ledger with its Pydantic schema (or omit schema=) and payload stream_key field
work_types = dapr_ledger.get_ledger("work_types", schema=WorkType, stream_key="type")
verified_days = dapr_ledger.get_ledger("verified_days", schema=VerifiedDay, stream_key="user")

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

If you do not want extra database packages, use the Dapr State Store adapter from the base installation:

```python
from dapr_ledger import DaprStateLedgerStorage
```

### Append-only PostgreSQL storage

Install `dapr-ledger[postgres]` to use `PostgresLedgerStorage` from `dapr_ledger.postgres`. It writes to `{table_prefix}_entries`, `{table_prefix}_published`, and `{table_prefix}_snapshots` using `INSERT` statements only and never runs `UPDATE` or `DELETE`. Because it never updates or deletes rows, the runtime database role needs only `SELECT` and `INSERT`. Run `PostgresLedgerStorage.schema_ddl(...)` and `PostgresLedgerStorage.grant_append_only_role_sql(...)` as a database admin, then set `auto_create_tables=False` for the runtime role. Pass `pool=...` to reuse an existing pool, or use `async with PostgresLedgerStorage(...) as storage:` to manage its internal pool:

```python
from dapr_ledger.postgres import PostgresLedgerStorage

admin_ddl = PostgresLedgerStorage.schema_ddl()
role_sql = PostgresLedgerStorage.grant_append_only_role_sql("ledger_app")

async with PostgresLedgerStorage(
    "postgresql://ledger_app@db.example.com:5432/time_tracker_db",
    auto_create_tables=False,
) as storage:
    ...
```

### Append-only MongoDB storage

`MongoLedgerStorage` writes immutable entries to `{ledger_id}` and snapshots to `{ledger_id}__snapshots` using `insert_one` only. It tracks unpublished entries in a separate `outbox_collection` (default `dapr_ledger_outbox`) keyed by `(ledger_id, stream_key, version, entry_hash)`. Because each pointer includes `entry_hash`, concurrent writes stay race-safe without multi-document transactions. Call `MongoLedgerStorage.grant_append_only_role_js(...)` to generate a custom `mongosh` role. That role grants `find` and `insert` on ledger and snapshot collections, and `find`, `insert`, and `remove` on the outbox collection. Create indexes with an admin user via `await storage.ensure_indexes(...)`, then pass `auto_create_indexes=False` for the runtime role:

```python
from dapr_ledger.mongo import MongoLedgerStorage

await MongoLedgerStorage(admin_db).ensure_indexes("work_types")
await MongoLedgerStorage(admin_db).ensure_indexes("verified_days")
role_js = MongoLedgerStorage.grant_append_only_role_js(
    "ledger_app", database="time_tracker_db", ledger_ids=["work_types", "verified_days"]
)

storage = MongoLedgerStorage(time_tracker_db, auto_create_indexes=False)
```

### Snapshots and bounded history

A snapshot is a signed anchor at one stream version. Pass `snapshot_interval=100` to `dapr_ledger.configure(...)`, `LedgerRuntime.create(...)`, or `Ledger(...)` to save `StreamSnapshot` records automatically, or call `await ledger.create_snapshot(stream_key)`. `MongoLedgerStorage`, `PostgresLedgerStorage`, `DaprStateLedgerStorage`, and `InMemoryLedgerStorage` support snapshots. On cold start, `get_latest()` replays from the newest signed snapshot instead of `v1` while enforcing the high-water mark in process memory. For large streams, use `iter_history()` or `iter_history_unverified()` for bounded page reads, and call `retry_unpublished(batch_size=200)` to drain batches without head-of-line blocking:

```python
dapr_ledger.configure(..., snapshot_interval=100)
verified_days = dapr_ledger.get_ledger("verified_days")  # reuses registered stream_key="user"

await verified_days.create_snapshot("alice")
async for entry in verified_days.iter_history("alice", min_version=1, page_size=500):
    ...
drained = await verified_days.retry_unpublished(batch_size=200)
```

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

### Dapr HTTP client behavior

The Dapr HTTP clients handle authentication, connection pooling, and W3C trace propagation across outbound requests. A sidecar is a helper process that runs beside your app. These rules govern client behavior:

- Sidecar authentication: set `DAPR_API_TOKEN`, `dapr_api_token=...`, or `api_token=...`. The client then sends `dapr-api-token` on all outbound Dapr requests. Set `APP_API_TOKEN` (or `app_api_token=...` on `create_app()`) on the FastAPI server. That requires `dapr-api-token` on `/dapr/subscribe` and `/events/ledger-entries`, while `/health` and `/readyz` stay open.
- Connection pooling: `DaprEventPublisher`, `DaprStateLedgerStorage`, and `DaprStateCheckpointStorage` reuse one pooled `httpx2.AsyncClient` per event loop. Call `await dapr_ledger.close()` (or `await runtime.close()`) to stop any running background worker and close runtime-owned publishers. Calling `configure()` again also cancels the previous background worker and closes the previous owned publisher. Close injected adapters directly with `await storage.close()` or `async with storage:`. For isolated non-global instances, use `LedgerRuntime.create(...)`.
- W3C trace propagation: when `opentelemetry` is loaded in the process, outbound Dapr HTTP requests inject `traceparent` and `tracestate` headers automatically with no extra dependencies.

### Storage backends, reads, and best-effort appends

`dapr-ledger` requires transactional storage (storage that commits writes atomically without race conditions). It separates full-chain reads from reads without chain replay, and strict appends from best-effort appends. A stream is one ordered sequence of entries under a key. These rules control storage, read, and append behavior:

- Production transactional storage: `MongoLedgerStorage`, `PostgresLedgerStorage`, and `DaprStateLedgerStorage` commit writes atomically. For `DaprStateLedgerStorage`, use a transaction-capable store that enforces `first-write` on new keys, such as Postgres or Cosmos DB. Do not use `state.redis`. It ignores `first-write` without an ETag inside `/transaction`.
- In-memory testing storage: use `InMemoryLedgerStorage` from `dapr_ledger.testing` for fast local tests without running a database or Redis.
- Safe and fast reads: `get_latest()` replays from `v1` (or the newest signed `StreamSnapshot`) on first read and incrementally from the trusted head afterward. `get_history()`, `iter_history()`, `verify_stream()`, and `verify_all()` replay full signatures and hashes. Use `get_latest_unverified()`, `get_history_unverified()`, and `iter_history_unverified()` when you want fast reads without chain replay.
- Strict and best-effort appends: `append()` raises on tampering, rollbacks, concurrency conflicts, and storage or signer outages. When a write failure must not stop business requests or evaluation trials, call `best_effort_append()`. It verifies and signs entries on healthy streams, logs `LedgerError` or I/O failures, runs an optional `on_error` callback, and returns `None`. It still raises `ValueError` or `TypeError` on invalid caller inputs.
- In-place continuation (`on_tamper="continue"`): pass `on_tamper="continue"` to `dapr_ledger.configure()`, `LedgerRuntime.create()`, or `Ledger(...)` when live queries require writes to stay in the same collection and stream key after an incident. Set `ALLOW_CHAIN_RESET=true` on `CheckpointReceiver`, and pass `--allow-chain-reset` to `verify-worm` and `dapr-ledger-reconcile`. The producer writes the next highest version with `prev_hash=null`, and the receiver records a `chain_reset_detected` security incident in WORM while continuing to checkpoint new entries.

### What safe reads guarantee

`get_latest()` and `get_history()` guarantee integrity: every returned entry is signed, hash-chained, and unmodified. They do not guarantee freshness. Someone with write access to producer storage cannot forge entries, but they can delete the newest entries (a rollback). A high-water mark is the newest version and hash a process remembers. A fork is two different entries that share one version. The library detects a rollback in three places:

| Where | When | Signal |
|---|---|---|
| High-water mark in process memory | Immediately, on any process that already saw the newer head during reads or appends | `LedgerRollbackError` (a `LedgerTamperedError`), and `append()` refuses to write on top of a rolled-back head |
| Checkpoint Receiver, next append | When any node appends to the rolled-back stream again | `fork_detected:vN` incident, and the stream halts |
| Checkpoint Receiver, Head Attestation | On the next periodic attestation, even if no node writes to the stream again | `rollback_detected:...` incident, and the stream halts |

The high-water mark lives in memory per process and is lost on restart. Another node advancing the stream is accepted if the entry at the remembered version still has the remembered hash. Read from the primary node, such as Mongo `readPreference=primary` or Dapr `consistency=strong`. Otherwise, replica lag looks like a rollback.

### Head attestation and background worker

A head attestation is a signed summary of the newest entry per stream. Producers publish it on a timer and read nothing back from the receiver. `dapr_ledger.configure(...)` and `LedgerRuntime.create(...)` run `BackgroundWorker` automatically by default. On startup or the first async ledger call, the worker drains `retry_unpublished()` and sends an initial `publish_head_attestation()` per ledger. Periodic ticks then run on schedule:

```python
dapr_ledger.configure(
    app_id="time-tracker",
    storage=storage,
    signer=signer,
    outbox_interval=5.0,    # drains retry_unpublished() (or None to disable)
    attest_interval=300.0,  # calls publish_head_attestation() (or None to disable)
    run_on_start=True,      # immediate startup drain + attestation pass per ledger
)

# Inspect worker.stats or stop cleanly on shutdown
worker = dapr_ledger.get_background_worker()
await dapr_ledger.close()
```

To manage the worker manually instead, pass `background_worker=False` (or pass `None` intervals) and call `dapr_ledger.start_background_worker(...)`.

The receiver compares each attested head with its stored checkpoints and takes one of four actions:

- Same version and hash as the newest checkpoint: the stream is in sync.
- Producer ahead (entries not yet delivered) or stream unknown: the receiver counts the attestation without raising an incident.
- Different hash at a checkpointed version: the receiver records `fork_detected` and halts the stream.
- Older version than checkpointed: if the first missing entry was signed over `attestation_clock_skew_seconds` (default 60) before `attested_at`, the receiver records `rollback_detected` and halts the stream. Otherwise, the receiver ignores the stale or replayed attestation.

Clock skew is a time difference between two system clocks. Set `attestation_clock_skew_seconds` larger than your producer clock skew plus your worst append latency (including Key Vault signing). Attestations with a bad signature, an unknown key, or an unauthorized producer are recorded as incidents, and they never halt a stream. Every node can attest without a leader, and `max_streams_per_event` (default 500) splits large ledgers.

### Production startup and key-rotation steps

Follow these steps when you start producer services and rotate keys in production:

1. At startup, call `await ledger.verify_all()` (or `get_latest()` on critical streams) to warm the high-water mark in process memory. By default, `dapr_ledger.configure(...)` runs `retry_unpublished()` and `publish_head_attestation()` on startup and on a timer automatically. Pass `background_worker=False` if you run your own timer instead, and call `await dapr_ledger.close()` on shutdown.
2. Pass `key_resolver=AzureKeyVaultKeyResolver(...)` (or `LocalPemKeyResolver`) to `dapr_ledger.configure(...)`. If you omit `key_resolver`, `Ledger` defaults to `SignerKeyResolver(signer)`. That default only knows the active key version and fails safe reads (`unknown_signing_key`) after rotation and pod restart.
3. Add the new versioned Key Vault `key_id` URL to `AllowlistConfig.apps[app_id].key_ids` before you roll producer pods. Keep historical version URLs in the allowlist. Keeping them keeps `retry_unpublished()` and historical inspections authorized. On the receiver, `AllowlistPolicy` and `LocalPemKeyResolver` hot-reload file changes without a restart (`ALLOWLIST_RELOAD_INTERVAL_SECONDS` and `LOCAL_PUBLIC_KEY_RELOAD_INTERVAL_SECONDS`, default `5.0`s on the FastAPI server). If a reloaded file is unreadable or invalid, both fall back to the last known-good state.
4. Do not delete keys in Azure Key Vault. Soft-deleted keys return `404` and cause `unknown_signing_key` errors. Enable Soft Delete and Purge Protection with retention at least equal to your WORM retention period. Deny `Microsoft.KeyVault/vaults/keys/delete` through RBAC or Azure Policy. To retire an old key version, set `enabled=false` instead of deleting it. A disabled key still serves its public JWK on `get_key`.

## Verified topic subscriber

Use `LedgerSubscriber` in any Python application to consume a ledger topic with public keys only. It parses each incoming event and makes sure that the ES256 proof, JCS hash, and timestamp are valid. It filters by `ledger_id` before verification and checks `policy`, `expected_app_id`, or `allowed_key_ids`. If you pass a Pydantic `schema`, it builds the model from the entry payload before calling `on_entry`. If you omit `schema`, it passes the raw payload dictionary to `on_entry`. Events that fail these rules call your optional `on_drop` handler with a `DropReason` value and return `DROP`.

`LedgerSubscriber` is independent of HTTP frameworks, so you can feed it raw bytes with `await subscriber.handle_bytes(raw_body)` or decoded payloads with `await subscriber.handle_event(payload)` from any transport. If you use FastAPI with Dapr pub/sub, mount one or more subscribers with `mount_dapr_pubsub`:

```python
from dapr_ledger import DropReason, LedgerSubscriber, LocalPemKeyResolver
from dapr_ledger.fastapi import DaprPubSubRoute, mount_dapr_pubsub
from fastapi import FastAPI
from pydantic import BaseModel


class WorkType(BaseModel):
    type: str
    label: str
    color: str


def handle_entry(event, work_type: WorkType) -> None:
    print(event.entry.stream_key, event.entry.version, work_type.label)


def handle_drop(dropped) -> None:
    if dropped.reason == DropReason.SIGNATURE_INVALID:
        print("bad proof:", dropped.event_id)


subscriber = LedgerSubscriber(
    key_resolver=LocalPemKeyResolver("/etc/dapr-ledger/keys"),
    schema=WorkType,
    expected_app_id="time-tracker",
    ledger_id="work_types",
    on_entry=handle_entry,
    on_drop=handle_drop,
)

app = FastAPI()
mount_dapr_pubsub(
    app,
    DaprPubSubRoute(handler=subscriber, topic="ledger-entries"),
    app_api_token="dapr-token",
)
```

## Checkpoint receiver usage

You can embed `CheckpointReceiver` directly in Python without FastAPI. Use `AzureBlobCheckpointStorage` for cloud WORM retention, `FileCheckpointStorage` for append-only local JSONL files, or `DaprStateCheckpointStorage` for Dapr state stores. Before you run this code, create the target storage directory and set `ALLOWLIST_JSON` or `ALLOWLIST_PATH`:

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

The receiver enforces authentication, stream integrity, and trust boundaries for every incoming event. A genesis entry is the first entry in a stream (`v1`). These eight rules define the security model:

- Producer authentication: give every app its own signing key and list it under `apps.<app_id>.key_ids` in the allowlist. The receiver accepts an event only if a key allowlisted for its own `app_id` signed it. A compromised pod can then write only to its own streams. Do not share keys across apps or use `from_env_insecure_dev()` in production. Any producer can impersonate any app when keys are shared.
- Stream-halting conflicts: only validly signed conflicts halt a stream. These conflicts are a fork, a `prev_hash` mismatch, a version before the start or below the pin, and a bad genesis entry. Events without a valid signature from an allowlisted key for that `app_id` are recorded as incidents and dropped, and they never halt a stream. Examples include a bad schema, an unknown or unauthorized key, and an invalid signature. The receiver caps stored untrusted events at 4 KB with their byte size and SHA-256 hash. WORM halt incidents apply across `get_cursor`, `list_cursors`, and `get_metrics()`, so editing mutable cursor state cannot clear a halted stream.
- Fail-closed allowlist: `AllowlistPolicy.from_env()` raises an error if no allowlist is configured or if `allow_all_local` is set without apps. Use `AllowlistPolicy.from_env_insecure_dev()` only for local development because it accepts any producer.
- Key Vault host allowlist: `AzureKeyVaultKeyResolver(allowed_vault_hosts=...)` requires at least one host and never contacts other hosts. Set `allowed_key_names` to restrict signing keys inside a shared vault. Pass `allowed_key_ids` to `dapr_ledger.configure(...)` or `Ledger(...)` to restrict producer reads.
- Delivery ordering and gap timeouts: unpinned streams require `v1` by default, so out-of-order delivery (`v2` before `v1`) returns `RETRY` instead of starting mid-stream. Use `expected_start_versions` with a positive integer or `"any"` to onboard an existing stream mid-history, with a non-null `prev_hash` when `version > 1`. If a gap or attestation lag stays stuck for `gap_timeout_seconds` (default 60s), the receiver records `version_gap_timeout` once and keeps returning `RETRY` without halting. For broker-level ordering, pass `ordering_metadata_key="SessionId"` (session-enabled Azure Service Bus) or `ordering_metadata_key="partitionKey"` (Kafka) to `DaprEventPublisher`. Multi-replica receivers require this ordering so all attestation chunks for one ledger reach the same replica.
- Identifier rules: `app_id`, `ledger_id`, and `stream_key` must match `^[A-Za-z0-9._-]{1,128}$`. They cannot be `.` or `..`, and `ledger_id` cannot start with `system.`.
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

`DaprStateCheckpointStorage` uses application-level `first-write` and ETag comparisons instead of WORM retention. `FileCheckpointStorage` opens existing `.jsonl` logs with `O_WRONLY | O_APPEND` and `fsync`. On a Linux host, run these commands as root to lock the log files. Kernel rules then block tampering even if the receiver process is compromised:

```bash
sudo mkdir -p /var/lib/dapr-ledger/worm /var/lib/dapr-ledger/state && sudo touch /var/lib/dapr-ledger/worm/{checkpoints,incidents}.jsonl
sudo chown root:ledger-cp /var/lib/dapr-ledger/worm && sudo chmod 0750 /var/lib/dapr-ledger/worm
sudo chown ledger-cp:ledger-cp /var/lib/dapr-ledger/state /var/lib/dapr-ledger/worm/*.jsonl && sudo chmod 0640 /var/lib/dapr-ledger/worm/*.jsonl
sudo chattr +a /var/lib/dapr-ledger/worm/checkpoints.jsonl /var/lib/dapr-ledger/worm/incidents.jsonl
```

After locking the files, start the receiver with `CHECKPOINT_STORAGE_BACKEND=file`, `CHECKPOINT_DIR=/var/lib/dapr-ledger/state`, `CHECKPOINT_WORM_FILE=/var/lib/dapr-ledger/worm/checkpoints.jsonl`, and `CHECKPOINT_INCIDENTS_FILE=/var/lib/dapr-ledger/worm/incidents.jsonl`.

You can also run the reference FastAPI server or container image. It refuses to start with insecure configuration unless `DAPR_LEDGER_INSECURE_DEV=1` is set. These environment variables control the server:

| Variable | Production requirement |
|---|---|
| `CHECKPOINT_STORAGE_BACKEND` | `azure`, `file`, or `dapr` (`memory` loses all state on restart) |
| `CHECKPOINT_DIR` | Directory for `FileCheckpointStorage` state and logs (default `/data/checkpoint-store`) |
| `CHECKPOINT_WORM_FILE` / `CHECKPOINT_INCIDENTS_FILE` | Separate append-only `.jsonl` paths, such as a `chattr +a` mount |
| `AUTH_MODE` | `entra` or `easyauth` (`local` uses HS256 with a 32-byte `DEV_JWT_SECRET`, and `insecure-headers` trusts `X-Actor` for development only) |
| `APP_API_TOKEN` | Required. Dapr must send it as `dapr-api-token` on the event route |
| `ALLOWLIST_JSON` / `ALLOWLIST_PATH` | Required |
| `DAPR_PUBSUB_NAME` | Dapr pub/sub component name returned by `/dapr/subscribe` (default `pubsub`) |
| `LEDGER_TOPIC` | Dapr pub/sub topic name returned by `/dapr/subscribe` (default `ledger-entries`) |
| `READ_ROLE` | If set, the read API (`/metrics`, `/metrics/prometheus`, `/checkpoints`, `/incidents`) requires this role |
| `INCIDENTS_CONTAINER` | Dedicated WORM container for `AzureBlobCheckpointStorage` security incidents (default `incidents`) |
| `KEY_VAULT_ALLOWED_HOSTS` | Required when `KEY_RESOLVER_BACKEND=azure`, comma-separated. Limits the Key Vault hosts the resolver contacts |
| `KEY_VAULT_ALLOWED_KEY_NAMES` | Comma-separated list of permitted Key Vault key names inside a shared vault |
| `ATTESTATION_CLOCK_SKEW_SECONDS` | Allowed clock skew plus commit latency before missing or older attested heads trigger `rollback_detected` (default `60.0`, `>= 0`) |
| `GAP_TIMEOUT_SECONDS` | Seconds before a stuck gap or attestation lag raises a `version_gap_timeout` incident (default `60.0`, or `none` to disable) |
| `ALLOWLIST_RELOAD_INTERVAL_SECONDS` | Seconds between `ALLOWLIST_PATH` reload polls (default `5.0`, `>= 0`, or `none`, `off`, or `disabled` to turn off) |
| `LOCAL_PUBLIC_KEY_RELOAD_INTERVAL_SECONDS` | Seconds between `LOCAL_PUBLIC_KEY_PATH` reload polls (default `5.0`, `>= 0`, or `none`, `off`, or `disabled` to turn off) |
| `READYZ_FAIL_ON_HALTED` | Set to `1`, `true`, or `yes` so `/readyz` returns HTTP 503 when any stream is halted or has a gap timeout (default false) |
| `LOG_FORMAT` | Set to `json` for single-line JSON logs on `stderr` with `event="security_incident"`, `halt_stream`, `severity`, `reason`, and stream metadata for SIEM alerting (default `text`) |

The event route rejects request bodies over 1 MiB. The container uses a two-stage distroless image (a minimal container image without a shell). It runs as `nonroot` (uid 65532) with read-only application files. Run the FastAPI server from Python or build and run the container from the repository root:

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

### Hot-reload for allowlist and local keys

`AllowlistPolicy.from_env(..., reload_interval_seconds=5.0)` (or `ALLOWLIST_RELOAD_INTERVAL_SECONDS`) and `LocalPemKeyResolver(key_path=..., reload_interval_seconds=5.0)` reload changed files automatically. Both classes also expose `reload(force=False)` for manual reloads. If a file fails to parse or breaks strict rules, both fail closed. They keep the last known-good policy or keys.

### Listing cursors, observability, and readiness probes

`CheckpointReceiver.list_cursors(app_id=..., ledger_id=..., status=..., limit=100, offset=0)` and `GET /checkpoints` return a paginated `StreamCursorPage` with `items`, `total`, `limit`, `offset`, and `has_more`. Callers can filter by `app_id`, `ledger_id`, and `status` (`active` or `halted`), with `limit` from `1` to `1000` and `offset >= 0`.

`CheckpointReceiver` accepts `meter=...` or uses `opentelemetry.metrics.get_meter("dapr_ledger.checkpoint", __version__)` when `opentelemetry` is loaded. It emits six counters: `dapr_ledger.checkpoints_written`, `dapr_ledger.duplicates_accepted`, `dapr_ledger.gaps_deferred`, `dapr_ledger.gap_timeouts`, `dapr_ledger.incidents_recorded` (with low-cardinality `reason` prefix and `halted` flag), and `dapr_ledger.attestations_verified`.

On the FastAPI server, `GET /metrics/prometheus` returns Prometheus text format `0.0.4` under the same authentication rules as `/metrics`. `GET /readyz` is an unauthenticated readiness probe that returns HTTP 503 `not_ready` if storage fails. It reports `ready`, or `degraded` when `halted_streams > 0` or `gap_timeouts > 0`, and returns HTTP 503 when degraded if `READYZ_FAIL_ON_HALTED=1` or `readyz_fail_on_halted=True`.

### Offline WORM auditing

Use `verify_checkpoint_chain`, `verify_worm_jsonl`, or `verify_worm_azure_blob` to audit WORM checkpoints offline with public keys only. They ignore mutable receiver state and cursors, and they report Azure Blob path mismatches and optional `AllowlistPolicy` violations. Each function returns a `WormVerificationReport` with `valid`, `total_records`, `total_streams`, `corrupted_records`, `streams`, and `global_issues` (or run `dapr-ledger-cli verify-worm`):

```python
from dapr_ledger import AllowlistPolicy, LocalPemKeyResolver, verify_worm_jsonl

report = await verify_worm_jsonl(
    "/var/lib/dapr-ledger/worm/checkpoints.jsonl",
    key_resolver=LocalPemKeyResolver("/etc/dapr-ledger/keys"),
    policy=AllowlistPolicy.from_env(),
)
```

### Reconciliation and halt recovery

Use `load_worm_checkpoints_for_stream` and `reconcile_stream` to compare producer storage against WORM checkpoints. `ReconcileReport` classifies each stream as `in_sync`, `producer_ahead`, `rollback_detected`, `fork_detected`, `tampered`, or `empty` and suggests a `recommended_action`. For a rollback, call `restore_stream_from_worm` (with `dry_run=True` to preview) to restore missing entries, which refuses on forks or tampering. For a halted fork, call `cutover_stream_epoch` to start a new epoch stream `v1`. It anchors to WORM via `epoch_cutover` metadata (or run `dapr-ledger-cli reconcile`):

```python
from dapr_ledger import (
    cutover_stream_epoch,
    load_worm_checkpoints_for_stream,
    reconcile_stream,
    restore_stream_from_worm,
)

loaded = await load_worm_checkpoints_for_stream(
    reader=cp_storage,
    app_id="time-tracker",
    ledger_id="verified_days",
    stream_key="alice",
)
report = await reconcile_stream(
    app_id="time-tracker",
    ledger_id="verified_days",
    stream_key="alice",
    producer_storage=prod_storage,
    worm_checkpoints=loaded.records,
    key_resolver=resolver,
    cursor=loaded.cursor,
    halt_incident=loaded.halt_incident,
)
if report.recommended_action == "restore_from_worm":
    await restore_stream_from_worm(
        ledger_id="verified_days",
        stream_key="alice",
        producer_storage=prod_storage,
        worm_checkpoints=loaded.records,
        key_resolver=resolver,
        app_id="time-tracker",
    )
elif report.recommended_action == "cutover_new_epoch":
    await cutover_stream_epoch(
        ledger=verified_days,
        old_stream_key="alice",
        new_stream_key="alice-v2",
        worm_checkpoints=records,
        key_resolver=resolver,
        actor="ops@example.com",
        notes="recover halted stream",
        halt_incident=halt_incident,
    )
```

In hands-off deployments, run `dapr-ledger-reconcile` (or `python -m dapr_ledger.reconcile`) from the producer container image before producer pods start. In default `RECONCILE_MODE=verify` mode, it compares receiver cursors over `RECEIVER_URL` against producer storage (`dapr`, `postgres`, or `mongo`). It re-publishes valid `producer_ahead` entries to Dapr Pub/Sub and exits with code `2` on rollbacks, forks, tampering, or halted streams. When live producer pods are scaled to zero, set `RECONCILE_MODE=restore` (or pass `--restore`) to restore missing entries from WORM:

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
    "ledger_module_version": "0.3.0",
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

Run a local Docker or Podman Compose stack from [`playground`](playground/README.md). It starts Redis, the receiver, Dapr sidecars, a producer, and `cli`. By default it builds from your local checkout, and you can override it with `CHECKPOINT_IMAGE` and `DAPR_LEDGER_SPEC`.

## License

This project uses the MIT License. Read [LICENSE](LICENSE) for the full text. Copyright (c) 2026 Johannes Völker.
