# dapr-ledger

> Note: `dapr-ledger` is beta software. Interfaces can change between releases.

`dapr-ledger` is a tamper-evident audit ledger and checkpoint receiver for Dapr Python microservices. Tamper-evident means that the ledger shows any change after a write. A checkpoint is an immutable receipt of one ledger entry, and WORM means storage that prevents edits or deletes after a write. The library provides these five core capabilities:

- Minimal base dependencies: the base installation requires only `cryptography`, `httpx2`, and `pydantic`, with no FastAPI, PyMongo, psycopg, or Azure SDK packages.
- Deterministic hashing: the package includes an RFC 8785 (JCS) canonicalizer (a formatter that turns JSON into one exact byte sequence) and `ES256` (`IEEE P1363`) signing. ES256 is an elliptic-curve digital signature algorithm.
- Logging-style producer API: call `dapr_ledger.configure(...)` once at startup, get ledgers with `dapr_ledger.get_ledger(...)`, append entries, and read the newest state.
- Safe reads by default: safe reads (`get_latest()`) replay the hash chain (entries where each hash includes the previous hash) and raise `LedgerTamperedError` on tampering. For fast reads without chain replay, call `get_latest_unverified()`, `get_history_unverified()`, or `iter_history_unverified()`.
- Two deployment modes: Mode A uses Dapr Pub/Sub with an embedded or standalone `CheckpointReceiver`. Mode B (Direct-to-WORM) writes signed (or optional unsigned hash-chained) events straight to write-once storage and inspects them with a scheduled `dapr-ledger-reconcile` job.

| Guide | What it covers |
|---|---|
| [Library classes and usage](docs/library-classes-and-usage.md) | Class directory, method tables, and Python usage examples |
| [Privacy and crypto-shredding](docs/privacy-and-crypto-shredding.md) | DEK and KEK diagrams, decryption flow, Azure Key Vault setup, and GDPR erasure |
| [Operations and failure modes](docs/operations-and-failure-modes.md) | Daily operations, migrations, quarantine ledgers, PII crypto-shredding, and Mode A and Mode B runbooks |
| [Checkpoint receiver server](docs/checkpoint-receiver.md) | Mode A security model, event state machine, Linux `chattr +a`, and environment variables |
| [Storage backends and Pub/Sub](docs/storage-backends-and-pubsub.md) | Outbox design, table DDL, Direct-to-WORM publishers, and cron configuration |
| [Hardening on Azure Container Apps](docs/aca-hardening-guide.md) | ACA deployment without Easy Auth and Direct-to-WORM cron job identities |
| [Command center](docs/command-center.md) | Multi-app Day-2 `dapr-ledger-ops` Web UI, dual-approval privacy lifecycle, recovery playbooks, and role scripts |
| [GLOSSARY.md](GLOSSARY.md) | Project domain terms |

## Architecture

Choose Mode A when you need real-time inspection, a central read API, or a dashboard. Choose Mode B when you want low-cost private deployments without a message broker or an always-on receiver.

| Attribute | Mode A: Pub/Sub + `CheckpointReceiver` | Mode B: Direct-to-WORM + Cron Verifier |
|---|---|---|
| Message broker | Required (for example Azure Service Bus or Kafka) | None |
| Receiver service | Always-on `CheckpointReceiver` | None (uses a scheduled `dapr-ledger-reconcile` job) |
| Verification timing | Real time on every delivered event | Scheduled on each cron run |
| Read API and dashboard | Included (`/checkpoints`, `/incidents`, `/metrics`, `/dashboard`) | Optional via `dapr-ledger-ops` (`/ui`, `/api/*`, `/metrics/prometheus`), or inspect cron reports/CLI |
| Best for | Shared multi-app platforms that need live APIs | Small or cost-sensitive deployments |

### Mode A: Pub/Sub and CheckpointReceiver

A producer appends signed entries to its local storage. Its `BackgroundWorker` drains unpublished entries via the outbox (comparing the stream's write head against its publish cursor) and publishes them over Dapr Pub/Sub to the `ledger-entries` topic. An independent `CheckpointReceiver` authorizes each event against an allowlist (a list of permitted apps, ledgers, and keys) and writes immutable checkpoints to WORM storage.

```mermaid
flowchart LR
    subgraph ReceiverZone["Independent Checkpoint Receiver"]
        Receiver["CheckpointReceiver / dapr-ledger-checkpoint"]
        Policy["AllowlistPolicy (app_id -> ledgers, key_ids & pins)"]
        Resolver["KeyResolver (Public Keys Only)"]
        WORM["WORM Checkpoints, Incidents, Halts & Policies (Azure Blob / chattr +a File / Dapr State)"]
        Cursor["Stream Cursors"]
        ReadAPI["Read API (/checkpoints, /incidents, /metrics, /metrics/live, /metrics/prometheus, /dashboard)"]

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
        Ledger -->|"Append entry + write head"| ProdStore["Producer Storage (MongoDB / PostgreSQL / Dapr State)"]
        Ledger -.->|"Wake"| Outbox["Outbox / BackgroundWorker"]
        Outbox <-->|"Lease, read & advance cursor"| ProdStore
    end

    Outbox -->|"LedgerEntryAppendedEvent & HeadAttestationEvent"| Topic
    Topic -->|"dapr-api-token (APP_API_TOKEN)"| Receiver
```

### Mode B: Direct-to-WORM and cron verifier

A producer hashes (and optionally signs) each entry and saves it to its local storage. Its `BackgroundWorker` drains the outbox and writes the event straight to locked WORM storage. A scheduled `dapr-ledger-reconcile` job reads producer storage, WORM storage, and (when signed) public keys. It can also read a verification watermark (the newest inspected version per stream) to detect tampering or rollbacks.

```mermaid
flowchart LR
    subgraph ProducerZone["Producer Microservice"]
        AppB["Service Code"] --> LedgerB["dapr-ledger Producer"]
        LedgerB -->|"JCS + SHA-256 (+ optional ES256)"| SignerB["Signer (Azure Key Vault / Local PEM / Optional NoopSigner)"]
        LedgerB -->|"Append entry + write head"| ProdStoreB["Producer Storage (MongoDB / PostgreSQL / Dapr State)"]
        LedgerB -.->|"Wake"| OutboxB["Outbox / BackgroundWorker"]
        OutboxB <-->|"Lease, read & advance cursor"| ProdStoreB
        OutboxB --> DirectPub["Direct WORM Publisher"]
    end

    WORMB["Locked WORM Storage (Azure Blob / Dapr State / JSONL)"]
    KeysB["Public Keys (Azure Key Vault / Local PEM / None in Unsigned Mode)"]
    PolicyB["AllowlistPolicy (Optional)"]
    WM["Verification Watermark Store (Optional: Azure Blob / Dapr State / File)"]
    Cron["Scheduled dapr-ledger-reconcile Job"]

    DirectPub -->|"First-write immutable"| WORMB
    Cron -->|"Read new entries"| ProdStoreB
    Cron -->|"Read new records and probe"| WORMB
    Cron -->|"Fetch public keys (if signed)"| KeysB
    Cron -->|"Authorize (optional)"| PolicyB
    Cron <-->|"Read and advance"| WM
```

## What gets stored

Every write appends an immutable entry to a stream (one ordered sequence of entries under a key). Each entry stores the hash of the previous entry (`prev_hash: null` on `v1`). WORM storage keeps a matching chain of immutable receipts in Mode A, or the direct events themselves (ES256-signed or unsigned) in Mode B.

```mermaid
flowchart LR
    subgraph ProducerChain["Producer Storage (Hash Chain)"]
        E1["Entry v1 (prev_hash: null)"] -->|"entry_hash_1"| E2["Entry v2 (prev_hash: entry_hash_1)"]
        E2 -->|"entry_hash_2"| E3["Entry v3 (prev_hash: entry_hash_2)"]
    end

    subgraph ModeAWorm["Mode A: WORM CheckpointRecord Chain"]
        C1["Checkpoint v1 (prev_checkpoint_hash: null)"] -->|"checkpoint_hash_1"| C2["Checkpoint v2 (prev_checkpoint_hash: checkpoint_hash_1)"]
        C2 -->|"checkpoint_hash_2"| C3["Checkpoint v3 (prev_checkpoint_hash: checkpoint_hash_2)"]
    end

    subgraph ModeBWorm["Mode B: WORM Direct LedgerEntryAppendedEvent"]
        W1["Event v1 (prev_hash: null)"] -->|"entry_hash_1"| W2["Event v2 (prev_hash: entry_hash_1)"]
        W2 -->|"entry_hash_2"| W3["Event v3 (prev_hash: entry_hash_2)"]
    end

    E1 -.->|"ES256 sig -> Mode A WORM"| C1
    E2 -.->|"ES256 sig -> Mode A WORM"| C2
    E3 -.->|"ES256 sig -> Mode A WORM"| C3
    E1 -.->|"ES256 or unsigned -> Mode B WORM"| W1
    E2 -.->|"ES256 or unsigned -> Mode B WORM"| W2
    E3 -.->|"ES256 or unsigned -> Mode B WORM"| W3
```

### Example entry and event JSON

Producers emit `LedgerEntryAppendedEvent` as plain JSON. The `entry_hash` field is the SHA-256 hash of the RFC 8785 JCS bytes of `entry`, signed with ES256:

```json
{
  "event_type": "ledger_entry_appended",
  "event_version": 1,
  "event_id": "<entry_hash>",
  "entry": {
    "app_id": "time-tracker",
    "ledger_id": "verified_days",
    "ledger_module_version": "0.8.0",
    "stream_key": "alice",
    "version": 1,
    "schema_version": 0,
    "allow_chain_reset": false,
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

### Layout in your database and WORM storage

`dapr-ledger` keeps immutable audit data separate from small mutable tracking records:

| Layer | What it stores | Write pattern |
|---|---|---|
| Producer entries | PostgreSQL `_entries` rows, or MongoDB and Dapr State documents with compact keys (`sk`, `v`, `p`, `eh`, `sig`) and default fields omitted | Append-only (`INSERT` only) |
| Producer tracking heads | Two O(1)-per-stream operational records: the write head and the publish cursor with a short per-stream lease | Updated separately so appends never contend with outbox draining |
| Producer snapshots (optional) | Signed `StreamSnapshot` anchors (created with `snapshot_interval=100` or `create_snapshot()`) | Append-only (`INSERT` only). Lets cold starts skip full history replay |
| WORM storage | Mode A: immutable `CheckpointRecord` blobs or JSONL lines, `SecurityIncident` records (including halt markers), and `LedgerPolicyRecord` seal markers. Mode B: immutable `LedgerEntryAppendedEvent` records | First-write immutable |

Read [Storage backends and Pub/Sub](docs/storage-backends-and-pubsub.md) for exact SQL DDL, MongoDB collection names, and Dapr state key prefixes.

## Installation

Install the base package in your Python environment. Add optional extras for MongoDB, PostgreSQL, Azure Key Vault and Blob Storage, or the FastAPI receiver server:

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

Call `dapr_ledger.configure(...)` once when your app starts. Next, call `dapr_ledger.get_ledger(ledger_id, schema=..., stream_key=...)` to register each ledger. Call `await ledger.append(...)` to sign and store an entry. Call `await ledger.get_latest(...)` for a safe read, or `await ledger.get_latest_unverified(...)` for a fast read without chain replay.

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
    entries: list[tuple[str, int, int, int]]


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

work_types = dapr_ledger.get_ledger("work_types", schema=WorkType, stream_key="type")
verified_days = dapr_ledger.get_ledger("verified_days", schema=VerifiedDay, stream_key="user")

dev = WorkType(type="dev", label="Development", color="#3b82f6")
await work_types.append(dev, actor="admin@example.com", notes="add dev work type")

dev_entry = await work_types.get_latest("dev")
assert dev_entry is not None
day = VerifiedDay(user="alice", entries=[(dev_entry.stream_key, dev_entry.version, 8, 12)])
await verified_days.append(day, actor="alice@example.com", notes="verify monday hours")

latest_day = await verified_days.get_latest("alice")              # safe read
fast_day = await verified_days.get_latest_unverified("alice")     # fast unverified read
entry_or_none = await verified_days.best_effort_append(           # logs failures, returns None
    day, actor="alice@example.com", notes="non-blocking audit write"
)
```

### Switch to Direct-to-WORM (Mode B)

In Mode B, pass a Direct-to-WORM publisher to `dapr_ledger.configure(...)` and set `attest_interval=None`. The existing `Outbox` and `BackgroundWorker` handle retries and per-stream leases (short ownership claims that prevent duplicate work across replicas) automatically:

```python
import dapr_ledger
from dapr_ledger.worm_publisher import AzureBlobWormPublisher

dapr_ledger.configure(
    storage=storage,
    signer=signer,
    publisher=AzureBlobWormPublisher(
        account_url="https://<account>.blob.core.windows.net",
        container_name="checkpoints",
    ),
    attest_interval=None,
)
```

You can also use `DaprStateWormPublisher` for Dapr state stores or `FileWormPublisher` for append-only local JSONL files. For RBAC-protected Direct-to-WORM deployments, you can skip Key Vault entirely. Pass `signer=NoopSigner()` or `signer=None` on the producer. Set `KEY_RESOLVER_BACKEND=none` on the cron job, and set `allow_unsigned: true` in the allowlist. Do not use unsigned mode with Mode A Pub/Sub. Read [Library classes and usage](docs/library-classes-and-usage.md) for isolated runtimes (`LedgerRuntime.create`), multi-version schemas, snapshots, and paginated history.

## Storage, reads, and tamper protection

`dapr-ledger` requires atomic, race-safe append storage (transactional stores for PostgreSQL and Dapr State, or unique-index plus write-ahead head updates for MongoDB). Do not use `state.redis` for `DaprStateLedgerStorage`. It ignores `first-write` without an ETag inside `/transaction`.

| Backend | Extra | Runtime permissions and notes |
|---|---|---|
| `PostgresLedgerStorage` | `dapr-ledger[postgres]` | Run `schema_ddl(...)` and `grant_append_only_role_sql(...)` as admin, then set `auto_create_tables=False`. Ledger tables use `SELECT` and `INSERT` only |
| `MongoLedgerStorage` | `dapr-ledger[mongo]` | Run `ensure_indexes(...)` and `grant_append_only_role_js(...)` as admin, then set `auto_create_indexes=False`. Ledger collections use `find` and `insert` only |
| `DaprStateLedgerStorage` | Base package | Use a transaction-capable store such as Postgres or Cosmos DB |
| `InMemoryLedgerStorage` | Base package (`dapr_ledger.testing`) | Unit tests only. Loses all data on restart |

Safe reads (`get_latest()` and `get_history()`) prove content integrity but do not prove freshness if an attacker deletes the newest database rows (a rollback). A high-water mark is the newest version and hash that a process remembers in memory. A fork is two different entries that share one version. The library detects rollbacks in four places:

| Where | When | Signal |
|---|---|---|
| High-water mark in process memory | Immediately on any process that saw the newer head | `LedgerRollbackError`, and `append()` refuses to write on top of the rolled-back head |
| Mode A `CheckpointReceiver`, next append | When any node appends to the rolled-back stream | `fork_detected:vN` incident, and the stream halts |
| Mode A `CheckpointReceiver`, head attestation | On the next periodic attestation, even on quiet streams | `rollback_detected:...` incident, and the stream halts |
| Mode B scheduled cron verifier | On the next `dapr-ledger-reconcile` run | Exit code `2` with `rollback_detected` or `fork_detected` in the report |

Keep these four production rules in mind:

- Cold-start speed and primary reads: pass `snapshot_interval=100` (or call `create_snapshot()`) for fast cold starts. Read from the primary node (for example Mongo `readPreference=primary` or Dapr `consistency=strong`) so that replica lag does not look like a rollback.
- Key rotation: pass `AzureKeyVaultKeyResolver` or `LocalPemKeyResolver` to `dapr_ledger.configure(...)`. Keep historical key IDs in the allowlist, and disable retired Key Vault key versions instead of deleting them.
- Tamper policy: `append()` fails closed by default. Use `best_effort_append()` for non-blocking audit writes, or use `on_tamper="continue"` with `chain_reset_ledgers` for new ledgers that must stay in one stream.
- Shutdown: call `await dapr_ledger.close()` (or `await runtime.close()`) to stop `BackgroundWorker` and close owned HTTP clients. Close injected adapters that own clients (`PostgresLedgerStorage`, `DaprStateLedgerStorage`, and WORM publishers/resolvers) with `await adapter.close()` or `async with adapter:`. For `MongoLedgerStorage`, close the caller-owned `AsyncMongoClient` directly.

## Running the verifier

### Mode A: CheckpointReceiver server

Run the FastAPI server from Python or build the distroless container image from the repository root:

```bash
pip install "dapr-ledger[azure,fastapi]"
dapr-ledger-checkpoint

# Or build and run the hardened container image
docker build -t dapr-ledger-checkpoint .
docker run -p 8000:8000 --read-only --cap-drop=ALL --security-opt=no-new-privileges:true --env-file checkpoint.env dapr-ledger-checkpoint
```

Read [Checkpoint receiver server](docs/checkpoint-receiver.md) for the security model, event state machine diagrams, Linux `chattr +a` setup, and the full environment variable table.

### Mode B: Scheduled cron verifier

The `dapr-ledger-checkpoint` container image includes `/app/.venv/bin/dapr-ledger-reconcile` as a second entrypoint for scheduled jobs. Enable a verification watermark so frequent runs inspect only new entries after the last inspected version. Run a periodic `--full-verify` sweep to inspect every record in WORM storage:

```bash
# Frequent incremental run (for example every 10 minutes)
/app/.venv/bin/dapr-ledger-reconcile \
  --mode verify --no-replay-ahead --worm-source azure \
  --watermark-backend azure --watermark-container reconcile-state \
  --max-ahead-age 600 --json

# Periodic deep sweep (for example monthly)
/app/.venv/bin/dapr-ledger-reconcile \
  --mode verify --no-replay-ahead --worm-source azure \
  --watermark-backend azure --watermark-container reconcile-state \
  --full-verify --json
```

The default `Dockerfile` builds with `EXTRAS=azure,fastapi`. If the cron container connects directly to PostgreSQL or MongoDB, build with `--build-arg EXTRAS=azure,fastapi,postgres` or `--build-arg EXTRAS=azure,fastapi,mongo`. Read [Storage backends and Pub/Sub](docs/storage-backends-and-pubsub.md#6-direct-to-worm-publishing-and-scheduled-cron-verification) for the full cron environment variable table.

### Day-2 Command Center (`dapr-ledger-ops`)

The same image also ships `/app/.venv/bin/dapr-ledger-ops` (build with `--build-arg EXTRAS=azure,fastapi,mongo` or `postgres`) to manage multiple apps from one Web UI (`/ui`) and REST API (`/api/*`). It centralizes WORM browsing, dual-approval subject rename/GDPR erasure/KEK re-wrapping, rollback restore, epoch cutover, watermark resets, and a GDPR-safe `ops_audit` trail. Set `RECONCILE_SAVE_REPORTS=1` on external `dapr-ledger-reconcile` jobs so cron runs surface in the UI. Read [Command center](docs/command-center.md) for the full reference.

### Pre-start restore, offline audits, and topic subscribers

In Mode A, run `python -m dapr_ledger.reconcile --json` before producer pods start. If a producer database must be rebuilt from WORM storage, scale producer replicas to zero and run `RECONCILE_MODE=restore python -m dapr_ledger.reconcile --json`. For offline audits with public keys only, call `verify_checkpoint_chain`, `verify_worm_jsonl`, `verify_worm_azure_blob`, or `dapr_ledger.worm.verify_worm_dapr_state` (or run `dapr-ledger-cli verify-worm`). To consume ledger events in a downstream Python app, mount `LedgerSubscriber` with `DaprPubSubRoute` and `mount_dapr_pubsub`. Read [Operations and failure modes](docs/operations-and-failure-modes.md) and [Library classes and usage](docs/library-classes-and-usage.md) for full examples.

## Tools and playground

Use [`tools/ledger-cli`](tools/ledger-cli/README.md) (`dapr-ledger-cli`) to run append, read, `verify`, and attest operations against a Dapr sidecar. It also supports `receiver checkpoints`, `verify-worm`, `reconcile`, and attack simulations such as forks, bad signatures, and storage rollbacks.

Run local Docker or Podman Compose projects from [`playground`](playground/README.md). The [basic project](playground/basic/README.md) starts Redis, the receiver, Dapr sidecars, a producer, and `cli`. The [load-test project](playground/loadtest/README.md) runs a Redis-free ramped scale-out across multiple worker replicas with MongoDB, RabbitMQ, Azurite, and Lowkey Vault. You can also run the [direct-to-WORM load test](playground/loadtest_direct_worm/README.md), the [benchmark](playground/benchmark/README.md), the [failure-modes lab](playground/failure-modes/README.md) (`fm1`–`fm9`), the [privacy playground](playground/privacy/README.md), and the [Command Center playground](playground/command-center/README.md).

## License

This project uses the MIT License. Read [LICENSE](LICENSE) for the full text. Copyright (c) 2026 Johannes Völker.
