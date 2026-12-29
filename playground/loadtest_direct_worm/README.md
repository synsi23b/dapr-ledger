# Direct-to-WORM Competing-Replica Load Test

This playground project tests **Mode B (Direct-to-WORM)** with **no Key Vault**, **no Pub/Sub broker**, and **no Dapr sidecar**. It separates **`N` scalable writer replicas** (no HTTP server) from **1 read-only dashboard container** (MongoDB metrics plus a built-in read-only WORM Blob browser).

## Architecture: 3 Contention Tiers Across 4 Ledgers

Every writer replica uses `MongoLedgerStorage`, `NoopSigner()`, and `AzureBlobWormPublisher` across three distinct contention tiers so you can compare latency and conflict behavior side by side:

1. **`latencystats` (uncontended, stream key = `<replica_name>`)**
   - Zero write collisions between replicas.
   - On startup (before competing writers begin), each replica executes `LOADTEST_BASELINE_WRITES` (default `5`) sequential uncontended writes to capture its **startup baseline** (`samples`, `avg_ms`, `min_ms`, `max_ms`).
   - Every `LOADTEST_STATS_INTERVAL_SECONDS` (default `10s`), each replica appends a fine-grained telemetry snapshot containing its startup baseline, ongoing uncontended stats-write latency, multi-stream latency, hot-stream stress latency, conflicts, errors, attempts-to-win stats, throughput, and outbox counters.
2. **`stress_ledger` / `hot-stream` (single-stream max contention)**
   - Every writer replica hammers the single stream key `hot-stream` concurrently.
   - Each winning write records both `winner` and `attempts_to_win` in the payload **and** in `notes` (`winner=<replica> attempts=<n> ledger=stress_ledger stream=hot-stream`).
3. **`ledger_alpha`, `ledger_beta` × 20 stream keys (multi-stream contention)**
   - All replicas compete across 40 shared streams (`stream-01` .. `stream-20` on both ledgers), recording `winner` and `attempts_to_win` in both payload and `notes`.
4. **Outbox-to-WORM write latency (no orchestration)**
   - Each replica's outbox worker updates an in-memory outbox-to-WORM write latency metric on every event publish (defaulting to `-1` on startup before the first WORM write).
   - DB writers simply copy `worm_write_latency_ms` directly into their payloads with no extra logic, and `latencystats` snapshots + the dashboard expose both the latest value (`worm_write_latency_ms`) and aggregated `worm_writes` latency metrics (`avg_latency_ms`, `p50_ms`, `p95_ms`, `max_ms`, `errors`).

## 1. Run offline (Docker Compose + MongoDB + Azurite)

From `playground/loadtest_direct_worm/`:

Writers automatically stop after **`LOADTEST_DURATION_SECONDS`** (default **`600`s / 10 minutes**), write a final `completed_stats` snapshot, drain their outbox to WORM, and stay idle (without exiting, so Compose/ACA will not restart them). The dashboard stays running indefinitely so you can inspect all final stats and browse the WORM blobs afterward.

```bash
cd playground/loadtest_direct_worm
docker compose up --build -d

# Scale writers dynamically without touching the dashboard
LOADTEST_REPLICAS=10 docker compose up -d
```

Open the single dashboard (Overview + WORM Browser):

- `http://127.0.0.1:8140`

The **WORM Browser** tab walks the `<container>/<app_id>/<ledger_id>/<stream_key>/<0000000001>.json` hierarchy in Azurite/Azure Blob Storage and lets you inspect each blob as **Pretty JSON**, **Raw Bytes (Wire)**, or side-by-side **WORM vs MongoDB**.

Verify all 4 ledgers (`ledger_alpha`, `ledger_beta`, `stress_ledger`, `latencystats`) in MongoDB and Azurite:

```bash
docker compose run --rm check
docker compose run --rm check --wait 0 --json
```

Tear down offline stack and volumes:

```bash
docker compose down -v
```

## 2. Run in Azure (Container Apps + Azure Blob Storage + MongoDB Atlas Free Tier)

### Prerequisites

1. A free **MongoDB Atlas M0** cluster (`mongodb+srv://...` connection string).
   - Keep `mongo_max_pool_size` small (default `5`) when scaling up writer replicas on M0.
2. Build and push the container image from the repository root:

```bash
docker build -f playground/loadtest_direct_worm/Dockerfile -t ghcr.io/<your-org>/dapr-ledger-loadtest-direct-worm:latest .
docker push ghcr.io/<your-org>/dapr-ledger-loadtest-direct-worm:latest
```

### Bring up with Terraform (Two Separate Stacks)

Terraform is split into two independent stacks so you can destroy the Container Apps Environment and compute immediately after a test run without touching the retention-protected WORM storage account:

1. **`terraform/worm/`** — long-lived Resource Group (`rg-<prefix>-<suffix>-worm`) with the hardened Storage Account (default **`worm_immutability_days = 1`**, `worm_immutability_state = "Unlocked"`), private `checkpoints` container, free VNet/subnet, and `default_action = "Deny"` network rules.
2. **`terraform/compute/`** — ephemeral Resource Group (`rg-<prefix>-<suffix>-compute`) with Log Analytics, Container Apps Environment, writer/dashboard Container Apps, verify job, managed identities, and RBAC. Reads `../worm/terraform.tfstate` automatically.

```bash
# 1. Provision WORM storage + free VNet
cd playground/loadtest_direct_worm/terraform/worm
cp terraform.tfvars.example terraform.tfvars
terraform init
terraform apply

# 2. Provision CAE, writers, dashboard, and verify job
cd ../compute
cp terraform.tfvars.example terraform.tfvars
# Edit terraform.tfvars with your container_image and MongoDB Atlas mongo_uri
terraform init
terraform apply
```

Run the verification job in Azure:

```bash
terraform output -raw verify_job_start_command
```

### Tear down (Independently)

```bash
# Destroy CAE, Container Apps, Verify Job, and Log Analytics immediately
# (leaves the WORM storage account and its blobs completely intact):
cd playground/loadtest_direct_worm/terraform/compute
terraform destroy

# Later, destroy the WORM storage account once the 1-day retention expires
# (or after setting worm_immutability_days = 0 while state is "Unlocked"):
cd ../worm
terraform destroy
```

## 3. Environment Variables

| Variable | Default | Meaning |
| --- | --- | --- |
| `REPLICA_NAME` | `CONTAINER_APP_REPLICA_NAME` / `HOSTNAME` | Replica name used as `latencystats` stream key and `winner=<name>` in `notes`. |
| `APP_ID` | `direct-worm-loadtest` | Ledger `app_id` used in entries and WORM blob paths. |
| `LOADTEST_STATS_LEDGER_ID` | `latencystats` | Uncontended per-replica telemetry ledger. |
| `LOADTEST_STATS_INTERVAL_SECONDS` | `10` | Seconds between periodic telemetry snapshots per replica. |
| `LOADTEST_BASELINE_WRITES` | `5` | Sequential uncontended baseline writes executed at replica startup. |
| `LOADTEST_STRESS_LEDGER_ID` | `stress_ledger` | Single-stream max-contention ledger. |
| `LOADTEST_STRESS_STREAM_KEY` | `hot-stream` | Stream key hammered concurrently by all replicas. |
| `LOADTEST_STRESS_RPS` | `2` | Target write rate per replica on the stress stream (`0` disables). |
| `LOADTEST_STRESS_MAX_RETRIES` | `8` | Jittered retries on `ConcurrentWriteError` for the stress stream. |
| `LOADTEST_LEDGER_IDS` | `ledger_alpha,ledger_beta` | Comma-separated multi-stream ledger IDs. |
| `LOADTEST_STREAMS_PER_LEDGER` | `20` | Stream keys per multi-stream ledger (`stream-01` .. `stream-20`). |
| `LOADTEST_REPLICA_RPS` | `5` | Target multi-stream write rate per replica (`0` disables). |
| `LOADTEST_CONCURRENCY` | `4` | Concurrent multi-stream writer loops per replica. |
| `LOADTEST_MAX_CONFLICT_RETRIES` | `0` | Immediate retries on `ConcurrentWriteError` for multi-stream writes. |
| `MONGO_URI` | `mongodb://mongo:27017` | MongoDB connection URI (local or Atlas `mongodb+srv://`). |
| `MONGO_DB` | `dapr_ledger_direct_worm` | MongoDB database name. |
| `MONGO_MAX_POOL_SIZE` | `5` | PyMongo connection pool size per container. |
| `AZURE_STORAGE_CONNECTION_STRING` | *(unset)* | Azurite / connection-string mode (offline writers & check). |
| `AZURE_STORAGE_ACCOUNT_URL` | *(unset)* | Managed Identity Blob endpoint mode (Azure writers & check). |
| `CHECKPOINTS_CONTAINER` | `checkpoints` | Blob container name. |
| `AZURE_ENSURE_CONTAINER` | `true` (conn str) / `false` (URL) | Call `create_container()` on startup. |
| `LOADTEST_AUTO_START` | `true` | Start background writer loops immediately on boot. |
| `LOADTEST_DURATION_SECONDS` | `600` | Stop writing and drain outbox after N seconds (`0` runs indefinitely). |
| `LOADTEST_OUTBOX_INTERVAL_SECONDS` | `1` | Background outbox sweep interval. |
| `LOADTEST_OUTBOX_LEASE_TTL_SECONDS` | `15` | Per-stream outbox lease TTL. |
