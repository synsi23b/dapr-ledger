# Direct-to-WORM Competing-Replica Load Test

This playground project tests Mode B (Direct-to-WORM) without Key Vault, Pub/Sub broker, or Dapr sidecar. It separates `N` scalable writer replicas (no HTTP server) from 1 read-only dashboard container with MongoDB metrics and a built-in read-only WORM Blob browser.

## Architecture: 3 contention tiers across 4 ledgers

Each writer replica uses `MongoLedgerStorage`, `NoopSigner()`, and `AzureBlobWormPublisher` across three contention tiers so you can compare latency and conflict behavior side by side:

1. `latencystats` (uncontended, stream key equals `<replica_name>`):
   - Zero write collisions occur between replicas.
   - At startup (before competing writers begin), each replica runs `LOADTEST_BASELINE_WRITES` (default `5`) sequential uncontended writes to record its startup baseline (`samples`, `avg_ms`, `min_ms`, `max_ms`).
   - Every `LOADTEST_STATS_INTERVAL_SECONDS` (default `10s`), each replica appends a telemetry snapshot. It records startup baseline, stats-write latency, multi-stream latency, hot-stream stress latency, conflicts, errors, attempts-to-win stats, throughput, and outbox counters.
2. `stress_ledger` / `hot-stream` (single-stream maximum contention):
   - Every writer replica writes to the single stream key `hot-stream` concurrently.
   - Each winning write records both `winner` and `attempts_to_win` in the payload and in `notes` (`winner=<replica> attempts=<n> ledger=stress_ledger stream=hot-stream`).
3. `ledger_alpha` and `ledger_beta` with 20 stream keys each (multi-stream contention):
   - All replicas compete across 40 shared streams (`stream-01` to `stream-20` on both ledgers). Each write records `winner` and `attempts_to_win` in both payload and `notes`.
4. Outbox-to-WORM write latency (no orchestration):
   - The outbox worker in each replica updates an in-memory outbox-to-WORM write latency metric on every event publish (default `-1` before the first WORM write).
   - Database writers copy `worm_write_latency_ms` directly into payloads with no extra logic. `latencystats` snapshots and the dashboard expose the newest value (`worm_write_latency_ms`) and aggregated `worm_writes` metrics (`avg_latency_ms`, `p50_ms`, `p95_ms`, `max_ms`, `errors`).

## 1. Run offline (Docker Compose, MongoDB, and Azurite)

From `playground/loadtest_direct_worm/`, start the stack:

Writers stop automatically after `LOADTEST_DURATION_SECONDS` (default `600`s, 10 minutes). They write a final `completed_stats` snapshot, drain the outbox to WORM, and stay idle without exiting so Compose and ACA do not restart them. The dashboard stays up so you can inspect final stats and browse WORM blobs afterward.

```bash
cd playground/loadtest_direct_worm
docker compose up --build -d

# Scale writers dynamically without touching the dashboard
LOADTEST_REPLICAS=10 docker compose up -d
```

Open the single dashboard (Overview and WORM Browser) at `http://127.0.0.1:8140`.

The WORM Browser tab walks the `<container>/<app_id>/<ledger_id>/<stream_key>/<0000000001>.json` layout in Azurite and Azure Blob Storage. You can inspect each blob as Pretty JSON, Raw Bytes (Wire), or side-by-side WORM versus MongoDB.

Audit all 4 ledgers (`ledger_alpha`, `ledger_beta`, `stress_ledger`, `latencystats`) in MongoDB and Azurite:

```bash
docker compose run --rm check
docker compose run --rm check --wait 0 --json
```

Remove the offline stack and volumes when you finish:

```bash
docker compose down -v
```

## 2. Run in Azure (Container Apps, Azure Blob Storage, and MongoDB Atlas Free Tier)

### Prerequisites

1. Create a free MongoDB Atlas M0 cluster (`mongodb+srv://...` connection string). Keep `mongo_max_pool_size` small (default `5`) when you scale up writer replicas on M0.
2. Build and push the container image from the repository root:

```bash
docker build -f playground/loadtest_direct_worm/Dockerfile -t ghcr.io/<your-org>/dapr-ledger-loadtest-direct-worm:latest .
docker push ghcr.io/<your-org>/dapr-ledger-loadtest-direct-worm:latest
```

### Provision with Terraform (two separate stacks)

Terraform uses two independent stacks. You can destroy the Container Apps Environment and compute immediately after a run without touching the retention-protected WORM storage account:

1. `terraform/worm/`: Long-lived Resource Group (`rg-<prefix>-<suffix>-worm`) with the hardened Storage Account (default `worm_immutability_days = 1`, `worm_immutability_state = "Unlocked"`), private `checkpoints` container, free VNet and subnet, and `default_action = "Deny"` network rules.
2. `terraform/compute/`: Ephemeral Resource Group (`rg-<prefix>-<suffix>-compute`) with Log Analytics, Container Apps Environment, writer and dashboard Container Apps, audit job, managed identities, and RBAC. It reads `../worm/terraform.tfstate` automatically.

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

Start the audit job in Azure with the output command:

```bash
terraform output -raw verify_job_start_command
```

### Tear down independently

Destroy compute first, then destroy WORM storage after the retention period expires:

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

## 3. Environment variables

| Variable | Default | Meaning |
| --- | --- | --- |
| `REPLICA_NAME` | `CONTAINER_APP_REPLICA_NAME` / `HOSTNAME` | Replica name used as `latencystats` stream key and `winner=<name>` in `notes`. |
| `APP_ID` | `direct-worm-loadtest` | Ledger `app_id` used in entries and WORM blob paths. |
| `LOADTEST_STATS_LEDGER_ID` | `latencystats` | Uncontended per-replica telemetry ledger. |
| `LOADTEST_STATS_INTERVAL_SECONDS` | `10` | Seconds between periodic telemetry snapshots per replica. |
| `LOADTEST_BASELINE_WRITES` | `5` | Sequential uncontended baseline writes executed at replica startup. |
| `LOADTEST_STRESS_LEDGER_ID` | `stress_ledger` | Single-stream maximum-contention ledger. |
| `LOADTEST_STRESS_STREAM_KEY` | `hot-stream` | Stream key that all replicas write to concurrently. |
| `LOADTEST_STRESS_RPS` | `2` | Target write rate per replica on the stress stream (`0` disables). |
| `LOADTEST_STRESS_MAX_RETRIES` | `8` | Jittered retries on `ConcurrentWriteError` for the stress stream. |
| `LOADTEST_LEDGER_IDS` | `ledger_alpha,ledger_beta` | Comma-separated multi-stream ledger IDs. |
| `LOADTEST_STREAMS_PER_LEDGER` | `20` | Stream keys per multi-stream ledger (`stream-01` to `stream-20`). |
| `LOADTEST_REPLICA_RPS` | `5` | Target multi-stream write rate per replica (`0` disables). |
| `LOADTEST_CONCURRENCY` | `4` | Concurrent multi-stream writer loops per replica. |
| `LOADTEST_MAX_CONFLICT_RETRIES` | `0` | Immediate retries on `ConcurrentWriteError` for multi-stream writes. |
| `MONGO_URI` | `mongodb://mongo:27017` | MongoDB connection URI (local or Atlas `mongodb+srv://`). |
| `MONGO_DB` | `dapr_ledger_direct_worm` | MongoDB database name. |
| `MONGO_MAX_POOL_SIZE` | `5` | PyMongo connection pool size per container. |
| `AZURE_STORAGE_CONNECTION_STRING` | (unset) | Azurite or connection-string mode (offline writers and `check`). |
| `AZURE_STORAGE_ACCOUNT_URL` | (unset) | Managed Identity Blob endpoint mode (Azure writers and `check`). |
| `CHECKPOINTS_CONTAINER` | `checkpoints` | Blob container name. |
| `AZURE_ENSURE_CONTAINER` | `true` (conn str) / `false` (URL) | Call `create_container()` on startup. |
| `LOADTEST_AUTO_START` | `true` | Start background writer loops immediately on boot. |
| `LOADTEST_DURATION_SECONDS` | `600` | Stop writing and drain outbox after N seconds (`0` runs indefinitely). |
| `LOADTEST_OUTBOX_INTERVAL_SECONDS` | `1` | Background outbox sweep interval. |
| `LOADTEST_OUTBOX_LEASE_TTL_SECONDS` | `15` | Per-stream outbox lease TTL. |
