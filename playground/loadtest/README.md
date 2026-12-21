# Load-test playground project

This project runs a Redis-free, scaled-out ramped load test against `dapr-ledger`. Instead of Redis, it uses production-style backends and local emulators:

- **MongoDB (`mongo:8.0`)** via `MongoLedgerStorage` for append-only producer storage and outbox tracking.
- **RabbitMQ (`rabbitmq:4-alpine`)** via Dapr `pubsub.rabbitmq` (durable queues, persistent messages, parallel consumers, and requeue on failure).
- **Azurite (`mcr.microsoft.com/azure-storage/azurite`)** via `AzureBlobCheckpointStorage` for immutable WORM checkpoints, incidents, and stream cursors.
- **Lowkey Vault (`nagyesta/lowkey-vault`)** via `AzureKeyVaultSigner` and `AzureKeyVaultKeyResolver` with local TLS certificates and Managed Identity emulation.
- **Coordinator + `N` worker replicas**: each `worker` container runs its own local `daprd` sidecar and `LedgerRuntime`, and owns a disjoint range of streams (`prod-1` .. `prod-M`) on the shared ledger `load_ledger`.

## Run a ramped load test

From `playground/loadtest/`:

```bash
cd playground/loadtest
docker compose up --build -d          # or: podman compose up --build -d
docker compose logs -f coordinator    # live progress and final Ramp Summary table
```

By default, 4 `worker` replicas × 5 producers each (20 producers total) ramp through `20:60,40:60,80:60,120:60,160:60` (5 steps × 60s = 5 minutes), computing per-step `target_rps`, `achieved_rps`, `p50_ms`, `p95_ms`, `p99_ms`, `max_ms`, and status (`OK`, `P95_BREACH`, `SATURATED`, or `ERRORS`).

After the coordinator finishes and drains the outbox, run the gap checker:

```bash
docker compose run --rm check
```

To start another run on the same data, recreate the `coordinator` and `worker` services:

```bash
docker compose up -d --force-recreate --no-deps coordinator worker
```

## Change the rate while the test runs

The coordinator exposes a control API on `http://127.0.0.1:8090`. Changes wake every worker immediately:

```bash
# Read current rate
curl -s http://127.0.0.1:8090/rate

# Override aggregate target throughput or per-producer generations/sec
curl -s -X POST 'http://127.0.0.1:8090/rate?target_rps=100'
curl -s -X POST http://127.0.0.1:8090/rate -d '{"producer_rps": 5.0, "pacing": "poisson"}'

# Live status & ramp steps
curl -s 'http://127.0.0.1:8090/status?producers=0'

# Stop early (drains outbox and writes summary.json)
curl -s -X POST http://127.0.0.1:8090/stop
```

## Settings

| Variable | Default | Meaning |
| --- | --- | --- |
| `LOADTEST_REPLICAS` | `4` | Number of `worker` containers (each with its own `daprd` sidecar). |
| `LOADTEST_PRODUCERS_PER_REPLICA` | `5` | Producer streams per worker (`prod-1` .. `prod-N`). |
| `LOADTEST_RAMP` | `20:60,40:60,80:60,120:60,160:60` | Comma-separated `<target_rps>:<seconds>` steps. Set empty for fixed-rate mode. |
| `LOADTEST_PRODUCER_RPS` | `1.0` | Fixed-rate generations per second per producer when `LOADTEST_RAMP=""`. |
| `LOADTEST_DURATION_SECONDS` | `300` | Fixed-rate duration when `LOADTEST_RAMP=""`. |
| `LOADTEST_PACING` | `poisson` | Inter-arrival pacing per producer: `poisson` (exponential arrivals) or `constant` (`1 / producer_rps`). |
| `LOADTEST_P95_BUDGET_MS` | `500` | Step status becomes `P95_BREACH` if p95 exceeds this budget. |
| `LOADTEST_MIN_ACHIEVED_RATIO` | `0.85` | Step status becomes `SATURATED` if `achieved_rps < ratio * target_rps`. |
| `LOADTEST_STOP_ON_BREACH` | `0` | Set `1` to stop ramping on the first non-`OK` step. |
| `LOADTEST_RECEIVER_PORT` | `8100` | Host port of `checkpoint-receiver`. |
| `LOADTEST_CONTROL_PORT` | `8090` | Host port of `coordinator`. |

## Optional chaos injection

`chaos.sh` is **optional and never runs automatically**. Run it in a second terminal while a test is active to inject faults (`SIGKILL` a random worker replica or restart `checkpoint-receiver`, `checkpoint-dapr`, `rabbitmq`, `mongo`, or `azurite`):

```bash
./chaos.sh --interval 25 --run-check
```

Options: `--interval <sec>`, `--rounds <n>` (`0` = until coordinator stops), `--targets <csv>`, `--dry-run`, `--run-check`. (`lowkey-vault` is excluded by default because its key store is in-memory.)

## Check for gaps and inspect

[`check_gaps.py`](check_gaps.py) polls MongoDB heads vs Azurite cursors until WORM catches up (up to `--wait` seconds, default `60`), then verifies:

- MongoDB version contiguity (`1..N`), hash chain, and ES256 signatures against Lowkey Vault.
- Azurite WORM checkpoints via `verify_worm_azure_blob`.
- DB vs WORM reconciliation via `Reconciler.inspect()`.
- Payload `seq` contiguity for the run and zero halted streams or unexpected incidents.

```bash
docker compose run --rm check
docker compose run --rm check --wait 0 --json
docker compose run --rm cli receiver metrics
```

## Cleanup

```bash
docker compose down -v
```
