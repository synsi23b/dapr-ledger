# Load-test playground project

This project runs a scaled-out ramped load test (a test that raises request rate in steps) against `dapr-ledger` without Redis. It uses production-style backends and local emulators:

- MongoDB (`mongo:8.0`) through `MongoLedgerStorage` for append-only producer storage and outbox tracking.
- RabbitMQ (`rabbitmq:4-alpine`) through Dapr `pubsub.rabbitmq` for durable queues, persistent messages, parallel consumers, and requeue on failure.
- Azurite (`mcr.microsoft.com/azure-storage/azurite`) through `AzureBlobCheckpointStorage` for immutable WORM (write once, read many) checkpoints, incidents, and stream cursors.
- Lowkey Vault (`nagyesta/lowkey-vault`) through `AzureKeyVaultSigner` and `AzureKeyVaultKeyResolver` with local TLS certificates and Managed Identity emulation.
- Coordinator plus `N` worker replicas: each `worker` container runs its own local `daprd` sidecar and `LedgerRuntime`, and owns a separate range of streams (`prod-1` to `prod-M`) on the shared ledger `load_ledger`.

## Run a ramped load test

From `playground/loadtest/`, start the stack and follow the coordinator logs:

```bash
cd playground/loadtest
docker compose up --build -d          # or: podman compose up --build -d
docker compose logs -f coordinator    # live progress and final Ramp Summary table
```

By default, 4 `worker` replicas run 5 producers each (20 producers total). The ramp steps are `20:60,40:60,80:60,120:60,160:60` (5 steps of 60 seconds, 5 minutes total). Each step records `target_rps`, `achieved_rps`, `p50_ms`, `p95_ms`, `p99_ms`, `max_ms`, and status (`OK`, `P95_BREACH`, `SATURATED`, or `ERRORS`).

After the coordinator finishes and drains the outbox, run the gap audit container:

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

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `LOADTEST_REPLICAS` | `4` | Number of `worker` containers (each with its own `daprd` sidecar). |
| `LOADTEST_PRODUCERS_PER_REPLICA` | `5` | Producer streams per worker (`prod-1` to `prod-N`). |
| `LOADTEST_RAMP` | `20:60,40:60,80:60,120:60,160:60` | Comma-separated `<target_rps>:<seconds>` steps. Leave empty for fixed-rate mode. |
| `LOADTEST_PRODUCER_RPS` | `1.0` | Fixed-rate generations per second per producer when `LOADTEST_RAMP=""`. |
| `LOADTEST_DURATION_SECONDS` | `300` | Fixed-rate duration when `LOADTEST_RAMP=""`. |
| `LOADTEST_PACING` | `poisson` | Inter-arrival pacing per producer: `poisson` (exponential arrivals) or `constant` (`1 / producer_rps`). |
| `LOADTEST_P95_BUDGET_MS` | `500` | Step status becomes `P95_BREACH` if p95 exceeds this budget. |
| `LOADTEST_MIN_ACHIEVED_RATIO` | `0.85` | Step status becomes `SATURATED` if `achieved_rps < ratio * target_rps`. |
| `LOADTEST_STOP_ON_BREACH` | `0` | Set `1` to stop ramping on the first non-`OK` step. |
| `LOADTEST_RECEIVER_PORT` | `8100` | Host port of `checkpoint-receiver`. |
| `LOADTEST_CONTROL_PORT` | `8090` | Host port of `coordinator`. |

## Optional chaos injection

Do not run `chaos.sh` against shared environments. The script kills running containers.

`chaos.sh` is optional and never runs automatically. Run it in a second terminal during an active test to inject faults (`SIGKILL` a random worker replica, or restart `checkpoint-receiver`, `checkpoint-dapr`, `rabbitmq`, `mongo`, or `azurite`):

```bash
./chaos.sh --interval 25 --run-check
```

Supported flags are `--interval <sec>`, `--rounds <n>` (`0` runs until the coordinator stops), `--targets <csv>`, `--dry-run`, and `--run-check`. `lowkey-vault` is excluded by default because its key store stays in memory.

## Inspect for gaps

[`check_gaps.py`](check_gaps.py) polls MongoDB heads against Azurite cursors until WORM catches up (up to `--wait` seconds, default `60`). Then it inspects these items:

- MongoDB version contiguity (`1..N`), hash chain, and ES256 signatures against Lowkey Vault.
- Azurite WORM checkpoints through `verify_worm_azure_blob`.
- Database against WORM reconciliation through `Reconciler.inspect()`.
- Payload `seq` contiguity for the run, zero halted streams, and zero unexpected incidents.

```bash
docker compose run --rm check
docker compose run --rm check --wait 0 --json
docker compose run --rm cli receiver metrics
```

## Cleanup

Remove containers and volumes when you finish:

```bash
docker compose down -v
```
