# dapr-ledger Playground

The playground holds local Compose projects for Docker or Podman. Each project is a separate Compose project with its own containers, network, and volumes. The projects use different host ports, so you can run multiple projects at the same time.

| Project | Directory | What it does | Host ports |
| --- | --- | --- | --- |
| Basic | [`basic`](basic/README.md) | One producer appends a heartbeat entry every 5 seconds using Redis. Includes the CLI and bad-actor scenarios. | receiver `8000`, Dapr `3500` |
| Load test | [`loadtest`](loadtest/README.md) | Redis-free ramped scale-out: MongoDB + RabbitMQ + Azurite + Lowkey Vault with `N` worker replicas, p95 ramp reporting, optional chaos script, and a DB/WORM gap checker. | receiver `8100`, control `8090` |
| Direct-to-WORM load test | [`loadtest_direct_worm`](loadtest_direct_worm/README.md) | Mode B competing-replica test with no Key Vault, no Pub/Sub, and no Dapr sidecar: scalable `N` writers across `latencystats`, `stress_ledger/hot-stream`, and 2×20 multi-stream ledgers + 1 DB-backed dashboard reader. | dashboard `8140` |
| Benchmark | [`benchmark`](benchmark/README.md) | `timeit` micro-benchmark comparing `dapr-ledger` vs a bare ~50-SLOC MongoDB + Dapr Pub/Sub + local ES256 baseline. | MongoDB `27018`, Dapr `3502` |
| Privacy benchmark | [`benchmark_privacy`](benchmark_privacy/README.md) | `timeit` micro-benchmark comparing raw `Ledger`, uncached private `Ledger`, and cached private `Ledger` (`CachingSubjectStore`) on MongoDB 8.0. | MongoDB `27020` |
| Failure modes | [`failure-modes`](failure-modes/README.md) | Interactive wizard and per-fault Compose stacks (`fm1`–`fm9`) reproducing and fixing every failure mode from the operations manual. | receiver `8201`–`8209`, Dapr `3601`–`3609` |
| Privacy / Crypto-Shredding | [`privacy`](privacy/README.md) | End-to-end GDPR crypto-shredding demo on MongoDB 8.0, Dapr Pub/Sub, and `CheckpointReceiver`: least-privilege `ledger_app` user, `encrypt_fields`, `encrypt_payload`, `config_ledger`, `rename_subject`, epoch cutover, crypto-shredding, and WORM inspection after erasure. | receiver `8150`, Dapr `3550`, MongoDB `27019` |
| Command Center | [`command-center`](command-center/README.md) | Multi-app Mode B `dapr-ledger-ops` Day-2 Command Center on MongoDB 8.0 and Azurite: separate WORM containers, WORM decrypt view, two-admin rename/erase/rewrap, rollback restore, `.e2` cutover, `cache_epoch` invalidation, and `ops_audit` verification. | ops `8150` |

Do not use these playground values in production. These projects use `AUTH_MODE=insecure-headers` and `DAPR_LEDGER_INSECURE_DEV=1` only for local tests.

Every project that runs `checkpoint-receiver` enables the read-only dashboard at `http://127.0.0.1:<receiver-port>/dashboard` (`DASHBOARD_ENABLED=true`). Because playground stacks use `AUTH_MODE=insecure-headers`, select Auth in the dashboard and choose Dev Headers (for example `X-Actor: dev`) to view metrics, streams, and incidents.

## Quickstart

```bash
# Basic project
cd playground/basic
docker compose up --build -d          # or: podman compose up --build -d

# Load test (ramped scale-out, then gap check)
cd playground/loadtest
docker compose up --build -d
docker compose run --rm check

# Direct-to-WORM load test (5 competing replicas, 2 ledgers x 20 streams)
cd playground/loadtest_direct_worm
docker compose up --build -d
docker compose run --rm check

# Benchmark (dapr-ledger vs bare MongoDB + Dapr Pub/Sub + local ES256)
cd playground/benchmark
docker compose run --rm --build benchmark

# Privacy benchmark (raw vs private vs cached private on MongoDB 8.0)
cd playground/benchmark_privacy
docker compose run --rm --build benchmark

# Failure modes interactive lab
cd playground/failure-modes
./wizard.sh

# Privacy / crypto-shredding walkthrough (MongoDB 8.0 + Dapr + CheckpointReceiver)
cd playground/privacy
./run_demo.sh

# Command Center walkthrough (Mode B multi-app dapr-ledger-ops on MongoDB 8.0 + Azurite)
cd playground/command-center
docker compose up --build -d
docker compose --profile demo run --rm demo
```

## Testing a published release

By default, each project builds the images from your local checkout. To test a published release instead, set `CHECKPOINT_IMAGE` (or `CHECKPOINT_AZURE_IMAGE` for loadtest) and `DAPR_LEDGER_SPEC` when you start a project. Run this command from the project directory:

```bash
CHECKPOINT_IMAGE=ghcr.io/synsi23b/dapr-ledger-checkpoint:0.8.0 DAPR_LEDGER_SPEC=dapr-ledger==0.8.0 docker compose up --build -d
```
