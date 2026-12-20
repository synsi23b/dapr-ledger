# Dapr State Load Test — Sharded / Per-Stream Outbox

This playground tests **Implementation 2** for `DaprStateLedgerStorage` backed by **PostgreSQL (`state.postgresql` v2)**:

- **`per_stream` (`LOADTEST_OUTBOX_STRATEGY=per_stream`, default):** Replaces the single ledger-wide `{prefix}:unpublished:{ledger_id}` key with per-stream keys `{prefix}:unpub-stream:{ledger_id}:{stream_key}`, eliminating cross-stream ETag contention on both `append_entry()` and `mark_published()`.
- **`buckets` (`LOADTEST_OUTBOX_STRATEGY=buckets`):** Shards the outbox across `LOADTEST_OUTBOX_BUCKETS=16` CRC32 hash buckets (`{prefix}:unpub-bucket:{ledger_id}:{00..15}`).
- **`baseline` (`LOADTEST_OUTBOX_STRATEGY=baseline`):** Stock single-key `{prefix}:unpublished:{ledger_id}` behavior instrumented with `OutboxStats`.

All experimental code lives in `sharded_storage.py` inside this folder; `src/dapr_ledger/` is untouched.

## Run a ramped load test

```bash
cd playground/loadtest_dapr_store_sharded
docker compose up --build -d
docker compose logs -f coordinator
```

Default ports: receiver `127.0.0.1:8120`, coordinator `127.0.0.1:8092`.

## Simulate a publisher outage

In a second terminal while a run is active, stop RabbitMQ for 20 seconds to build an outbox backlog and observe recovery:

```bash
./chaos.sh --targets rabbitmq-outage --outage 20 --rounds 1 --interval 15 --run-check
```

## Compare strategies (`per_stream` vs `buckets` vs `baseline`)

```bash
# 1. Per-stream outbox (default)
LOADTEST_OUTBOX_STRATEGY=per_stream docker compose up --build -d

# 2. Fixed hash buckets (K=16)
LOADTEST_OUTBOX_STRATEGY=buckets LOADTEST_OUTBOX_BUCKETS=16 docker compose up -d --force-recreate --no-deps coordinator worker

# 3. Stock single-key baseline
LOADTEST_OUTBOX_STRATEGY=baseline docker compose up -d --force-recreate --no-deps coordinator worker
```

Look at the `Outbox / Storage Stats` line printed by `coordinator` (and saved in `summary.json` under `workers_drain`) to compare `outbox_cas_writes`, `outbox_cas_retries`, `outbox_max_items`, and `outbox_bytes_written` against `playground/loadtest_dapr_store_bg_batch`.

## Gap check & cleanup

```bash
LOADTEST_OUTBOX_STRATEGY=per_stream docker compose run --rm check
docker compose down -v
```
