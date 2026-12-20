# Dapr State Load Test — Background-Only Publish + Batched `mark_published`

This playground tests **Implementation 1** for `DaprStateLedgerStorage` backed by **PostgreSQL (`state.postgresql` v2)**:

- **Background-only publish (`LOADTEST_PUBLISH_MODE=background`, default):** `Ledger.append()` writes the entry + outbox pointer in one `/transaction` without blocking on Dapr Pub/Sub. A dedicated outbox loop calls `retry_unpublished_batched()`, which publishes streams in parallel (`LOADTEST_OUTBOX_PUBLISH_CONCURRENCY=16`, serial per stream) and clears the entire batch from `{prefix}:unpublished:{ledger_id}` in **one** ETag CAS write (`mark_published_batch`).
- **Inline baseline (`LOADTEST_PUBLISH_MODE=inline`):** Uses stock inline publish + one-by-one `mark_published()` for direct side-by-side comparison.

All experimental code lives in `bg_batch_storage.py` inside this folder; `src/dapr_ledger/` is untouched.

## Run a ramped load test

```bash
cd playground/loadtest_dapr_store_bg_batch
docker compose up --build -d
docker compose logs -f coordinator
```

Default ports: receiver `127.0.0.1:8110`, coordinator `127.0.0.1:8091`.

## Simulate a publisher outage

In a second terminal while a run is active, stop RabbitMQ for 20 seconds to build an outbox backlog and observe recovery:

```bash
./chaos.sh --targets rabbitmq-outage --outage 20 --rounds 1 --interval 15 --run-check
```

## Compare `background` vs `inline`

```bash
# 1. Background-only + batched mark_published (default)
LOADTEST_PUBLISH_MODE=background docker compose up --build -d

# 2. Inline publish + per-entry mark_published (baseline)
LOADTEST_PUBLISH_MODE=inline docker compose up -d --force-recreate --no-deps coordinator worker
```

Look at the `Outbox / Storage Stats` line printed by `coordinator` (and saved in `summary.json` under `workers_drain`):
- `outbox_cas_writes` and `outbox_cas_retries`
- `outbox_max_items` and `outbox_bytes_written`
- `batch_marks` and `items_marked`

## Gap check & cleanup

```bash
docker compose run --rm check
docker compose down -v
```
