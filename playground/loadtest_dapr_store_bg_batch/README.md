# Dapr State Load Test — Background-Only Publish + Batched `mark_published`

This playground tests **Implementation 1** for `DaprStateLedgerStorage` backed by **PostgreSQL (`state.postgresql` v2)**:

- **Background-only publish (`LOADTEST_PUBLISH_MODE=background`, default):** `Ledger.append()` writes the entry + outbox pointer in one `/transaction` without blocking on Dapr Pub/Sub. A dedicated outbox loop calls `retry_unpublished_batched()`, which publishes streams in parallel (`LOADTEST_OUTBOX_PUBLISH_CONCURRENCY=16`, serial per stream) and clears the entire batch from `{prefix}:unpublished:{ledger_id}` in **one** ETag CAS write (`mark_published_batch`).
- **Inline baseline (`LOADTEST_PUBLISH_MODE=inline`):** Uses stock inline publish + one-by-one `mark_published()` for direct side-by-side comparison.

All experimental code lives in `bg_batch_storage.py` inside this folder; `src/dapr_ledger/` is untouched.

## Quickstart (single command)

From anywhere in the repo (or inside this folder):

```bash
./playground/loadtest_dapr_store_bg_batch/run.sh
```

By default, `run.sh`:
1. Cleans persistent volumes (`docker compose down -v --remove-orphans`).
2. Builds and starts the stack with a **1-minute ramp** (`40:20,80:20,120:20`).
3. Waits until producers are running + **20s**, then injects a **20s RabbitMQ outage** via `chaos.sh`.
4. Waits for the coordinator to finish and runs the gap checker (`check_gaps.py`).

Default ports: receiver `127.0.0.1:8110`, coordinator `127.0.0.1:8091`.

## Compare `background` vs `inline`

```bash
# 1. Background-only + batched mark_published (default)
LOADTEST_PUBLISH_MODE=background ./playground/loadtest_dapr_store_bg_batch/run.sh

# 2. Inline publish + per-entry mark_published (baseline)
LOADTEST_PUBLISH_MODE=inline ./playground/loadtest_dapr_store_bg_batch/run.sh

# 3. Clean 1-minute ramp without chaos injection
./playground/loadtest_dapr_store_bg_batch/run.sh --no-chaos
```

Look at the `Outbox / Storage Stats` line printed by `coordinator` (and saved in `summary.json` under `workers_drain`):
- `outbox_cas_writes` and `outbox_cas_retries`
- `outbox_max_items` and `outbox_bytes_written`
- `batch_marks` and `items_marked`

## Cleanup

```bash
cd playground/loadtest_dapr_store_bg_batch && docker compose down -v
```
