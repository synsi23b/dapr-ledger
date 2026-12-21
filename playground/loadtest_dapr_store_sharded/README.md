# Dapr State Load Test — Sharded / Per-Stream Outbox

This playground tests **Implementation 2** for `DaprStateLedgerStorage` backed by **PostgreSQL (`state.postgresql` v2)**:

- **`per_stream` (`LOADTEST_OUTBOX_STRATEGY=per_stream`, default):** Replaces the single ledger-wide `{prefix}:unpublished:{ledger_id}` key with per-stream keys `{prefix}:unpub-stream:{ledger_id}:{stream_key}`, eliminating cross-stream ETag contention on both `append_entry()` and `mark_published()`.
- **`buckets` (`LOADTEST_OUTBOX_STRATEGY=buckets`):** Shards the outbox across `LOADTEST_OUTBOX_BUCKETS=16` CRC32 hash buckets (`{prefix}:unpub-bucket:{ledger_id}:{00..15}`).
- **`baseline` (`LOADTEST_OUTBOX_STRATEGY=baseline`):** Stock single-key `{prefix}:unpublished:{ledger_id}` behavior instrumented with `OutboxStats`.

All experimental code lives in `sharded_storage.py` inside this folder; `src/dapr_ledger/` is untouched.

## Quickstart (single command)

From anywhere in the repo (or inside this folder):

```bash
./playground/loadtest_dapr_store_sharded/run.sh
```

By default, `run.sh`:
1. Cleans persistent volumes (`docker compose down -v --remove-orphans`).
2. Builds and starts the stack with a **1-minute ramp** (`40:20,80:20,120:20`).
3. Waits until producers are running + **20s**, then injects a **20s RabbitMQ outage** via `chaos.sh`.
4. Waits for the coordinator to finish and runs the gap checker (`check_gaps.py`).

Default ports: receiver `127.0.0.1:8120`, coordinator `127.0.0.1:8092`.

## Compare strategies (`per_stream` vs `buckets` vs `baseline`)

```bash
# 1. Per-stream outbox (default)
LOADTEST_OUTBOX_STRATEGY=per_stream ./playground/loadtest_dapr_store_sharded/run.sh

# 2. Fixed hash buckets (K=16)
LOADTEST_OUTBOX_STRATEGY=buckets LOADTEST_OUTBOX_BUCKETS=16 ./playground/loadtest_dapr_store_sharded/run.sh

# 3. Stock single-key baseline
LOADTEST_OUTBOX_STRATEGY=baseline ./playground/loadtest_dapr_store_sharded/run.sh

# 4. Clean 1-minute ramp without chaos injection
./playground/loadtest_dapr_store_sharded/run.sh --no-chaos
```

Look at the `Outbox / Storage Stats` line printed by `coordinator` (and saved in `summary.json` under `workers_drain`) to compare `outbox_cas_writes`, `outbox_cas_retries`, `outbox_max_items`, and `outbox_bytes_written` against `playground/loadtest_dapr_store_bg_batch`.

## Cleanup

```bash
cd playground/loadtest_dapr_store_sharded && docker compose down -v
```
