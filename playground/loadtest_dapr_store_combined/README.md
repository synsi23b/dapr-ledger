# Dapr State Load Test — Combined (Immutable Entries + `pub-cursor` + Background-Only Batched Publish)

This playground combines the best of both prototypes on **PostgreSQL (`state.postgresql` v2)**:

1. **Immutable entries + per-stream published watermark cursor (`{prefix}:pub-cursor:{ledger_id}:{stream_key}`):** `append_entry()` writes only `entry` + `head` (no outbox list read/write, no `"published"` mutation on entry docs), eliminating append-vs-drainer CAS contention and keeping cursor state O(1) (~30 bytes) regardless of backlog size.
2. **Background-only batched FIFO wave publishing:** `Ledger.append()` never blocks on Dapr Pub/Sub (no 5s outage stall) and never publishes ahead of the outbox (eliminating `version_gap_timeout` incidents). `retry_unpublished_per_stream_batched()` publishes round-robin waves across streams (strictly `v1 -> v2 -> ...` per stream) and advances `pub-cursor` in a single per-stream ETag CAS.
3. **Stream-scoped draining (`LOADTEST_OUTBOX_DRAIN_SCOPE`):**
   - `owned` (default): Each worker drains only its owned streams -> zero multi-replica duplicate storms.
   - `lease`: Any worker can drain any stream after acquiring a short ETag lease (`{prefix}:unpub-lease:...`) -> supports failover across replicas.
   - `all`: All workers drain all streams (reproduces multi-replica duplicate behavior for comparison).

All experimental code lives in `combined_storage.py` inside this folder; `src/dapr_ledger/` is untouched.

## Quickstart (single command)

From anywhere in the repo:

```bash
./playground/loadtest_dapr_store_combined/run.sh
```

By default, `run.sh`:
1. Cleans persistent volumes (`docker compose down -v --remove-orphans`).
2. Builds and starts the stack with a **10s warmup** (`LOADTEST_WARMUP_SECONDS=10` at `LOADTEST_WARMUP_RPS=20`, set `0` to disable) followed by a **1-minute ramp** (`40:20,80:20,120:20`).
3. Waits until producers enter the ramp + **20s**, then injects a **20s RabbitMQ outage** via `chaos.sh`.
4. Waits for the coordinator to finish and runs `check_gaps.py` (with `CHECK_WAIT_SECONDS=120`).

Default ports: receiver `127.0.0.1:8130`, coordinator `127.0.0.1:8093`.

## Options & Drain Scope Experiments

```bash
# Default: owned streams only (zero cross-worker duplicates)
./playground/loadtest_dapr_store_combined/run.sh

# Lease-based draining across workers
LOADTEST_OUTBOX_DRAIN_SCOPE=lease ./playground/loadtest_dapr_store_combined/run.sh

# Clean 1-minute ramp without chaos injection
./playground/loadtest_dapr_store_combined/run.sh --no-chaos
```

## Cleanup

```bash
cd playground/loadtest_dapr_store_combined && docker compose down -v
```
