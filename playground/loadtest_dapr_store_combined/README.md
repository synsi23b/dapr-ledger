# Dapr State Load Test — Mainline (`pub-cursor` + Outbox Mode + Leases)

This playground benchmarks the **mainline** `DaprStateLedgerStorage` and `LedgerRuntime` on **PostgreSQL (`state.postgresql` v2)**:

1. **Immutable entries + per-stream published watermark cursor (`{prefix}:pub-cursor:{ledger_id}:{stream_key}`):** `append_entry()` writes only `entry` + `head` (no outbox list read/write, no `"published"` mutation on entry docs), eliminating append-vs-drainer CAS contention and keeping cursor state O(1) (~30 bytes) regardless of backlog size.
2. **Automatic outbox mode (`publish_mode="auto"`):** With `BackgroundWorker` enabled, `Ledger.append()` returns immediately and wakes the background loop with coalescing (and backs off to `outbox_interval` during broker outages). `retry_unpublished()` publishes round-robin FIFO waves across streams and advances `pub-cursor` in a single per-stream ETag CAS.
3. **Stream-scoped draining (`LOADTEST_OUTBOX_DRAIN_SCOPE`):**
   - `lease` (default): All workers drain any stream via mainline per-stream ETag leases (`{prefix}:pub-lease:...`, 15s TTL) -> zero duplicate storms + failover across replicas.
   - `owned`: Passes `outbox_stream_keys=owned_streams` to `LedgerRuntime`.
   - `all`: Disables leases (`outbox_lease_ttl=None`) for comparison.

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
# Default: mainline lease-based draining across workers
./playground/loadtest_dapr_store_combined/run.sh

# Owned streams only (outbox_stream_keys)
LOADTEST_OUTBOX_DRAIN_SCOPE=owned ./playground/loadtest_dapr_store_combined/run.sh

# Clean 1-minute ramp without chaos injection
./playground/loadtest_dapr_store_combined/run.sh --no-chaos
```

## Cleanup

```bash
cd playground/loadtest_dapr_store_combined && docker compose down -v
```

## Worker Structure

- `worker.py` — Wires mainline `DaprStateLedgerStorage` + `LedgerRuntime`, paces against the coordinator rate, and calls `await ledger.append(...)`.
- `worker_test_harness.py` — Test-only scaffolding (local `daprd` sidecar, coordinator protocol, chaos-restart `seq` resync, drain-scope toggles, and shutdown outbox flush).
