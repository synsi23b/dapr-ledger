# Dapr State Load Test: Mainline (`pub-cursor`, Outbox Mode, and Leases)

This playground benchmarks the mainline `DaprStateLedgerStorage` and `LedgerRuntime` on PostgreSQL (`state.postgresql` v2):

1. Immutable entries and per-stream published watermark cursor (`{prefix}:pub-cursor:{ledger_id}:{stream_key}`): `append_entry()` writes only `entry` and `head`. It performs no outbox list read or write and no `"published"` mutation on entry documents. This removes append-versus-drainer CAS contention and keeps cursor state at about 30 bytes regardless of backlog size.
2. Outbox-only publishing: `Ledger.append()` returns immediately and calls `Outbox.notify()` to wake the background loop with coalescing. During broker outages, it backs off to `outbox_interval`. `Outbox.drain()` and `flush()` publish round-robin FIFO waves across streams and advance `pub-cursor` in one per-stream ETag CAS (an update that succeeds only if the value did not change).
3. Stream-scoped draining (`LOADTEST_OUTBOX_DRAIN_SCOPE`):
   - `lease` (default): All workers drain any stream with mainline per-stream ETag leases (`{prefix}:pub-lease:...`, 15s TTL). This prevents duplicate storms and gives failover across replicas.
   - `owned`: Passes `outbox_stream_keys=owned_streams` to `LedgerRuntime`.
   - `all`: Disables leases (`outbox_lease_ttl=None`) for comparison.

## Quickstart

From anywhere in the repository, run `run.sh`:

```bash
./playground/loadtest_dapr_store_combined/run.sh
```

By default, `run.sh` runs four steps:

1. Removes persistent volumes (`docker compose down -v --remove-orphans`).
2. Builds and starts the stack with a 10s warmup (`LOADTEST_WARMUP_SECONDS=10` at `LOADTEST_WARMUP_RPS=20`, set `0` to disable), followed by a 1-minute ramp (`40:20,80:20,120:20`).
3. Waits until producers enter the ramp plus 20s, then injects a 20s RabbitMQ outage with `chaos.sh`.
4. Waits for the coordinator to finish and runs `check_gaps.py` with `CHECK_WAIT_SECONDS=120`.

Default host ports are `127.0.0.1:8130` for the receiver and `127.0.0.1:8093` for the coordinator.

## Drain scope experiments

Run `run.sh` with flags or environment variables to test each drain mode:

```bash
# Default: mainline lease-based draining across workers
./playground/loadtest_dapr_store_combined/run.sh

# Owned streams only (outbox_stream_keys)
LOADTEST_OUTBOX_DRAIN_SCOPE=owned ./playground/loadtest_dapr_store_combined/run.sh

# Clean 1-minute ramp without chaos injection
./playground/loadtest_dapr_store_combined/run.sh --no-chaos
```

## Cleanup

Remove containers and volumes when you finish:

```bash
cd playground/loadtest_dapr_store_combined && docker compose down -v
```

## Worker structure

- `worker.py`: Connects mainline `DaprStateLedgerStorage` and `LedgerRuntime`, paces against the coordinator rate, and calls `await ledger.append(...)`.
- `worker_test_harness.py`: Test-only scaffolding with the local `daprd` sidecar, coordinator protocol, chaos-restart `seq` resync, drain-scope toggles, and shutdown outbox flush.
