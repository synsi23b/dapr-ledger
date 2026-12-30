# Benchmark Results

Recorded `timeit` micro-benchmark results comparing full `dapr-ledger` (`MongoLedgerStorage` + `DaprEventPublisher` + `LocalSigner`) against the ~49-SLOC [`bare_append.py`](../playground/benchmark/bare_append.py) baseline across architectures so implementations can be compared directly. See [playground/benchmark/README.md](../playground/benchmark/README.md) for what each phase measures.

## Comparison Summary

Side-by-side comparison of `dapr-ledger` median latency (`Med (ms)`) and throughput (`Ops/s`) between the `0.3.0` two-head outbox-only implementation and the current `0.5.2` two-head 2-RTT `bulk_write` implementation:

| Phase | Previous (`0.3.0`) Med (ms) | Previous Ops/s | Previous vs `bare` | Current (`0.5.2`) Med (ms) | Current Ops/s | Current vs `bare` | Delta (Current vs Previous) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| End-to-End | 2.120 | 470.8 | 2.93x | 1.904 | 523.2 | 2.57x | -0.216ms (-10.2%) |
| MongoDB | 0.948 | 1054.2 | 3.18x | 0.696 | 1436.5 | 2.31x | -0.252ms (-26.6%) |
| Dapr Pub/Sub | 0.352 | 2818.7 | 1.04x | 0.355 | 2813.8 | 1.03x | +0.003ms (+0.9%, within run variance) |
| Local ES256 | 0.045 | 21966.6 | 2.17x | 0.045 | 22063.6 | 2.14x | 0.000ms (0.0%, within run variance) |

- Single-entry synchronous `append()` + `flush()` now executes **7** MongoDB round-trips (`2` in `append` via `read_tail_for_append` + MongoDB 8 ordered client `bulk_write([UpdateOne(heads), InsertOne(entry)])`, plus `3` in `list_unpublished` and `2` in `mark_published` CAS) vs 9 previously (`-0.216 ms`, `+11.1%` ops/s).
- The MongoDB micro-phase (`read_latest_for_append` + `commit_append_entry` + `mark_published`) now executes **4** round-trips instead of 6 (`-0.252 ms`, `+36.3%` ops/s), outperforming even the `0.3.0` inline outbox (`0.770 ms`, `1298.2 ops/s`).
- In production with `BackgroundWorker`, callers only wait on 2-RTT `append()` (`~0.6–0.7 ms`, with no Dapr Pub/Sub wait on the write path), while `flush()` / `retry_unpublished()` amortizes cursor reads and CAS updates across batches.

## Current Implementation — Two-Head 2-RTT Bulk Write (2026-12-30)

### Run Environment

- **Date**: `2026-12-30`
- **Machine / Runtime**: MacBook Air M5, 24 GB RAM, Podman
- **Stack**: `mongo:8.0`, `redis:7.4-alpine`, `daprio/daprd:1.15.4`, `python:3.14-slim` (`dapr-ledger` `0.5.2`, 2-RTT `read_tail_for_append` + MongoDB 8 ordered client `bulk_write`, based on commit `901774b` working tree)
- **Parameters**: `iterations=100`, `repeats=5`, `warmup=10`, local ES256 signing (`stream=bench-dcc56c8e`, `key=local-es256-520da76a8343...`)
- **End-to-End measurement**: Runs `await ledger.append(...)` followed immediately by `await ledger.flush(stream_keys=[stream_key], use_lease=False)` per iteration to measure full synchronous append-to-published latency against `bare_append_and_publish`.

### Results

| Phase | Impl | Min (ms) | Med (ms) | Mean (ms) | Ops/s | Overhead |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| End-to-End | `dapr-ledger` | 1.874 | 1.904 | 1.911 | 523.2 | +1.163ms (+157.0%, 2.57x) |
| End-to-End | `bare` | 0.737 | 0.741 | 0.747 | 1339.0 | — |
| MongoDB | `dapr-ledger` | 0.689 | 0.696 | 0.696 | 1436.5 | +0.395ms (+131.3%, 2.31x) |
| MongoDB | `bare` | 0.295 | 0.301 | 0.301 | 3327.6 | — |
| Dapr Pub/Sub | `dapr-ledger` | 0.352 | 0.355 | 0.355 | 2813.8 | +0.010ms (+3.0%, 1.03x) |
| Dapr Pub/Sub | `bare` | 0.335 | 0.345 | 0.345 | 2896.7 | — |
| Local ES256 | `dapr-ledger` | 0.044 | 0.045 | 0.045 | 22063.6 | +0.024ms (+114.4%, 2.14x) |
| Local ES256 | `bare` | 0.020 | 0.021 | 0.021 | 48069.1 | — |

Post-run verification: `dapr_ledger_docs=510 (valid=True)`, `bare_docs=510 (valid=True)`, `outbox_empty=True`.

### Breakdown & Takeaways

- **MongoDB write + cursor update (~34% of overhead, `+0.395 ms`)**: 4 round-trips (`read_latest_for_append`, MongoDB 8 ordered client `bulk_write([UpdateOne(heads), InsertOne(entry)])`, `cursors.find_one`, `cursors.update_one` CAS) vs 2 in `bare`.
- **Synchronous per-entry `flush()` read-back (~48% of overhead, `~+0.56 ms`)**: 3 extra MongoDB round-trips (`heads.find`, `cursors.find`, and `col.find` to re-read the newly inserted entry) executed on every iteration in the worst-case 1-entry synchronous `flush()` loop. Amortized across batches by `BackgroundWorker`.
- **`Ledger.append` safety checks (~15% of overhead, `~+0.17 ms`)**: Previous-head ES256 signature verification (`verify_chain([latest])`), input/JCS validation, Pydantic models, and `KeyedAsyncLock`.
- **Local ES256 + JCS (~2.1% of overhead, `+0.024 ms`)** and **Dapr Pub/Sub (~0.9% of overhead, `+0.010 ms`)**: Unchanged.

## Previous Implementation — Two-Head Outbox-Only (2026-12-21)

### Run Environment

- **Date**: `2026-12-21`
- **Machine / Runtime**: MacBook Air M5, 24 GB RAM, Podman
- **Stack**: `mongo:8.0`, `redis:7.4-alpine`, `daprio/daprd:1.15.4`, `python:3.14-slim` (`dapr-ledger` `0.3.0`, two-head `dapr_ledger_stream_heads` + `dapr_ledger_pub_cursors`, outbox-only `append` + `flush`, based on commit `dbbc993` working tree)
- **Parameters**: `iterations=100`, `repeats=5`, `warmup=10`, local ES256 signing (`stream=bench-8b608925`, `key=local-es256-6db3c6d13701...`)
- **End-to-End measurement**: Runs `await ledger.append(...)` followed immediately by `await ledger.flush(stream_keys=[stream_key], use_lease=False)` per iteration to measure full synchronous append-to-published latency against `bare_append_and_publish`.

### Results

| Phase | Impl | Min (ms) | Med (ms) | Mean (ms) | Ops/s | Overhead |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| End-to-End | `dapr-ledger` | 2.102 | 2.120 | 2.124 | 470.8 | +1.397ms (+193.2%, 2.93x) |
| End-to-End | `bare` | 0.718 | 0.723 | 0.725 | 1378.7 | — |
| MongoDB | `dapr-ledger` | 0.938 | 0.948 | 0.949 | 1054.2 | +0.650ms (+217.9%, 3.18x) |
| MongoDB | `bare` | 0.297 | 0.298 | 0.299 | 3347.8 | — |
| Dapr Pub/Sub | `dapr-ledger` | 0.350 | 0.352 | 0.355 | 2818.7 | +0.013ms (+3.7%, 1.04x) |
| Dapr Pub/Sub | `bare` | 0.334 | 0.340 | 0.339 | 2949.4 | — |
| Local ES256 | `dapr-ledger` | 0.045 | 0.045 | 0.046 | 21966.6 | +0.024ms (+117.2%, 2.17x) |
| Local ES256 | `bare` | 0.020 | 0.021 | 0.021 | 48306.2 | — |

Post-run verification: `dapr_ledger_docs=510 (valid=True)`, `bare_docs=510 (valid=True)`, `outbox_empty=True`.

### Breakdown & Takeaways

- **MongoDB write + cursor update (~47% of overhead, `+0.650 ms`)**: 6 round-trips (`get_latest`, continuity `find_one`, `heads.update_one` `$max`, `col.insert_one`, `cursors.find_one`, `cursors.update_one` CAS) vs 2 in `bare`.
- **Synchronous per-entry `flush()` read-back (~40% of overhead, `~+0.56 ms`)**: 3 extra MongoDB round-trips (`heads.find`, `cursors.find`, and `col.find` to re-read the newly inserted entry) executed on every iteration in the worst-case 1-entry synchronous `flush()` loop. Amortized across batches by `BackgroundWorker`.
- **`Ledger.append` safety checks (~11% of overhead, `~+0.15 ms`)**: Previous-head ES256 signature verification (`verify_chain([latest])`), input/JCS validation, Pydantic models, and `KeyedAsyncLock`.
- **Local ES256 + JCS (~1.7% of overhead, `+0.024 ms`)** and **Dapr Pub/Sub (~0.9% of overhead, `+0.013 ms`)**: Unchanged.

> **Why this is not a regression for real services:** `Ledger.append()` itself performs the exact same **4** MongoDB round-trips as before (`get_latest`, continuity `find_one`, write-ahead `heads.update_one` replacing `outbox.insert_one`, and `col.insert_one`). The `+0.719 ms` End-to-End jump is strictly an artifact of this micro-benchmark forcing a 1-entry synchronous `flush()` after every `append()`. In production with `BackgroundWorker`, callers do not wait on Dapr Pub/Sub (`~0.35 ms`) or `flush()` (`~0.75–0.85 ms`), so caller-facing `append()` latency drops to **`~0.9–1.0 ms`** (faster than the previous inline `1.401 ms`) and stays insulated from broker latency spikes or outages, while `list_unpublished` reads and `mark_published_batch` CAS updates are amortized across batches of up to 50–200 entries. Workerless batch scripts can likewise append multiple entries and call `flush()` once at the end; even in worst-case 1-entry synchronous `append + flush` mode (`~471 ops/s` single-stream, `+1.397 ms` per op), 4,000 appends/day adds under 6 seconds across an entire day.

## Previous Implementation — Inline Publish + Per-Entry Outbox (2026-12-20)

### Run Environment

- **Date**: `2026-12-20`
- **Machine / Runtime**: MacBook Air M5, 24 GB RAM, Podman
- **Stack**: `mongo:8.0`, `redis:7.4-alpine`, `daprio/daprd:1.15.4`, `python:3.14-slim` (`dapr-ledger` `0.3.0`, commit `95f9f5e`)
- **Parameters**: `iterations=100`, `repeats=5`, `warmup=10`, local ES256 signing (`stream=bench-f5bc0578`, `key=local-es256-d33e5a787859...`)

### Results

| Phase | Impl | Min (ms) | Med (ms) | Mean (ms) | Ops/s | Overhead |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| End-to-End | `dapr-ledger` | 1.397 | 1.401 | 1.426 | 701.1 | +0.664ms (+90.1%, 1.90x) |
| End-to-End | `bare` | 0.716 | 0.737 | 0.737 | 1356.9 | — |
| MongoDB | `dapr-ledger` | 0.768 | 0.770 | 0.770 | 1298.2 | +0.471ms (+157.6%, 2.58x) |
| MongoDB | `bare` | 0.298 | 0.299 | 0.300 | 3338.2 | — |
| Dapr Pub/Sub | `dapr-ledger` | 0.359 | 0.366 | 0.379 | 2635.9 | +0.023ms (+6.7%, 1.07x) |
| Dapr Pub/Sub | `bare` | 0.343 | 0.344 | 0.366 | 2735.6 | — |
| Local ES256 | `dapr-ledger` | 0.046 | 0.047 | 0.050 | 19909.5 | +0.025ms (+108.6%, 2.09x) |
| Local ES256 | `bare` | 0.022 | 0.023 | 0.023 | 43220.5 | — |

Post-run verification: `dapr_ledger_docs=510 (valid=True)`, `bare_docs=510 (valid=True)`, `outbox_empty=True`.

### Breakdown & Takeaways

- **MongoDB (~71% of overhead, `+0.471 ms`)**: `dapr-ledger` executes 5 round-trips per append (`get_latest`, `append_entry` continuity `find_one`, `outbox.insert_one`, `col.insert_one`, `mark_published` `outbox.delete_many`) vs 2 (`find_one` + `insert_one`).
- **`Ledger.append` safety checks (~22% of overhead, `~+0.145 ms`)**: Re-verifying the previous head's ES256 signature via `verify_chain([latest])`, input/JCS validation, Pydantic models, and `KeyedAsyncLock`.
- **Local ES256 + JCS (~3.8% of overhead, `+0.025 ms`)**: Pure-Python RFC 8785 JCS canonicalization vs C-implemented `json.dumps`.
- **Dapr Pub/Sub (~3.5% of overhead, `+0.023 ms`)**: `DaprEventPublisher` + `DaprHttpClient` + Pydantic `LedgerEntryAppendedEvent` serialization.

> **Note:** For most ledger and audit-log workloads, `+0.664 ms` per append is practically negligible—for example, ~4,000 appends/day adds under 3 seconds of cumulative overhead across an entire day, while a single stream still sustains ~700 ops/s locally. Writing a bespoke, "optimized" per-case implementation to shave off sub-millisecond wrapper/DB-round-trip time is rarely worth giving up the crash-safe outbox, continuity checks, and per-append signature verification.

## Reproducing

Run the Compose benchmark from [`playground/benchmark`](../playground/benchmark/README.md):

```bash
cd playground/benchmark
podman compose run --rm --build benchmark   # or: docker compose run --rm --build benchmark
```
