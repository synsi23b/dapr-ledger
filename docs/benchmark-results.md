# Benchmark Results

Recorded `timeit` micro-benchmark results comparing full `dapr-ledger` (`MongoLedgerStorage` + `DaprEventPublisher` + `LocalSigner`) against the ~49-SLOC [`bare_append.py`](../playground/benchmark/bare_append.py) baseline. See [playground/benchmark/README.md](../playground/benchmark/README.md) for what each phase measures.

## Run Environment

- **Date**: `2026-12-20`
- **Machine / Runtime**: MacBook Air M5, 24 GB RAM, Podman
- **Stack**: `mongo:8.0`, `redis:7.4-alpine`, `daprio/daprd:1.15.4`, `python:3.14-slim` (`dapr-ledger` `0.3.0`, commit `95f9f5e`)
- **Parameters**: `iterations=100`, `repeats=5`, `warmup=10`, local ES256 signing (`stream=bench-f5bc0578`, `key=local-es256-d33e5a787859...`)

## Results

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

## Breakdown & Takeaways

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
