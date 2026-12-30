# Benchmark playground project

This project uses Python's `timeit` to measure the overhead of `dapr-ledger` compared to a minimal, unsafe ~50-SLOC single-function baseline ([`bare_append.py`](bare_append.py)) using MongoDB, Dapr Pub/Sub, and local ES256 signing. See [recorded benchmark results](../../docs/benchmark-results.md) for a sample run on Apple Silicon.

## What it compares

Both implementations perform the same real work:

1. Read the latest stream head from MongoDB.
2. Hash and sign the entry locally with an ECDSA P-256 (ES256) key.
3. Insert the signed entry into MongoDB (with a unique `(stream_key, version)` index).
4. Publish a `ledger_entry_appended` event to Dapr Pub/Sub over HTTP.

The [`bare_append_and_publish`](bare_append.py) function omits `dapr-ledger`'s safety and boilerplate layers:

- Identifier validation (`app_id`, `ledger_id`, `stream_key`), Pydantic envelope/event models, and RFC 8785 (JCS) canonicalization checks
- Per-stream async locks, ledger policy checks, head/rollback/fork verification, and `verify_chain` on append
- Transactional outbox pointer writes/deletes (`dapr_ledger_outbox`) and `ConcurrentWriteError` translation

[`benchmark.py`](benchmark.py) times four phases with `timeit.Timer` (alternating order across `repeats` rounds on a single persistent `asyncio.Runner` event loop):

- **End-to-End**: `Ledger.append(...)` vs `bare_append_and_publish(...)`
- **MongoDB**: `MongoLedgerStorage` (`read_latest_for_append` + `commit_append_entry` + `mark_published`) vs raw `find_one` + `insert_one`
- **Dapr Pub/Sub**: `DaprEventPublisher.publish(...)` vs raw `httpx2.AsyncClient.post(...)`
- **Local ES256**: `canonical_entry_digest` + `LocalSigner.sign` vs `json.dumps` + `hashlib.sha256` + `private_key.sign`

After timing, the script verifies both MongoDB streams with `dapr_ledger.verification.verify_chain`.

## Run with Docker or Podman

From `playground/benchmark/`:

```bash
cd playground/benchmark
docker compose run --rm --build benchmark
```

Pass custom `timeit` parameters or `--json`:

```bash
docker compose run --rm benchmark --iterations 200 --repeats 5 --warmup 20
docker compose run --rm benchmark --json
```

Cleanup:

```bash
docker compose down -v
```

## Run from the host

Start only `mongo` and `bench-dapr` (exposed on `127.0.0.1:27018` and `127.0.0.1:3502`), then run `benchmark.py` in your local `.venv`:

```bash
cd playground/benchmark
docker compose up -d mongo bench-dapr
../../.venv/bin/python benchmark.py --iterations 100 --repeats 5
```

## Settings

| CLI flag | Env variable | Default | Meaning |
| --- | --- | --- | --- |
| `--mongo-uri` | `MONGO_URI` | `mongodb://127.0.0.1:27018` (`mongodb://mongo:27017` in Compose) | MongoDB connection string |
| `--mongo-db` | `MONGO_DB` | `dapr_ledger_bench` | MongoDB database name |
| `--dapr-http-url` | `DAPR_HTTP_URL` | `http://127.0.0.1:3502` (`http://bench-dapr:3500` in Compose) | Dapr sidecar HTTP URL |
| `--pubsub` | `DAPR_PUBSUB_NAME` | `pubsub` | Dapr Pub/Sub component name |
| `--topic` | `LEDGER_TOPIC` | `ledger-entries` | Dapr Pub/Sub topic |
| `--key-path` | `SIGNING_KEY_PATH` | temporary generated PEM | Optional ES256 private key PEM path |
| `--iterations` | `BENCH_ITERATIONS` | `100` | Operations per `timeit` round |
| `--repeats` | `BENCH_REPEATS` | `5` | Number of alternating `timeit` rounds |
| `--warmup` | `BENCH_WARMUP` | `10` | Warm-up iterations before timing |
| `--json` | — | `false` | Print machine-readable JSON |
