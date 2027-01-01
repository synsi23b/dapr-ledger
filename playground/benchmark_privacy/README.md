# Privacy benchmark playground project

This project uses Python `timeit` to compare three `dapr-ledger` setups on MongoDB 8.0. It uses `NullPublisher` and local ES256 signing so Pub/Sub latency does not affect the results.

## What it compares

The benchmark runs the same workload against three ledgers:

1. `raw`: plain `Ledger` with no privacy policy and no encryption.
2. `private`: `Ledger` with `PrivacyPolicy.user_ledger(...)` and an uncached `MongoSubjectStore`.
3. `private_cached`: `Ledger` with `PrivacyPolicy.user_ledger(...)` and `CachingSubjectStore` wrapping `MongoSubjectStore`.

[`benchmark.py`](benchmark.py) rotates the variant order across `repeats` rounds on one persistent `asyncio.Runner` event loop. It times five phases:

- `append`: calls `Ledger.append(...)` as `admin@example.com` on one user stream.
- `get_latest_self`: calls `Ledger.get_latest(...)` on a stream where the owner is also the actor.
- `get_latest_other`: calls `Ledger.get_latest(...)` on a stream written by `admin@example.com`.
- `get_history`: calls `Ledger.get_history(...)` on a stream with `history_size` entries.
- `direct_query_decrypt`: runs `lookup_stream_keys(...)`, fetches raw MongoDB documents with `$in`, and calls `decrypt_raw_entries(...)`.

After timing, the script inspects all three ledgers with `verify_all()`. It also makes sure that decrypted results match `raw` and that MongoDB stores only pseudonymized keys and ciphertext on the private ledgers.

## Run with Docker or Podman

From `playground/benchmark_privacy/`, run the benchmark container:

```bash
cd playground/benchmark_privacy
docker compose run --rm --build benchmark
```

Pass `--policy payload` to compare full-payload encryption, or pass custom `timeit` flags:

```bash
docker compose run --rm benchmark --policy payload --iterations 200 --repeats 5 --warmup 20
docker compose run --rm benchmark --json
```

Remove containers and volumes when you finish:

```bash
docker compose down -v
```

## Run from the host

Start only `mongo` (on `127.0.0.1:27020`), then run `benchmark.py` in your local `.venv`:

```bash
cd playground/benchmark_privacy
docker compose up -d mongo
../../.venv/bin/python benchmark.py --iterations 100 --repeats 5
```

## Configuration

| CLI flag | Env variable | Default | Meaning |
| --- | --- | --- | --- |
| `--mongo-uri` | `MONGO_URI` | `mongodb://127.0.0.1:27020` (`mongodb://mongo:27017` in Compose) | MongoDB connection string |
| `--mongo-db` | `MONGO_DB` | `dapr_ledger_privacy_bench` | MongoDB database name |
| `--key-path` | `SIGNING_KEY_PATH` | temporary generated PEM | Optional ES256 private key PEM path |
| `--policy` | `BENCH_POLICY` | `fields` | Privacy policy mode (`fields` or `payload`) |
| `--iterations` | `BENCH_ITERATIONS` | `100` | Operations per `timeit` round |
| `--repeats` | `BENCH_REPEATS` | `5` | Number of rotating `timeit` rounds |
| `--warmup` | `BENCH_WARMUP` | `10` | Warm-up iterations before timing |
| `--history-size` | `BENCH_HISTORY_SIZE` | `20` | Seeded entries in `get_history` and `direct_query_decrypt` |
| `--cache-ttl` | `BENCH_CACHE_TTL` | `300.0` | `CachingSubjectStore` TTL in seconds |
| `--cache-max-entries` | `BENCH_CACHE_MAX_ENTRIES` | `10000` | `CachingSubjectStore` LRU entry limit |
| `--json` | None | `false` | Print machine-readable JSON |
