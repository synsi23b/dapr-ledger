# dapr-ledger-cli

A Dapr-attached CLI client for `dapr-ledger` supporting normal producer operations, timer-based repeated appends, receiver read-API queries, and bad-actor / tampering simulations.

## Installation

```bash
# Install from PyPI + local CLI tool
pip install -e ./tools/ledger-cli

# Or inside a dedicated venv with uv
uv tool install ./tools/ledger-cli
```

## Attaching to Dapr

A producer CLI only makes outbound HTTP calls to a Dapr sidecar (`POST /v1.0/state/...` and `POST /v1.0/publish/...`). You can attach it in three ways:

1. **Connect to an existing sidecar** (for example the [playground](../../playground/README.md) `producer-dapr` sidecar on `localhost:3500`):

   ```bash
   export DAPR_HTTP_URL=http://127.0.0.1:3500
   export SIGNING_KEY_PATH=.dapr-ledger-cli/producer.pem
   dapr-ledger-cli append --stream demo --payload '{"hello":"dapr"}'
   ```

2. **Launch a sidecar around the CLI with `dapr run`**:

   ```bash
   dapr run \
     --app-id playground-producer \
     --dapr-http-port 3500 \
     --resources-path ./playground/dapr/components \
     -- dapr-ledger-cli loop --stream heartbeat --interval 2 --count 5
   ```

3. **Run inside the playground Docker Compose network** (reuses the shared signing key and `producer-dapr` sidecar):

   ```bash
   docker compose -f playground/docker-compose.yml run --rm cli append --stream cli-demo --payload '{"ok":true}'
   ```

## Normal operations

```bash
# Inspect or initialize the ES256 signing key
dapr-ledger-cli key-info

# Append a single signed entry
dapr-ledger-cli append --stream orders --payload '{"order_id":42,"total":99.5}' --actor alice@example.com --notes "create order"

# Append on a timer (every 2s, 10 times, with a Head Attestation every 5 ticks)
dapr-ledger-cli loop --stream sensor-1 --interval 2 --count 10 --attest-every 5 --payload '{"sensor":"temp"}'

# Safe read (verifies chain from v1) and unverified fast read
dapr-ledger-cli read --stream orders
dapr-ledger-cli read --stream orders --history
dapr-ledger-cli read --stream orders --unverified

# Full cryptographic verification (exits 2 if tampered or rolled back)
dapr-ledger-cli verify --stream orders
dapr-ledger-cli verify

# Publish a Head Attestation or drain unpublished outbox entries
dapr-ledger-cli attest
dapr-ledger-cli retry-unpublished
```

## Querying the Checkpoint Receiver

```bash
dapr-ledger-cli receiver metrics
dapr-ledger-cli receiver incidents --limit 20
dapr-ledger-cli receiver cursor --stream orders
dapr-ledger-cli receiver checkpoint --stream orders --version 1
```

## Bad-actor simulations

| Subcommand | What it does | Expected ledger / receiver behavior |
|---|---|---|
| `attack bad-signature --stream S` | Corrupts a byte of the ES256 signature on Pub/Sub | `DROP`, non-halting `signature_invalid` incident |
| `attack tamper-hash --stream S` | Mutates `payload` after computing `entry_hash` | `DROP`, non-halting `entry_hash_mismatch` incident |
| `attack untrusted-key --stream S` | Signs with a fresh rogue P-256 key not in allowlist | `DROP`, non-halting `unauthorized_key_id` / `unknown_signing_key` |
| `attack spoof-app --stream S --target-app other` | Signs with local key while claiming another `app_id` | `DROP`, non-halting `unauthorized_app_id` |
| `attack fork --stream S` | Signs a conflicting entry at an existing version | `DROP` + **HALTS stream** (`fork_detected:vN`) |
| `attack prev-hash-mismatch --stream S` | Signs `vN+1` with forged `prev_hash` | `DROP` + **HALTS stream** (`prev_hash_mismatch`) |
| `attack version-gap --stream S --skip 5` | Publishes `vN+5`, skipping versions | `RETRY` (`gaps_deferred`, then `version_gap_timeout`) |
| `attack tamper-storage --stream S` | Mutates persisted entry directly in Dapr State Store | Safe `read` / `verify` raises `LedgerTamperedError` (exit 2) |
| `attack rollback-storage --stream S --attest` | Rolls back Dapr State Store head & optionally attests/appends | Receiver records `rollback_detected` / `fork_detected` & **HALTS** |
| `attack malformed --stream S --extra-bytes 8192` | Publishes schema-invalid oversized JSON | `DROP`, non-halting `invalid_event_schema`, raw_event capped at 4 KB |
