# dapr-ledger-cli

The `dapr-ledger-cli` tool is a CLI client for `dapr-ledger` that attaches to a Dapr sidecar. A sidecar is a helper process that runs beside your app. The CLI runs normal producer commands, timer-based repeated appends, receiver read-API queries, and bad-actor simulations.

## Installation

Run these commands from the repository root to install the CLI locally. You can install it into your active Python environment with `pip`. You can also install it into an isolated environment with `uv`.

```bash
# Install from PyPI + local CLI tool
pip install -e ./tools/ledger-cli

# Or inside a dedicated venv with uv
uv tool install ./tools/ledger-cli
```

## Attaching to Dapr

A producer CLI only makes outbound HTTP calls to a Dapr sidecar at `POST /v1.0/state/...` and `POST /v1.0/publish/...`. Make sure that a Dapr sidecar is running, or let the `dapr` CLI start one for you. You can attach the CLI in three ways:

1. From any directory, connect to a running sidecar such as the [basic playground](../../playground/basic/README.md) `producer-dapr` sidecar on `localhost:3500`:

   ```bash
   export DAPR_HTTP_URL=http://127.0.0.1:3500
   export SIGNING_KEY_PATH=.dapr-ledger-cli/producer.pem
   dapr-ledger-cli append --stream demo --payload '{"hello":"dapr"}'
   ```

2. From the repository root, launch a sidecar around the CLI with `dapr run`:

   ```bash
   dapr run \
     --app-id playground-producer \
     --dapr-http-port 3500 \
     --resources-path ./playground/dapr/components \
     -- dapr-ledger-cli loop --stream heartbeat --interval 2 --count 5
   ```

3. From the repository root, run the CLI inside the playground Docker Compose network with the shared key:

   ```bash
   docker compose -f playground/basic/docker-compose.yml run --rm cli append --stream cli-demo --payload '{"ok":true}'
   ```

## Normal operations

Before you run these commands, point `DAPR_HTTP_URL` at a running Dapr sidecar. A stream is one ordered sequence of entries under a key. A head attestation is a signed summary of the newest entry per stream. An outbox is a local record of entries waiting to publish. A rollback deletes the newest entries from storage. If `verify` detects tampering or a rollback, it exits with status code 2.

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

## Querying the checkpoint receiver

Before you run these commands, point `RECEIVER_URL` at a running `CheckpointReceiver` HTTP server. These commands query metrics, security incidents, paginated stream cursors, a single cursor (the receiver record of the newest accepted version), and stored checkpoints. A checkpoint is an immutable receipt of one ledger entry. For `receiver checkpoints`, pass `--filter-app-id`, `--filter-ledger-id`, `--status` (`active` or `halted`), `--limit`, or `--offset` to filter pages.

```bash
dapr-ledger-cli receiver metrics
dapr-ledger-cli receiver incidents --limit 20
dapr-ledger-cli receiver checkpoints --status halted --limit 50
dapr-ledger-cli receiver cursor --stream orders
dapr-ledger-cli receiver checkpoint --stream orders --version 1
```

## Offline WORM auditing

Use `verify-worm` to audit WORM (storage that prevents edits or deletes after a write) checkpoints offline with public keys. Pass `--jsonl` for local logs, `--azure-connection-string` or `--azure-account-url` with `--checkpoints-container` for Azure Blob, or `--dapr-worm-statestore` (with optional `--worm-key-prefix`) for direct-to-WORM events in a Dapr state store. Supply public keys with `--public-key` or `--key-vault-allowed-hosts`, or pass `--unsigned` for keyless Direct-to-WORM hash-chain checks. You can filter or restrict with `--allowlist-path`, `--allowed-key-id`, `--filter-app-id`, `--filter-ledger-id`, and `--stream` (repeatable; at least one `--stream` is required with `--dapr-worm-statestore`). The command exits with status code 0 if valid and status code 2 if invalid.

```bash
# Audit a local checkpoints.jsonl WORM log using public PEM keys
dapr-ledger-cli verify-worm --jsonl /var/lib/dapr-ledger/worm/checkpoints.jsonl --public-key /etc/dapr-ledger/keys --allowlist-path allowlist.json

# Audit an Azure Blob WORM container for one stream
dapr-ledger-cli verify-worm --azure-account-url https://myacct.blob.core.windows.net --key-vault-allowed-hosts my-vault.vault.azure.net --stream orders

# Audit direct-to-WORM events in a Dapr state store
dapr-ledger-cli verify-worm --dapr-worm-statestore worm-statestore --filter-app-id playground-producer --filter-ledger-id demo_ledger --stream orders --stream payments --public-key /etc/dapr-ledger/keys
```

## Reconciling and recovering halted streams

Before you run `reconcile`, point `DAPR_HTTP_URL` at your Dapr sidecar and point `RECEIVER_URL` at your receiver (or pass `--worm-jsonl`). The command compares producer Dapr state against WORM checkpoints, with optional `--public-key`, `--allowlist-path`, and `--allowed-key-id` flags. Pass `--restore` (and `--dry-run` to preview) to restore rolled-back entries from WORM. Pass `--cutover-to` with `--actor` and `--notes` to start a fresh epoch stream anchored to WORM after a halt. The command exits with status code 2 on unremediated `rollback_detected`, `fork_detected`, or `tampered` reports.

```bash
# Compare producer state against receiver WORM checkpoints
dapr-ledger-cli reconcile --stream orders

# Preview and run a WORM restore after a rollback
dapr-ledger-cli reconcile --stream orders --restore --dry-run
dapr-ledger-cli reconcile --stream orders --restore

# Cut over a halted stream to a fresh epoch anchored to WORM
dapr-ledger-cli reconcile --stream orders --cutover-to orders-epoch-2 --actor ops@example.com --notes "recover after fork"
```

## Bad-actor simulations

Use the `attack` subcommands to test how the producer and receiver respond to tampering. The receiver uses an allowlist (a list of permitted apps, ledgers, and keys) to authorize producers. Unauthenticated attacks are dropped and recorded as incidents without halting the stream. Validly signed conflicts, such as a fork (two different entries that share one version), halt the stream on the receiver.

| Subcommand | What it does | Expected ledger or receiver behavior |
|---|---|---|
| `attack bad-signature --stream S` | Corrupts one byte of the ES256 signature on Pub/Sub | `DROP`, non-halting `signature_invalid` incident |
| `attack tamper-hash --stream S` | Mutates `payload` after computing `entry_hash` | `DROP`, non-halting `entry_hash_mismatch` incident |
| `attack untrusted-key --stream S` | Signs with a new P-256 key that is not in the allowlist | `DROP`, non-halting `unauthorized_key_id` or `unknown_signing_key` |
| `attack spoof-app --stream S --target-app other` | Signs with the local key while claiming another `app_id` | `DROP`, non-halting `unauthorized_app_id` |
| `attack fork --stream S` | Signs a conflicting entry at an existing version | `DROP` and halts stream (`fork_detected:vN`) |
| `attack prev-hash-mismatch --stream S` | Signs `vN+1` with a forged `prev_hash` | `DROP` and halts stream (`prev_hash_mismatch`) |
| `attack version-gap --stream S --skip 5` | Publishes `vN+5` and skips earlier versions | `RETRY` (`gaps_deferred`, then `version_gap_timeout`) |
| `attack tamper-storage --stream S` | Mutates a stored entry directly in Dapr State Store | Safe `read` or `verify` raises `LedgerTamperedError` (exit 2) |
| `attack rollback-storage --stream S --attest` | Rolls back Dapr State Store head (supports `--to-version`, `--attest`, `--then-append`) | Receiver records `rollback_detected` or `fork_detected` and halts stream |
| `attack malformed --stream S --extra-bytes 8192` | Publishes schema-invalid oversized JSON | `DROP`, non-halting `invalid_event_schema`, raw_event capped at 4 KB |
