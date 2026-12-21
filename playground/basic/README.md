# Basic playground project

This project is the basic `dapr-ledger` playground: one producer, one checkpoint receiver, and a Dapr environment for local tests. It is a Compose stack for Docker or Podman. A checkpoint is an immutable receipt of one ledger entry. An allowlist is a list of permitted apps, ledgers, and keys. ES256 is an elliptic-curve digital signature algorithm. The Compose stack includes these six components:

- Redis (`redis:7.4-alpine`): runs as the Dapr state store and Pub/Sub broker.
- The `init-keys` service ([`init_keys.py`](../init_keys.py)): generates the ES256 keypair once and writes `allowlist.json`.
- The Checkpoint Receiver (built locally from [`Dockerfile`](../../Dockerfile) by default) and `checkpoint-dapr` (`daprio/daprd:1.15.4`).
- The `reconcile-gate` service (`python -m dapr_ledger.reconcile`): runs once before `producer` starts and makes sure that producer state matches WORM checkpoints.
- The Simple Producer ([`producer.py`](producer.py)) and `producer-dapr` (`daprio/daprd:1.15.4`), built from the local `dapr-ledger` checkout by default.
- The CLI (`dapr-ledger-cli`): runs in the `cli` Compose profile and connects from your host to `http://127.0.0.1:3500`.

To test a published release instead of local source, read [Testing a published release](../README.md#testing-a-published-release).

Do not use these playground values in production. This stack uses `state.redis`, `AUTH_MODE=insecure-headers`, and `DAPR_LEDGER_INSECURE_DEV=1` only for local tests.

## Quickstart

Change to the `playground/basic` directory and start the Compose stack with Docker or Podman. After the containers start, wait a few seconds for `init-keys`, Redis, the Dapr sidecars, and `producer` to run. A sidecar is a helper process that runs beside your app. Once they start, `producer` appends heartbeat entries to the `heartbeat` stream (an ordered sequence of entries under one key).

```bash
cd playground/basic
docker compose up --build -d   # or: podman compose up --build -d
docker compose logs -f producer checkpoint-receiver
```

## Inspecting the stack with `dapr-ledger-cli`

After the stack is running, run these commands from the `playground/basic` directory. The `cli` container uses the shared signing key that `init-keys` created. These commands query receiver metrics, list stream cursors, read checkpoints, and append new entries. You can also open the read-only dashboard at `http://127.0.0.1:8000/dashboard` (click **Auth** -> **Dev Headers** with e.g. `X-Actor: dev`), or query `GET /readyz` or `GET /metrics/prometheus` (with header `-H "X-Actor: dev"`) on `http://127.0.0.1:8000`:

```bash
# Check receiver metrics, cursors, and heartbeat stream checkpoint
docker compose run --rm cli receiver metrics
docker compose run --rm cli receiver checkpoints
docker compose run --rm cli receiver cursor --stream heartbeat
docker compose run --rm cli receiver checkpoint --stream heartbeat --version 1

# Read & cryptographically verify the producer's heartbeat stream
docker compose run --rm cli read --stream heartbeat
docker compose run --rm cli verify --stream heartbeat

# Append a custom stream entry or run a timer loop
docker compose run --rm cli append --stream orders --payload '{"order_id":101,"amount":42}'
docker compose run --rm cli loop --stream sensor-1 --interval 1 --count 5 --attest-every 5
```

### Attaching a host-installed CLI to the playground sidecar

The `producer-dapr` container exposes `127.0.0.1:3500`, and `checkpoint-receiver` exposes `127.0.0.1:8000`. Because both ports are exposed on your host, you can run `dapr-ledger-cli` directly on your host from the `playground/basic` directory. Copy `producer.pem` from `init-keys` to sign with the allowlisted key. Or let the CLI generate a new key to see untrusted-key behavior on the receiver.

```bash
pip install -e ../../tools/ledger-cli
export DAPR_HTTP_URL=http://127.0.0.1:3500
export RECEIVER_URL=http://127.0.0.1:8000

# Extract the playground signing key once if you want to sign as the allowlisted key:
docker compose cp init-keys:/data/keys/producer.pem ./.playground-producer.pem || true
# Or simply generate a new key (and see untrusted-key behavior on the receiver):
dapr-ledger-cli append --stream host-demo --payload '{"from":"host"}'
dapr-ledger-cli receiver incidents
```

## Running bad-actor scenarios

After the stack is running, run these commands from the `playground/basic` directory. Always run attacks against a disposable stream so the `heartbeat` stream stays active. A rollback deletes the newest entries from storage. Before you run the rollback command, wait more than 5 seconds because `ATTESTATION_CLOCK_SKEW_SECONDS` is `5` (`GAP_TIMEOUT_SECONDS` is `15`). Step 6 shows `reconcile` restoring a rolled-back stream and cutting over a halted fork stream:

```bash
# 1. Seed a valid stream
docker compose run --rm cli append --stream attack-demo --payload '{"step":1}'

# 2. Non-halting unauthenticated attacks (dropped & recorded as incidents; stream stays active)
docker compose run --rm cli attack bad-signature --stream attack-demo
docker compose run --rm cli attack tamper-hash --stream attack-demo
docker compose run --rm cli attack untrusted-key --stream attack-demo
docker compose run --rm cli attack spoof-app --stream attack-demo --target-app evil-app
docker compose run --rm cli attack malformed --stream attack-demo --extra-bytes 8192

# Inspect incidents and confirm attack-demo is still active
docker compose run --rm cli receiver incidents --limit 10
docker compose run --rm cli receiver cursor --stream attack-demo

# 3. Direct storage tampering (producer safe read/verify catches it immediately)
docker compose run --rm cli attack tamper-storage --stream attack-demo
docker compose run --rm cli verify --stream attack-demo   # exits 2 with tamper_reasons

# 4. Halting signed fork attack
docker compose run --rm cli append --stream fork-demo --payload '{"ok":true}'
docker compose run --rm cli attack fork --stream fork-demo
docker compose run --rm cli receiver cursor --stream fork-demo   # status: "halted"

# 5. Storage rollback + Head Attestation (wait >5s after append for ATTESTATION_CLOCK_SKEW_SECONDS=5)
docker compose run --rm cli append --stream rollback-demo --payload '{"v":1}'
docker compose run --rm cli append --stream rollback-demo --payload '{"v":2}'
sleep 6
docker compose run --rm cli attack rollback-storage --stream rollback-demo --to-version 1 --attest
docker compose run --rm cli receiver cursor --stream rollback-demo  # status: "halted"

# 6. Reconcile and recover rolled-back or halted streams
docker compose run --rm cli reconcile --stream rollback-demo --restore --dry-run
docker compose run --rm cli reconcile --stream rollback-demo --restore
docker compose run --rm cli reconcile --stream fork-demo --cutover-to fork-demo-epoch-2
```

## Cleanup

When you finish testing, run this command from the `playground/basic` directory. It stops and removes all playground containers and the Compose network. Passing `-v` deletes the named volumes that store Redis data and generated keys.

```bash
docker compose down -v
```
