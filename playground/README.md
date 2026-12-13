# dapr-ledger Playground

A self-contained local Compose stack (Docker or Podman) wired with:

- **Redis** (`redis:7.4-alpine`): Dapr state store + Pub/Sub broker
- **init-keys** ([`init_keys.py`](init_keys.py)): generates the ES256 keypair once and writes `allowlist.json`
- **Checkpoint Receiver** (built locally from [`../Dockerfile`](../Dockerfile) by default) + **checkpoint-dapr** (`daprio/daprd:1.15.4`)
- **Simple Producer** ([`producer.py`](producer.py)) + **producer-dapr** (`daprio/daprd:1.15.4`), built from the local `dapr-ledger` checkout by default
- **CLI** (`dapr-ledger-cli`), pre-configured in the `cli` Compose profile (or attachable from your host to `http://127.0.0.1:3500`)

> **Testing a published release instead of local source:** Override `CHECKPOINT_IMAGE` and `DAPR_LEDGER_SPEC` when starting Compose:
> ```bash
> CHECKPOINT_IMAGE=ghcr.io/synsi23b/dapr-ledger-checkpoint:0.1.1 DAPR_LEDGER_SPEC=dapr-ledger==0.1.1 docker compose up --build -d
> ```

> **Note:** This playground uses `state.redis` and `AUTH_MODE=insecure-headers` (`DAPR_LEDGER_INSECURE_DEV=1`) strictly for local experimentation. Do not use those settings in production.

## Quickstart

```bash
cd playground
docker compose up --build -d   # or: podman compose up --build -d
docker compose logs -f producer checkpoint-receiver
```

Wait a few seconds for `init-keys`, Redis, Dapr sidecars, and `producer` to start appending heartbeat entries to the `heartbeat` stream.

## Inspecting the stack with `dapr-ledger-cli`

You can run the CLI directly inside the Compose stack using the shared signing key:

```bash
# Check receiver metrics and heartbeat stream cursor
docker compose run --rm cli receiver metrics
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

Because `producer-dapr` exposes `127.0.0.1:3500` and `checkpoint-receiver` exposes `127.0.0.1:8000`, you can also run `dapr-ledger-cli` directly on your host:

```bash
pip install -e ../tools/ledger-cli
export DAPR_HTTP_URL=http://127.0.0.1:3500
export RECEIVER_URL=http://127.0.0.1:8000

# Extract the playground signing key once if you want to sign as the allowlisted key:
docker compose cp init-keys:/data/keys/producer.pem ./.playground-producer.pem || true
# Or simply generate a new key (and see untrusted-key behavior on the receiver):
dapr-ledger-cli append --stream host-demo --payload '{"from":"host"}'
dapr-ledger-cli receiver incidents
```

## Trying bad-actor scenarios

Run these against a disposable stream (so `heartbeat` stays active):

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
```

## Cleanup

```bash
docker compose down -v
```
