# Privacy & Crypto-Shredding Playground

This self-contained Compose stack exercises the full PII / GDPR **Crypto-Shredding** workflow against real MongoDB 8.0, Redis + Dapr Pub/Sub (`daprio/daprd:1.15.4`), and the hardened `CheckpointReceiver` with an immutable `FileCheckpointStorage` **WORM Stream**.

Do not use these playground values in production. This stack uses `AUTH_MODE=insecure-headers`, `DAPR_LEDGER_INSECURE_DEV=1`, and local KEK files strictly for local testing.

## Components

- `mongo` (`mongo:8.0`, `127.0.0.1:27019`): stores append-only `user_profiles`, `user_vault`, `app_config` (plus `*__snapshots`), mutable `dapr_ledger_stream_heads` / `dapr_ledger_pub_cursors`, and the mutable `dapr_ledger_subjects` collection.
- `redis` (`redis:7.4-alpine`): Dapr Pub/Sub broker.
- `init-keys` ([`init_privacy.py`](init_privacy.py)): generates the ES256 keypair, `allowlist.json` (for `user_profiles`, `user_vault`, and `app_config`), two 32-byte AES-256 KEK files (`kek-v1.bin`, `kek-v2.bin`), creates MongoDB indexes, and grants the least-privilege `ledger_app` user (`ledger_app_ledger`: `find`/`insert` on ledger collections and `find`/`insert`/`update` on heads/cursors; `ledger_app_subjects`: `find`/`insert`/`update`/`remove` *only* on `dapr_ledger_subjects`).
- `checkpoint-receiver` & `checkpoint-dapr`: verifies entries and writes immutable checkpoints to `/data/checkpoint-store/checkpoints.jsonl`. Dashboard runs at `http://127.0.0.1:8150/dashboard` (click **Auth** -> **Dev Headers**, e.g. `X-Actor: dev`).
- `producer-dapr` (`127.0.0.1:3550`): producer Dapr sidecar for Pub/Sub publishing.
- `demo` (`profiles: ["demo"]`, [`demo.py`](demo.py)): connects as `ledger_app` using `MongoLedgerStorage(..., auto_create_indexes=False)` and `MongoSubjectStore(..., auto_create_indexes=False)`.

## Quickstart (automated 7-step walkthrough)

```bash
cd playground/privacy
./run_demo.sh          # keeps stack running for inspection
./run_demo.sh --down   # tears down containers and volumes afterwards
```

The `walkthrough` command:
1. Appends entries across `user_profiles` (`encrypt_fields`), `user_vault` (`encrypt_payload=True`), and `app_config` (`config_ledger()`), flushes via Dapr Pub/Sub, and waits for all 5 WORM checkpoints.
2. Reads decrypted entries and asserts zero plaintext PII appears in `user_profiles` / `user_vault` / `app_config` or `checkpoints.jsonl`.
3. Attempts `delete_many` and `update_many` on `user_profiles` as `ledger_app` and confirms MongoDB blocks both with `OperationFailure` (code `13`, Unauthorized).
4. Calls `rename_subject("alice@example.com", "alice.new@example.com")` (store-only, continuous history, no new entry).
5. Runs **Epoch Cutover** on `user_vault` (`<subject_id>.e2`) via `Reconciler` + `FileWormReader` and verifies `"epoch_cutover"` remains unencrypted alongside `"_enc"` while `user_profiles` stays untouched.
6. Calls `erase("alice.new@example.com")` and `erase("admin@corp.example")`, verifying app reads return `None`, auditor reads (`by_subject_id=True`) show `[REDACTED]` + opaque UUIDs, `app_config` stays readable, and `bob@example.com` is unaffected.
7. Runs `verify_all()` on all 3 ledgers and `verify_worm_jsonl(...)` on `checkpoints.jsonl`.

## Interactive Subcommands

```bash
cd playground/privacy
docker compose up --build -d

docker compose run --rm demo write-user --email carol@example.com --name "Carol Tanaka" --phone "+81-90-2222-3333" --iban DE12500105170648489890
docker compose run --rm demo write-config --stream feature-flags --actor ops@corp.example --notes "Toggled flag for carol@example.com" --payload '{"beta": true}'
docker compose run --rm demo read-user --ledger user_profiles --subject carol@example.com
docker compose run --rm demo list-streams --ledger user_profiles
docker compose run --rm demo inspect-raw
docker compose run --rm demo rename --old carol@example.com --new carol.new@example.com
docker compose run --rm demo cutover --subject carol.new@example.com --email carol.new@example.com --iban DE12500105170648489890
docker compose run --rm demo shred --subject carol.new@example.com
docker compose run --rm demo read-user --ledger user_profiles --subject <subject_id> --by-subject-id
docker compose run --rm demo verify-worm
docker compose run --rm demo test-append-only
```

To test KEK rotation (wrapping new DEKs under `v2` while still unwrapping legacy `v1` DEKs), set `ACTIVE_KEK_VERSION=v2` when invoking `demo`.

## Inspecting MongoDB Directly

```bash
docker compose exec mongo mongosh -u root -p privacy-admin-pass \
  --authenticationDatabase admin --quiet dapr_ledger \
  --eval 'printjson(db.user_profiles.find().sort({sk: 1, v: 1}).toArray())'

docker compose exec mongo mongosh -u root -p privacy-admin-pass \
  --authenticationDatabase admin --quiet dapr_ledger \
  --eval 'printjson(db.dapr_ledger_subjects.find().toArray())'
```

Or connect from the host on port `27019`:

```bash
mongosh "mongodb://root:privacy-admin-pass@127.0.0.1:27019/dapr_ledger?authSource=admin"
```

## Cleanup

```bash
docker compose down -v
```
