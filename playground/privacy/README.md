# Privacy and crypto-shredding playground

This local Compose stack runs the full personal data and GDPR crypto-shredding workflow. Crypto-shredding destroys a subject encryption key so stored personal data becomes unreadable. A subject is a person or account mapped to a random UUID and a dedicated encryption key. The stack uses MongoDB 8.0, Redis, Dapr Pub/Sub (`daprio/daprd:1.15.4`), and `CheckpointReceiver` with an immutable `FileCheckpointStorage` WORM stream.

Do not use these playground values in production. This stack uses `AUTH_MODE=insecure-headers`, `DAPR_LEDGER_INSECURE_DEV=1`, and local KEK (key-encryption key) files only for local testing.

## Components

- `mongo` (`mongo:8.0`, `127.0.0.1:27019`): stores append-only `user_profiles`, `user_vault`, `app_config`, and `*__snapshots`. It also stores mutable `dapr_ledger_stream_heads`, `dapr_ledger_pub_cursors`, and `dapr_ledger_subjects`.
- `redis` (`redis:7.4-alpine`): runs as the Dapr Pub/Sub broker.
- `init-keys` ([`init_privacy.py`](init_privacy.py)): generates the ES256 keypair, `allowlist.json` (for `user_profiles`, `user_vault`, and `app_config`), and two 32-byte AES-256 KEK files (`kek-v1.bin` and `kek-v2.bin`). It creates MongoDB indexes and the least-privilege `ledger_app` user. `ledger_app_ledger` grants `find` and `insert` on ledger collections, and `find`, `insert`, and `update` on heads and cursors. `ledger_app_subjects` grants `find`, `insert`, `update`, and `remove` only on `dapr_ledger_subjects`.
- `checkpoint-receiver` and `checkpoint-dapr`: inspect incoming entries and write immutable checkpoints to `/data/checkpoint-store/checkpoints.jsonl`. Open the dashboard at `http://127.0.0.1:8150/dashboard`. Select Auth, then Dev Headers (for example `X-Actor: dev`).
- `producer-dapr` (`127.0.0.1:3550`): runs as the producer Dapr sidecar for Pub/Sub publishing.
- `demo` (`profiles: ["demo"]`, [`demo.py`](demo.py)): connects as `ledger_app` with `MongoLedgerStorage(..., auto_create_indexes=False)` and `MongoSubjectStore(..., auto_create_indexes=False)`.

## Quickstart

Run the automated seven-step walkthrough from the `playground/privacy` directory:

```bash
cd playground/privacy
./run_demo.sh          # keeps stack running for inspection
./run_demo.sh --down   # tears down containers and volumes afterwards
```

The `walkthrough` command runs these seven steps:

1. Append entries to `user_profiles` (`encrypt_fields`), `user_vault` (`encrypt_payload=True`), and `app_config` (`config_ledger()`). Flush them through Dapr Pub/Sub and wait for all 5 WORM checkpoints.
2. Read decrypted entries and make sure that no plaintext personal data appears in `user_profiles`, `user_vault`, `app_config`, or `checkpoints.jsonl`.
3. Run `delete_many` and `update_many` on `user_profiles` as `ledger_app`. Make sure that MongoDB blocks both with `OperationFailure` (code `13`, Unauthorized).
4. Call `rename_subject("alice@example.com", "alice.new@example.com")`. This updates only `SubjectStore` and writes no new entry.
5. Run epoch cutover on `user_vault` (`<subject_id>.e2`) with `Reconciler` and `FileWormReader`. An epoch cutover starts a new stream anchored to the last valid WORM checkpoint. Make sure that `"epoch_cutover"` stays unencrypted next to `"_enc"` and `user_profiles` stays untouched.
6. Call `erase("alice.new@example.com")` and `erase("admin@corp.example")`. Make sure that app reads return `None` and auditor reads (`by_subject_id=True`) show `[REDACTED]` with opaque UUIDs. Make sure that `app_config` stays readable and `bob@example.com` is unaffected.
7. Run `verify_all()` on all three ledgers and `verify_worm_jsonl(...)` on `checkpoints.jsonl`.

## Interactive subcommands

Start the stack from the `playground/privacy` directory, then run any `demo` subcommand. To test KEK rotation (wrapping new DEKs under `v2` while still unwrapping `v1` DEKs), set `ACTIVE_KEK_VERSION=v2` when you run `demo`:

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

## Inspecting MongoDB directly

While the stack is running, run these commands from `playground/privacy` to inspect raw ledger documents and `dapr_ledger_subjects`:

```bash
docker compose exec mongo mongosh -u root -p privacy-admin-pass \
  --authenticationDatabase admin --quiet dapr_ledger \
  --eval 'printjson(db.user_profiles.find().sort({sk: 1, v: 1}).toArray())'

docker compose exec mongo mongosh -u root -p privacy-admin-pass \
  --authenticationDatabase admin --quiet dapr_ledger \
  --eval 'printjson(db.dapr_ledger_subjects.find().toArray())'
```

You can also connect from your host on port `27019`:

```bash
mongosh "mongodb://root:privacy-admin-pass@127.0.0.1:27019/dapr_ledger?authSource=admin"
```

## Cleanup

When you finish testing, run this command from `playground/privacy`. It stops and removes all containers and the Compose network. Passing `-v` deletes the named volumes for MongoDB data and generated keys:

```bash
docker compose down -v
```
