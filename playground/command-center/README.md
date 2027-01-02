# Command Center Playground (`dapr-ledger-ops`)

This local Compose stack runs a two-app Mode B (unsigned Direct-to-WORM) deployment with **no Dapr sidecars** and **no Key Vault**:

- `mongo` (`mongo:8.0`): stores `app_alpha_db`, `app_beta_db`, and `ops_audit_db`.
- `azurite` (`mcr.microsoft.com/azure-storage/azurite`): emulates Azure Blob Storage with separate containers (`checkpoints-app-alpha`, `checkpoints-app-beta`, `ops-audit`, and mutable `reconcile-state`).
- `producer`: seeds encrypted Mode B records across `app-alpha` (`alice` on KEK `v1`, `carol` on KEK `v1`, `bob` on KEK `v2`, plus plain `app_events`) and `app-beta` (`dave` on KEK `v1`, 2 versions).
- `ops`: runs `dapr-ledger-ops` at `http://127.0.0.1:8150/ui` with `AUTH_MODE=local`, `OPS_REQUIRE_DUAL_APPROVAL=true`, and all capabilities enabled for local testing.
- `demo` (`demo` profile): runs an 8-step two-admin walkthrough exercising overview/lag, audited WORM decrypt, self-approval `403` + immediate rename + `CachingSubjectStore` auto-eviction, scheduled + immediate GDPR erasure, KEK inventory + batch re-wrap (`v1 -> v2`), rollback restore, `.e2` fork cutover, and `ops_audit` hash-chain verification.

> Do **not** use `AUTH_MODE=local`, `DAPR_LEDGER_INSECURE_DEV=1`, deterministic dev KEKs, or the Azurite emulator key in production. See [`docs/command-center.md`](../../docs/command-center.md) for hardened Azure Container Apps deployment instructions.

## Quickstart

```bash
cd playground/command-center
docker compose up --build -d
```

Open `http://127.0.0.1:8150/ui` (set `OPS_PORT` if port `8150` is already in use by `playground/privacy`).

## Mint dev JWTs for `admin-1` and `admin-2`

Because `ops` runs with `AUTH_MODE=local`, generate two HS256 Bearer tokens with distinct actor identities so you can test four-eyes approval in the UI or via `curl`:

```bash
docker compose run --rm --no-deps --entrypoint python ops -c "
import sys
sys.path.insert(0, '/app/command-center')
from demo import mint_dev_jwt
for actor in ('admin-1@example.com', 'admin-2@example.com'):
    print(actor, mint_dev_jwt(
        actor=actor,
        roles=('ops-read', 'ops-privacy', 'ops-admin'),
        secret='local-dev-ops-jwt-secret-32bytes',
        audience='dapr-ledger-ops-local',
        issuer='https://dev-local-issuer',
    ))
"
```

Paste one token into the Command Center UI Auth prompt to submit change requests, then switch to the second token to approve them.

## Run the automated 8-step walkthrough

```bash
docker compose --profile demo run --rm demo
```

## Tear down

```bash
docker compose --profile demo down -v
```
