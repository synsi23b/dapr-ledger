# Command Center (`dapr-ledger-ops`)

`dapr-ledger-ops` is the Day-2 Operations and GDPR Privacy Command Center for `dapr-ledger`. It gives platform and privacy teams a single, audited, multi-app FastAPI control plane and self-contained Web UI (`/ui`) for Mode B Direct-to-WORM (and Mode A) deployments—without `az` CLI commands, database shell access, or exposing lifecycle mutations inside business microservices.

## What `dapr-ledger-ops` solves

- **Zero-`az`-CLI Day-2 operations**: browse WORM blobs, inspect stream health and outbox lag, run on-demand verification, restore rolled-back streams, cut over halted/forked streams, reset watermarks, and create snapshots over HTTPS with Entra ID / OIDC RBAC.
- **Multi-app control plane**: manage multiple applications and ledgers (MongoDB, PostgreSQL, or Dapr State) from one JSON configuration (`OPS_CONFIG_PATH` or `OPS_CONFIG_JSON`) with pooled Azure Blob clients.
- **Centralized privacy lifecycle**: move `rename_subject`, GDPR crypto-shredding erasure, KEK inventory, and resumable batch KEK re-wrapping out of business apps so producer database roles can drop `update`/`remove` (`UPDATE`/`DELETE`) on subjects.
- **Dual-approval governance & GDPR-safe audit trail**: enforce four-eyes approval (`OPS_REQUIRE_DUAL_APPROVAL=true`), future scheduling for GDPR grace periods, single-use HMAC confirmation tokens for recovery ops, and an append-only WORM-flushed `ops_audit` ledger that stores only opaque `subject_id` UUIDs (never plaintext emails or `external_id` values).

## Architecture

Run `dapr-ledger-ops` behind `ca-nginx` with **no Dapr sidecar** on `ca-nginx` (and no ingress directly from the internet to `ca-dapr-ledger-ops`). For details on why `ca-nginx` must never carry a Dapr sidecar, see [Hardening on Azure Container Apps](aca-hardening-guide.md#why-ca-nginx-must-not-run-a-dapr-sidecar).

```mermaid
flowchart LR
    Admin["Operator / Privacy Officer (Entra / OIDC JWT)"] --> Nginx["ca-nginx (no Dapr sidecar)"]
    Nginx -->|"HTTPS SNI + Host allowlist"| Ops["ca-dapr-ledger-ops (:8000 /ui & /api/*)"]

    subgraph DataPlane["Per-App Storage & Shared Azure Storage Account"]
        DbA["App A DB (MongoDB / PostgreSQL / Dapr State)"]
        DbB["App B DB (MongoDB / PostgreSQL / Dapr State)"]
        AuditDb["Ops Audit DB (append-only)"]

        subgraph BlobAcct["Azure Storage Account (container-level WORM)"]
            WormA["checkpoints-<app-a> (locked WORM)"]
            WormB["checkpoints-<app-b> (locked WORM)"]
            WormAudit["ops-audit (locked WORM)"]
            State["reconcile-state (mutable: watermarks, reports, change requests, locks)"]
        end
    end

    Ops --> DbA
    Ops --> DbB
    Ops --> AuditDb
    Ops -->|"Read / Cutover / Replay"| WormA
    Ops -->|"Read / Cutover / Replay"| WormB
    Ops -->|"Flush audit"| WormAudit
    Ops -->|"ETag CAS & reports"| State

    Cron["External dapr-ledger-reconcile Cron Job (RECONCILE_SAVE_REPORTS=1)"] -->|"Save run reports"| State
    Cron -->|"Read-only verify"| WormA
    Cron -->|"Read-only verify"| DbA
```

## Multi-app configuration reference

Load configuration via **either** `OPS_CONFIG_PATH` (file path) **or** `OPS_CONFIG_JSON` (inline JSON string)—setting both raises a startup `ValueError`. All secret fields accept **environment variable names only** (validated against `\A[A-Za-z_][A-Za-z0-9_]*\Z`); inline secrets are rejected.

### Full `CommandCenterConfig` JSON example

```json
{
  "apps": [
    {
      "app_id": "app-alpha",
      "display_name": "App Alpha (Mode B MongoDB)",
      "ledgers": [
        {
          "ledger_id": "user_profiles",
          "stream_key_field": "user_id",
          "privacy_policy": "user_ledger",
          "encrypt_notes": true,
          "encrypt_fields": ["email", "full_name"],
          "encrypt_payload": false,
          "redacted_text": "[REDACTED]",
          "schema_version": 0,
          "on_tamper": "halt"
        },
        {
          "ledger_id": "audit_events",
          "stream_key_field": "id",
          "privacy_policy": "none"
        }
      ],
      "storage_backend": "mongo",
      "mongo_uri_env": "APP_ALPHA_MONGO_URI",
      "mongo_db": "app_alpha_db",
      "mongo_auth_mode": "azure-oidc",
      "mongo_oidc_token_resource": "api://<mongo-app-id>",
      "mongo_oidc_client_id": "<uami-client-id>",
      "mongo_max_pool_size": 10,
      "mongo_heads_collection": "dapr_ledger_stream_heads",
      "mongo_cursors_collection": "dapr_ledger_pub_cursors",
      "worm_source": "azure",
      "azure_account_url": "https://<account>.blob.core.windows.net",
      "checkpoints_container": "checkpoints-app-alpha",
      "incidents_container": "incidents-app-alpha",
      "watermark_backend": "azure",
      "watermark_container": "reconcile-state",
      "key_resolver_backend": "none",
      "signer_mode": "none",
      "allowlist_json": "{\"apps\":{\"app-alpha\":{\"ledgers\":[\"user_profiles\",\"audit_events\"],\"allow_unsigned\":true}}}",
      "privacy_enabled": true,
      "subjects_collection": "dapr_ledger_subjects",
      "kek_env_vars": {
        "v1": "APP_ALPHA_KEK_V1",
        "v2": "APP_ALPHA_KEK_V2"
      },
      "active_kek_id": "v2",
      "verify_interval_seconds": 600,
      "full_verify_interval_seconds": 86400,
      "max_ahead_age_seconds": 600
    },
    {
      "app_id": "app-beta",
      "display_name": "App Beta (PostgreSQL + Dapr State optional)",
      "ledgers": [
        {
          "ledger_id": "orders",
          "stream_key_field": "order_id",
          "privacy_policy": "config_ledger",
          "encrypt_notes": true
        }
      ],
      "storage_backend": "postgres",
      "postgres_dsn_env": "APP_BETA_POSTGRES_DSN",
      "postgres_schema": "public",
      "postgres_table_prefix": "dapr_ledger",
      "worm_source": "azure",
      "azure_account_url": "https://<account>.blob.core.windows.net",
      "checkpoints_container": "checkpoints-app-beta",
      "watermark_backend": "azure",
      "watermark_account_url": "https://<mutable-account>.blob.core.windows.net",
      "watermark_container": "reconcile-state",
      "key_resolver_backend": "azure",
      "signer_mode": "none",
      "key_vault_allowed_hosts": ["<vault>.vault.azure.net"],
      "key_vault_allowed_key_names": ["app-beta-signing"],
      "privacy_enabled": false
    }
  ],
  "roles": {
    "read_role": "ops.read",
    "privacy_role": "ops.privacy",
    "approver_role": "ops.approver",
    "admin_role": "ops.admin"
  },
  "capabilities": {
    "enable_privacy_write": true,
    "enable_recovery_write": false,
    "enable_decrypt_view": false,
    "enable_on_demand_verify": true,
    "enable_scheduler": true,
    "require_dual_approval": true
  },
  "audit": {
    "enabled": true,
    "app_id": "dapr-ledger-ops",
    "ledger_id": "ops_audit",
    "storage_backend": "mongo",
    "mongo_uri_env": "OPS_AUDIT_MONGO_URI",
    "mongo_db": "ops_audit_db",
    "mongo_auth_mode": "azure-oidc",
    "mongo_oidc_token_resource": "api://<mongo-app-id>",
    "worm_backend": "azure",
    "azure_account_url": "https://<account>.blob.core.windows.net",
    "worm_container": "ops-audit"
  },
  "reports": {
    "backend": "azure",
    "azure_account_url": "https://<mutable-account-or-same>.blob.core.windows.net",
    "container": "reconcile-state",
    "max_runs_per_app": 200
  },
  "change_requests": {
    "backend": "azure",
    "azure_account_url": "https://<mutable-account-or-same>.blob.core.windows.net",
    "container": "reconcile-state",
    "approval_ttl_seconds": 604800,
    "poll_interval_seconds": 30
  },
  "confirm_token_secret_env": "OPS_CONFIRM_TOKEN_SECRET",
  "confirm_token_ttl_seconds": 300,
  "host": "0.0.0.0",
  "port": 8000,
  "log_format": "json"
}
```

### Key backend notes

- **MongoDB authentication (`mongo_auth_mode`)**:
  - `"uri"` (default): standard username/password or local URI via `mongo_uri_env`.
  - `"azure-oidc"` (recommended for ACA, Azure Functions, and AKS): uses `DefaultAzureCredential` via `build_azure_mongo_oidc_callback` (`MONGODB-OIDC` mechanism). Requires `mongo_oidc_token_resource` and optional `mongo_oidc_client_id` for user-assigned managed identities.
  - `"azure-imds"` (for Azure VMs): uses PyMongo's native `ENVIRONMENT="azure"` + `TOKEN_RESOURCE` IMDS federation (and optional `mongo_oidc_client_id` or `AZURE_CLIENT_ID` as `username`).
  - Programmatically, `dapr_ledger.mongo` exposes `MongoAuthConfig(mode=..., token_resource=..., managed_identity_client_id=..., max_pool_size=...)` and `open_async_mongo_client(uri, auth=...)`.
- **PostgreSQL (`storage_backend: "postgres"`)**: requires `postgres_dsn_env`; optional `postgres_schema` (`"public"`) and `postgres_table_prefix` (`"dapr_ledger"`).
- **Dapr State (`storage_backend: "dapr"`)**: uses `dapr_http_url`, optional `dapr_api_token_env`, `dapr_statestore`, `dapr_key_prefix`, `dapr_pubsub`, `dapr_topic`.
- **WORM backends (`worm_source`)**: `"azure"` (`azure_account_url` or `azure_connection_string_env`, `checkpoints_container`, `incidents_container`), `"jsonl"` (`worm_jsonl`, `incidents_jsonl`), `"dapr"` (`worm_statestore`, `worm_key_prefix`), or `"receiver"` (`receiver_url`, optional `receiver_bearer_token_env` / `receiver_entra_scope`).
- **Explicit Azure settings on top-level stores**: `ManagedAppConfig` watermarks fall back to the app's `azure_account_url` / `azure_connection_string_env` when `watermark_account_url` / `watermark_connection_string_env` are omitted. Top-level `audit`, `reports`, and `change_requests` blocks do **not** inherit from `apps[]`—specify `azure_account_url` or `azure_connection_string_env` on each block explicitly.

### Environment variable overrides

| Env var | Purpose |
|---|---|
| `OPS_CONFIG_PATH` / `OPS_CONFIG_JSON` | Path to JSON config or inline JSON (mutually exclusive) |
| `AUTH_MODE` | `entra`, `oidc`, `easyauth` (production) or `local`, `insecure-headers` (dev only) |
| `ENTRA_TENANT_ID`, `ENTRA_CLIENT_ID`, `ENTRA_ISSUER` | Microsoft Entra ID RS256 JWT validation settings |
| `OIDC_JWKS_URL`, `OIDC_ISSUER`, `OIDC_AUDIENCE`, `OIDC_ROLES_CLAIM` | Generic OIDC JWT validation settings (`OIDC_ROLES_CLAIM` defaults to `roles`) |
| `READ_ROLE`, `PRIVACY_ROLE`, `APPROVER_ROLE`, `ADMIN_ROLE` | Override `roles.*` in JSON |
| `OPS_ENABLE_PRIVACY_WRITE`, `OPS_ENABLE_RECOVERY_WRITE`, `OPS_ENABLE_DECRYPT_VIEW`, `OPS_ENABLE_ON_DEMAND_VERIFY`, `OPS_ENABLE_SCHEDULER`, `OPS_REQUIRE_DUAL_APPROVAL` | Override `capabilities.*` in JSON |
| `OPS_CONFIRM_TOKEN_SECRET_ENV` | Env var name holding >=32 bytes (raw UTF-8 or base64) HMAC secret for confirmation tokens (required across multiple replicas) |
| `HOST`, `PORT`, `LOG_FORMAT` | Server bind address (`0.0.0.0`), port (`8000`), and log format (`text` or `json`) |
| `DAPR_LEDGER_INSECURE_DEV` | Set to `1` for local development only (bypasses fail-closed startup checks) |

### Fail-closed startup checks

Without `DAPR_LEDGER_INSECURE_DEV=1`, `insecure_ops_settings()` refuses startup if:
- `AUTH_MODE` is not in `entra`, `oidc`, or `easyauth`
- `enable_privacy_write` or `enable_decrypt_view` is enabled without `privacy_role`
- `enable_recovery_write` is enabled without `admin_role`
- `enable_privacy_write` or `enable_recovery_write` is enabled without a persistent (`mongo`, `postgres`, or `dapr`) `audit` trail
- `enable_privacy_write` and `require_dual_approval` are both enabled without a durable `change_requests` store (`azure` or `file`)
- Any app uses `storage_backend: "memory"` or `key_resolver_backend: "azure"` without `key_vault_allowed_hosts`

## Azure Storage Account layout: single account vs separate accounts

### Recommended: one storage account with container-level WORM policies

Create one Azure Storage Account with **container-level** immutability policies instead of an account-level lock:

| Container | Immutability | Who writes | Purpose |
|---|---|---|---|
| `checkpoints-<app-a>` | Locked WORM | App A identity (+ Ops for cutover/replay) | App A immutable checkpoints/events |
| `checkpoints-<app-b>` | Locked WORM | App B identity (+ Ops for cutover/replay) | App B immutable checkpoints/events |
| `ops-audit` | Locked WORM | `dapr-ledger-ops` identity only | Command Center GDPR-safe audit trail |
| `reconcile-state` | Mutable (no WORM) | `dapr-ledger-ops` + cron job identities | Watermarks, saved run reports, subject change requests, scheduler locks |

**Why separate containers beat a shared prefix in Unsigned Mode B**: Azure RBAC scopes data-plane write permissions at the container boundary (unless ABAC conditions are carefully maintained). In Unsigned Mode B (`allow_unsigned: true`, `NoopSigner`), there is no per-app ES256 signature. Putting every app in one container under different prefixes would allow a compromised App A identity to write fabricated blobs under App B or `ops-audit`. Separate containers with container-scoped `Storage Blob Data Contributor` prevent cross-app and audit tampering at the IAM boundary.

### Alternative: account-level WORM policy

If compliance policy mandates an account-level immutability lock:
1. Keep `checkpoints-<app-a>`, `checkpoints-<app-b>`, and `ops-audit` in the locked WORM account.
2. Provision a second **mutable** (non-WORM) storage account for operational state.
3. Point `watermark_account_url` (per app), `reports.azure_account_url`, and `change_requests.azure_account_url` at the mutable account—or set `watermark_backend: "dapr"` for watermarks.

## Split Entra ID / OIDC App Roles & capability gates

Every capability defaults to fail-closed (`false`), except `require_dual_approval` which defaults to `true`.

| Setting / Role | Default | Grants / Gates |
|---|---|---|
| `READ_ROLE` (`roles.read_role`) | `null` | Fleet overview, streams, forensic inspect, WORM browse (ciphertext only), subjects list/detail, KEK inventory, runs, chain-reset inspect, snapshots list, audit list/verify, `/metrics/prometheus` |
| `PRIVACY_ROLE` (`roles.privacy_role`) | `null` | Submitting/cancelling subject change requests, inline privacy writes (when dual-approval is off), and WORM decrypt view |
| `APPROVER_ROLE` (`roles.approver_role`) | falls back to `PRIVACY_ROLE` | Approving, rejecting, and manually executing subject change requests (`RoleConfig.effective_approver_role`) |
| `ADMIN_ROLE` (`roles.admin_role`) | `null` | Recovery & governance mutations (`restore`, `replay-ahead`, `cutover`, `watermarks/reset`, `snapshots/create`) and `verify` (when `enable_recovery_write=true`) |
| `OPS_ENABLE_PRIVACY_WRITE` | `false` | Enables privacy write routes (`subjects/*` write plans/executes and `subject-requests/*` mutations) and activates the change-request poller in `OpsScheduler` |
| `OPS_ENABLE_RECOVERY_WRITE` | `false` | Enables `restore`, `replay-ahead`, `cutover`, `watermarks/reset`, and `snapshots/create` |
| `OPS_ENABLE_DECRYPT_VIEW` | `false` | Enables `GET /api/apps/{app_id}/worm/blob?decrypt=true` (also requires `PRIVACY_ROLE` and writes a `decrypt_read` entry to `ops_audit`) |
| `OPS_ENABLE_ON_DEMAND_VERIFY` | `false` | Allows `READ_ROLE` callers to trigger read-only `POST /api/apps/{app_id}/verify` (also allowed for `ADMIN_ROLE` when `OPS_ENABLE_RECOVERY_WRITE=true`) |
| `OPS_ENABLE_SCHEDULER` | `false` | Enables periodic verification sweeps inside `OpsScheduler` using per-app `verify_interval_seconds` / `full_verify_interval_seconds` |
| `OPS_REQUIRE_DUAL_APPROVAL` | `true` | Blocks inline `subjects/rename/execute`, `subjects/erase/execute`, and `kek/rewrap/execute` with `403`, requiring two-admin workflows via `subject-requests/*` |

## Scheduled & four-eyes (dual-approval) subject lifecycle

With `OPS_REQUIRE_DUAL_APPROVAL=true` (default), all rename, GDPR erasure, and KEK re-wrap mutations go through `/api/apps/{app_id}/subject-requests/*`:

- **Immediate or scheduled execution**:
  - Pass `"scheduled_for": null` (or omit) to execute **immediately** inside the 2nd admin's `POST .../approve` call.
  - Pass a future timezone-aware UTC ISO-8601 `"scheduled_for"` timestamp (for example, a 30-day GDPR deletion grace period or planned account rename). Approved requests wait in `approved` status until `OpsScheduler` (or a manual `POST .../execute`) runs after `scheduled_for`.
- **Strict self-approval / self-rejection prohibition**: the approver or rejector actor is compared case-insensitively against `requested_by`. Self-approval and self-rejection fail with HTTP `403`.
- **GDPR hygiene**:
  - Pending `new_external_id` for rename requests is encrypted under the subject's own DEK using `privacy.encrypt_text(subject_id, new_external_id, by_subject_id=True, aad=f"dapr-ledger:ops:change-request:{app_id}:{request_id}:new_external_id")`.
  - API responses always exclude `encrypted_new_external_id`, and the field is scrubbed (`null`) on every terminal state (`executed`, `failed`, `rejected`, `cancelled`, `expired`).
  - `OpsAuditPayload` rejects `@` in `target_ref` and forbids `external_id`, `old_external_id`, `new_external_id`, `email`, `plaintext`, `wrapped_dek`, and `dek` inside `summary`. Only opaque `subject_id` UUIDs plus `requested_by`, `approved_by`, `request_id`, `scheduled_for`, and `executed_by` are written to `ops_audit`.
- **Multi-replica safety**: `AzureBlobChangeRequestStore` persists requests under `change-requests/<app_id>/<request_id>.json` in the mutable `reconcile-state` container and performs ETag CAS transitions (`approved -> executing`) so concurrent `OpsScheduler` replicas execute each due request at most once. Note that `OpsScheduler` polls due change requests automatically whenever `enable_privacy_write=true` and `change_requests` is configured—even when `enable_scheduler=false`.

## `CachingSubjectStore` cross-replica invalidation

Every privacy mutation executed by `dapr-ledger-ops` (rename, GDPR erase, KEK re-wrap, and pseudonymized epoch cutover) increments `cache_epoch` in the subjects metadata collection/table (`<subjects_collection>_meta` on MongoDB, `<table_prefix>_subjects_meta` on PostgreSQL).

Configure producer apps to poll `cache_epoch` so ACA replicas automatically evict stale cache entries within seconds—with no `az containerapp revision restart`:

```python
from dapr_ledger.privacy_stores import create_privacy_manager

privacy = create_privacy_manager(
    storage,
    key_wrapper=key_wrapper,
    cache_ttl_seconds=300.0,
    cache_epoch_poll_interval_seconds=5.0,  # requires cache_ttl_seconds
)
```

If wrapping a `SubjectStore` directly, pass `epoch_poll_interval_seconds=5.0` to `CachingSubjectStore(inner, ttl_seconds=300.0, epoch_poll_interval_seconds=5.0)`.

## Least-privilege database roles

Once `dapr-ledger-ops` owns subject lifecycle mutations, strip `update`/`remove` (`UPDATE`/`DELETE`) on subjects from producer apps. Generate exact role scripts with `dapr_ledger.privacy_admin`:

### MongoDB 8.0+

```python
from dapr_ledger.mongo import MongoLedgerStorage
from dapr_ledger.privacy_admin import (
    grant_mongo_ops_role_js,
    grant_mongo_producer_subjects_role_js,
)

# Producer: append-only ledger + find/insert on subjects, find on subjects_meta
print(
    MongoLedgerStorage.grant_append_only_role_js(
        "app_alpha_ledger_rw",
        database="app_alpha_db",
        ledger_ids=["user_profiles", "audit_events"],
    )
)
print(
    grant_mongo_producer_subjects_role_js(
        "app_alpha_subjects_rw",
        database="app_alpha_db",
        collection="dapr_ledger_subjects",
    )
)

# Command Center: toggle enable_privacy_write / enable_recovery_write per least privilege
print(
    grant_mongo_ops_role_js(
        "dapr_ledger_ops_role",
        database="app_alpha_db",
        ledger_ids=["user_profiles", "audit_events"],
        subjects_collection="dapr_ledger_subjects",
        enable_privacy_write=True,
        enable_recovery_write=False,
    )
)
```

### PostgreSQL

```python
from dapr_ledger.postgres import PostgresLedgerStorage
from dapr_ledger.privacy_admin import (
    grant_postgres_ops_role_sql,
    grant_postgres_producer_subjects_role_sql,
)

# Producer: append-only ledger + SELECT/INSERT on subjects, SELECT on subjects_meta
print(
    PostgresLedgerStorage.grant_append_only_role_sql(
        "app_beta_producer",
        schema="public",
        table_prefix="dapr_ledger",
    )
)
print(
    grant_postgres_producer_subjects_role_sql(
        "app_beta_producer",
        schema="public",
        table_prefix="dapr_ledger",
    )
)

# Command Center
print(
    grant_postgres_ops_role_sql(
        "dapr_ledger_ops",
        schema="public",
        table_prefix="dapr_ledger",
        enable_privacy_write=True,
        enable_recovery_write=False,
    )
)
```

## `ca-nginx` reverse proxy snippet

Give `ca-nginx` **no Dapr sidecar**, configure `ca-dapr-ledger-ops` with `ingress.external_enabled = false`, and forward only the explicit Command Center route allowlist:

```nginx
resolver 168.63.129.16 valid=30s ipv6=off;

server {
    listen 8080;

    set $ops_origin "https://<ca-dapr-ledger-ops-internal-fqdn>";

    # Defense-in-depth: never expose Dapr paths.
    location ^~ /dapr/   { return 404; }
    location ^~ /events/ { return 404; }

    # Explicit allowlist for dapr-ledger-ops UI, API, probes, and metrics.
    location ~ ^/(ui(/|$)|api/|health$|readyz$|metrics/prometheus$) {
        proxy_pass $ops_origin;
        proxy_http_version 1.1;

        # Required for ACA Internal Envoy TLS SNI + Host routing.
        proxy_ssl_server_name on;
        proxy_ssl_verify on;
        proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;
        proxy_set_header Host <ca-dapr-ledger-ops-internal-fqdn>;

        # Pass Entra/OIDC Bearer token; strip spoofable headers.
        proxy_set_header Authorization $http_authorization;
        proxy_set_header dapr-api-token "";
        proxy_set_header X-MS-CLIENT-PRINCIPAL "";
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
    }

    location / {
        return 404;
    }
}
```

## Container image build

The hardened distroless image includes `/app/.venv/bin/dapr-ledger-ops`. Build with the database extra you need (`mongo` or `postgres`):

```bash
# MongoDB + Azure + FastAPI
docker build --build-arg EXTRAS=azure,fastapi,mongo -t dapr-ledger-ops:local .

# PostgreSQL + Azure + FastAPI
docker build --build-arg EXTRAS=azure,fastapi,postgres -t dapr-ledger-ops:local .

# Run with read-only rootfs and dropped capabilities
docker run -p 8000:8000 \
  --read-only --cap-drop=ALL --security-opt=no-new-privileges:true \
  --entrypoint /app/.venv/bin/dapr-ledger-ops \
  --env-file ops.env \
  dapr-ledger-ops:local
```

## Zero-`az`-CLI Day-2 playbooks

All examples below use `https://<ops>` with an Entra/OIDC Bearer token holding the required role (`$PRIV_TOKEN`, `$APPROVER_TOKEN`, or `$ADMIN_TOKEN`).

### 1. Scheduled GDPR erasure with second-admin approval

1. **Privacy operator** submits a deletion request (future UTC timestamp for grace period, or omit `scheduled_for` to execute immediately upon approval):
   ```bash
   curl -sS -X POST "https://<ops>/api/apps/app-alpha/subject-requests/erase" \
     -H "Authorization: Bearer $PRIV_TOKEN" -H "Content-Type: application/json" \
     -d '{"external_id":"alice@example.com","reason":"GDPR Art.17 ticket-4821","scheduled_for":"2027-02-01T00:00:00Z"}'
   ```
2. **Second admin (distinct identity)** approves:
   ```bash
   curl -sS -X POST "https://<ops>/api/apps/app-alpha/subject-requests/<request_id>/approve" \
     -H "Authorization: Bearer $APPROVER_TOKEN" -H "Content-Type: application/json" \
     -d '{"comment":"Verified legal ticket-4821"}'
   ```
3. `OpsScheduler` claims the request via ETag CAS once `scheduled_for` arrives, deletes the DEK, bumps `cache_epoch`, and records an opaque `subject_id` entry in `ops_audit`.

### 2. Subject rename

1. Submit `POST /api/apps/app-alpha/subject-requests/rename` with `{"old_external_id":"bob@example.com","new_external_id":"bob.sato@example.com","reason":"Domain migration","scheduled_for":null}`. The new ID is stored encrypted under Bob's DEK.
2. Second admin calls `POST /api/apps/app-alpha/subject-requests/<request_id>/approve`. Because `scheduled_for` is `null`, it executes immediately, scrubs `encrypted_new_external_id`, bumps `cache_epoch`, and keeps the same `subject_id` and WORM chain.

### 3. KEK rotation (`v1 -> v2`) with inventory and resumable batch re-wrap

1. Deploy producers and `dapr-ledger-ops` with both `v1` and `v2` in `kek_env_vars`, setting `active_kek_id: "v2"`.
2. Inspect remaining `v1` subjects via `GET /api/apps/app-alpha/kek-inventory`.
3. Submit `POST /api/apps/app-alpha/subject-requests/rewrap` with `{"source_key_id":"v1","batch_size":200,"reason":"Quarterly KEK rotation"}`.
4. Second admin approves; repeat batches until `counts.v1` reaches `0` and `"v1"` appears in `safe_to_retire_key_ids`, then remove `v1` from deployment secrets.

### 4. Rollback -> quiescence-gated WORM restore

1. Stop producer replicas for the affected app (so leases expire and heads stabilize).
2. Plan restore: `POST /api/apps/app-alpha/restore/plan` with `{"ledger_ids":["user_profiles"],"probe_seconds":5.0}`. Confirm `blockers` is empty and inspect the quiescence warnings.
3. Execute restore with the single-use `confirm_token`: `POST /api/apps/app-alpha/restore/execute` with `{"ledger_ids":["user_profiles"],"confirm_token":"<token>","reason":"Restore rolled-back rows","force_ignore_leases":false}`.

### 5. Fork -> pseudonymized `.e2` epoch cutover

1. Plan cutover: `POST /api/apps/app-alpha/cutover/plan` with `{"ledger_id":"user_profiles","stream_key":"<subject_id>"}`. The response shows the WORM anchor, `new_stream_key` (`<subject_id>.e2`), and a `confirm_token`.
2. Execute cutover: `POST /api/apps/app-alpha/cutover/execute` with `{"ledger_id":"user_profiles","stream_key":"<subject_id>","confirm_token":"<token>","reason":"Fork at v3; cut over to e2"}`. This appends & flushes `v1` of `.e2`, updates `stream_epochs` via CAS, bumps `cache_epoch`, and audits only the opaque `subject_id`.

### 6. Mode B `historical_reset_hashes` export before sealing

Before sealing a Mode B ledger in `allowlist_json` / `allowlist_path`, call `GET /api/apps/app-alpha/ledgers/audit_events/chain-reset` (or open the Governance tab in `/ui`) and copy `allowlist_snippet` containing all observed `historical_reset_hashes`.

### 7. New WORM generation: watermark reset + replay-ahead + full-verify

1. Stop producers, point the app config at the new empty WORM container, and update `allowlist_json` (`expected_start_versions: "any"` if starting from a non-empty backup).
2. Plan and execute `POST /api/apps/app-alpha/watermarks/reset/plan` -> `/execute`.
3. Plan and execute `POST /api/apps/app-alpha/replay-ahead/plan` -> `/execute` (with `"full_verify": true`).
4. Run `POST /api/apps/app-alpha/verify` with `{"full_verify": true}` and confirm `"ok": true` before restarting producers.

## External cron integration (`RECONCILE_SAVE_REPORTS=1`)

If you run `dapr-ledger-reconcile` externally as an ACA Container Apps Job, set `RECONCILE_SAVE_REPORTS=1` so every cron run writes a report to the same store that `dapr-ledger-ops` reads:

- Azure Blob: defaults to `RECONCILE_REPORT_CONTAINER`, or the watermark container, or `reconcile-state`.
- File backend: set `RECONCILE_REPORT_DIR`, or defaults to `<watermark_dir>/reports`.

Run reports appear alongside any built-in `OpsScheduler` runs in `GET /api/apps/{app_id}/runs` and the Command Center UI.

## HTTP API endpoint reference

| Method & Path | Role / Capability | Purpose |
|---|---|---|
| `GET /health`, `GET /readyz` | Public | Liveness and fleet readiness probes |
| `GET /`, `GET /ui`, `GET /ui/` | Public (data APIs require JWT) | Redirect to `/ui` and serve CSP-nonced Web UI SPA |
| `GET /api/me` | `READ_ROLE` | Authenticated actor, effective roles, capabilities, and apps |
| `GET /api/overview` | `READ_ROLE` | Fleet health, outbox lag, verify age, and audit summary |
| `GET /api/apps/{app_id}/ledgers/{ledger_id}/streams` | `READ_ROLE` | Paginated stream diagnostics joined with watermarks and epochs |
| `GET /api/apps/{app_id}/ledgers/{ledger_id}/streams/{stream_key}/inspect` | `READ_ROLE` | Read-only forensic inspection and recommended action |
| `GET /api/apps/{app_id}/worm/browse` | `READ_ROLE` | Browse virtual folders and WORM blobs under `app_id` |
| `GET /api/apps/{app_id}/worm/blob` | `READ_ROLE` (`decrypt=true` also requires `enable_decrypt_view` + `PRIVACY_ROLE`) | Read one WORM blob, optional DB hash compare, optional audited decrypt |
| `GET /api/apps/{app_id}/runs`, `GET /api/apps/{app_id}/runs/{run_id}` | `READ_ROLE` | List or fetch persisted verification run reports |
| `GET /api/apps/{app_id}/ledgers/{ledger_id}/chain-reset` | `READ_ROLE` | Mode B chain-reset policy state and `historical_reset_hashes` snippet |
| `GET /api/apps/{app_id}/ledgers/{ledger_id}/snapshots` | `READ_ROLE` | Snapshot coverage and version lag per stream |
| `GET /api/audit`, `POST /api/audit/verify` | `READ_ROLE` | List GDPR-safe audit entries and verify hash-chain integrity |
| `GET /metrics/prometheus` | `READ_ROLE` | Prometheus 0.0.4 fleet health and scheduler metrics |
| `GET /api/apps/{app_id}/subjects`, `GET /api/apps/{app_id}/subjects/{subject_ref}` | `READ_ROLE` | List subjects (no wrapped DEKs) or inspect cross-ledger epochs |
| `GET /api/apps/{app_id}/kek-inventory` | `READ_ROLE` | KEK key_id counts, `safe_to_retire_key_ids`, `unloaded_warning_key_ids` |
| `POST /api/apps/{app_id}/subjects/rename/{plan,execute}` | `PRIVACY_ROLE` + `enable_privacy_write` (`execute` blocked if dual approval is on) | Plan or inline-execute subject rename |
| `POST /api/apps/{app_id}/subjects/erase/{plan,execute}` | `PRIVACY_ROLE` + `enable_privacy_write` (`execute` blocked if dual approval is on) | Plan or inline-execute GDPR erasure |
| `POST /api/apps/{app_id}/kek/rewrap/{plan,execute}` | `PRIVACY_ROLE` + `enable_privacy_write` (`execute` blocked if dual approval is on) | Plan or inline-execute batch KEK re-wrap |
| `GET /api/apps/{app_id}/subject-requests`, `GET /api/apps/{app_id}/subject-requests/{request_id}` | `READ_ROLE` | List or inspect dual-approval change requests (ciphertext hidden) |
| `POST /api/apps/{app_id}/subject-requests/{rename,erase,rewrap}` | `PRIVACY_ROLE` + `enable_privacy_write` | Submit pending (optionally scheduled) change request |
| `POST /api/apps/{app_id}/subject-requests/{request_id}/cancel` | `PRIVACY_ROLE` + `enable_privacy_write` | Cancel pending/approved request and scrub encrypted payload |
| `POST /api/apps/{app_id}/subject-requests/{request_id}/{approve,reject,execute}` | `APPROVER_ROLE` (or `PRIVACY_ROLE`) + `enable_privacy_write` | 2nd-admin approve/reject (self blocked `403`) or manual execute |
| `POST /api/apps/{app_id}/verify` | (`READ_ROLE` + `enable_on_demand_verify`) or (`ADMIN_ROLE` + `enable_recovery_write`) | On-demand verification pass (persists run report if configured) |
| `POST /api/apps/{app_id}/restore/{plan,execute}` | `ADMIN_ROLE` + `enable_recovery_write` | Quiescence-gated WORM restore |
| `POST /api/apps/{app_id}/replay-ahead/{plan,execute}` | `ADMIN_ROLE` + `enable_recovery_write` | Replay unpublished/ahead entries to WORM |
| `POST /api/apps/{app_id}/cutover/{plan,execute}` | `ADMIN_ROLE` + `enable_recovery_write` | Epoch cutover (`<subject_id>.e2` or custom key) + `cache_epoch` bump |
| `POST /api/apps/{app_id}/watermarks/reset/{plan,execute}` | `ADMIN_ROLE` + `enable_recovery_write` | Reset verification watermarks for a new WORM generation |
| `POST /api/apps/{app_id}/snapshots/create` | `ADMIN_ROLE` + `enable_recovery_write` | Create signed tail snapshots for streams exceeding `min_gap` |
