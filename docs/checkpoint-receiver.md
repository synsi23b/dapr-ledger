# Checkpoint receiver server

This document describes the security model, event state machine, and container configuration for `dapr-ledger-checkpoint` (Mode A). Read [Library classes and usage](library-classes-and-usage.md#checkpointreceiver) for embedded Python usage. Read [Hardening on Azure Container Apps](aca-hardening-guide.md) for ACA deployment without Easy Auth.

## Security model

The receiver enforces authentication, stream integrity, and trust boundaries for every incoming event. A genesis entry is the first entry in a stream (`v1`). These eight rules define the security model:

- Producer authentication: give every app its own signing key and list it under `apps.<app_id>.key_ids` in the allowlist. The receiver accepts an event only if a key allowlisted for its own `app_id` signed it. A compromised pod can then write only to its own streams. Do not share keys across apps or use `from_env_insecure_dev()` in production. Any producer can impersonate any app when keys are shared.
- Stream-halting conflicts: only conflicts with a valid signature halt a stream. These conflicts are a fork, a `prev_hash` mismatch, a version before the start or below the pin, and a bad genesis entry. Events without a valid signature from an allowlisted key for that `app_id` are recorded as incidents and dropped. Those events never halt a stream. Examples include a bad schema, an unknown or unauthorized key, and an invalid signature. The receiver caps stored untrusted events at 4 KB with their byte size and SHA-256 hash. WORM halt incidents apply across `get_cursor`, `list_cursors`, and `get_metrics()`. Editing mutable cursor state cannot clear a halted stream.
- Fail-closed allowlist: `AllowlistPolicy.from_env()` raises an error if no allowlist is configured or if `allow_all_local` is set without apps. Use `AllowlistPolicy.from_env_insecure_dev()` only for local development because it accepts any producer.
- Key Vault host allowlist: `AzureKeyVaultKeyResolver(allowed_vault_hosts=...)` requires at least one host and never contacts other hosts. Set `allowed_key_names` to restrict signing keys inside a shared vault. Pass `allowed_key_ids` to `dapr_ledger.configure(...)` or `Ledger(...)` to restrict producer reads.
- Delivery ordering and gap timeouts: unpinned streams require `v1` by default. Out-of-order delivery (`v2` before `v1`) returns `RETRY` instead of starting mid-stream. Use `expected_start_versions` with a positive integer or `"any"` to onboard an existing stream mid-history, with a non-null `prev_hash` when `version > 1`. If a gap or attestation lag stays stuck for `gap_timeout_seconds` (default 60s), the receiver records `version_gap_timeout` once and returns `RETRY` without halting. Pending gap-state tracking is bounded in memory by `max_gap_states` (`MAX_GAP_STATES`, default `10000`, LRU eviction) and idle TTL `gap_state_ttl_seconds` (`GAP_STATE_TTL_SECONDS`, default `3600.0`). When `gap_timeout_seconds` is enabled, idle TTL pruning reclaims reported gap states while unreported timers stay bounded by `max_gap_states`. For broker-level ordering, pass `ordering_metadata_key="SessionId"` (session-enabled Azure Service Bus) or `ordering_metadata_key="partitionKey"` (Kafka) to `DaprEventPublisher`. Multi-replica receivers require this ordering so that all attestation chunks for one ledger reach the same replica.
- Identifier rules: `app_id`, `ledger_id`, and `stream_key` must match `^[A-Za-z0-9._-]{1,128}$`. They cannot be `.` or `..`. Values for `ledger_id` and user `stream_key` cannot start with `system.`.
- Trust boundaries for `actor` and checkpoints: the calling service asserts `actor` under its own signing key. It does not prove which end user sent the request. The receiver does not re-sign `CheckpointRecord` blobs. It relies on locked WORM storage to keep accepted records immutable.
- Ingress isolation with Easy Auth: if `AUTH_MODE=easyauth` or `TRUST_EASY_AUTH=true` in `entra` mode is set, block direct external traffic. Direct callers can spoof `X-MS-CLIENT-PRINCIPAL` without network or ingress isolation.

## Event state machine

The receiver routes each incoming event by `event_type` to entry handling or head-attestation handling. In Phase 1, it inspects the schema, allowlist, and ES256 signature. Entries with a valid signature enter Phase 2, where the receiver acquires a per-stream lock and compares the entry version against the cursor.

Entry events (`ledger_entry_appended`):

```mermaid
flowchart TD
    EAuth["Phase 1: Schema, Allowlist & ES256 Check"]
    ENonHalt["Record 4 KB Incident, No Halt - Return DROP"]
    ERetry1["Return RETRY"]
    EHalted{"Phase 2 Lock, Cursor Halted?"}
    EDropHalted["Record stream_halted - Return DROP"]
    EVer{"Compare entry.version vs cursor"}
    EWrite["Write WORM & Advance Cursor - Return SUCCESS"]
    EReset["Record chain_reset_detected (No Halt), Write WORM & Advance Cursor - Return SUCCESS"]
    EDup["Accept Duplicate - Return SUCCESS"]
    EFork["Record fork_detected & HALT - Return DROP"]
    EGap["Defer Gap (Timeout After gap_timeout_seconds) - Return RETRY"]
    EConflict["Record Conflict & HALT - Return DROP"]

    EAuth -->|"Invalid / Unauthorized"| ENonHalt
    EAuth -->|"Transient Key/Storage Error"| ERetry1
    EAuth -->|"Validly Signed"| EHalted
    EHalted -->|"Yes"| EDropHalted
    EHalted -->|"No"| EVer
    EVer -->|"== last_version + 1 & prev_hash OK"| EWrite
    EVer -->|"== last_version + 1 & opted-in chain_reset"| EReset
    EVer -->|"<= last_version & Same Content"| EDup
    EVer -->|"<= last_version & Different Hash"| EFork
    EVer -->|"> last_version + 1 (or missing v1)"| EGap
    EVer -->|"Bad prev_hash / Bad Genesis / < start"| EConflict
```

Head attestations (`head_attestation`):

```mermaid
flowchart TD
    AAttest["Verify Signature & Allowlist"]
    ANonHalt["Record 4 KB Incident, No Halt - Return DROP"]
    ARetry["Return RETRY"]
    ACmp{"Compare Attested Head vs Checkpoint"}
    AOk["Return SUCCESS"]
    AStale["Ignore Stale Attestation - Return SUCCESS"]
    AFork["Record fork_detected & HALT - Return DROP"]
    ARollback["Record rollback_detected & HALT - Return DROP"]

    AAttest -->|"Invalid / Unauthorized"| ANonHalt
    AAttest -->|"Transient Key/Storage Error"| ARetry
    AAttest -->|"Validly Signed"| ACmp
    ACmp -->|"In Sync / Producer Ahead / Unknown"| AOk
    ACmp -->|"Older Within Clock Skew"| AStale
    ACmp -->|"Hash Differs"| AFork
    ACmp -->|"Older or Missing Stream (Past Clock Skew)"| ARollback
```

## Standalone FastAPI server and container

The reference FastAPI server (`dapr-ledger-checkpoint`) refuses to start with insecure configuration unless `DAPR_LEDGER_INSECURE_DEV=1` is set. It rejects event bodies over 1 MiB. It emits OpenTelemetry counters and Prometheus metrics (`GET /metrics/prometheus`), and it exposes an unauthenticated `GET /readyz` probe.

On Linux hosts that use `FileCheckpointStorage`, lock the append-only `.jsonl` files as root with `chattr +a` before you start the receiver:

```bash
sudo mkdir -p /var/lib/dapr-ledger/worm /var/lib/dapr-ledger/state && sudo touch /var/lib/dapr-ledger/worm/{checkpoints,incidents,policies}.jsonl
sudo chown root:ledger-cp /var/lib/dapr-ledger/worm && sudo chmod 0750 /var/lib/dapr-ledger/worm
sudo chown ledger-cp:ledger-cp /var/lib/dapr-ledger/state /var/lib/dapr-ledger/worm/*.jsonl && sudo chmod 0640 /var/lib/dapr-ledger/worm/*.jsonl
sudo chattr +a /var/lib/dapr-ledger/worm/checkpoints.jsonl /var/lib/dapr-ledger/worm/incidents.jsonl /var/lib/dapr-ledger/worm/policies.jsonl
```

The container uses a two-stage distroless image (a minimal container image without a shell). It runs as `nonroot` (uid 65532) with read-only application files. Run the FastAPI server from Python or build and run the container from the repository root:

```bash
pip install "dapr-ledger[azure,fastapi]"
dapr-ledger-checkpoint
```

```bash
docker build -t dapr-ledger-checkpoint .
# Or omit Azure SDKs when using file or Dapr storage and local PEM keys:
docker build --build-arg EXTRAS=fastapi -t dapr-ledger-checkpoint .
docker run -p 8000:8000 --read-only --cap-drop=ALL --security-opt=no-new-privileges:true --env-file checkpoint.env dapr-ledger-checkpoint
# Local try-out only:
docker run -p 8000:8000 -e DAPR_LEDGER_INSECURE_DEV=1 -e AUTH_MODE=insecure-headers -e APP_API_TOKEN=dev-app-token dapr-ledger-checkpoint
```

### Environment variables

These environment variables control the FastAPI server:

| Variable | Production requirement |
|---|---|
| `CHECKPOINT_STORAGE_BACKEND` | `azure`, `file`, or `dapr` (`memory` loses all state on restart) |
| `CHECKPOINT_DIR` | Directory for `FileCheckpointStorage` state and logs (default `/data/checkpoint-store`) |
| `CHECKPOINT_WORM_FILE` / `CHECKPOINT_INCIDENTS_FILE` / `CHECKPOINT_POLICIES_FILE` | Separate append-only `.jsonl` paths, such as a `chattr +a` mount |
| `AUTH_MODE` | `entra`, `oidc`, or `easyauth` (`local` uses HS256 with a 32-byte `DEV_JWT_SECRET`, and `insecure-headers` trusts `X-Actor` for development only) |
| `OIDC_JWKS_URL` | Required when `AUTH_MODE=oidc`. HTTPS JWKS endpoint URL (no credentials or fragments) |
| `OIDC_ISSUER` | Required when `AUTH_MODE=oidc`. Expected JWT `iss` claim |
| `OIDC_AUDIENCE` | Required when `AUTH_MODE=oidc`. Expected JWT `aud` claim |
| `OIDC_ROLES_CLAIM` | Claim path for extracting roles when `AUTH_MODE=oidc` (default `roles`; supports top-level keys including URL-namespaced claims and dot-separated nested paths such as `realm_access.roles`) |
| `APP_API_TOKEN` | Required in all modes (including `DAPR_LEDGER_INSECURE_DEV=1`). Dapr must send it as `dapr-api-token` on the event route. On Azure Container Apps with managed Dapr, leave this unset in your container environment configuration. ACA [automatically injects `APP_API_TOKEN` per revision](https://learn.microsoft.com/en-us/azure/container-apps/dapr-authentication-token), and setting it manually causes a mismatch with the sidecar header |
| `ALLOWLIST_JSON` / `ALLOWLIST_PATH` | Required |
| `DAPR_PUBSUB_NAME` | Dapr Pub/Sub component name returned by `/dapr/subscribe` (default `pubsub`) |
| `LEDGER_TOPIC` | Dapr Pub/Sub topic name returned by `/dapr/subscribe` (default `ledger-entries`) |
| `READ_ROLE` | If set, the read API (`/metrics`, `/metrics/live`, `/metrics/prometheus`, `/checkpoints`, `/incidents`) requires this role |
| `INCIDENTS_CONTAINER` | Dedicated WORM container for `AzureBlobCheckpointStorage` security incidents (default `incidents`) |
| `KEY_VAULT_ALLOWED_HOSTS` | Required when `KEY_RESOLVER_BACKEND=azure`, comma-separated. Limits the Key Vault hosts that the resolver contacts |
| `KEY_VAULT_ALLOWED_KEY_NAMES` | Comma-separated list of permitted Key Vault key names inside a shared vault |
| `ATTESTATION_CLOCK_SKEW_SECONDS` | Allowed clock skew plus commit latency before missing or older attested heads trigger `rollback_detected` (default `60.0`, `>= 0`) |
| `GAP_TIMEOUT_SECONDS` | Seconds before a stuck gap or attestation lag raises a `version_gap_timeout` incident (default `60.0`, or `none` to disable) |
| `MAX_GAP_STATES` | Maximum pending version-gap states retained in memory using LRU eviction (default `10000`, integer `>= 1`) |
| `GAP_STATE_TTL_SECONDS` | Seconds an idle gap-state entry is retained before eviction (default `3600.0`, `> 0`, or `none`, `off`, or `disabled` to disable TTL pruning). When `GAP_TIMEOUT_SECONDS` is enabled, idle TTL pruning reclaims reported gap states while unreported timers stay bounded by `MAX_GAP_STATES` |
| `ALLOWLIST_RELOAD_INTERVAL_SECONDS` | Seconds between `ALLOWLIST_PATH` reload polls (default `5.0`, `>= 0`, or `none`, `off`, or `disabled` to turn off) |
| `LOCAL_PUBLIC_KEY_RELOAD_INTERVAL_SECONDS` | Seconds between `LOCAL_PUBLIC_KEY_PATH` reload polls (default `5.0`, `>= 0`, or `none`, `off`, or `disabled` to turn off) |
| `READYZ_FAIL_ON_HALTED` | Set to `1`, `true`, or `yes` so that `/readyz` returns HTTP 503 when any stream is halted or has a gap timeout (default false) |
| `DASHBOARD_ENABLED` | Set to `1`, `true`, or `yes` to enable the read-only auto-refreshing SPA dashboard at `GET /dashboard` (default false. Data endpoints stay protected by `AUTH_MODE`) |
| `LOG_FORMAT` | Set to `json` for single-line JSON logs on `stderr` with `event="security_incident"`, `halt_stream`, `severity`, `reason`, and stream metadata for SIEM alerting (default `text`) |

### `GET /incidents` filtering and pagination

`GET /incidents` returns a `SecurityIncidentPage` (`items`, `total`, `limit`, `offset`, `cursor`, `next_cursor`, `has_more`) ordered newest-first by `(detected_at, incident_id)`.

| Query parameter | Type / constraint | Description |
|---|---|---|
| `app_id` | Optional safe identifier | Filter incidents by `app_id` |
| `ledger_id` | Optional safe identifier | Filter incidents by `ledger_id` |
| `stream_key` | Optional safe identifier | Filter incidents by `stream_key` |
| `halted` | Optional boolean (`true` / `false`) | Filter halting incidents (`true`) or non-halting warnings (`false`) |
| `limit` | Integer `1..1000` (default `100`) | Maximum incidents returned in `items` |
| `offset` | Integer `>= 0` (default `0`) | Zero-based offset for offset pagination (cannot be combined with `cursor` when `> 0`) |
| `cursor` | Optional opaque string (`<= 512` chars) | Pass the previous page's `next_cursor` for keyset pagination stable against newly arriving incidents |

Invalid identifiers, malformed or oversized cursors, or combining `cursor` with `offset > 0` return HTTP `422`.
