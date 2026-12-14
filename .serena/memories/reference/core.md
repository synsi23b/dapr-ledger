# Reference Checkpoint Receiver (`src/dapr_ledger/reference/`)

Standalone FastAPI receiver server (`dapr-ledger-checkpoint` entrypoint -> `dapr_ledger.reference.app:main`).

## Modules
- `config.py`: `ReferenceConfig`, `PRODUCTION_AUTH_MODES`, `INSECURE_DEV_ENV`, `insecure_settings()`.
- `auth.py`: Entra ID / Easy Auth / dev-header authentication for read APIs.
- `app.py`: `create_app`, `main`, `JsonLogFormatter`, `format_prometheus_metrics`, `_verify_dapr_app_token`, `MAX_EVENT_BYTES`.

## Hardening & Container Invariants (`Dockerfile`, `scripts/check.sh`, `ci.yml`)
- Fail-closed startup: container must exit non-zero when started without production config (`AUTH_MODE`, `APP_API_TOKEN`, allowlist, storage backend).
- Dapr Pub/Sub endpoints (`/dapr/subscribe`, event handler) require `dapr-api-token` matching `APP_API_TOKEN` (return `401` when missing/invalid).
- Runtime container uses `gcr.io/distroless/cc-debian13:nonroot` with UID/GID `65532:65532`, read-only root filesystem (`--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`), and no shell (`sh`), `pip`, or `uv`.
- Default Docker build installs only `EXTRAS=azure,fastapi`.
- Forbidden distributions in runtime image (enforced by CI): `pip`, `setuptools`, `wheel`, `hatchling`, `pymongo`, `psycopg`, `psycopg-pool`, `ruff`, `uvloop`, `pyyaml`, `websockets`, `watchfiles`, `python-dotenv`, `httptools`, `httpx`.
- Required in runtime image: `httpx2` installed, `httpx` absent, system CA bundle (`SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt`) with >50 X.509 CAs, and `/app/.venv` + `/python` non-writable by UID `65532`.