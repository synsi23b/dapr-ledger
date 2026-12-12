from __future__ import annotations

import asyncio
import hmac
import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request, status

from dapr_ledger.checkpoint import AllowlistPolicy, CheckpointReceiver
from dapr_ledger.dapr_state import DaprStateCheckpointStorage
from dapr_ledger.models import CheckpointRecord, MetricsSummary, SecurityIncident, StreamCursor
from dapr_ledger.reference.auth import AuthenticatedActor, Authenticator, get_current_actor
from dapr_ledger.signing import KeyResolver, LocalPemKeyResolver
from dapr_ledger.storage import CheckpointStorage
from dapr_ledger.testing import InMemoryCheckpointStorage


def _build_key_resolver_from_env() -> KeyResolver:
    backend = os.getenv("KEY_RESOLVER_BACKEND", "local").strip().lower()
    if backend == "local":
        raw_path = os.getenv("LOCAL_PUBLIC_KEY_PATH", "/data/public-keys/local-es256.pub.pem")
        return LocalPemKeyResolver(key_path=Path(raw_path))
    if backend == "azure":
        from dapr_ledger.azure import AzureKeyVaultKeyResolver

        return AzureKeyVaultKeyResolver()
    raise ValueError(f"Unsupported KEY_RESOLVER_BACKEND: {backend!r}")


def _build_storage_from_env() -> CheckpointStorage:
    backend = os.getenv("CHECKPOINT_STORAGE_BACKEND", "").strip().lower()
    conn_str = os.getenv("AZURE_STORAGE_CONNECTION_STRING", "").strip() or None
    account_url = os.getenv("AZURE_STORAGE_ACCOUNT_URL", "").strip() or None
    statestore = os.getenv("DAPR_STATESTORE_NAME", "").strip()

    if not backend:
        if conn_str or account_url:
            backend = "azure"
        elif statestore:
            backend = "dapr"
        else:
            backend = "memory"

    if backend == "azure":
        from dapr_ledger.azure import AzureBlobCheckpointStorage

        return AzureBlobCheckpointStorage(
            connection_string=conn_str,
            account_url=account_url,
            checkpoints_container=os.getenv("CHECKPOINTS_CONTAINER", "checkpoints"),
            state_container=os.getenv("RECEIVER_STATE_CONTAINER", "receiver-state"),
        )
    if backend == "dapr":
        return DaprStateCheckpointStorage(
            store_name=statestore or "statestore",
            dapr_http_url=os.getenv("DAPR_HTTP_URL", "").strip() or None,
        )
    if backend == "memory":
        return InMemoryCheckpointStorage()
    raise ValueError(
        f"Unsupported CHECKPOINT_STORAGE_BACKEND: {backend!r} "
        "(expected 'azure', 'dapr', or 'memory')"
    )


def _verify_dapr_app_token(request: Request) -> None:
    expected = getattr(request.app.state, "app_api_token", None)
    if not expected:
        return
    provided = request.headers.get("dapr-api-token", "")
    if not hmac.compare_digest(provided, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing dapr-api-token header",
        )


def create_app(
    *,
    storage: CheckpointStorage | None = None,
    key_resolver: KeyResolver | None = None,
    policy: AllowlistPolicy | None = None,
    authenticator: Authenticator | None = None,
    pubsub_name: str | None = None,
    ledger_topic: str | None = None,
    app_api_token: str | None = None,
) -> FastAPI:
    """Create the reference FastAPI Checkpoint Receiver application."""
    resolved_app_api_token = (
        app_api_token.strip() or None
        if app_api_token is not None
        else os.getenv("APP_API_TOKEN", "").strip() or None
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        resolved_storage = storage or _build_storage_from_env()
        for attempt in range(15):
            try:
                await resolved_storage.ensure_containers()
                break
            except Exception:
                if attempt == 14:
                    raise
                await asyncio.sleep(1.0)

        resolved_key = key_resolver or _build_key_resolver_from_env()
        resolved_policy = policy or AllowlistPolicy.from_env()
        receiver = CheckpointReceiver(
            storage=resolved_storage,
            key_resolver=resolved_key,
            policy=resolved_policy,
        )
        app.state.pubsub_name = pubsub_name or os.getenv("DAPR_PUBSUB_NAME", "pubsub")
        app.state.ledger_topic = ledger_topic or os.getenv("LEDGER_TOPIC", "ledger-entries")
        app.state.receiver = receiver
        app.state.authenticator = authenticator or Authenticator.from_env()
        try:
            yield
        finally:
            close_fn = getattr(resolved_storage, "close", None)
            if callable(close_fn):
                await close_fn()

    app = FastAPI(
        title="dapr-ledger-checkpoint",
        description="Reference WORM Checkpoint Receiver powered by dapr-ledger.",
        version="0.1.0",
        lifespan=lifespan,
    )
    app.state.app_api_token = resolved_app_api_token

    @app.get("/health")
    async def health():
        return {"status": "ok", "service": "dapr-ledger-checkpoint"}

    @app.get("/dapr/subscribe", dependencies=[Depends(_verify_dapr_app_token)])
    async def dapr_subscribe(request: Request):
        return [
            {
                "pubsubname": request.app.state.pubsub_name,
                "topic": request.app.state.ledger_topic,
                "route": "/events/ledger-entries",
            }
        ]

    @app.post("/events/ledger-entries", dependencies=[Depends(_verify_dapr_app_token)])
    async def on_ledger_entry(request: Request):
        body = await request.json()
        receiver: CheckpointReceiver = request.app.state.receiver
        result = await receiver.handle_event(body)
        return {"status": result.action}

    @app.get("/metrics", response_model=MetricsSummary)
    async def get_metrics(
        request: Request,
        _actor: AuthenticatedActor = Depends(get_current_actor),
    ):
        receiver: CheckpointReceiver = request.app.state.receiver
        return await receiver.get_metrics()

    @app.get("/checkpoints/{app_id}/{ledger_id}/{stream_key}", response_model=StreamCursor)
    async def get_stream_cursor(
        app_id: str,
        ledger_id: str,
        stream_key: str,
        request: Request,
        _actor: AuthenticatedActor = Depends(get_current_actor),
    ):
        receiver: CheckpointReceiver = request.app.state.receiver
        cursor = await receiver.get_cursor(app_id, ledger_id, stream_key)
        if cursor is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Stream cursor {app_id}/{ledger_id}/{stream_key} not found",
            )
        return cursor

    @app.get(
        "/checkpoints/{app_id}/{ledger_id}/{stream_key}/{version}",
        response_model=CheckpointRecord,
    )
    async def get_checkpoint_version(
        app_id: str,
        ledger_id: str,
        stream_key: str,
        version: int,
        request: Request,
        _actor: AuthenticatedActor = Depends(get_current_actor),
    ):
        receiver: CheckpointReceiver = request.app.state.receiver
        record = await receiver.get_checkpoint(app_id, ledger_id, stream_key, version)
        if record is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Checkpoint {app_id}/{ledger_id}/{stream_key} v{version} not found",
            )
        return record

    @app.get("/incidents", response_model=list[SecurityIncident])
    async def list_incidents(
        request: Request,
        limit: int = 100,
        _actor: AuthenticatedActor = Depends(get_current_actor),
    ):
        receiver: CheckpointReceiver = request.app.state.receiver
        return await receiver.list_incidents(limit=limit)

    return app


def main() -> None:
    import uvicorn

    host = os.getenv("HOST", "0.0.0.0")
    port = int(os.getenv("PORT", "8000"))
    uvicorn.run(create_app(), host=host, port=port)
