from __future__ import annotations

import asyncio
import hmac
import inspect
import json
import logging
import logging.config
from contextlib import AsyncExitStack, asynccontextmanager
from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from fastapi import Path as PathParam
from fastapi.responses import JSONResponse, PlainTextResponse

from dapr_ledger.checkpoint import AllowlistPolicy, CheckpointReceiver
from dapr_ledger.errors import StorageUnavailableError
from dapr_ledger.models import (
    CheckpointRecord,
    MetricsSummary,
    SecurityIncident,
    StreamCursor,
    StreamCursorPage,
    validate_identifier,
)
from dapr_ledger.reference.auth import AuthenticatedActor, Authenticator, get_current_actor
from dapr_ledger.reference.config import INSECURE_DEV_ENV, ReferenceConfig, insecure_settings
from dapr_ledger.signing import KeyResolver
from dapr_ledger.storage import CheckpointStorage
from dapr_ledger.version import __version__

logger = logging.getLogger(__name__)

MAX_EVENT_BYTES = 1024 * 1024

_STRUCTURED_LOG_FIELDS = (
    "event",
    "incident_id",
    "detected_at",
    "reason",
    "halt_stream",
    "severity",
    "app_id",
    "ledger_id",
    "stream_key",
    "version",
    "key_id",
    "event_id",
)


class JsonLogFormatter(logging.Formatter):
    """Format log records as single-line JSON for log aggregation (e.g. Azure Log Analytics)."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC)
            .isoformat(timespec="milliseconds")
            .replace("+00:00", "Z"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for field in _STRUCTURED_LOG_FIELDS:
            val = getattr(record, field, None)
            if val is not None:
                payload[field] = val
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, separators=(",", ":"), ensure_ascii=False)


def build_log_config(log_format: str) -> dict[str, Any] | None:
    """Return a dictConfig mapping for LOG_FORMAT='json', or None for default text logging."""
    normalized = log_format.strip().lower()
    if normalized == "text":
        return None
    if normalized != "json":
        raise ValueError(f"Unsupported LOG_FORMAT: {log_format!r} (expected 'text' or 'json')")
    return {
        "version": 1,
        "disable_existing_loggers": False,
        "formatters": {
            "json": {
                "()": "dapr_ledger.reference.app.JsonLogFormatter",
            },
        },
        "handlers": {
            "stderr": {
                "class": "logging.StreamHandler",
                "formatter": "json",
                "stream": "ext://sys.stderr",
            },
            "stdout": {
                "class": "logging.StreamHandler",
                "formatter": "json",
                "stream": "ext://sys.stdout",
            },
        },
        "loggers": {
            "dapr_ledger": {
                "handlers": ["stderr"],
                "level": "INFO",
                "propagate": False,
            },
            "uvicorn": {
                "handlers": ["stderr"],
                "level": "INFO",
                "propagate": False,
            },
            "uvicorn.error": {
                "level": "INFO",
            },
            "uvicorn.access": {
                "handlers": ["stdout"],
                "level": "INFO",
                "propagate": False,
            },
        },
    }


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


def format_prometheus_metrics(summary: MetricsSummary) -> str:
    """Render MetricsSummary in Prometheus text exposition format (0.0.4)."""
    lines = [
        "# HELP dapr_ledger_streams_total Total tracked ledger streams.",
        "# TYPE dapr_ledger_streams_total gauge",
        f"dapr_ledger_streams_total {summary.total_streams}",
        "# HELP dapr_ledger_streams_active Active (non-halted) ledger streams.",
        "# TYPE dapr_ledger_streams_active gauge",
        f"dapr_ledger_streams_active {summary.active_streams}",
        "# HELP dapr_ledger_streams_halted Halted ledger streams requiring operator review.",
        "# TYPE dapr_ledger_streams_halted gauge",
        f"dapr_ledger_streams_halted {summary.halted_streams}",
        "# HELP dapr_ledger_checkpoints_written_total Total immutable checkpoints written.",
        "# TYPE dapr_ledger_checkpoints_written_total counter",
        f"dapr_ledger_checkpoints_written_total {summary.checkpoints_written}",
        "# HELP dapr_ledger_duplicates_accepted_total Total duplicate checkpoints accepted.",
        "# TYPE dapr_ledger_duplicates_accepted_total counter",
        f"dapr_ledger_duplicates_accepted_total {summary.duplicates_accepted}",
        "# HELP dapr_ledger_gaps_deferred_total Total out-of-order events deferred for retry.",
        "# TYPE dapr_ledger_gaps_deferred_total counter",
        f"dapr_ledger_gaps_deferred_total {summary.gaps_deferred}",
        "# HELP dapr_ledger_gap_timeouts_total Total version gap timeouts recorded.",
        "# TYPE dapr_ledger_gap_timeouts_total counter",
        f"dapr_ledger_gap_timeouts_total {summary.gap_timeouts}",
        "# HELP dapr_ledger_incidents_recorded_total Total security incidents recorded.",
        "# TYPE dapr_ledger_incidents_recorded_total counter",
        f"dapr_ledger_incidents_recorded_total {summary.incidents_recorded}",
        "# HELP dapr_ledger_attestations_verified_total Total head attestations verified.",
        "# TYPE dapr_ledger_attestations_verified_total counter",
        f"dapr_ledger_attestations_verified_total {summary.attestations_verified}",
    ]
    return "\n".join(lines) + "\n"


def create_app(
    *,
    storage: CheckpointStorage | None = None,
    key_resolver: KeyResolver | None = None,
    policy: AllowlistPolicy | None = None,
    authenticator: Authenticator | None = None,
    pubsub_name: str | None = None,
    ledger_topic: str | None = None,
    app_api_token: str | None = None,
    read_role: str | None = None,
    readyz_fail_on_halted: bool | None = None,
    config: ReferenceConfig | None = None,
) -> FastAPI:
    """Create the reference FastAPI Checkpoint Receiver application.

    Refuses insecure settings (in-memory storage, dev auth modes, no APP_API_TOKEN) unless
    DAPR_LEDGER_INSECURE_DEV=1 is set.
    """
    cfg = config or ReferenceConfig.from_env()
    resolved_app_api_token = (
        app_api_token.strip() or None if app_api_token is not None else cfg.app_api_token
    )
    problems = insecure_settings(
        storage=storage,
        storage_backend=cfg.storage_backend,
        auth_mode=authenticator.mode if authenticator is not None else cfg.auth_mode,
        app_api_token=resolved_app_api_token,
        key_resolver=key_resolver,
        key_resolver_backend=cfg.key_resolver_backend,
        allowed_vault_hosts=cfg.allowed_vault_hosts,
        policy=policy,
    )
    if problems and not cfg.insecure_dev:
        raise ValueError(
            "Refusing to start with insecure settings: "
            + "; ".join(problems)
            + f". Set {INSECURE_DEV_ENV}=1 for local development only."
        )
    for problem in problems:
        logger.warning("INSECURE (dev mode): %s", problem)
    owns_storage = storage is None
    owns_key_resolver = key_resolver is None

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        async def _close_obj(obj: Any) -> None:
            close_fn = getattr(obj, "close", None)
            if callable(close_fn):
                res = close_fn()
                if inspect.isawaitable(res):
                    await res

        async with AsyncExitStack() as stack:
            resolved_storage = storage or cfg.build_storage()
            if owns_storage:
                stack.push_async_callback(_close_obj, resolved_storage)
            for attempt in range(cfg.startup_retry_attempts):
                try:
                    await resolved_storage.ensure_containers()
                    break
                except Exception as exc:
                    if attempt == cfg.startup_retry_attempts - 1:
                        raise
                    logger.warning(
                        "Checkpoint storage startup check failed (attempt %s/%s): %s",
                        attempt + 1,
                        cfg.startup_retry_attempts,
                        exc,
                    )
                    await asyncio.sleep(cfg.startup_retry_delay_seconds)

            resolved_key = key_resolver or cfg.build_key_resolver()
            if owns_key_resolver:
                stack.push_async_callback(_close_obj, resolved_key)
            resolved_policy = policy or cfg.build_policy()
            receiver = CheckpointReceiver(
                storage=resolved_storage,
                key_resolver=resolved_key,
                policy=resolved_policy,
                attestation_clock_skew_seconds=cfg.attestation_clock_skew_seconds,
                gap_timeout_seconds=cfg.gap_timeout_seconds,
            )
            app.state.pubsub_name = pubsub_name or cfg.pubsub_name
            app.state.ledger_topic = ledger_topic or cfg.ledger_topic
            app.state.receiver = receiver
            app.state.authenticator = authenticator or cfg.build_authenticator()
            yield

    app = FastAPI(
        title="dapr-ledger-checkpoint",
        description="Reference WORM Checkpoint Receiver powered by dapr-ledger.",
        version=__version__,
        lifespan=lifespan,
    )
    app.state.app_api_token = resolved_app_api_token
    app.state.read_role = (read_role.strip() or None) if read_role is not None else cfg.read_role
    app.state.readyz_fail_on_halted = (
        cfg.readyz_fail_on_halted if readyz_fail_on_halted is None else readyz_fail_on_halted
    )

    @app.exception_handler(StorageUnavailableError)
    async def _storage_unavailable_handler(_request: Request, _exc: StorageUnavailableError):
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"detail": "Checkpoint storage temporarily unavailable"},
        )

    @app.get("/health")
    async def health():
        return {"status": "ok", "service": "dapr-ledger-checkpoint"}

    @app.get("/readyz")
    async def readyz(request: Request):
        receiver: CheckpointReceiver = request.app.state.receiver
        try:
            summary = await receiver.get_metrics()
        except Exception:
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={
                    "status": "not_ready",
                    "service": "dapr-ledger-checkpoint",
                    "storage": "unavailable",
                },
            )
        degraded = summary.halted_streams > 0 or summary.gap_timeouts > 0
        fail_on_halted = bool(getattr(request.app.state, "readyz_fail_on_halted", False))
        code = (
            status.HTTP_503_SERVICE_UNAVAILABLE
            if (degraded and fail_on_halted)
            else status.HTTP_200_OK
        )
        return JSONResponse(
            status_code=code,
            content={
                "status": "degraded" if degraded else "ready",
                "service": "dapr-ledger-checkpoint",
                "storage": "ok",
                "total_streams": summary.total_streams,
                "active_streams": summary.active_streams,
                "halted_streams": summary.halted_streams,
                "gap_timeouts": summary.gap_timeouts,
            },
        )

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
        declared = request.headers.get("content-length")
        if (
            declared is not None
            and declared.isascii()
            and declared.isdigit()
            and int(declared) > MAX_EVENT_BYTES
        ):
            raise HTTPException(status_code=413)
        chunks: list[bytes] = []
        total = 0
        async for chunk in request.stream():
            total += len(chunk)
            if total > MAX_EVENT_BYTES:
                raise HTTPException(status_code=413)
            chunks.append(chunk)
        raw = b"".join(chunks)
        receiver: CheckpointReceiver = request.app.state.receiver
        try:
            body = json.loads(raw)
        except (ValueError, RecursionError):
            logger.warning("Malformed JSON body (%d bytes) on /events/ledger-entries", len(raw))
            result = await receiver.handle_event(raw[:4096].decode("utf-8", errors="replace"))  # type: ignore[arg-type]
            return {"status": result.action}
        result = await receiver.handle_event(body)
        return {"status": result.action}

    @app.get("/metrics", response_model=MetricsSummary)
    async def get_metrics(
        request: Request,
        _actor: AuthenticatedActor = Depends(get_current_actor),
    ):
        receiver: CheckpointReceiver = request.app.state.receiver
        return await receiver.get_metrics()

    @app.get("/metrics/prometheus")
    async def get_prometheus_metrics(
        request: Request,
        _actor: AuthenticatedActor = Depends(get_current_actor),
    ):
        receiver: CheckpointReceiver = request.app.state.receiver
        summary = await receiver.get_metrics()
        return PlainTextResponse(
            format_prometheus_metrics(summary),
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    def _validate_path_ids(app_id: str, ledger_id: str, stream_key: str) -> None:
        try:
            validate_identifier(app_id, field_name="app_id")
            validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
            validate_identifier(stream_key, field_name="stream_key")
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.get("/checkpoints", response_model=StreamCursorPage)
    async def list_stream_cursors(
        request: Request,
        app_id: str | None = Query(default=None),
        ledger_id: str | None = Query(default=None),
        cursor_status: Literal["active", "halted"] | None = Query(default=None, alias="status"),
        limit: int = Query(100, ge=1, le=1000),
        offset: int = Query(0, ge=0),
        _actor: AuthenticatedActor = Depends(get_current_actor),
    ):
        try:
            if app_id is not None:
                app_id = validate_identifier(app_id, field_name="app_id")
            if ledger_id is not None:
                ledger_id = validate_identifier(
                    ledger_id, field_name="ledger_id", is_ledger_id=True
                )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        receiver: CheckpointReceiver = request.app.state.receiver
        return await receiver.list_cursors(
            app_id=app_id,
            ledger_id=ledger_id,
            status=cursor_status,
            limit=limit,
            offset=offset,
        )

    @app.get("/checkpoints/{app_id}/{ledger_id}/{stream_key}", response_model=StreamCursor)
    async def get_stream_cursor(
        app_id: str,
        ledger_id: str,
        stream_key: str,
        request: Request,
        _actor: AuthenticatedActor = Depends(get_current_actor),
    ):
        _validate_path_ids(app_id, ledger_id, stream_key)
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
        request: Request,
        version: int = PathParam(..., ge=1),
        _actor: AuthenticatedActor = Depends(get_current_actor),
    ):
        _validate_path_ids(app_id, ledger_id, stream_key)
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
        limit: int = Query(100, ge=1, le=1000),
        _actor: AuthenticatedActor = Depends(get_current_actor),
    ):
        receiver: CheckpointReceiver = request.app.state.receiver
        return await receiver.list_incidents(limit=limit)

    return app


def main() -> None:
    import uvicorn

    cfg = ReferenceConfig.from_env()
    log_config = build_log_config(cfg.log_format)
    if log_config is not None:
        logging.config.dictConfig(log_config)
        uvicorn.run(create_app(config=cfg), host=cfg.host, port=cfg.port, log_config=log_config)
    else:
        uvicorn.run(create_app(config=cfg), host=cfg.host, port=cfg.port)
