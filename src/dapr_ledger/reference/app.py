from __future__ import annotations

import asyncio
import functools
import importlib.resources
import json
import logging
import logging.config
import secrets
from contextlib import AsyncExitStack, asynccontextmanager
from datetime import UTC, datetime
from typing import Any, Literal, cast

from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from fastapi import Path as PathParam
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

from dapr_ledger._internal import close_resource
from dapr_ledger.allowlist import AllowlistPolicy
from dapr_ledger.checkpoint import CheckpointReceiver
from dapr_ledger.errors import StorageUnavailableError
from dapr_ledger.fastapi import DaprPubSubRoute, mount_dapr_pubsub
from dapr_ledger.jcs import MAX_SAFE_INT
from dapr_ledger.models import (
    CheckpointRecord,
    MetricsSummary,
    SecurityIncidentPage,
    StreamCursor,
    StreamCursorPage,
    validate_identifier,
)
from dapr_ledger.reference.auth import AuthenticatedActor, Authenticator, get_current_actor
from dapr_ledger.reference.config import INSECURE_DEV_ENV, ReferenceConfig, insecure_settings
from dapr_ledger.reference.stats import (
    LiveStatsCollector,
    LiveStatsSnapshot,
    ObservedBytesHandler,
)
from dapr_ledger.signing import KeyResolver
from dapr_ledger.storage import CheckpointStorage
from dapr_ledger.version import __version__

logger = logging.getLogger(__name__)

MAX_EVENT_BYTES = 1024 * 1024
_CSP_NONCE_PLACEHOLDER = "__CSP_NONCE__"


@functools.lru_cache(maxsize=1)
def load_dashboard_template() -> str:
    """Load the self-contained dashboard SPA HTML template from package resources."""
    return (
        importlib.resources.files("dapr_ledger.reference")
        .joinpath("dashboard.html")
        .read_text(encoding="utf-8")
    )


def render_dashboard_response() -> HTMLResponse:
    """Render the read-only dashboard HTML with a fresh per-request CSP nonce."""
    nonce = secrets.token_urlsafe(16)
    html = load_dashboard_template().replace(_CSP_NONCE_PLACEHOLDER, nonce)
    csp = (
        "default-src 'none'; "
        f"script-src 'nonce-{nonce}'; "
        f"style-src 'nonce-{nonce}'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "base-uri 'none'; "
        "form-action 'none'; "
        "frame-ancestors 'none'"
    )
    return HTMLResponse(
        content=html,
        headers={
            "Cache-Control": "no-store",
            "Content-Security-Policy": csp,
            "Referrer-Policy": "no-referrer",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
        },
    )


def _enforce_insecure_settings(problems: list[str], *, insecure_dev: bool) -> None:
    if problems and not insecure_dev:
        raise ValueError(
            "Refusing to start with insecure settings: "
            + "; ".join(problems)
            + f". Set {INSECURE_DEV_ENV}=1 for local development only."
        )
    for problem in problems:
        logger.warning("INSECURE (dev mode): %s", problem)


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


def _validate_path_ids(app_id: str, ledger_id: str, stream_key: str) -> None:
    try:
        validate_identifier(app_id, field_name="app_id")
        validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        validate_identifier(stream_key, field_name="stream_key")
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def _build_lifespan(
    *,
    cfg: ReferenceConfig,
    storage: CheckpointStorage | None,
    key_resolver: KeyResolver | None,
    resolved_policy: AllowlistPolicy,
    authenticator: Authenticator | None,
    pubsub_name: str | None,
    ledger_topic: str | None,
):
    owns_storage = storage is None
    owns_key_resolver = key_resolver is None

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        async with AsyncExitStack() as stack:
            resolved_storage = storage or cfg.build_storage()
            if owns_storage:
                stack.push_async_callback(close_resource, resolved_storage)
            attempt = 0
            while True:
                try:
                    await resolved_storage.ensure_containers()
                    break
                except Exception as exc:
                    attempt += 1
                    if attempt >= cfg.startup_retry_attempts:
                        raise
                    logger.warning(
                        "Checkpoint storage startup check failed (attempt %s/%s): %s",
                        attempt,
                        cfg.startup_retry_attempts,
                        exc,
                    )
                    await asyncio.sleep(cfg.startup_retry_delay_seconds)

            resolved_key = key_resolver or cfg.build_key_resolver()
            if owns_key_resolver:
                stack.push_async_callback(close_resource, resolved_key)
            receiver = CheckpointReceiver(
                storage=resolved_storage,
                key_resolver=resolved_key,
                policy=resolved_policy,
                attestation_clock_skew_seconds=cfg.attestation_clock_skew_seconds,
                gap_timeout_seconds=cfg.gap_timeout_seconds,
                max_gap_states=cfg.max_gap_states,
                gap_state_ttl_seconds=cfg.gap_state_ttl_seconds,
            )
            app.state.pubsub_name = pubsub_name or cfg.pubsub_name
            app.state.ledger_topic = ledger_topic or cfg.ledger_topic
            app.state.receiver = receiver
            app.state.observed_handler = ObservedBytesHandler(receiver, app.state.live_stats)
            app.state.authenticator = authenticator or cfg.build_authenticator()
            yield

    return lifespan


def _register_operational_routes(app: FastAPI, *, dashboard_enabled: bool) -> None:
    @app.exception_handler(StorageUnavailableError)
    async def _storage_unavailable_handler(_request: Request, _exc: StorageUnavailableError):
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"detail": "Checkpoint storage temporarily unavailable"},
        )

    @app.get("/health")
    async def health():
        return {"status": "ok", "service": "dapr-ledger-checkpoint"}

    if dashboard_enabled:

        @app.get("/dashboard", include_in_schema=False)
        @app.get("/dashboard/", include_in_schema=False)
        async def get_dashboard():
            return render_dashboard_response()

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


def _register_api_routes(app: FastAPI) -> None:
    @app.get("/metrics", response_model=MetricsSummary)
    async def get_metrics(
        request: Request,
        _actor: AuthenticatedActor = Depends(get_current_actor),
    ):
        receiver: CheckpointReceiver = request.app.state.receiver
        return await receiver.get_metrics()

    @app.get("/metrics/live", response_model=LiveStatsSnapshot)
    async def get_live_metrics(
        request: Request,
        granularity: Literal["1m", "5m", "1h"] = Query(default="5m"),
        max_points: int = Query(default=12, ge=1, le=1440),
        _actor: AuthenticatedActor = Depends(get_current_actor),
    ):
        stats: LiveStatsCollector = request.app.state.live_stats
        return stats.snapshot(granularity=granularity, max_points=max_points)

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

    @app.get("/checkpoints", response_model=StreamCursorPage)
    async def list_stream_cursors(
        request: Request,
        app_id: str | None = Query(default=None),
        ledger_id: str | None = Query(default=None),
        cursor_status: Literal["active", "halted"] | None = Query(default=None, alias="status"),
        limit: int = Query(100, ge=1, le=1000),
        offset: int = Query(0, ge=0, le=MAX_SAFE_INT),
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
        version: int = PathParam(..., ge=1, le=MAX_SAFE_INT),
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

    @app.get("/incidents", response_model=SecurityIncidentPage)
    async def list_incidents(
        request: Request,
        app_id: str | None = Query(default=None),
        ledger_id: str | None = Query(default=None),
        stream_key: str | None = Query(default=None),
        halted: bool | None = Query(default=None),
        limit: int = Query(100, ge=1, le=1000),
        offset: int = Query(0, ge=0, le=MAX_SAFE_INT),
        cursor: str | None = Query(default=None),
        _actor: AuthenticatedActor = Depends(get_current_actor),
    ):
        receiver: CheckpointReceiver = request.app.state.receiver
        try:
            return await receiver.list_incidents(
                app_id=app_id,
                ledger_id=ledger_id,
                stream_key=stream_key,
                halted=halted,
                limit=limit,
                offset=offset,
                cursor=cursor,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc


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
    dashboard_enabled: bool | None = None,
    live_stats: LiveStatsCollector | None = None,
    config: ReferenceConfig | None = None,
) -> FastAPI:
    """Create the reference FastAPI Checkpoint Receiver application.

    Requires APP_API_TOKEN (or an explicit non-empty app_api_token argument) in all modes,
    including DAPR_LEDGER_INSECURE_DEV=1. Refuses other insecure settings (in-memory storage,
    dev auth modes) unless DAPR_LEDGER_INSECURE_DEV=1 is set. When DAPR_LEDGER_INSECURE_DEV is
    not set, calls ``policy.enforce_receiver_restrictions()`` on any injected ``policy`` so
    subsequent reloads and updates remain locked down.
    """
    cfg = config or ReferenceConfig.from_env()
    raw_app_api_token = app_api_token if app_api_token is not None else cfg.app_api_token
    resolved_app_api_token = (raw_app_api_token or "").strip()
    if not resolved_app_api_token:
        raise ValueError(
            "APP_API_TOKEN is required (even with DAPR_LEDGER_INSECURE_DEV=1): "
            "set APP_API_TOKEN or pass app_api_token to create_app()."
        )
    resolved_policy = policy
    policy_error: ValueError | None = None
    if resolved_policy is None:
        try:
            resolved_policy = cfg.build_policy()
        except ValueError as exc:
            policy_error = exc
    problems = insecure_settings(
        storage=storage,
        storage_backend=cfg.storage_backend,
        auth_mode=authenticator.mode if authenticator is not None else cfg.auth.mode,
        key_resolver=key_resolver,
        key_resolver_backend=cfg.key_resolver_backend,
        allowed_vault_hosts=cfg.allowed_vault_hosts,
        policy=resolved_policy,
    )
    _enforce_insecure_settings(problems, insecure_dev=cfg.insecure_dev)
    if policy_error is not None:
        raise policy_error
    if policy is not None and not cfg.insecure_dev:
        policy.enforce_receiver_restrictions()

    app = FastAPI(
        title="dapr-ledger-checkpoint",
        description="Reference WORM Checkpoint Receiver powered by dapr-ledger.",
        version=__version__,
        lifespan=_build_lifespan(
            cfg=cfg,
            storage=storage,
            key_resolver=key_resolver,
            resolved_policy=cast(AllowlistPolicy, resolved_policy),
            authenticator=authenticator,
            pubsub_name=pubsub_name,
            ledger_topic=ledger_topic,
        ),
    )
    app.state.app_api_token = resolved_app_api_token
    app.state.read_role = (read_role.strip() or None) if read_role is not None else cfg.read_role
    app.state.readyz_fail_on_halted = (
        cfg.readyz_fail_on_halted if readyz_fail_on_halted is None else readyz_fail_on_halted
    )
    app.state.live_stats = live_stats or LiveStatsCollector()

    resolved_dashboard_enabled = (
        cfg.dashboard_enabled if dashboard_enabled is None else dashboard_enabled
    )
    _register_operational_routes(app, dashboard_enabled=resolved_dashboard_enabled)
    mount_dapr_pubsub(
        app,
        DaprPubSubRoute(
            handler=lambda request: request.app.state.observed_handler,
            pubsub_name=pubsub_name or cfg.pubsub_name,
            topic=ledger_topic or cfg.ledger_topic,
            route="/events/ledger-entries",
        ),
        app_api_token=lambda request: getattr(request.app.state, "app_api_token", None),
        max_event_bytes=MAX_EVENT_BYTES,
    )
    _register_api_routes(app)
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
