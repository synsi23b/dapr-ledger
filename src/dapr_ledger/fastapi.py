import hmac
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from typing import Any, Literal, Protocol, TypeGuard

from dapr_ledger._internal import validate_pos_int

DEFAULT_MAX_EVENT_BYTES = 1024 * 1024


class BytesResult(Protocol):
    """Minimal pub/sub outcome read by the FastAPI ingress adapter."""

    @property
    def action(self) -> Literal["SUCCESS", "RETRY", "DROP"]: ...


class BytesHandler(Protocol):
    """Structural port satisfied by LedgerSubscriber and CheckpointReceiver."""

    def handle_bytes(self, raw: bytes) -> Awaitable[BytesResult]: ...


def _is_bytes_handler(obj: Any) -> TypeGuard[BytesHandler]:
    return callable(getattr(obj, "handle_bytes", None))


@dataclass(frozen=True, slots=True)
class DaprPubSubRoute:
    """Declarative binding from a Dapr pub/sub subscription to an eager or lazy BytesHandler."""

    handler: BytesHandler | Callable[[Any], BytesHandler]
    pubsub_name: str = "pubsub"
    topic: str = "ledger-entries"
    route: str = "/events/ledger-entries"

    def __post_init__(self) -> None:
        clean_pubsub = self.pubsub_name.strip()
        clean_topic = self.topic.strip()
        clean_route = self.route.strip()
        if not clean_pubsub:
            raise ValueError("pubsub_name must not be empty")
        if not clean_topic:
            raise ValueError("topic must not be empty")
        if not clean_route or not clean_route.startswith("/"):
            raise ValueError("route must start with '/' and not be empty")
        if not _is_bytes_handler(self.handler) and not callable(self.handler):
            raise TypeError("handler must implement handle_bytes() or be a callable resolver")
        object.__setattr__(self, "pubsub_name", clean_pubsub)
        object.__setattr__(self, "topic", clean_topic)
        object.__setattr__(self, "route", clean_route)

    def subscription_config(self) -> dict[str, str]:
        """Return the Dapr programmatic subscription entry for this route."""
        return {
            "pubsubname": self.pubsub_name,
            "topic": self.topic,
            "route": self.route,
        }


def _normalize_routes(
    routes: BytesHandler | DaprPubSubRoute | Sequence[BytesHandler | DaprPubSubRoute],
) -> list[DaprPubSubRoute]:
    if isinstance(routes, DaprPubSubRoute):
        items = [routes]
    elif _is_bytes_handler(routes):
        items = [DaprPubSubRoute(handler=routes)]  # type: ignore[arg-type]
    elif isinstance(routes, Sequence) and not isinstance(routes, (str, bytes, bytearray)):
        if not routes:
            raise ValueError("routes must not be empty")
        items = []
        for item in routes:
            if isinstance(item, DaprPubSubRoute):
                items.append(item)
            elif _is_bytes_handler(item):
                items.append(DaprPubSubRoute(handler=item))
            else:
                raise TypeError("Each route must be a DaprPubSubRoute or BytesHandler")
    else:
        raise TypeError("routes must be a BytesHandler, DaprPubSubRoute, or sequence of them")

    seen_routes: set[str] = set()
    seen_topics: set[tuple[str, str]] = set()
    for item in items:
        if item.route in seen_routes:
            raise ValueError(f"Duplicate Dapr route path: {item.route!r}")
        seen_routes.add(item.route)
        topic_key = (item.pubsub_name, item.topic)
        if topic_key in seen_topics:
            raise ValueError(f"Duplicate Dapr pubsub/topic subscription: {topic_key!r}")
        seen_topics.add(topic_key)
    return items


def mount_dapr_pubsub(
    app: Any,
    routes: BytesHandler | DaprPubSubRoute | Sequence[BytesHandler | DaprPubSubRoute],
    *,
    app_api_token: str | Callable[[Any], str | None],
    max_event_bytes: int = DEFAULT_MAX_EVENT_BYTES,
    register_subscribe_route: bool = True,
) -> list[dict[str, str]]:
    """Mount 1..N Dapr pub/sub routes and an optional aggregated /dapr/subscribe endpoint."""
    validate_pos_int("max_event_bytes", max_event_bytes)
    if not (callable(app_api_token) or (isinstance(app_api_token, str) and app_api_token.strip())):
        raise ValueError("app_api_token is required and must be a non-empty string or callable")
    normalized = _normalize_routes(routes)

    try:
        from fastapi import Depends, HTTPException, Request, status
    except ImportError as exc:
        raise ImportError(
            "mount_dapr_pubsub requires the 'fastapi' extra (pip install 'dapr-ledger[fastapi]')"
        ) from exc

    def _verify_token(request: Request) -> None:
        raw_token = app_api_token(request) if callable(app_api_token) else app_api_token
        expected = raw_token.strip() if isinstance(raw_token, str) else ""
        provided = request.headers.get("dapr-api-token", "")
        if not expected or not hmac.compare_digest(provided.encode(), expected.encode()):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or missing dapr-api-token header",
            )

    deps = [Depends(_verify_token)]
    configs = [item.subscription_config() for item in normalized]

    if register_subscribe_route:

        @app.get("/dapr/subscribe", dependencies=deps)
        async def _dapr_subscribe() -> list[dict[str, str]]:
            return configs

    def _make_endpoint(item: DaprPubSubRoute) -> Callable[[Request], Awaitable[dict[str, str]]]:
        async def _on_ledger_event(request: Request) -> dict[str, str]:
            declared = request.headers.get("content-length")
            if declared is not None and declared.isascii() and declared.isdigit():
                try:
                    oversized = int(declared) > max_event_bytes
                except ValueError:
                    oversized = True
                if oversized:
                    raise HTTPException(status_code=413)
            chunks: list[bytes] = []
            total = 0
            async for chunk in request.stream():
                total += len(chunk)
                if total > max_event_bytes:
                    raise HTTPException(status_code=413)
                chunks.append(chunk)
            target: BytesHandler = (
                item.handler if _is_bytes_handler(item.handler) else item.handler(request)  # type: ignore[operator]
            )
            result = await target.handle_bytes(b"".join(chunks))
            return {"status": result.action}

        return _on_ledger_event

    for item in normalized:
        app.post(item.route, dependencies=deps)(_make_endpoint(item))

    return configs
