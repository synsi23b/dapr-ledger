from __future__ import annotations

import inspect
import os
from collections.abc import Iterable
from dataclasses import dataclass
from types import TracebackType
from typing import Any, Self, TypeVar, overload

from pydantic import BaseModel

from dapr_ledger.errors import LedgerNotConfiguredError, UnsafeStorageError
from dapr_ledger.ledger import Ledger
from dapr_ledger.models import validate_identifier
from dapr_ledger.publisher import DaprEventPublisher, EventPublisher
from dapr_ledger.signing import KeyResolver, Signer
from dapr_ledger.storage import LedgerStorage
from dapr_ledger.version import __version__

TModel = TypeVar("TModel", bound=BaseModel)


@dataclass
class _RuntimeConfig:
    app_id: str
    storage: LedgerStorage
    signer: Signer
    publisher: EventPublisher
    topic: str
    ledger_module_version: str
    key_resolver: KeyResolver | None = None
    allowed_key_ids: frozenset[str] | None = None
    snapshot_interval: int | None = None
    owns_publisher: bool = False


def _resolve_app_id(app_id: str | None) -> str:
    if app_id and app_id.strip():
        return validate_identifier(app_id.strip(), field_name="app_id")
    env_val = os.getenv("DAPR_APP_ID", "").strip() or os.getenv("APP_ID", "").strip()
    if env_val:
        return validate_identifier(env_val, field_name="app_id")
    raise ValueError("app_id is required (pass app_id=... or set DAPR_APP_ID / APP_ID)")


class LedgerRuntime:
    """Instantiable ledger runtime holding storage, signer, publisher, and cached Ledgers."""

    def __init__(self) -> None:
        self._config: _RuntimeConfig | None = None
        self._ledgers: dict[str, Ledger[Any]] = {}

    @classmethod
    def create(
        cls,
        *,
        storage: LedgerStorage,
        signer: Signer,
        app_id: str | None = None,
        publisher: EventPublisher | None = None,
        pubsub: str = "pubsub",
        topic: str = "ledger-entries",
        dapr_http_url: str | None = None,
        dapr_api_token: str | None = None,
        ledger_module_version: str = __version__,
        key_resolver: KeyResolver | None = None,
        allowed_key_ids: Iterable[str] | None = None,
        snapshot_interval: int | None = None,
    ) -> LedgerRuntime:
        """Create and configure an isolated LedgerRuntime with transactional storage."""
        runtime = cls()
        runtime.configure(
            storage=storage,
            signer=signer,
            app_id=app_id,
            publisher=publisher,
            pubsub=pubsub,
            topic=topic,
            dapr_http_url=dapr_http_url,
            dapr_api_token=dapr_api_token,
            ledger_module_version=ledger_module_version,
            key_resolver=key_resolver,
            allowed_key_ids=allowed_key_ids,
            snapshot_interval=snapshot_interval,
        )
        return runtime

    @classmethod
    def create_unsafe(
        cls,
        *,
        storage: LedgerStorage,
        signer: Signer,
        app_id: str | None = None,
        publisher: EventPublisher | None = None,
        pubsub: str = "pubsub",
        topic: str = "ledger-entries",
        dapr_http_url: str | None = None,
        dapr_api_token: str | None = None,
        ledger_module_version: str = __version__,
        key_resolver: KeyResolver | None = None,
        allowed_key_ids: Iterable[str] | None = None,
        snapshot_interval: int | None = None,
    ) -> LedgerRuntime:
        """Create and configure an isolated LedgerRuntime allowing non-transactional storage."""
        runtime = cls()
        runtime.configure_unsafe(
            storage=storage,
            signer=signer,
            app_id=app_id,
            publisher=publisher,
            pubsub=pubsub,
            topic=topic,
            dapr_http_url=dapr_http_url,
            dapr_api_token=dapr_api_token,
            ledger_module_version=ledger_module_version,
            key_resolver=key_resolver,
            allowed_key_ids=allowed_key_ids,
            snapshot_interval=snapshot_interval,
        )
        return runtime

    def _apply_config(
        self,
        *,
        app_id: str | None,
        storage: LedgerStorage,
        signer: Signer,
        publisher: EventPublisher | None,
        pubsub: str,
        topic: str,
        dapr_http_url: str | None,
        dapr_api_token: str | None,
        ledger_module_version: str,
        key_resolver: KeyResolver | None,
        allowed_key_ids: Iterable[str] | None,
        snapshot_interval: int | None,
    ) -> None:
        if snapshot_interval is not None and snapshot_interval < 1:
            raise ValueError("snapshot_interval must be >= 1 or None")
        resolved_app_id = _resolve_app_id(app_id)
        owns_publisher = publisher is None
        resolved_publisher = publisher or DaprEventPublisher(
            dapr_http_url=dapr_http_url,
            pubsub_name=pubsub,
            api_token=dapr_api_token,
        )
        self._config = _RuntimeConfig(
            app_id=resolved_app_id,
            storage=storage,
            signer=signer,
            publisher=resolved_publisher,
            topic=topic,
            ledger_module_version=ledger_module_version,
            key_resolver=key_resolver,
            allowed_key_ids=frozenset(allowed_key_ids) if allowed_key_ids is not None else None,
            snapshot_interval=snapshot_interval,
            owns_publisher=owns_publisher,
        )
        self._ledgers.clear()

    def configure(
        self,
        *,
        storage: LedgerStorage,
        signer: Signer,
        app_id: str | None = None,
        publisher: EventPublisher | None = None,
        pubsub: str = "pubsub",
        topic: str = "ledger-entries",
        dapr_http_url: str | None = None,
        dapr_api_token: str | None = None,
        ledger_module_version: str = __version__,
        key_resolver: KeyResolver | None = None,
        allowed_key_ids: Iterable[str] | None = None,
        snapshot_interval: int | None = None,
    ) -> None:
        """Configure this runtime (requires a transactional storage backend)."""
        if not storage.is_transactional:
            raise UnsafeStorageError(
                f"Storage backend {type(storage).__name__} is non-transactional; "
                "call configure_unsafe() if you intentionally accept non-transactional writes."
            )
        self._apply_config(
            app_id=app_id,
            storage=storage,
            signer=signer,
            publisher=publisher,
            pubsub=pubsub,
            topic=topic,
            dapr_http_url=dapr_http_url,
            dapr_api_token=dapr_api_token,
            ledger_module_version=ledger_module_version,
            key_resolver=key_resolver,
            allowed_key_ids=allowed_key_ids,
            snapshot_interval=snapshot_interval,
        )

    def configure_unsafe(
        self,
        *,
        storage: LedgerStorage,
        signer: Signer,
        app_id: str | None = None,
        publisher: EventPublisher | None = None,
        pubsub: str = "pubsub",
        topic: str = "ledger-entries",
        dapr_http_url: str | None = None,
        dapr_api_token: str | None = None,
        ledger_module_version: str = __version__,
        key_resolver: KeyResolver | None = None,
        allowed_key_ids: Iterable[str] | None = None,
        snapshot_interval: int | None = None,
    ) -> None:
        """Configure this runtime allowing a non-transactional storage backend."""
        self._apply_config(
            app_id=app_id,
            storage=storage,
            signer=signer,
            publisher=publisher,
            pubsub=pubsub,
            topic=topic,
            dapr_http_url=dapr_http_url,
            dapr_api_token=dapr_api_token,
            ledger_module_version=ledger_module_version,
            key_resolver=key_resolver,
            allowed_key_ids=allowed_key_ids,
            snapshot_interval=snapshot_interval,
        )

    @overload
    def get_ledger(
        self,
        ledger_id: str,
        schema: None = None,
        *,
        topic: str | None = None,
    ) -> Ledger[dict[str, Any]]: ...

    @overload
    def get_ledger(
        self,
        ledger_id: str,
        schema: type[TModel],
        *,
        topic: str | None = None,
    ) -> Ledger[TModel]: ...

    def get_ledger(
        self,
        ledger_id: str,
        schema: type[BaseModel] | None = None,
        *,
        topic: str | None = None,
    ) -> Ledger[Any]:
        """Return a configured Ledger instance by ledger_id."""
        if self._config is None:
            raise LedgerNotConfiguredError(
                "dapr_ledger is not configured; call dapr_ledger.configure() first."
            )
        clean_id = ledger_id.strip()
        if not clean_id:
            raise ValueError("ledger_id is required")
        clean_id = validate_identifier(clean_id, field_name="ledger_id", is_ledger_id=True)
        existing = self._ledgers.get(clean_id)
        if existing is not None:
            if topic is not None and topic != existing.topic_name:
                raise ValueError(
                    f"Ledger {clean_id!r} is already configured with topic "
                    f"{existing.topic_name!r}, got {topic!r}"
                )
            if (
                schema is not None
                and existing._schema is not None
                and schema is not existing._schema
            ):
                raise ValueError(
                    f"Ledger {clean_id!r} is already configured with schema "
                    f"{existing._schema.__name__}, got {schema.__name__}"
                )
            if existing._schema is None and schema is not None:
                existing._schema = schema
            return existing

        resolved_topic = topic or self._config.topic
        ledger: Ledger[Any] = Ledger(
            app_id=self._config.app_id,
            ledger_id=clean_id,
            storage=self._config.storage,
            signer=self._config.signer,
            publisher=self._config.publisher,
            schema=schema,
            topic_name=resolved_topic,
            ledger_module_version=self._config.ledger_module_version,
            key_resolver=self._config.key_resolver,
            allowed_key_ids=self._config.allowed_key_ids,
            snapshot_interval=self._config.snapshot_interval,
        )
        self._ledgers[clean_id] = ledger
        return ledger

    def reset(self) -> None:
        """Clear runtime configuration and cached Ledger instances."""
        self._config = None
        self._ledgers.clear()

    async def close(self) -> None:
        """Close runtime-owned resources (leaving caller-injected adapters open) and reset."""
        cfg = self._config
        try:
            if cfg is not None and cfg.owns_publisher:
                close_fn = getattr(cfg.publisher, "close", None)
                if callable(close_fn):
                    res = close_fn()
                    if inspect.isawaitable(res):
                        await res
        finally:
            self.reset()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.close()


_default_runtime = LedgerRuntime()


def configure(
    *,
    storage: LedgerStorage,
    signer: Signer,
    app_id: str | None = None,
    publisher: EventPublisher | None = None,
    pubsub: str = "pubsub",
    topic: str = "ledger-entries",
    dapr_http_url: str | None = None,
    dapr_api_token: str | None = None,
    ledger_module_version: str = __version__,
    key_resolver: KeyResolver | None = None,
    allowed_key_ids: Iterable[str] | None = None,
    snapshot_interval: int | None = None,
) -> None:
    """Configure dapr-ledger once at startup (requires a transactional storage backend)."""
    _default_runtime.configure(
        storage=storage,
        signer=signer,
        app_id=app_id,
        publisher=publisher,
        pubsub=pubsub,
        topic=topic,
        dapr_http_url=dapr_http_url,
        dapr_api_token=dapr_api_token,
        ledger_module_version=ledger_module_version,
        key_resolver=key_resolver,
        allowed_key_ids=allowed_key_ids,
        snapshot_interval=snapshot_interval,
    )


def configure_unsafe(
    *,
    storage: LedgerStorage,
    signer: Signer,
    app_id: str | None = None,
    publisher: EventPublisher | None = None,
    pubsub: str = "pubsub",
    topic: str = "ledger-entries",
    dapr_http_url: str | None = None,
    dapr_api_token: str | None = None,
    ledger_module_version: str = __version__,
    key_resolver: KeyResolver | None = None,
    allowed_key_ids: Iterable[str] | None = None,
    snapshot_interval: int | None = None,
) -> None:
    """Configure dapr-ledger allowing a non-transactional storage backend."""
    _default_runtime.configure_unsafe(
        storage=storage,
        signer=signer,
        app_id=app_id,
        publisher=publisher,
        pubsub=pubsub,
        topic=topic,
        dapr_http_url=dapr_http_url,
        dapr_api_token=dapr_api_token,
        ledger_module_version=ledger_module_version,
        key_resolver=key_resolver,
        allowed_key_ids=allowed_key_ids,
        snapshot_interval=snapshot_interval,
    )


@overload
def get_ledger(
    ledger_id: str,
    schema: None = None,
    *,
    topic: str | None = None,
) -> Ledger[dict[str, Any]]: ...


@overload
def get_ledger(
    ledger_id: str,
    schema: type[TModel],
    *,
    topic: str | None = None,
) -> Ledger[TModel]: ...


def get_ledger(
    ledger_id: str,
    schema: type[BaseModel] | None = None,
    *,
    topic: str | None = None,
) -> Ledger[Any]:
    """Return a configured Ledger instance by ledger_id (analogous to logging.getLogger)."""
    return _default_runtime.get_ledger(ledger_id, schema, topic=topic)


def reset() -> None:
    """Clear global configuration and cached Ledger instances (intended for tests)."""
    _default_runtime.reset()


async def close() -> None:
    """Close runtime-owned resources on the default runtime and reset global state."""
    await _default_runtime.close()
