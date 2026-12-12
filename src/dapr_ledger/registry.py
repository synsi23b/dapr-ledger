from __future__ import annotations

import inspect
import os
from dataclasses import dataclass
from typing import Any, overload

from pydantic import BaseModel

from dapr_ledger.errors import LedgerNotConfiguredError, UnsafeStorageError
from dapr_ledger.ledger import Ledger
from dapr_ledger.publisher import DaprEventPublisher, EventPublisher
from dapr_ledger.signing import KeyResolver, Signer
from dapr_ledger.storage import LedgerStorage
from dapr_ledger.version import __version__


@dataclass
class _RuntimeConfig:
    app_id: str
    storage: LedgerStorage
    signer: Signer
    publisher: EventPublisher
    topic: str
    ledger_module_version: str
    key_resolver: KeyResolver | None = None


_config: _RuntimeConfig | None = None
_ledgers: dict[tuple[str, type[BaseModel] | None, str], Ledger[Any]] = {}


def _resolve_app_id(app_id: str | None) -> str:
    if app_id and app_id.strip():
        return app_id.strip()
    env_val = os.getenv("DAPR_APP_ID", "").strip() or os.getenv("APP_ID", "").strip()
    if env_val:
        return env_val
    raise ValueError("app_id is required (pass app_id=... or set DAPR_APP_ID / APP_ID)")


def _apply_config(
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
) -> None:
    global _config
    resolved_app_id = _resolve_app_id(app_id)
    resolved_publisher = publisher or DaprEventPublisher(
        dapr_http_url=dapr_http_url,
        pubsub_name=pubsub,
        api_token=dapr_api_token,
    )
    _config = _RuntimeConfig(
        app_id=resolved_app_id,
        storage=storage,
        signer=signer,
        publisher=resolved_publisher,
        topic=topic,
        ledger_module_version=ledger_module_version,
        key_resolver=key_resolver,
    )
    _ledgers.clear()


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
) -> None:
    """Configure dapr-ledger once at startup (requires a transactional storage backend)."""
    if not storage.is_transactional:
        raise UnsafeStorageError(
            f"Storage backend {type(storage).__name__} is non-transactional; "
            "call configure_unsafe() if you intentionally accept non-transactional writes."
        )
    _apply_config(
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
) -> None:
    """Configure dapr-ledger allowing a non-transactional storage backend."""
    _apply_config(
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
    schema: type[BaseModel],
    *,
    topic: str | None = None,
) -> Ledger[Any]: ...


def get_ledger(
    ledger_id: str,
    schema: type[BaseModel] | None = None,
    *,
    topic: str | None = None,
) -> Ledger[Any]:
    """Return a configured Ledger instance by ledger_id (analogous to logging.getLogger)."""
    if _config is None:
        raise LedgerNotConfiguredError(
            "dapr_ledger is not configured; call dapr_ledger.configure() first."
        )
    clean_id = ledger_id.strip()
    if not clean_id:
        raise ValueError("ledger_id is required")
    resolved_topic = topic or _config.topic
    cache_key = (clean_id, schema, resolved_topic)
    if cache_key not in _ledgers:
        _ledgers[cache_key] = Ledger(
            app_id=_config.app_id,
            ledger_id=clean_id,
            storage=_config.storage,
            signer=_config.signer,
            publisher=_config.publisher,
            schema=schema,
            topic_name=resolved_topic,
            ledger_module_version=_config.ledger_module_version,
            key_resolver=_config.key_resolver,
        )
    return _ledgers[cache_key]


def reset() -> None:
    """Clear global configuration and cached Ledger instances (intended for tests)."""
    global _config
    _config = None
    _ledgers.clear()


async def close() -> None:
    """Close configured publisher/storage resources (if closeable) and reset global state."""
    cfg = _config
    try:
        if cfg is not None:
            for resource in (cfg.publisher, cfg.storage):
                close_fn = getattr(resource, "close", None)
                if callable(close_fn):
                    res = close_fn()
                    if inspect.isawaitable(res):
                        await res
    finally:
        reset()
