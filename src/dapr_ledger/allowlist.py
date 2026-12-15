from __future__ import annotations

import json
import logging
import os
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from pydantic import ValidationError

from dapr_ledger._internal import (
    _cap_str,
    parse_reload_interval,
    stat_fingerprint,
    validate_reload_interval,
)
from dapr_ledger.models import AllowlistConfig

logger = logging.getLogger(__name__)


class AllowlistDenialReason(StrEnum):
    """Typed reason why an Allowlist check rejected a producer or signing key."""

    UNAUTHORIZED_APP_ID = "unauthorized_app_id"
    UNAUTHORIZED_LEDGER_ID = "unauthorized_ledger_id"
    UNAUTHORIZED_KEY_ID = "unauthorized_key_id"


@dataclass(frozen=True, slots=True)
class AllowlistDecision:
    """Structured outcome of an Allowlist authorization check."""

    allowed: bool
    reason: AllowlistDenialReason | None = None
    detail: str | None = None

    def __post_init__(self) -> None:
        if self.allowed:
            if self.reason is not None or self.detail is not None:
                raise ValueError("Allowed AllowlistDecision cannot set reason or detail")
        elif self.reason is None or not self.detail:
            raise ValueError("Denied AllowlistDecision requires both reason and detail")

    def __bool__(self) -> bool:
        return self.allowed

    @classmethod
    def allow(cls) -> AllowlistDecision:
        return cls(allowed=True)

    @classmethod
    def deny(cls, reason: AllowlistDenialReason, detail: str) -> AllowlistDecision:
        return cls(allowed=False, reason=reason, detail=detail)


class AllowlistPolicy:
    """Enforces app_id -> (ledgers + key_ids) authorization and optional start version pins."""

    def __init__(
        self,
        config: AllowlistConfig,
        *,
        source_path: Path | str | None = None,
        reload_interval_seconds: float | None = None,
        strict: bool = True,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._config = config
        self._source_path = Path(source_path) if source_path is not None else None
        self._reload_interval_seconds = validate_reload_interval(reload_interval_seconds)
        self._strict = strict
        self._clock = clock
        self._lock = threading.RLock()
        self._last_checked: float | None = clock() if self._source_path is not None else None
        self._last_stat: tuple[int, int, int] | None = (
            stat_fingerprint(self._source_path) if self._source_path is not None else None
        )

    @property
    def config(self) -> AllowlistConfig:
        with self._lock:
            return self._config

    @config.setter
    def config(self, value: AllowlistConfig) -> None:
        with self._lock:
            self._config = value

    def reload(self, *, force: bool = False) -> bool:
        """Reload allowlist JSON from disk if changed, failing closed to last known-good."""
        if self._source_path is None:
            return False
        with self._lock:
            now = self._clock()
            if (
                not force
                and self._reload_interval_seconds is not None
                and self._last_checked is not None
                and (now - self._last_checked) < self._reload_interval_seconds
            ):
                return False
            self._last_checked = now
            fp = stat_fingerprint(self._source_path)
            if fp is None:
                logger.warning(
                    "Allowlist file unavailable at %s; keeping last known-good policy",
                    self._source_path,
                )
                return False
            if not force and fp == self._last_stat:
                return False
            try:
                data = json.loads(self._source_path.read_text(encoding="utf-8"))
                cfg = AllowlistConfig.model_validate(data)
                if self._strict and cfg.allow_all_local and not cfg.apps:
                    raise ValueError("allow_all_local without apps rejected in strict mode")
            except (OSError, ValueError, ValidationError) as exc:
                logger.warning(
                    "Failed reloading allowlist from %s; keeping last known-good policy: %s",
                    self._source_path,
                    exc,
                )
                return False
            self._config = cfg
            self._last_stat = fp
            return True

    def _maybe_reload(self) -> None:
        if self._source_path is not None and self._reload_interval_seconds is not None:
            self.reload(force=False)

    def is_authorized(self, app_id: str, ledger_id: str, key_id: str) -> AllowlistDecision:
        """Check whether an application, Ledger, and signing key are permitted by this Allowlist."""
        self._maybe_reload()
        cfg = self.config
        if cfg.allow_all_local and not cfg.apps:
            return AllowlistDecision.allow()
        entry = cfg.apps.get(app_id)
        if entry is None:
            return AllowlistDecision.deny(
                AllowlistDenialReason.UNAUTHORIZED_APP_ID, f"unauthorized_app_id:{app_id}"
            )
        if ledger_id not in entry.ledgers:
            return AllowlistDecision.deny(
                AllowlistDenialReason.UNAUTHORIZED_LEDGER_ID,
                f"unauthorized_ledger_id:{app_id}/{ledger_id}",
            )
        if key_id not in entry.key_ids:
            return AllowlistDecision.deny(
                AllowlistDenialReason.UNAUTHORIZED_KEY_ID,
                f"unauthorized_key_id:{_cap_str(key_id) or ''}",
            )
        return AllowlistDecision.allow()

    def expected_start_version(self, app_id: str, ledger_id: str, stream_key: str) -> int | None:
        self._maybe_reload()
        pins = self.config.expected_start_versions
        for candidate in (
            f"{app_id}/{ledger_id}/{stream_key}",
            f"{app_id}/{ledger_id}/*",
            f"{app_id}/*/*",
            "*/*/*",
        ):
            if candidate in pins:
                pin = pins[candidate]
                return None if pin == "any" else pin
        return 1

    @staticmethod
    def _load_allowlist_source(
        environ: Mapping[str, str] | None = None,
    ) -> tuple[AllowlistConfig | None, Path | None]:
        env = os.environ if environ is None else environ
        raw_json = env.get("ALLOWLIST_JSON", "").strip()
        raw_path = env.get("ALLOWLIST_PATH", "").strip()

        if raw_json:
            return AllowlistConfig.model_validate_json(raw_json), None
        if raw_path:
            path = Path(raw_path)
            data = json.loads(path.read_text(encoding="utf-8"))
            return AllowlistConfig.model_validate(data), path
        return None, None

    @classmethod
    def _from_env_common(
        cls,
        environ: Mapping[str, str] | None,
        *,
        strict: bool,
        reload_interval_seconds: float | None,
        clock: Callable[[], float],
    ) -> AllowlistPolicy:
        cfg, source_path = cls._load_allowlist_source(environ)
        if cfg is None:
            if strict:
                raise ValueError(
                    "ALLOWLIST_JSON or ALLOWLIST_PATH is required "
                    "(use AllowlistPolicy.from_env_insecure_dev() for local development)"
                )
            logger.warning("No allowlist configured: accepting any producer (insecure dev mode)")
            cfg = AllowlistConfig(allow_all_local=True)
        elif strict and cfg.allow_all_local and not cfg.apps:
            raise ValueError(
                "allow_all_local without apps accepts any producer; "
                "use AllowlistPolicy.from_env_insecure_dev() for local development"
            )
        if source_path is None:
            return cls(cfg, strict=strict)
        env = os.environ if environ is None else environ
        raw_interval = env.get("ALLOWLIST_RELOAD_INTERVAL_SECONDS")
        interval = (
            parse_reload_interval(raw_interval)
            if raw_interval is not None and raw_interval.strip()
            else reload_interval_seconds
        )
        return cls(
            cfg,
            source_path=source_path,
            reload_interval_seconds=interval,
            strict=strict,
            clock=clock,
        )

    @classmethod
    def from_env(
        cls,
        environ: Mapping[str, str] | None = None,
        *,
        reload_interval_seconds: float | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> AllowlistPolicy:
        """Build AllowlistPolicy from env, requiring ALLOWLIST_JSON or ALLOWLIST_PATH."""
        return cls._from_env_common(
            environ, strict=True, reload_interval_seconds=reload_interval_seconds, clock=clock
        )

    @classmethod
    def from_env_insecure_dev(
        cls,
        environ: Mapping[str, str] | None = None,
        *,
        reload_interval_seconds: float | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> AllowlistPolicy:
        """Build AllowlistPolicy from env, accepting ANY producer if no allowlist is set.

        Local development only: any key the resolver knows may then sign for any app_id.
        """
        return cls._from_env_common(
            environ, strict=False, reload_interval_seconds=reload_interval_seconds, clock=clock
        )
