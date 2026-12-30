from __future__ import annotations

import json
import logging
import os
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from pydantic import ValidationError

from dapr_ledger._internal import (
    FailClosedReloader,
    _cap_str,
    parse_reload_interval,
    stat_fingerprint,
)
from dapr_ledger.models import UNSIGNED_KEY_ID, AllowlistConfig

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
        strict: bool | None = None,
        forbid_unsigned: bool = False,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._strict_initial = bool(strict)
        self._strict = True if strict is None else strict
        self._forbid_unsigned = forbid_unsigned
        self._validate_config(config, strict=self._strict_initial)
        path = Path(source_path) if source_path is not None else None
        self._reloader: FailClosedReloader[AllowlistConfig] = FailClosedReloader(
            initial=config,
            fingerprint=(lambda: stat_fingerprint(path)) if path is not None else None,
            loader=(lambda _r: self._load_from_disk(path)) if path is not None else None,
            reload_interval_seconds=reload_interval_seconds,
            clock=clock,
            error_types=(OSError, ValueError, ValidationError),
            on_error=lambda exc: logger.warning(
                "Failed reloading allowlist from %s; keeping last known-good policy: %s",
                path,
                exc,
            ),
        )

    def _validate_config(
        self,
        cfg: AllowlistConfig,
        *,
        strict: bool | None = None,
        forbid_unsigned: bool | None = None,
    ) -> None:
        use_strict = self._strict if strict is None else strict
        use_forbid = self._forbid_unsigned if forbid_unsigned is None else forbid_unsigned
        if use_strict and cfg.allow_all_local and not cfg.apps:
            raise ValueError(
                "allow_all_local without apps accepts any producer; "
                "use AllowlistPolicy.from_env_insecure_dev() for local development"
            )
        if use_forbid and any(e.allow_unsigned for e in cfg.apps.values()):
            raise ValueError("allowlist sets allow_unsigned=true (rejected when forbid_unsigned)")

    def enforce_receiver_restrictions(self) -> None:
        """Permanently apply production receiver checks to this policy and future reloads."""
        with self._reloader.lock:
            self._validate_config(self.config, strict=True, forbid_unsigned=True)
            self._strict_initial = True
            self._strict = True
            self._forbid_unsigned = True

    def _load_from_disk(self, path: Path) -> AllowlistConfig:
        data = json.loads(path.read_text(encoding="utf-8"))
        cfg = AllowlistConfig.model_validate(data)
        self._validate_config(cfg)
        return cfg

    @property
    def config(self) -> AllowlistConfig:
        return self._reloader.current

    @config.setter
    def config(self, value: AllowlistConfig) -> None:
        with self._reloader.lock:
            self._validate_config(value)
            self._reloader.set(value)

    def active_config(self) -> AllowlistConfig:
        """Return the current allowlist config, triggering hot-reload if due."""
        return self._reloader.get()

    def allows_direct_reset(self, app_id: str, ledger_id: str, entry_hash: str) -> bool:
        """A sealed direct stream can retain exact pins for previously accepted resets."""
        entry = self.active_config().apps.get(app_id)
        return entry is not None and (
            ledger_id in entry.chain_reset_ledgers or entry_hash in entry.historical_reset_hashes
        )

    def allows_chain_reset(self, app_id: str, ledger_id: str) -> bool:
        """Return whether the active allowlist permits chain reset for (app_id, ledger_id)."""
        entry = self._reloader.get().apps.get(app_id)
        return entry is not None and ledger_id in entry.chain_reset_ledgers

    def reload(self, *, force: bool = False) -> bool:
        """Reload allowlist JSON from disk if changed, failing closed to last known-good."""
        return self._reloader.reload(force=force)

    def is_authorized(self, app_id: str, ledger_id: str, key_id: str) -> AllowlistDecision:
        """Check whether an application, Ledger, and signing key are permitted by this Allowlist."""
        cfg = self._reloader.get()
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
        if not (entry.allow_unsigned if key_id == UNSIGNED_KEY_ID else key_id in entry.key_ids):
            return AllowlistDecision.deny(
                AllowlistDenialReason.UNAUTHORIZED_KEY_ID,
                f"unauthorized_key_id:{_cap_str(key_id) or ''}",
            )
        return AllowlistDecision.allow()

    def expected_start_version(self, app_id: str, ledger_id: str, stream_key: str) -> int | None:
        pins = self._reloader.get().expected_start_versions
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
        *,
        allowlist_json: str | None = None,
        allowlist_path: Path | str | None = None,
    ) -> tuple[AllowlistConfig | None, Path | None]:
        raw_json = (allowlist_json or "").strip()
        if raw_json:
            return AllowlistConfig.model_validate_json(raw_json), None
        raw_path = str(allowlist_path).strip() if allowlist_path is not None else ""
        if raw_path:
            path = Path(raw_path)
            data = json.loads(path.read_text(encoding="utf-8"))
            return AllowlistConfig.model_validate(data), path
        return None, None

    @classmethod
    def from_source(
        cls,
        *,
        allowlist_json: str | None = None,
        allowlist_path: Path | str | None = None,
        strict: bool = True,
        forbid_unsigned: bool = False,
        reload_interval_seconds: float | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> AllowlistPolicy:
        """Build AllowlistPolicy from explicit JSON or file path with unified guards."""
        cfg, source_path = cls._load_allowlist_source(
            allowlist_json=allowlist_json, allowlist_path=allowlist_path
        )
        if cfg is None:
            if strict:
                raise ValueError(
                    "ALLOWLIST_JSON or ALLOWLIST_PATH is required "
                    "(use AllowlistPolicy.from_env_insecure_dev() for local development)"
                )
            logger.warning("No allowlist configured: accepting any producer (insecure dev mode)")
            cfg = AllowlistConfig(allow_all_local=True)
        return cls(
            cfg,
            source_path=source_path,
            reload_interval_seconds=reload_interval_seconds if source_path is not None else None,
            strict=strict,
            forbid_unsigned=forbid_unsigned,
            clock=clock,
        )

    @classmethod
    def _from_env_common(
        cls,
        environ: Mapping[str, str] | None,
        *,
        strict: bool,
        forbid_unsigned: bool = False,
        reload_interval_seconds: float | None,
        clock: Callable[[], float],
    ) -> AllowlistPolicy:
        env = os.environ if environ is None else environ
        raw_json = env.get("ALLOWLIST_JSON", "").strip() or None
        raw_path = env.get("ALLOWLIST_PATH", "").strip() or None
        raw_interval = env.get("ALLOWLIST_RELOAD_INTERVAL_SECONDS")
        interval = (
            parse_reload_interval(raw_interval)
            if raw_json is None
            and raw_path is not None
            and raw_interval is not None
            and raw_interval.strip()
            else reload_interval_seconds
        )
        return cls.from_source(
            allowlist_json=raw_json,
            allowlist_path=raw_path,
            strict=strict,
            forbid_unsigned=forbid_unsigned,
            reload_interval_seconds=interval,
            clock=clock,
        )

    @classmethod
    def from_env(
        cls,
        environ: Mapping[str, str] | None = None,
        *,
        reload_interval_seconds: float | None = None,
        forbid_unsigned: bool = False,
        clock: Callable[[], float] = time.monotonic,
    ) -> AllowlistPolicy:
        """Build AllowlistPolicy from env, requiring ALLOWLIST_JSON or ALLOWLIST_PATH."""
        return cls._from_env_common(
            environ,
            strict=True,
            forbid_unsigned=forbid_unsigned,
            reload_interval_seconds=reload_interval_seconds,
            clock=clock,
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
