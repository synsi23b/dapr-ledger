from __future__ import annotations

import math
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from dapr_ledger._internal import validate_pos_float, validate_pos_int
from dapr_ledger.allowlist import AllowlistPolicy
from dapr_ledger.config import (
    parse_env_bool,
    parse_reload_interval,
    resolve_dapr_api_token,
    resolve_dapr_http_url,
    resolve_key_resolver_backend,
    resolve_key_resolver_spec,
    split_env_csv,
)
from dapr_ledger.dapr_http import validate_path_segment
from dapr_ledger.dapr_state import DaprStateCheckpointStorage
from dapr_ledger.file_storage import FileCheckpointStorage
from dapr_ledger.incidents import DEFAULT_GAP_STATE_TTL_SECONDS, DEFAULT_MAX_GAP_STATES
from dapr_ledger.reference.auth import AuthConfig, Authenticator
from dapr_ledger.signing import KeyResolver, NoopKeyResolver
from dapr_ledger.storage import CheckpointStorage
from dapr_ledger.testing import InMemoryCheckpointStorage

INSECURE_DEV_ENV = "DAPR_LEDGER_INSECURE_DEV"
PRODUCTION_AUTH_MODES = ("entra", "oidc", "easyauth")
# Container listens on all interfaces by default; override via HOST.
_DEFAULT_HOST = "0.0.0.0"  # noqa: S104


def _parse_optional_pos_float(raw: str | None, *, default: float, name: str) -> float | None:
    cleaned = (raw or "").strip()
    if cleaned.lower() in ("none", "off", "disabled"):
        return None
    val = float(cleaned) if cleaned else default
    if not math.isfinite(val) or val <= 0:
        raise ValueError(f"{name} must be > 0 or 'none'")
    return val


def _validate_nonneg_float(name: str, value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise ValueError(f"{name} must be finite and >= 0")
    if value < 0:
        raise ValueError(f"{name} must be finite and >= 0")
    return float(value)


def insecure_settings(
    *,
    storage: CheckpointStorage | None,
    storage_backend: str,
    auth_mode: str,
    key_resolver: KeyResolver | None = None,
    key_resolver_backend: str = "local",
    allowed_vault_hosts: tuple[str, ...] = (),
    policy: AllowlistPolicy | None = None,
) -> list[str]:
    """List settings that are unsafe outside local development."""
    sb = storage_backend.strip().lower()
    am = auth_mode.strip().lower()
    krb = key_resolver_backend.strip().lower()
    problems: list[str] = []
    if isinstance(storage, InMemoryCheckpointStorage) or (storage is None and sb == "memory"):
        problems.append(
            "in-memory checkpoint storage (set CHECKPOINT_STORAGE_BACKEND=azure|file|dapr)"
        )
    if am not in PRODUCTION_AUTH_MODES:
        problems.append(f"AUTH_MODE={auth_mode} (use entra, oidc, or easyauth)")
    if key_resolver is None and krb == "azure" and not allowed_vault_hosts:
        problems.append("no KEY_VAULT_ALLOWED_HOSTS (required when KEY_RESOLVER_BACKEND=azure)")
    if key_resolver is not None and getattr(key_resolver, "allowed_vault_hosts", "ok") is None:
        problems.append("unsafe Key Vault resolver (allowed_vault_hosts unset)")
    if (key_resolver is None and krb == "none") or isinstance(key_resolver, NoopKeyResolver):
        problems.append(
            "unsigned mode (KEY_RESOLVER_BACKEND=none / NoopKeyResolver) "
            "is unsafe for Pub/Sub receiver"
        )
    if policy is not None and any(e.allow_unsigned for e in policy.config.apps.values()):
        problems.append("allowlist sets allow_unsigned=true (unsafe for Pub/Sub receiver)")
    if policy is not None and policy.config.allow_all_local and not policy.config.apps:
        problems.append("allow_all_local policy accepts any producer")
    return problems


@dataclass(frozen=True)
class ReferenceConfig:
    """Centralized startup configuration and adapter builders for the reference server."""

    storage_backend: str = "memory"
    azure_connection_string: str | None = field(default=None, repr=False)
    azure_account_url: str | None = None
    checkpoints_container: str = "checkpoints"
    incidents_container: str = "incidents"
    state_container: str = "receiver-state"
    checkpoint_dir: Path = Path("/data/checkpoint-store")
    checkpoint_worm_file: Path | None = None
    checkpoint_incidents_file: Path | None = None
    checkpoint_policies_file: Path | None = None
    dapr_statestore_name: str = "statestore"
    dapr_http_url: str | None = None
    dapr_api_token: str | None = field(default=None, repr=False)
    key_resolver_backend: str = "local"
    local_public_key_path: Path = Path("/data/public-keys/local-es256.pub.pem")
    pubsub_name: str = "pubsub"
    ledger_topic: str = "ledger-entries"
    app_api_token: str | None = field(default=None, repr=False)
    startup_retry_attempts: int = 15
    startup_retry_delay_seconds: float = 1.0
    host: str = _DEFAULT_HOST
    port: int = 8000
    auth: AuthConfig = field(default_factory=AuthConfig)
    allowlist_json: str | None = None
    allowlist_path: Path | None = None
    read_role: str | None = None
    allowed_vault_hosts: tuple[str, ...] = ()
    allowed_key_names: tuple[str, ...] = ()
    attestation_clock_skew_seconds: float = 60.0
    gap_timeout_seconds: float | None = 60.0
    max_gap_states: int = DEFAULT_MAX_GAP_STATES
    gap_state_ttl_seconds: float | None = DEFAULT_GAP_STATE_TTL_SECONDS
    allowlist_reload_interval_seconds: float | None = 5.0
    local_public_key_reload_interval_seconds: float | None = 5.0
    readyz_fail_on_halted: bool = False
    dashboard_enabled: bool = False
    log_format: str = "text"
    insecure_dev: bool = False

    def __post_init__(self) -> None:
        sb = self.storage_backend.strip().lower()
        if sb not in ("azure", "file", "dapr", "memory"):
            raise ValueError(
                f"Unsupported storage_backend: {self.storage_backend!r} "
                "(expected 'azure', 'file', 'dapr', or 'memory')"
            )
        krb = self.key_resolver_backend.strip().lower()
        if krb not in ("local", "azure", "none"):
            raise ValueError(
                f"Unsupported key_resolver_backend: {self.key_resolver_backend!r} "
                "(expected 'local', 'azure', or 'none')"
            )
        lf = self.log_format.strip().lower()
        if lf not in ("text", "json"):
            raise ValueError(f"Unsupported LOG_FORMAT: {lf!r} (expected 'text' or 'json')")
        object.__setattr__(self, "storage_backend", sb)
        object.__setattr__(self, "key_resolver_backend", krb)
        object.__setattr__(self, "log_format", lf)
        validate_pos_int("STARTUP_RETRY_ATTEMPTS", self.startup_retry_attempts)
        _validate_nonneg_float("STARTUP_RETRY_DELAY_SECONDS", self.startup_retry_delay_seconds)
        if (
            isinstance(self.port, bool)
            or not isinstance(self.port, int)
            or not 1 <= self.port <= 65535
        ):
            raise ValueError("PORT must be between 1 and 65535")
        _validate_nonneg_float(
            "ATTESTATION_CLOCK_SKEW_SECONDS", self.attestation_clock_skew_seconds
        )
        validate_pos_float("GAP_TIMEOUT_SECONDS", self.gap_timeout_seconds, allow_none=True)
        validate_pos_int("MAX_GAP_STATES", self.max_gap_states)
        validate_pos_float("GAP_STATE_TTL_SECONDS", self.gap_state_ttl_seconds, allow_none=True)
        if self.allowlist_reload_interval_seconds is not None:
            _validate_nonneg_float(
                "ALLOWLIST_RELOAD_INTERVAL_SECONDS",
                self.allowlist_reload_interval_seconds,
            )
        if self.local_public_key_reload_interval_seconds is not None:
            _validate_nonneg_float(
                "LOCAL_PUBLIC_KEY_RELOAD_INTERVAL_SECONDS",
                self.local_public_key_reload_interval_seconds,
            )

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> ReferenceConfig:
        env = os.environ if environ is None else environ

        conn_str = env.get("AZURE_STORAGE_CONNECTION_STRING", "").strip() or None
        account_url = env.get("AZURE_STORAGE_ACCOUNT_URL", "").strip() or None
        checkpoint_dir_raw = env.get("CHECKPOINT_DIR", "").strip()
        worm_file_raw = env.get("CHECKPOINT_WORM_FILE", "").strip()
        incidents_file_raw = env.get("CHECKPOINT_INCIDENTS_FILE", "").strip()
        policies_file_raw = env.get("CHECKPOINT_POLICIES_FILE", "").strip()
        statestore = env.get("DAPR_STATESTORE_NAME", "").strip()
        storage_backend = env.get("CHECKPOINT_STORAGE_BACKEND", "").strip().lower()
        if not storage_backend:
            if conn_str or account_url:
                storage_backend = "azure"
            elif checkpoint_dir_raw or worm_file_raw or incidents_file_raw or policies_file_raw:
                storage_backend = "file"
            elif statestore:
                storage_backend = "dapr"
            else:
                storage_backend = "memory"
        if storage_backend not in ("azure", "file", "dapr", "memory"):
            raise ValueError(
                f"Unsupported CHECKPOINT_STORAGE_BACKEND: {storage_backend!r} "
                "(expected 'azure', 'file', 'dapr', or 'memory')"
            )

        key_resolver_backend = resolve_key_resolver_backend(environ=env)

        retry_attempts = int(env.get("STARTUP_RETRY_ATTEMPTS", "15").strip() or "15")
        if retry_attempts < 1:
            raise ValueError("STARTUP_RETRY_ATTEMPTS must be >= 1")
        retry_delay = float(env.get("STARTUP_RETRY_DELAY_SECONDS", "1.0").strip() or "1.0")
        if not math.isfinite(retry_delay) or retry_delay < 0:
            raise ValueError("STARTUP_RETRY_DELAY_SECONDS must be finite and >= 0")

        port = int(env.get("PORT", "8000").strip() or "8000")
        if not 1 <= port <= 65535:
            raise ValueError("PORT must be between 1 and 65535")

        raw_skew = env.get("ATTESTATION_CLOCK_SKEW_SECONDS", "60.0").strip()
        attestation_clock_skew_seconds = float(raw_skew or "60.0")
        if not math.isfinite(attestation_clock_skew_seconds) or attestation_clock_skew_seconds < 0:
            raise ValueError("ATTESTATION_CLOCK_SKEW_SECONDS must be >= 0")

        gap_timeout_seconds = _parse_optional_pos_float(
            env.get("GAP_TIMEOUT_SECONDS"),
            default=60.0,
            name="GAP_TIMEOUT_SECONDS",
        )
        raw_max_gap_states = env.get("MAX_GAP_STATES", "").strip()
        max_gap_states = int(raw_max_gap_states) if raw_max_gap_states else DEFAULT_MAX_GAP_STATES
        if max_gap_states < 1:
            raise ValueError("MAX_GAP_STATES must be >= 1")
        gap_state_ttl_seconds = _parse_optional_pos_float(
            env.get("GAP_STATE_TTL_SECONDS"),
            default=DEFAULT_GAP_STATE_TTL_SECONDS,
            name="GAP_STATE_TTL_SECONDS",
        )

        allowlist_reload = parse_reload_interval(
            env.get("ALLOWLIST_RELOAD_INTERVAL_SECONDS"),
            default=5.0,
            name="ALLOWLIST_RELOAD_INTERVAL_SECONDS",
        )
        local_key_reload = parse_reload_interval(
            env.get("LOCAL_PUBLIC_KEY_RELOAD_INTERVAL_SECONDS"),
            default=5.0,
            name="LOCAL_PUBLIC_KEY_RELOAD_INTERVAL_SECONDS",
        )

        dapr_http_url: str | None = (
            resolve_dapr_http_url(environ=env)
            if (
                storage_backend == "dapr"
                or env.get("DAPR_HTTP_URL", "").strip()
                or env.get("DAPR_HTTP_PORT", "").strip()
            )
            else None
        )

        log_format = env.get("LOG_FORMAT", "text").strip().lower() or "text"
        if log_format not in ("text", "json"):
            raise ValueError(f"Unsupported LOG_FORMAT: {log_format!r} (expected 'text' or 'json')")

        allowlist_json = env.get("ALLOWLIST_JSON", "").strip() or None
        allowlist_path_raw = env.get("ALLOWLIST_PATH", "").strip()
        auth = AuthConfig.from_env(env)

        return cls(
            storage_backend=storage_backend,
            azure_connection_string=conn_str,
            azure_account_url=account_url,
            checkpoints_container=env.get("CHECKPOINTS_CONTAINER", "checkpoints").strip()
            or "checkpoints",
            incidents_container=env.get("INCIDENTS_CONTAINER", "incidents").strip() or "incidents",
            state_container=env.get("RECEIVER_STATE_CONTAINER", "receiver-state").strip()
            or "receiver-state",
            checkpoint_dir=Path(checkpoint_dir_raw or "/data/checkpoint-store"),
            checkpoint_worm_file=Path(worm_file_raw) if worm_file_raw else None,
            checkpoint_incidents_file=Path(incidents_file_raw) if incidents_file_raw else None,
            checkpoint_policies_file=Path(policies_file_raw) if policies_file_raw else None,
            dapr_statestore_name=validate_path_segment(statestore or "statestore", "statestore"),
            dapr_http_url=dapr_http_url,
            dapr_api_token=resolve_dapr_api_token(environ=env),
            key_resolver_backend=key_resolver_backend,
            local_public_key_path=Path(
                env.get("LOCAL_PUBLIC_KEY_PATH", "").strip()
                or "/data/public-keys/local-es256.pub.pem"
            ),
            pubsub_name=validate_path_segment(
                env.get("DAPR_PUBSUB_NAME", "pubsub").strip() or "pubsub",
                "pubsub_name",
            ),
            ledger_topic=validate_path_segment(
                env.get("LEDGER_TOPIC", "ledger-entries").strip() or "ledger-entries",
                "topic",
            ),
            app_api_token=env.get("APP_API_TOKEN", "").strip() or None,
            startup_retry_attempts=retry_attempts,
            startup_retry_delay_seconds=retry_delay,
            host=env.get("HOST", _DEFAULT_HOST).strip() or _DEFAULT_HOST,
            port=port,
            auth=auth,
            allowlist_json=allowlist_json,
            allowlist_path=Path(allowlist_path_raw) if allowlist_path_raw else None,
            read_role=env.get("READ_ROLE", "").strip() or None,
            allowed_vault_hosts=split_env_csv(env.get("KEY_VAULT_ALLOWED_HOSTS")),
            allowed_key_names=split_env_csv(env.get("KEY_VAULT_ALLOWED_KEY_NAMES")),
            attestation_clock_skew_seconds=attestation_clock_skew_seconds,
            gap_timeout_seconds=gap_timeout_seconds,
            max_gap_states=max_gap_states,
            gap_state_ttl_seconds=gap_state_ttl_seconds,
            allowlist_reload_interval_seconds=allowlist_reload,
            local_public_key_reload_interval_seconds=local_key_reload,
            readyz_fail_on_halted=parse_env_bool(env.get("READYZ_FAIL_ON_HALTED"), default=False),
            dashboard_enabled=parse_env_bool(env.get("DASHBOARD_ENABLED"), default=False),
            log_format=log_format,
            insecure_dev=parse_env_bool(env.get(INSECURE_DEV_ENV), default=False),
        )

    def build_storage(self) -> CheckpointStorage:
        if self.storage_backend == "azure":
            from dapr_ledger.azure import AzureBlobCheckpointStorage

            return AzureBlobCheckpointStorage(
                connection_string=self.azure_connection_string,
                account_url=self.azure_account_url,
                checkpoints_container=self.checkpoints_container,
                incidents_container=self.incidents_container,
                state_container=self.state_container,
            )
        if self.storage_backend == "file":
            return FileCheckpointStorage(
                self.checkpoint_dir,
                checkpoints_path=self.checkpoint_worm_file,
                incidents_path=self.checkpoint_incidents_file,
                policies_path=self.checkpoint_policies_file,
            )
        if self.storage_backend == "dapr":
            return DaprStateCheckpointStorage(
                store_name=self.dapr_statestore_name,
                dapr_http_url=self.dapr_http_url,
                api_token=self.dapr_api_token,
            )
        if self.storage_backend == "memory":
            return InMemoryCheckpointStorage()
        raise ValueError(f"Unsupported storage_backend: {self.storage_backend!r}")

    def build_key_resolver(self) -> KeyResolver:
        return resolve_key_resolver_spec(
            backend=self.key_resolver_backend,
            public_key_path=self.local_public_key_path,
            allowed_vault_hosts=self.allowed_vault_hosts,
            allowed_key_names=self.allowed_key_names,
            reload_interval_seconds=self.local_public_key_reload_interval_seconds,
            allow_unsafe_azure=self.insecure_dev,
        ).build()

    def build_policy(self) -> AllowlistPolicy:
        return AllowlistPolicy.from_source(
            allowlist_json=self.allowlist_json,
            allowlist_path=self.allowlist_path,
            strict=not self.insecure_dev,
            forbid_unsigned=not self.insecure_dev,
            reload_interval_seconds=self.allowlist_reload_interval_seconds,
        )

    def build_authenticator(self) -> Authenticator:
        return self.auth.build()
