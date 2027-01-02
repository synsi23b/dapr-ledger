from __future__ import annotations

import base64
import binascii
import json
import math
import os
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationInfo, field_validator, model_validator

from dapr_ledger._internal import parse_env_bool
from dapr_ledger.models import validate_identifier
from dapr_ledger.privacy import LocalAesKeyWrapper, PrivacyPolicy
from dapr_ledger.reference.auth import AuthConfig
from dapr_ledger.reference.config import INSECURE_DEV_ENV, PRODUCTION_AUTH_MODES
from dapr_ledger.watermark import DEFAULT_WATERMARK_KEY_PREFIX
from dapr_ledger.worm import DEFAULT_WORM_KEY_PREFIX

_ENV_VAR_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]*\Z")
_DEK_BYTES = 32
_CAPABILITY_ENV_MAP: tuple[tuple[str, str], ...] = (
    ("enable_privacy_write", "OPS_ENABLE_PRIVACY_WRITE"),
    ("enable_recovery_write", "OPS_ENABLE_RECOVERY_WRITE"),
    ("enable_decrypt_view", "OPS_ENABLE_DECRYPT_VIEW"),
    ("enable_on_demand_verify", "OPS_ENABLE_ON_DEMAND_VERIFY"),
    ("enable_scheduler", "OPS_ENABLE_SCHEDULER"),
    ("require_dual_approval", "OPS_REQUIRE_DUAL_APPROVAL"),
)
_ROLE_ENV_MAP: tuple[tuple[str, str], ...] = (
    ("read_role", "READ_ROLE"),
    ("privacy_role", "PRIVACY_ROLE"),
    ("approver_role", "APPROVER_ROLE"),
    ("admin_role", "ADMIN_ROLE"),
)


def _validate_env_var_name(value: str | None, *, field_name: str) -> str | None:
    if value is None:
        return None
    if not _ENV_VAR_RE.fullmatch(value):
        raise ValueError(
            f"{field_name} must be an environment variable name matching "
            "[A-Za-z_][A-Za-z0-9_]* (inline secrets are forbidden)"
        )
    return value


def _validate_opt_pos_float_raw(value: Any, *, field_name: str) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field_name} must be finite and > 0")
    if not math.isfinite(value) or value <= 0:
        raise ValueError(f"{field_name} must be finite and > 0")
    return float(value)


def _validate_pos_float_raw(value: Any, *, field_name: str) -> float:
    checked = _validate_opt_pos_float_raw(value, field_name=field_name)
    if checked is None:
        raise ValueError(f"{field_name} must be finite and > 0")
    return checked


class ManagedLedgerConfig(BaseModel):
    """Per-ledger configuration nested inside a ManagedAppConfig."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    ledger_id: str
    stream_key_field: str = "id"
    privacy_policy: Literal["none", "config_ledger", "user_ledger"] = "none"
    encrypt_notes: bool = True
    encrypt_fields: tuple[str, ...] = ()
    encrypt_payload: bool = False
    redacted_text: str = "[REDACTED]"
    schema_version: int = Field(default=0, strict=True, ge=0)
    on_tamper: Literal["halt", "continue"] = "halt"

    @field_validator("ledger_id")
    @classmethod
    def _check_ledger_id(cls, value: str) -> str:
        return validate_identifier(value, field_name="ledger_id", is_ledger_id=True)

    @field_validator("stream_key_field")
    @classmethod
    def _check_stream_key_field(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("stream_key_field must be a non-empty string")
        return cleaned

    @model_validator(mode="after")
    def _check_privacy_options(self) -> ManagedLedgerConfig:
        if self.encrypt_fields and self.encrypt_payload:
            raise ValueError("encrypt_fields and encrypt_payload are mutually exclusive")
        if self.privacy_policy != "user_ledger" and (self.encrypt_fields or self.encrypt_payload):
            raise ValueError(
                f"encrypt_fields/encrypt_payload require privacy_policy='user_ledger', "
                f"got {self.privacy_policy!r}"
            )
        return self

    def build_privacy_policy(self) -> PrivacyPolicy | None:
        """Build the configured PrivacyPolicy, or None when privacy_policy='none'."""
        if self.privacy_policy == "none":
            return None
        if self.privacy_policy == "config_ledger":
            return PrivacyPolicy.config_ledger(
                encrypt_notes=self.encrypt_notes,
                redacted_text=self.redacted_text,
            )
        return PrivacyPolicy.user_ledger(
            encrypt_notes=self.encrypt_notes,
            encrypt_fields=self.encrypt_fields,
            encrypt_payload=self.encrypt_payload,
            redacted_text=self.redacted_text,
        )


class ManagedAppConfig(BaseModel):
    """Configuration for a single managed dapr-ledger application."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    app_id: str
    display_name: str | None = None
    ledgers: tuple[ManagedLedgerConfig, ...]
    storage_backend: Literal["mongo", "postgres", "dapr", "memory"]

    # MongoDB
    mongo_uri_env: str | None = None
    mongo_db: str | None = None
    mongo_auth_mode: Literal["uri", "azure-oidc", "azure-imds"] = "uri"
    mongo_oidc_token_resource: str | None = None
    mongo_oidc_client_id: str | None = None
    mongo_max_pool_size: int | None = Field(default=None, strict=True, ge=1)
    mongo_heads_collection: str = "dapr_ledger_stream_heads"
    mongo_cursors_collection: str = "dapr_ledger_pub_cursors"

    # PostgreSQL
    postgres_dsn_env: str | None = None
    postgres_schema: str = "public"
    postgres_table_prefix: str = "dapr_ledger"

    # Dapr State
    dapr_http_url: str | None = None
    dapr_api_token_env: str | None = None
    dapr_statestore: str = "statestore"
    dapr_key_prefix: str = "dapr-ledger"
    dapr_pubsub: str = "pubsub"
    dapr_topic: str = "ledger-entries"

    # WORM
    worm_source: Literal["azure", "jsonl", "dapr", "receiver"] = "azure"
    azure_account_url: str | None = None
    azure_connection_string_env: str | None = None
    checkpoints_container: str = "checkpoints"
    incidents_container: str = "incidents"
    worm_jsonl: Path | None = None
    incidents_jsonl: Path | None = None
    worm_statestore: str = "worm-statestore"
    worm_key_prefix: str = DEFAULT_WORM_KEY_PREFIX
    receiver_url: str | None = None
    receiver_bearer_token_env: str | None = None
    receiver_entra_scope: str | None = None

    # Watermarks
    watermark_backend: Literal["none", "azure", "file", "dapr"] = "azure"
    watermark_account_url: str | None = None
    watermark_connection_string_env: str | None = None
    watermark_container: str = "reconcile-state"
    watermark_file: Path | None = None
    watermark_statestore: str = "statestore"
    watermark_key_prefix: str = DEFAULT_WATERMARK_KEY_PREFIX

    # Keys & allowlist
    key_resolver_backend: Literal["none", "azure", "local"] = "none"
    signer_mode: Literal["none", "azure", "local"] = "none"
    key_vault_url: str | None = None
    key_vault_key_name: str | None = None
    key_vault_allowed_hosts: tuple[str, ...] = ()
    key_vault_allowed_key_names: tuple[str, ...] = ()
    local_public_key_path: Path | None = None
    local_signing_key_path: Path | None = None
    allowlist_json: str | None = None
    allowlist_path: Path | None = None

    # Privacy
    privacy_enabled: bool = False
    subjects_collection: str = "dapr_ledger_subjects"
    kek_env_vars: dict[str, str] = Field(default_factory=dict)
    active_kek_id: str | None = None

    # Schedule
    verify_interval_seconds: float | None = None
    full_verify_interval_seconds: float | None = None
    max_ahead_age_seconds: float | None = 600.0

    @field_validator("app_id")
    @classmethod
    def _check_app_id(cls, value: str) -> str:
        return validate_identifier(value, field_name="app_id")

    @field_validator(
        "mongo_uri_env",
        "postgres_dsn_env",
        "dapr_api_token_env",
        "azure_connection_string_env",
        "receiver_bearer_token_env",
        "watermark_connection_string_env",
    )
    @classmethod
    def _check_env_var_fields(cls, value: str | None, info: ValidationInfo) -> str | None:
        return _validate_env_var_name(value, field_name=str(info.field_name))

    @field_validator("kek_env_vars")
    @classmethod
    def _check_kek_env_vars(cls, value: dict[str, str]) -> dict[str, str]:
        for key_id, env_name in value.items():
            if not key_id.strip():
                raise ValueError("kek_env_vars keys must be non-empty")
            _validate_env_var_name(env_name, field_name=f"kek_env_vars[{key_id!r}]")
        return value

    @field_validator(
        "verify_interval_seconds",
        "full_verify_interval_seconds",
        "max_ahead_age_seconds",
        mode="before",
    )
    @classmethod
    def _check_intervals(cls, value: Any, info: ValidationInfo) -> float | None:
        return _validate_opt_pos_float_raw(value, field_name=str(info.field_name))

    @model_validator(mode="after")
    def _check_consistency(self) -> ManagedAppConfig:
        if not self.ledgers:
            raise ValueError("ledgers must contain at least one ledger")
        ledger_ids = [ledger.ledger_id for ledger in self.ledgers]
        if len(ledger_ids) != len(set(ledger_ids)):
            raise ValueError(f"Duplicate ledger_id entries in app {self.app_id!r}")
        if self.kek_env_vars and self.active_kek_id is not None:
            if self.active_kek_id not in self.kek_env_vars:
                raise ValueError(f"active_kek_id {self.active_kek_id!r} must exist in kek_env_vars")
        if self.storage_backend == "mongo" and not (self.mongo_db or "").strip():
            raise ValueError("mongo_db is required when storage_backend='mongo'")
        if self.storage_backend == "postgres" and not self.postgres_dsn_env:
            raise ValueError("postgres_dsn_env is required when storage_backend='postgres'")
        if (
            self.mongo_auth_mode in ("azure-oidc", "azure-imds")
            and not (self.mongo_oidc_token_resource or "").strip()
        ):
            raise ValueError(
                "mongo_oidc_token_resource is required when "
                f"mongo_auth_mode={self.mongo_auth_mode!r}"
            )
        return self

    @property
    def effective_watermark_account_url(self) -> str | None:
        return self.watermark_account_url or self.azure_account_url

    @property
    def effective_watermark_connection_string_env(self) -> str | None:
        return self.watermark_connection_string_env or self.azure_connection_string_env


class CapabilityConfig(BaseModel):
    """Explicit opt-in feature flags for mutating or privileged Ops capabilities."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    enable_privacy_write: bool = False
    enable_recovery_write: bool = False
    enable_decrypt_view: bool = False
    enable_on_demand_verify: bool = False
    enable_scheduler: bool = False
    require_dual_approval: bool = True


class RoleConfig(BaseModel):
    """RBAC role names enforced by Ops endpoints."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    read_role: str | None = None
    privacy_role: str | None = None
    approver_role: str | None = None
    admin_role: str | None = None

    @property
    def effective_approver_role(self) -> str | None:
        """Return approver_role when configured, falling back to privacy_role."""
        return self.approver_role or self.privacy_role


class OpsAuditConfig(BaseModel):
    """Configuration for the Command Center's own GDPR-safe audit trail ledger."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    enabled: bool = True
    app_id: str = "dapr-ledger-ops"
    ledger_id: str = "ops_audit"
    storage_backend: Literal["memory", "mongo", "postgres", "dapr"] = "memory"
    mongo_uri_env: str | None = None
    mongo_db: str | None = None
    mongo_auth_mode: Literal["uri", "azure-oidc", "azure-imds"] = "uri"
    mongo_oidc_token_resource: str | None = None
    mongo_oidc_client_id: str | None = None
    mongo_max_pool_size: int | None = Field(default=None, strict=True, ge=1)
    postgres_dsn_env: str | None = None
    postgres_schema: str = "public"
    postgres_table_prefix: str = "dapr_ledger_ops"
    dapr_http_url: str | None = None
    dapr_api_token_env: str | None = None
    dapr_statestore: str = "statestore"
    worm_backend: Literal["none", "azure", "file", "dapr", "memory"] = "none"
    azure_account_url: str | None = None
    azure_connection_string_env: str | None = None
    worm_container: str = "ops-audit"
    worm_jsonl: Path | None = None
    worm_statestore: str = "worm-statestore"
    worm_key_prefix: str = DEFAULT_WORM_KEY_PREFIX

    @field_validator("app_id")
    @classmethod
    def _check_app_id(cls, value: str) -> str:
        return validate_identifier(value, field_name="app_id")

    @field_validator("ledger_id")
    @classmethod
    def _check_ledger_id(cls, value: str) -> str:
        return validate_identifier(value, field_name="ledger_id", is_ledger_id=True)

    @field_validator(
        "mongo_uri_env",
        "postgres_dsn_env",
        "dapr_api_token_env",
        "azure_connection_string_env",
    )
    @classmethod
    def _check_env_var_fields(cls, value: str | None, info: ValidationInfo) -> str | None:
        return _validate_env_var_name(value, field_name=str(info.field_name))

    @model_validator(mode="after")
    def _check_backend_fields(self) -> OpsAuditConfig:
        if self.storage_backend == "mongo" and not (self.mongo_db or "").strip():
            raise ValueError("audit.mongo_db is required when audit.storage_backend='mongo'")
        if self.storage_backend == "postgres" and not self.postgres_dsn_env:
            raise ValueError(
                "audit.postgres_dsn_env is required when audit.storage_backend='postgres'"
            )
        if (
            self.mongo_auth_mode in ("azure-oidc", "azure-imds")
            and not (self.mongo_oidc_token_resource or "").strip()
        ):
            raise ValueError(
                "audit.mongo_oidc_token_resource is required when "
                f"audit.mongo_auth_mode={self.mongo_auth_mode!r}"
            )
        return self


class ReportStoreConfig(BaseModel):
    """Persistence settings for reconciliation run reports."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    backend: Literal["azure", "file", "memory", "none"] = "none"
    azure_account_url: str | None = None
    azure_connection_string_env: str | None = None
    container: str = "reconcile-state"
    report_dir: Path | None = None
    max_runs_per_app: int = Field(default=200, strict=True, ge=1)

    @field_validator("azure_connection_string_env")
    @classmethod
    def _check_conn_env(cls, value: str | None) -> str | None:
        return _validate_env_var_name(value, field_name="azure_connection_string_env")


class ChangeRequestStoreConfig(BaseModel):
    """Persistence settings for scheduled and dual-approval subject change requests."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    backend: Literal["azure", "file", "memory", "none"] = "none"
    azure_account_url: str | None = None
    azure_connection_string_env: str | None = None
    container: str = "reconcile-state"
    request_dir: Path | None = None
    approval_ttl_seconds: float = 7 * 86400.0
    poll_interval_seconds: float = 30.0

    @field_validator("azure_connection_string_env")
    @classmethod
    def _check_conn_env(cls, value: str | None) -> str | None:
        return _validate_env_var_name(value, field_name="azure_connection_string_env")

    @field_validator("approval_ttl_seconds", "poll_interval_seconds", mode="before")
    @classmethod
    def _check_pos_floats(cls, value: Any, info: ValidationInfo) -> float:
        return _validate_pos_float_raw(value, field_name=str(info.field_name))


def _load_raw_ops_config(env: Mapping[str, str]) -> dict[str, Any]:
    raw_json = env.get("OPS_CONFIG_JSON", "").strip()
    raw_path = env.get("OPS_CONFIG_PATH", "").strip()
    if raw_json and raw_path:
        raise ValueError("Specify either OPS_CONFIG_JSON or OPS_CONFIG_PATH, not both")
    if raw_json:
        parsed = json.loads(raw_json)
    elif raw_path:
        parsed = json.loads(Path(raw_path).read_text(encoding="utf-8"))
    else:
        return {}
    if not isinstance(parsed, dict):
        raise ValueError("OPS_CONFIG must decode to a JSON object")
    return dict(parsed)


def _apply_env_overrides(raw: dict[str, Any], env: Mapping[str, str]) -> dict[str, Any]:
    merged = dict(raw)
    merged["auth"] = AuthConfig.from_env(env)

    roles = dict(merged.get("roles") or {})
    for field_name, env_name in _ROLE_ENV_MAP:
        val = env.get(env_name, "").strip()
        if val:
            roles[field_name] = val
    merged["roles"] = roles

    caps = dict(merged.get("capabilities") or {})
    for field_name, env_name in _CAPABILITY_ENV_MAP:
        val = env.get(env_name, "").strip()
        if val:
            caps[field_name] = parse_env_bool(val)
    merged["capabilities"] = caps

    secret_env = env.get("OPS_CONFIRM_TOKEN_SECRET_ENV", "").strip()
    if secret_env:
        merged["confirm_token_secret_env"] = secret_env
    host = env.get("HOST", "").strip()
    if host:
        merged["host"] = host
    port_raw = env.get("PORT", "").strip()
    if port_raw:
        merged["port"] = int(port_raw)
    log_fmt = env.get("LOG_FORMAT", "").strip().lower()
    if log_fmt:
        merged["log_format"] = log_fmt
    insecure_raw = env.get(INSECURE_DEV_ENV, "").strip()
    if insecure_raw:
        merged["insecure_dev"] = parse_env_bool(insecure_raw)
    return merged


class CommandCenterConfig(BaseModel):
    """Top-level configuration for the dapr-ledger-ops Day-2 Command Center."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    apps: tuple[ManagedAppConfig, ...] = ()
    capabilities: CapabilityConfig = Field(default_factory=CapabilityConfig)
    roles: RoleConfig = Field(default_factory=RoleConfig)
    audit: OpsAuditConfig = Field(default_factory=OpsAuditConfig)
    reports: ReportStoreConfig = Field(default_factory=ReportStoreConfig)
    change_requests: ChangeRequestStoreConfig = Field(default_factory=ChangeRequestStoreConfig)
    auth: AuthConfig = Field(default_factory=AuthConfig)
    confirm_token_secret_env: str | None = None
    confirm_token_ttl_seconds: float = 300.0
    host: str = "0.0.0.0"  # noqa: S104
    port: int = Field(default=8000, strict=True, ge=1, le=65535)
    log_format: Literal["text", "json"] = "text"
    insecure_dev: bool = False

    @field_validator("confirm_token_secret_env")
    @classmethod
    def _check_secret_env(cls, value: str | None) -> str | None:
        return _validate_env_var_name(value, field_name="confirm_token_secret_env")

    @field_validator("confirm_token_ttl_seconds", mode="before")
    @classmethod
    def _check_ttl(cls, value: Any) -> float:
        return _validate_pos_float_raw(value, field_name="confirm_token_ttl_seconds")

    @model_validator(mode="after")
    def _check_unique_apps(self) -> CommandCenterConfig:
        app_ids = [app.app_id for app in self.apps]
        if len(app_ids) != len(set(app_ids)):
            raise ValueError("Duplicate app_id entries in CommandCenterConfig.apps")
        return self

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> CommandCenterConfig:
        """Load JSON config from OPS_CONFIG_JSON or OPS_CONFIG_PATH and apply env overrides."""
        env = os.environ if environ is None else environ
        raw = _load_raw_ops_config(env)
        merged = _apply_env_overrides(raw, env)
        return cls.model_validate(merged)

    def app_config(self, app_id: str) -> ManagedAppConfig:
        """Return the ManagedAppConfig for app_id or raise KeyError if unknown."""
        for app in self.apps:
            if app.app_id == app_id:
                return app
        raise KeyError(f"Unknown app_id: {app_id!r}")


def resolve_kek_wrapper(
    app_cfg: ManagedAppConfig,
    environ: Mapping[str, str] | None = None,
) -> LocalAesKeyWrapper | None:
    """Resolve a LocalAesKeyWrapper from base64-encoded 32-byte KEK env vars."""
    if not app_cfg.kek_env_vars:
        return None
    env = os.environ if environ is None else environ
    keys: dict[str, bytes] = {}
    for key_id, env_name in app_cfg.kek_env_vars.items():
        raw = env.get(env_name, "").strip()
        if not raw:
            raise ValueError(
                f"Missing KEK env var {env_name!r} for app {app_cfg.app_id!r} key {key_id!r}"
            )
        try:
            decoded = base64.b64decode(raw, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError(
                f"Invalid base64 KEK in env var {env_name!r} for app {app_cfg.app_id!r}"
            ) from exc
        if len(decoded) != _DEK_BYTES:
            raise ValueError(
                f"KEK in env var {env_name!r} for app {app_cfg.app_id!r} "
                f"must decode to {_DEK_BYTES} bytes, got {len(decoded)}"
            )
        keys[key_id] = decoded
    active_key_id = app_cfg.active_kek_id or next(iter(keys))
    return LocalAesKeyWrapper(keys=keys, active_key_id=active_key_id)


def insecure_ops_settings(cfg: CommandCenterConfig) -> list[str]:
    """List Command Center settings that are unsafe outside local development."""
    problems: list[str] = []
    if cfg.auth.mode.strip().lower() not in PRODUCTION_AUTH_MODES:
        problems.append(f"AUTH_MODE={cfg.auth.mode} (use entra, oidc, or easyauth)")
    caps = cfg.capabilities
    if (caps.enable_privacy_write or caps.enable_decrypt_view) and not cfg.roles.privacy_role:
        problems.append(
            "privacy_role is required when enable_privacy_write or enable_decrypt_view is enabled"
        )
    if caps.enable_recovery_write and not cfg.roles.admin_role:
        problems.append("admin_role is required when enable_recovery_write is enabled")
    if (caps.enable_privacy_write or caps.enable_recovery_write) and (
        not cfg.audit.enabled or cfg.audit.storage_backend == "memory"
    ):
        problems.append(
            "persistent ops audit trail is required when write capabilities are enabled"
        )
    if (
        caps.enable_privacy_write
        and caps.require_dual_approval
        and cfg.change_requests.backend in ("none", "memory")
    ):
        problems.append(
            "durable change_requests store (azure or file) is required when "
            "enable_privacy_write and require_dual_approval are enabled"
        )
    for app in cfg.apps:
        if app.storage_backend == "memory":
            problems.append(f"app {app.app_id!r} uses in-memory storage")
        if app.key_resolver_backend == "azure" and not app.key_vault_allowed_hosts:
            problems.append(
                f"app {app.app_id!r} uses Azure Key Vault resolver without key_vault_allowed_hosts"
            )
    return problems
