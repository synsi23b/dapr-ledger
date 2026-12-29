from __future__ import annotations

import math
import os
from collections.abc import AsyncIterator, Callable, Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, cast

from dapr_ledger._internal import close_resource
from dapr_ledger._internal import parse_env_bool as parse_env_bool
from dapr_ledger._internal import parse_reload_interval as parse_reload_interval
from dapr_ledger._internal import resolve_app_id as resolve_app_id
from dapr_ledger._internal import split_env_csv as split_env_csv
from dapr_ledger.allowlist import AllowlistPolicy
from dapr_ledger.dapr_http import ENV_API_TOKEN as ENV_API_TOKEN
from dapr_ledger.dapr_http import resolve_dapr_api_token as resolve_dapr_api_token
from dapr_ledger.dapr_http import resolve_dapr_http_url as resolve_dapr_http_url
from dapr_ledger.dapr_http import validate_dapr_url as validate_dapr_url
from dapr_ledger.signing import KeyResolver, LocalPemKeyResolver, LocalSigner, NoopKeyResolver

if TYPE_CHECKING:
    from dapr_ledger.receiver_client import CheckpointReceiverClient


@dataclass(frozen=True, slots=True)
class ReceiverClientConfig:
    """Resolved and validated HTTP URL, auth, and retry settings for CheckpointReceiverClient."""

    receiver_url: str
    bearer_token: str | None = None
    entra_scope: str | None = None
    actor: str = "dapr-ledger-reconcile"
    roles: str | None = None
    timeout_seconds: float = 10.0
    max_retries: int = 4

    def __post_init__(self) -> None:
        object.__setattr__(self, "receiver_url", validate_dapr_url(self.receiver_url.rstrip("/")))
        object.__setattr__(
            self,
            "bearer_token",
            (self.bearer_token or "").strip() or None,
        )
        object.__setattr__(
            self,
            "entra_scope",
            (self.entra_scope or "").strip() or None,
        )
        object.__setattr__(
            self,
            "roles",
            (self.roles or "").strip() or None,
        )
        if (
            isinstance(self.timeout_seconds, bool)
            or not math.isfinite(self.timeout_seconds)
            or self.timeout_seconds <= 0
        ):
            raise ValueError("http_timeout must be finite and > 0")
        if isinstance(self.max_retries, bool) or self.max_retries < 1:
            raise ValueError("http_retries must be >= 1")

    @classmethod
    def from_env(
        cls,
        environ: Mapping[str, str] | None = None,
        *,
        receiver_url: str | None = None,
        bearer_token: str | None = None,
        entra_scope: str | None = None,
        actor: str | None = None,
        roles: str | None = None,
        timeout_seconds: float | None = None,
        max_retries: int | None = None,
        default_url: str = "http://localhost:8000",
        default_actor: str = "dapr-ledger-reconcile",
    ) -> ReceiverClientConfig:
        """Resolve CheckpointReceiverClient settings from explicit overrides or environment."""
        env = os.environ if environ is None else environ
        raw_url = (
            receiver_url
            if receiver_url is not None
            else (env.get("RECEIVER_URL", "").strip() or default_url)
        )
        raw_token = (
            bearer_token if bearer_token is not None else env.get("RECEIVER_BEARER_TOKEN", "")
        ).strip()
        raw_scope = (
            entra_scope if entra_scope is not None else env.get("RECEIVER_ENTRA_SCOPE", "")
        ).strip()
        raw_actor = (actor if actor is not None else env.get("RECEIVER_ACTOR", "")).strip()
        raw_roles = (roles if roles is not None else env.get("RECEIVER_ROLES", "")).strip()
        resolved_timeout = (
            timeout_seconds
            if timeout_seconds is not None
            else float(env.get("RECEIVER_HTTP_TIMEOUT_SECONDS", "10.0").strip() or "10.0")
        )
        resolved_retries = (
            max_retries
            if max_retries is not None
            else int(env.get("RECEIVER_HTTP_RETRIES", "4").strip() or "4")
        )
        return cls(
            receiver_url=raw_url,
            bearer_token=raw_token or None,
            entra_scope=raw_scope or None,
            actor=raw_actor or default_actor,
            roles=raw_roles or None,
            timeout_seconds=resolved_timeout,
            max_retries=resolved_retries,
        )

    def build(self, *, transport: Any = None) -> CheckpointReceiverClient:
        """Construct a CheckpointReceiverClient using these validated settings."""
        from dapr_ledger.receiver_client import CheckpointReceiverClient

        return CheckpointReceiverClient(
            self.receiver_url,
            bearer_token=self.bearer_token,
            entra_scope=self.entra_scope,
            actor=self.actor,
            roles=self.roles,
            timeout_seconds=self.timeout_seconds,
            max_retries=self.max_retries,
            transport=transport,
        )


def resolve_key_resolver_backend(
    backend: str | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    allowed_vault_hosts: Sequence[str] = (),
    auto_detect_azure: bool = False,
) -> Literal["local", "azure", "none"]:
    """Resolve and validate the KeyResolver backend ('local', 'azure', or 'none')."""
    env = os.environ if environ is None else environ
    raw = (
        (backend.strip().lower() if backend is not None else "")
        or env.get("KEY_RESOLVER_BACKEND", "").strip().lower()
        or ("azure" if auto_detect_azure and allowed_vault_hosts else "local")
    )
    if raw not in ("local", "azure", "none"):
        raise ValueError(f"Unsupported KEY_RESOLVER_BACKEND: {raw!r}")
    return raw  # type: ignore[return-value]


class _BaseKeyResolverSpec:
    """Shared async lifecycle helper for typed KeyResolver specs."""

    def build(self, *, key_client_factory: Callable[[str], Any] | None = None) -> KeyResolver:
        raise NotImplementedError  # pragma: no cover

    @asynccontextmanager
    async def open(
        self, *, key_client_factory: Callable[[str], Any] | None = None
    ) -> AsyncIterator[KeyResolver]:
        resolver = self.build(key_client_factory=key_client_factory)
        try:
            yield resolver
        finally:
            await close_resource(resolver)


@dataclass(frozen=True, slots=True)
class LocalKeyResolverSpec(_BaseKeyResolverSpec):
    """Self-validating spec for LocalPemKeyResolver (public PEM path or signing key fallback)."""

    public_key_path: Path | None = None
    signing_key_path: Path | None = None
    reload_interval_seconds: float | None = None

    def __post_init__(self) -> None:
        if self.public_key_path is None and self.signing_key_path is None:
            raise ValueError(
                "KeyResolver requires --public-key-path / LOCAL_PUBLIC_KEY_PATH, "
                "--signing-key-path / SIGNING_KEY_PATH, or KEY_RESOLVER_BACKEND=azure|none"
            )

    def build(self, *, key_client_factory: Callable[[str], Any] | None = None) -> KeyResolver:
        if self.public_key_path is not None:
            return LocalPemKeyResolver(
                key_path=self.public_key_path,
                reload_interval_seconds=self.reload_interval_seconds,
            )
        signer = LocalSigner(cast(Path, self.signing_key_path))
        return LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})


@dataclass(frozen=True, slots=True)
class AzureKeyVaultResolverSpec(_BaseKeyResolverSpec):
    """Self-validating spec for AzureKeyVaultKeyResolver."""

    allowed_vault_hosts: tuple[str, ...] = ()
    allowed_key_names: tuple[str, ...] = ()
    allow_unsafe_any_host: bool = False

    def __post_init__(self) -> None:
        if not self.allow_unsafe_any_host and not self.allowed_vault_hosts:
            raise ValueError("KEY_VAULT_ALLOWED_HOSTS is required when KEY_RESOLVER_BACKEND=azure")

    def build(self, *, key_client_factory: Callable[[str], Any] | None = None) -> KeyResolver:
        from dapr_ledger.azure import AzureKeyVaultKeyResolver

        key_names = self.allowed_key_names or None
        if self.allow_unsafe_any_host and not self.allowed_vault_hosts:
            return AzureKeyVaultKeyResolver.create_unsafe(
                key_client_factory=key_client_factory,
                allowed_key_names=key_names,
            )
        return AzureKeyVaultKeyResolver(
            allowed_vault_hosts=self.allowed_vault_hosts,
            allowed_key_names=key_names,
            key_client_factory=key_client_factory,
        )


@dataclass(frozen=True, slots=True)
class NoopKeyResolverSpec(_BaseKeyResolverSpec):
    """Spec for unsigned mode (NoopKeyResolver)."""

    def build(self, *, key_client_factory: Callable[[str], Any] | None = None) -> KeyResolver:
        return NoopKeyResolver()


KeyResolverSpec = LocalKeyResolverSpec | AzureKeyVaultResolverSpec | NoopKeyResolverSpec


def resolve_key_resolver_spec(
    *,
    backend: str | None = None,
    environ: Mapping[str, str] | None = None,
    public_key_path: Path | None = None,
    signing_key_path: Path | None = None,
    allowed_vault_hosts: Sequence[str] = (),
    allowed_key_names: Sequence[str] = (),
    reload_interval_seconds: float | None = None,
    auto_detect_azure: bool = False,
    allow_unsafe_azure: bool = False,
) -> KeyResolverSpec:
    """Resolve and eagerly validate the active KeyResolverSpec."""
    resolved = resolve_key_resolver_backend(
        backend,
        environ=environ,
        allowed_vault_hosts=allowed_vault_hosts,
        auto_detect_azure=auto_detect_azure,
    )
    if resolved == "none":
        return NoopKeyResolverSpec()
    if resolved == "azure":
        return AzureKeyVaultResolverSpec(
            allowed_vault_hosts=tuple(allowed_vault_hosts),
            allowed_key_names=tuple(allowed_key_names),
            allow_unsafe_any_host=allow_unsafe_azure,
        )
    return LocalKeyResolverSpec(
        public_key_path=public_key_path,
        signing_key_path=signing_key_path,
        reload_interval_seconds=reload_interval_seconds,
    )


@dataclass(frozen=True, slots=True)
class AllowlistSource:
    """Typed Allowlist source (inline JSON or file path), replacing raw env dict plumbing."""

    allowlist_json: str | None = None
    allowlist_path: Path | None = None
    reload_interval_seconds: float | None = None

    def __post_init__(self) -> None:
        cleaned = (self.allowlist_json or "").strip() or None
        object.__setattr__(self, "allowlist_json", cleaned)
        if cleaned is None and self.allowlist_path is None:
            raise ValueError("AllowlistSource requires allowlist_json or allowlist_path")

    @classmethod
    def from_env(
        cls,
        environ: Mapping[str, str] | None = None,
        *,
        allowlist_path: Path | None = None,
        reload_interval_seconds: float | None = None,
    ) -> AllowlistSource | None:
        """Resolve an optional AllowlistSource from an explicit path or environment mapping."""
        if allowlist_path is not None:
            return cls(
                allowlist_path=allowlist_path,
                reload_interval_seconds=reload_interval_seconds,
            )
        env = os.environ if environ is None else environ
        raw_json = env.get("ALLOWLIST_JSON", "").strip() or None
        if raw_json is not None:
            return cls(allowlist_json=raw_json)
        raw_path = env.get("ALLOWLIST_PATH", "").strip() or None
        if raw_path is None:
            return None
        raw_interval = env.get("ALLOWLIST_RELOAD_INTERVAL_SECONDS")
        interval = (
            parse_reload_interval(raw_interval)
            if raw_interval is not None and raw_interval.strip()
            else reload_interval_seconds
        )
        return cls(allowlist_path=Path(raw_path), reload_interval_seconds=interval)

    def load(
        self,
        *,
        strict: bool = True,
        forbid_unsigned: bool = False,
    ) -> AllowlistPolicy:
        """Load the AllowlistPolicy with unified startup and hot-reload guards."""
        return AllowlistPolicy.from_source(
            allowlist_json=self.allowlist_json,
            allowlist_path=self.allowlist_path,
            strict=strict,
            forbid_unsigned=forbid_unsigned,
            reload_interval_seconds=self.reload_interval_seconds,
        )
