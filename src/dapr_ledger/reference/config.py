from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from dapr_ledger.checkpoint import AllowlistPolicy
from dapr_ledger.dapr_state import DaprStateCheckpointStorage
from dapr_ledger.reference.auth import Authenticator
from dapr_ledger.signing import KeyResolver, LocalPemKeyResolver
from dapr_ledger.storage import CheckpointStorage
from dapr_ledger.testing import InMemoryCheckpointStorage


@dataclass(frozen=True)
class ReferenceConfig:
    """Centralized startup configuration and adapter builders for the reference server."""

    storage_backend: str = "memory"
    azure_connection_string: str | None = None
    azure_account_url: str | None = None
    checkpoints_container: str = "checkpoints"
    state_container: str = "receiver-state"
    dapr_statestore_name: str = "statestore"
    dapr_http_url: str | None = None
    key_resolver_backend: str = "local"
    local_public_key_path: Path = Path("/data/public-keys/local-es256.pub.pem")
    pubsub_name: str = "pubsub"
    ledger_topic: str = "ledger-entries"
    app_api_token: str | None = None
    startup_retry_attempts: int = 15
    startup_retry_delay_seconds: float = 1.0
    host: str = "0.0.0.0"
    port: int = 8000
    _environ: dict[str, str] = field(default_factory=dict, repr=False)

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> ReferenceConfig:
        env = dict(os.environ if environ is None else environ)

        conn_str = env.get("AZURE_STORAGE_CONNECTION_STRING", "").strip() or None
        account_url = env.get("AZURE_STORAGE_ACCOUNT_URL", "").strip() or None
        statestore = env.get("DAPR_STATESTORE_NAME", "").strip()
        storage_backend = env.get("CHECKPOINT_STORAGE_BACKEND", "").strip().lower()
        if not storage_backend:
            if conn_str or account_url:
                storage_backend = "azure"
            elif statestore:
                storage_backend = "dapr"
            else:
                storage_backend = "memory"
        if storage_backend not in ("azure", "dapr", "memory"):
            raise ValueError(
                f"Unsupported CHECKPOINT_STORAGE_BACKEND: {storage_backend!r} "
                "(expected 'azure', 'dapr', or 'memory')"
            )

        key_resolver_backend = env.get("KEY_RESOLVER_BACKEND", "local").strip().lower()
        if key_resolver_backend not in ("local", "azure"):
            raise ValueError(f"Unsupported KEY_RESOLVER_BACKEND: {key_resolver_backend!r}")

        retry_attempts = int(env.get("STARTUP_RETRY_ATTEMPTS", "15").strip() or "15")
        if retry_attempts < 1:
            raise ValueError("STARTUP_RETRY_ATTEMPTS must be >= 1")
        retry_delay = float(env.get("STARTUP_RETRY_DELAY_SECONDS", "1.0").strip() or "1.0")
        if retry_delay < 0:
            raise ValueError("STARTUP_RETRY_DELAY_SECONDS must be >= 0")

        return cls(
            storage_backend=storage_backend,
            azure_connection_string=conn_str,
            azure_account_url=account_url,
            checkpoints_container=env.get("CHECKPOINTS_CONTAINER", "checkpoints").strip()
            or "checkpoints",
            state_container=env.get("RECEIVER_STATE_CONTAINER", "receiver-state").strip()
            or "receiver-state",
            dapr_statestore_name=statestore or "statestore",
            dapr_http_url=env.get("DAPR_HTTP_URL", "").strip() or None,
            key_resolver_backend=key_resolver_backend,
            local_public_key_path=Path(
                env.get("LOCAL_PUBLIC_KEY_PATH", "/data/public-keys/local-es256.pub.pem")
            ),
            pubsub_name=env.get("DAPR_PUBSUB_NAME", "pubsub").strip() or "pubsub",
            ledger_topic=env.get("LEDGER_TOPIC", "ledger-entries").strip() or "ledger-entries",
            app_api_token=env.get("APP_API_TOKEN", "").strip() or None,
            startup_retry_attempts=retry_attempts,
            startup_retry_delay_seconds=retry_delay,
            host=env.get("HOST", "0.0.0.0").strip() or "0.0.0.0",
            port=int(env.get("PORT", "8000").strip() or "8000"),
            _environ=env,
        )

    def build_storage(self) -> CheckpointStorage:
        if self.storage_backend == "azure":
            from dapr_ledger.azure import AzureBlobCheckpointStorage

            return AzureBlobCheckpointStorage(
                connection_string=self.azure_connection_string,
                account_url=self.azure_account_url,
                checkpoints_container=self.checkpoints_container,
                state_container=self.state_container,
            )
        if self.storage_backend == "dapr":
            return DaprStateCheckpointStorage(
                store_name=self.dapr_statestore_name,
                dapr_http_url=self.dapr_http_url,
            )
        return InMemoryCheckpointStorage()

    def build_key_resolver(self) -> KeyResolver:
        if self.key_resolver_backend == "azure":
            from dapr_ledger.azure import AzureKeyVaultKeyResolver

            return AzureKeyVaultKeyResolver()
        return LocalPemKeyResolver(key_path=self.local_public_key_path)

    def build_policy(self) -> AllowlistPolicy:
        if self.key_resolver_backend == "azure":
            return AllowlistPolicy.from_env_strict(self._environ)
        return AllowlistPolicy.from_env(self._environ)

    def build_authenticator(self) -> Authenticator:
        return Authenticator.from_env(self._environ)
