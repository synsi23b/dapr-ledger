from __future__ import annotations

import os
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, Self

import httpx2

from dapr_ledger._internal import close_resource
from dapr_ledger.allowlist import AllowlistPolicy
from dapr_ledger.azure_blob import AzureBlobClient
from dapr_ledger.dapr_http import DaprHttpClient, resolve_dapr_api_token, resolve_dapr_http_url
from dapr_ledger.dapr_state import DaprStateLedgerStorage
from dapr_ledger.mongo import MongoAuthConfig, MongoLedgerStorage, open_async_mongo_client
from dapr_ledger.ops.audit import OpsAuditTrail
from dapr_ledger.ops.change_request_store import (
    AzureBlobChangeRequestStore,
    ChangeRequestStore,
    FileChangeRequestStore,
    InMemoryChangeRequestStore,
)
from dapr_ledger.ops.config import (
    CommandCenterConfig,
    ManagedAppConfig,
    OpsAuditConfig,
    resolve_kek_wrapper,
)
from dapr_ledger.postgres import PostgresLedgerStorage
from dapr_ledger.privacy import InMemorySubjectStore, KeyWrapper, PrivacyManager, SubjectStore
from dapr_ledger.privacy_stores import (
    DaprStateSubjectStore,
    MongoSubjectStore,
    PostgresSubjectStore,
)
from dapr_ledger.publisher import EventPublisher, NullPublisher
from dapr_ledger.receiver_client import CheckpointReceiverClient
from dapr_ledger.reconcile_reports import (
    AzureBlobReportStore,
    FileReportStore,
    InMemoryReportStore,
    VerificationReportStore,
)
from dapr_ledger.signing import (
    KeyResolver,
    LocalPemKeyResolver,
    LocalSigner,
    NoopKeyResolver,
    NoopSigner,
    Signer,
)
from dapr_ledger.storage import LedgerStorage
from dapr_ledger.testing import InMemoryLedgerStorage
from dapr_ledger.watermark import (
    AzureBlobWatermarkStore,
    DaprStateWatermarkStore,
    FileWatermarkStore,
    WatermarkStore,
)
from dapr_ledger.worm import WormReader
from dapr_ledger.worm_publisher import (
    AzureBlobWormPublisher,
    DaprStateWormPublisher,
    FileWormPublisher,
    InMemoryWormPublisher,
)
from dapr_ledger.worm_readers import AzureBlobWormReader, DaprStateWormReader, FileWormReader

_CloseFn = Callable[[], Awaitable[None]]


def _require_env(env: Mapping[str, str], env_name: str | None, *, label: str) -> str:
    if not env_name:
        raise ValueError(f"{label} env var name is required")
    val = env.get(env_name, "").strip()
    if not val:
        raise ValueError(f"Missing environment variable {env_name!r} for {label}")
    return val


def _normalize_url(url: str | None) -> str | None:
    cleaned = (url or "").strip().rstrip("/")
    return cleaned or None


def _resolve_dapr_token(env: Mapping[str, str], token_env: str | None) -> str | None:
    if token_env:
        return env.get(token_env, "").strip() or None
    return resolve_dapr_api_token(environ=env)


def _close_cb(resource: Any) -> _CloseFn:
    async def _close() -> None:
        await close_resource(resource)

    return _close


@dataclass(frozen=True)
class OpsTransports:
    """Optional offline/test injection hooks for ManagedAppRegistry."""

    storages_by_app: Mapping[str, LedgerStorage] = field(default_factory=dict)
    subject_stores_by_app: Mapping[str, SubjectStore] = field(default_factory=dict)
    worm_readers_by_app: Mapping[str, WormReader] = field(default_factory=dict)
    publishers_by_app: Mapping[str, EventPublisher] = field(default_factory=dict)
    watermarks_by_app: Mapping[str, WatermarkStore] = field(default_factory=dict)
    blob_clients_by_url: Mapping[str, AzureBlobClient] = field(default_factory=dict)
    key_resolvers_by_app: Mapping[str, KeyResolver] = field(default_factory=dict)
    signers_by_app: Mapping[str, Signer] = field(default_factory=dict)
    key_wrappers_by_app: Mapping[str, KeyWrapper] = field(default_factory=dict)
    audit_storage: LedgerStorage | None = None
    audit_publisher: EventPublisher | None = None
    report_store: VerificationReportStore | None = None
    change_request_store: ChangeRequestStore | None = None
    mongo_client_factory: Callable[..., Any] | None = None
    postgres_pool_factory: Callable[..., Any] | None = None
    azure_credential: Any = None
    dapr_transport: httpx2.AsyncBaseTransport | None = None
    receiver_transport: httpx2.AsyncBaseTransport | None = None


@dataclass(frozen=True)
class AppResources:
    """Initialized storage, WORM, key, watermark, and privacy handles for one managed app."""

    config: ManagedAppConfig
    storage: LedgerStorage
    worm_reader: WormReader
    publisher: EventPublisher
    watermark_store: WatermarkStore | None
    key_resolver: KeyResolver
    signer: Signer
    allowlist: AllowlistPolicy | None
    subject_store: SubjectStore | None
    key_wrapper: KeyWrapper | None
    privacy: PrivacyManager | None
    worm_blobs: AzureBlobClient | None
    watermark_blobs: AzureBlobClient | None


class ManagedAppRegistry:
    """Owns pooled storage, Azure Blob, Dapr, key, and audit resources across managed apps."""

    def __init__(
        self,
        config: CommandCenterConfig,
        *,
        transports: OpsTransports | None = None,
        environ: Mapping[str, str] | None = None,
    ) -> None:
        self._config = config
        self._transports = transports or OpsTransports()
        self._env = os.environ if environ is None else environ
        self._apps: dict[str, AppResources] = {}
        self._blob_pool: dict[tuple[str | None, str | None], AzureBlobClient] = {}
        self._close_fns: list[_CloseFn] = []
        self._audit_trail: OpsAuditTrail | None = None
        self._report_store: VerificationReportStore | None = None
        self._change_request_store: ChangeRequestStore | None = None
        self._opened = False

    @property
    def apps(self) -> dict[str, AppResources]:
        """Return a shallow mapping of opened app_id -> AppResources."""
        return dict(self._apps)

    @property
    def app_ids(self) -> tuple[str, ...]:
        """Return configured app IDs in registry order."""
        return tuple(self._apps)

    def app(self, app_id: str) -> AppResources:
        """Return AppResources for app_id or raise KeyError if not present."""
        return self._apps[app_id]

    async def __aenter__(self) -> Self:
        return await self.open()

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    async def open(self) -> Self:
        """Initialize resources for all managed apps, rolling back on partial failure."""
        if self._opened:
            return self
        try:
            for app_cfg in self._config.apps:
                self._apps[app_cfg.app_id] = self._build_app(app_cfg)
            self._opened = True
            return self
        except BaseException:
            await self.close()
            raise

    async def close(self) -> None:
        """Close all registry-owned resources in reverse order, leaving injected ones open."""
        close_fns = list(reversed(self._close_fns))
        self._close_fns.clear()
        self._apps.clear()
        self._blob_pool.clear()
        self._audit_trail = None
        self._report_store = None
        self._change_request_store = None
        self._opened = False
        first_exc: BaseException | None = None
        for close_fn in close_fns:
            try:
                await close_fn()
            except BaseException as exc:
                if first_exc is None:
                    first_exc = exc
        if first_exc is not None:
            raise first_exc

    def _get_blob_client(
        self,
        *,
        account_url: str | None,
        conn_str_env: str | None,
        label: str,
    ) -> AzureBlobClient:
        norm_url = _normalize_url(account_url)
        injected = self._transports.blob_clients_by_url
        if norm_url is not None:
            for candidate in (account_url, norm_url):
                if candidate is not None and candidate in injected:
                    return injected[candidate]
        pool_key = (norm_url, conn_str_env)
        if pool_key in self._blob_pool:
            return self._blob_pool[pool_key]
        conn_str = _require_env(self._env, conn_str_env, label=label) if conn_str_env else None
        if conn_str is None and norm_url is None:
            raise ValueError(f"{label} requires azure_account_url or azure_connection_string_env")
        client = AzureBlobClient(
            connection_string=conn_str,
            account_url=norm_url,
            caller_name="ManagedAppRegistry",
        )
        self._blob_pool[pool_key] = client
        self._close_fns.append(client.close)
        return client

    def _open_dapr_http(self, dapr_http_url: str | None, token_env: str | None) -> DaprHttpClient:
        http = DaprHttpClient(
            dapr_http_url=resolve_dapr_http_url(dapr_http_url, environ=self._env),
            api_token=_resolve_dapr_token(self._env, token_env),
            transport=self._transports.dapr_transport,
        )
        self._close_fns.append(_close_cb(http))
        return http

    def _open_mongo_storage(
        self,
        *,
        uri_env: str | None,
        database: str,
        auth_mode: Any,
        token_resource: str | None,
        client_id: str | None,
        max_pool_size: int | None,
        heads_collection: str = "dapr_ledger_stream_heads",
        cursors_collection: str = "dapr_ledger_pub_cursors",
        label: str,
    ) -> MongoLedgerStorage:
        uri = _require_env(self._env, uri_env, label=label)
        auth = MongoAuthConfig(
            mode=auth_mode,
            token_resource=token_resource,
            managed_identity_client_id=client_id,
            max_pool_size=max_pool_size,
        )
        client, close_fn = open_async_mongo_client(
            uri,
            auth=auth,
            client_factory=self._transports.mongo_client_factory,
            credential=self._transports.azure_credential,
        )
        self._close_fns.append(close_fn)
        return MongoLedgerStorage(
            client[database],
            heads_collection=heads_collection,
            cursors_collection=cursors_collection,
        )

    def _open_postgres_storage(
        self,
        *,
        dsn_env: str | None,
        schema: str,
        table_prefix: str,
        label: str,
    ) -> PostgresLedgerStorage:
        dsn = _require_env(self._env, dsn_env, label=label)
        factory = self._transports.postgres_pool_factory
        if factory is not None:
            pool = factory(dsn)
            self._close_fns.append(_close_cb(pool))
            return PostgresLedgerStorage(pool=pool, schema=schema, table_prefix=table_prefix)
        storage = PostgresLedgerStorage(conninfo=dsn, schema=schema, table_prefix=table_prefix)
        self._close_fns.append(_close_cb(storage))
        return storage

    def _build_storage(self, cfg: ManagedAppConfig) -> tuple[LedgerStorage, DaprHttpClient | None]:
        if cfg.app_id in self._transports.storages_by_app:
            return self._transports.storages_by_app[cfg.app_id], None
        if cfg.storage_backend == "memory":
            return InMemoryLedgerStorage(), None
        if cfg.storage_backend == "mongo":
            return (
                self._open_mongo_storage(
                    uri_env=cfg.mongo_uri_env,
                    database=cfg.mongo_db or "",
                    auth_mode=cfg.mongo_auth_mode,
                    token_resource=cfg.mongo_oidc_token_resource,
                    client_id=cfg.mongo_oidc_client_id,
                    max_pool_size=cfg.mongo_max_pool_size,
                    heads_collection=cfg.mongo_heads_collection,
                    cursors_collection=cfg.mongo_cursors_collection,
                    label=f"app {cfg.app_id!r} mongo_uri_env",
                ),
                None,
            )
        if cfg.storage_backend == "postgres":
            return (
                self._open_postgres_storage(
                    dsn_env=cfg.postgres_dsn_env,
                    schema=cfg.postgres_schema,
                    table_prefix=cfg.postgres_table_prefix,
                    label=f"app {cfg.app_id!r} postgres_dsn_env",
                ),
                None,
            )
        http = self._open_dapr_http(cfg.dapr_http_url, cfg.dapr_api_token_env)
        storage = DaprStateLedgerStorage(
            cfg.dapr_statestore,
            key_prefix=cfg.dapr_key_prefix,
            http=http,
        )
        return storage, http

    def _build_worm_and_publisher(
        self,
        cfg: ManagedAppConfig,
        dapr_http: DaprHttpClient | None,
    ) -> tuple[WormReader, EventPublisher, AzureBlobClient | None, DaprHttpClient | None]:
        t = self._transports
        worm_blobs: AzureBlobClient | None = None
        if cfg.worm_source == "azure" and (
            cfg.app_id not in t.worm_readers_by_app or cfg.app_id not in t.publishers_by_app
        ):
            worm_blobs = self._get_blob_client(
                account_url=cfg.azure_account_url,
                conn_str_env=cfg.azure_connection_string_env,
                label=f"app {cfg.app_id!r} worm azure",
            )
        if (
            cfg.worm_source == "dapr"
            and dapr_http is None
            and (cfg.app_id not in t.worm_readers_by_app or cfg.app_id not in t.publishers_by_app)
        ):
            dapr_http = self._open_dapr_http(cfg.dapr_http_url, cfg.dapr_api_token_env)
        reader = (
            t.worm_readers_by_app[cfg.app_id]
            if cfg.app_id in t.worm_readers_by_app
            else self._make_worm_reader(cfg, worm_blobs, dapr_http)
        )
        publisher = (
            t.publishers_by_app[cfg.app_id]
            if cfg.app_id in t.publishers_by_app
            else self._make_publisher(cfg, worm_blobs, dapr_http)
        )
        return reader, publisher, worm_blobs, dapr_http

    def _make_worm_reader(
        self,
        cfg: ManagedAppConfig,
        worm_blobs: AzureBlobClient | None,
        dapr_http: DaprHttpClient | None,
    ) -> WormReader:
        if cfg.worm_source == "azure":
            return AzureBlobWormReader(
                blobs=worm_blobs,
                checkpoints_container=cfg.checkpoints_container,
                incidents_container=cfg.incidents_container,
            )
        if cfg.worm_source == "jsonl":
            if cfg.worm_jsonl is None:
                raise ValueError(f"app {cfg.app_id!r} requires worm_jsonl for worm_source='jsonl'")
            return FileWormReader(cfg.worm_jsonl, incidents_path=cfg.incidents_jsonl)
        if cfg.worm_source == "dapr":
            return DaprStateWormReader(
                cfg.worm_statestore,
                key_prefix=cfg.worm_key_prefix,
                http=dapr_http,
            )
        if not cfg.receiver_url:
            raise ValueError(f"app {cfg.app_id!r} requires receiver_url for worm_source='receiver'")
        token = (
            self._env.get(cfg.receiver_bearer_token_env, "").strip() or None
            if cfg.receiver_bearer_token_env
            else None
        )
        client = CheckpointReceiverClient(
            cfg.receiver_url,
            bearer_token=token,
            entra_scope=cfg.receiver_entra_scope,
            credential=self._transports.azure_credential,
            transport=self._transports.receiver_transport,
        )
        self._close_fns.append(_close_cb(client))
        return client

    def _make_publisher(
        self,
        cfg: ManagedAppConfig,
        worm_blobs: AzureBlobClient | None,
        dapr_http: DaprHttpClient | None,
    ) -> EventPublisher:
        if cfg.worm_source == "azure" and worm_blobs is not None:
            return AzureBlobWormPublisher(
                blobs=worm_blobs, container_name=cfg.checkpoints_container
            )
        if cfg.worm_source == "jsonl" and cfg.worm_jsonl is not None:
            return FileWormPublisher(cfg.worm_jsonl)
        if cfg.worm_source == "dapr" and dapr_http is not None:
            return DaprStateWormPublisher(
                cfg.worm_statestore,
                key_prefix=cfg.worm_key_prefix,
                http=dapr_http,
            )
        return NullPublisher()

    def _build_watermark(
        self,
        cfg: ManagedAppConfig,
        dapr_http: DaprHttpClient | None,
    ) -> tuple[WatermarkStore | None, AzureBlobClient | None]:
        if cfg.app_id in self._transports.watermarks_by_app:
            return self._transports.watermarks_by_app[cfg.app_id], None
        if cfg.watermark_backend == "none":
            return None, None
        if cfg.watermark_backend == "azure":
            wm_blobs = self._get_blob_client(
                account_url=cfg.effective_watermark_account_url,
                conn_str_env=cfg.effective_watermark_connection_string_env,
                label=f"app {cfg.app_id!r} watermark azure",
            )
            store = AzureBlobWatermarkStore(blobs=wm_blobs, container_name=cfg.watermark_container)
            return store, wm_blobs
        if cfg.watermark_backend == "file":
            if cfg.watermark_file is None:
                raise ValueError(
                    f"app {cfg.app_id!r} requires watermark_file for watermark_backend='file'"
                )
            return FileWatermarkStore(cfg.watermark_file), None
        wm_http = dapr_http or self._open_dapr_http(cfg.dapr_http_url, cfg.dapr_api_token_env)
        return (
            DaprStateWatermarkStore(
                cfg.watermark_statestore,
                key_prefix=cfg.watermark_key_prefix,
                http=wm_http,
            ),
            None,
        )

    def _build_key_resolver(self, cfg: ManagedAppConfig) -> KeyResolver:
        if cfg.app_id in self._transports.key_resolvers_by_app:
            return self._transports.key_resolvers_by_app[cfg.app_id]
        if cfg.key_resolver_backend == "none":
            return NoopKeyResolver()
        if cfg.key_resolver_backend == "local":
            if cfg.local_public_key_path is not None:
                return LocalPemKeyResolver(key_path=cfg.local_public_key_path)
            if cfg.local_signing_key_path is not None:
                local_signer = LocalSigner(cfg.local_signing_key_path)
                return LocalPemKeyResolver(
                    inline_pems={local_signer.key_id: local_signer.public_pem}
                )
            raise ValueError(
                f"app {cfg.app_id!r} requires local_public_key_path or local_signing_key_path"
            )
        if not cfg.key_vault_allowed_hosts:
            raise ValueError(
                f"app {cfg.app_id!r} requires key_vault_allowed_hosts for Azure Key Vault resolver"
            )
        from dapr_ledger.azure import AzureKeyVaultKeyResolver

        resolver = AzureKeyVaultKeyResolver(
            allowed_vault_hosts=cfg.key_vault_allowed_hosts,
            allowed_key_names=cfg.key_vault_allowed_key_names or None,
        )
        self._close_fns.append(_close_cb(resolver))
        return resolver

    def _build_signer(self, cfg: ManagedAppConfig) -> Signer:
        if cfg.app_id in self._transports.signers_by_app:
            return self._transports.signers_by_app[cfg.app_id]
        if cfg.signer_mode == "none":
            return NoopSigner()
        if cfg.signer_mode == "local":
            if cfg.local_signing_key_path is None:
                raise ValueError(
                    f"app {cfg.app_id!r} requires local_signing_key_path for signer_mode='local'"
                )
            return LocalSigner(cfg.local_signing_key_path)
        if not cfg.key_vault_url or not cfg.key_vault_key_name:
            raise ValueError(
                f"app {cfg.app_id!r} requires key_vault_url and key_vault_key_name "
                "for signer_mode='azure'"
            )
        from dapr_ledger.azure import AzureKeyVaultSigner

        signer = AzureKeyVaultSigner(vault_url=cfg.key_vault_url, key_name=cfg.key_vault_key_name)
        self._close_fns.append(_close_cb(signer))
        return signer

    def _build_privacy(
        self,
        cfg: ManagedAppConfig,
        storage: LedgerStorage,
    ) -> tuple[SubjectStore | None, KeyWrapper | None, PrivacyManager | None]:
        if not cfg.privacy_enabled:
            return None, None, None
        subject_store = self._transports.subject_stores_by_app.get(cfg.app_id)
        if subject_store is None:
            if isinstance(storage, MongoLedgerStorage):
                subject_store = MongoSubjectStore(storage, collection=cfg.subjects_collection)
            elif isinstance(storage, PostgresLedgerStorage):
                subject_store = PostgresSubjectStore(storage)
            elif isinstance(storage, DaprStateLedgerStorage):
                subject_store = DaprStateSubjectStore(storage)
            else:
                subject_store = InMemorySubjectStore()
        key_wrapper = self._transports.key_wrappers_by_app.get(cfg.app_id) or resolve_kek_wrapper(
            cfg, self._env
        )
        privacy = (
            PrivacyManager(subject_store, key_wrapper=key_wrapper)
            if key_wrapper is not None
            else None
        )
        return subject_store, key_wrapper, privacy

    def _build_app(self, cfg: ManagedAppConfig) -> AppResources:
        storage, dapr_http = self._build_storage(cfg)
        worm_reader, publisher, worm_blobs, dapr_http = self._build_worm_and_publisher(
            cfg, dapr_http
        )
        watermark_store, watermark_blobs = self._build_watermark(cfg, dapr_http)
        key_resolver = self._build_key_resolver(cfg)
        signer = self._build_signer(cfg)
        allowlist = (
            AllowlistPolicy.from_source(
                allowlist_json=cfg.allowlist_json,
                allowlist_path=cfg.allowlist_path,
            )
            if cfg.allowlist_json or cfg.allowlist_path
            else None
        )
        subject_store, key_wrapper, privacy = self._build_privacy(cfg, storage)
        return AppResources(
            config=cfg,
            storage=storage,
            worm_reader=worm_reader,
            publisher=publisher,
            watermark_store=watermark_store,
            key_resolver=key_resolver,
            signer=signer,
            allowlist=allowlist,
            subject_store=subject_store,
            key_wrapper=key_wrapper,
            privacy=privacy,
            worm_blobs=worm_blobs,
            watermark_blobs=watermark_blobs,
        )

    def _build_audit_storage(
        self, audit: OpsAuditConfig
    ) -> tuple[LedgerStorage, DaprHttpClient | None]:
        if self._transports.audit_storage is not None:
            return self._transports.audit_storage, None
        if audit.storage_backend == "memory":
            return InMemoryLedgerStorage(), None
        if audit.storage_backend == "mongo":
            return (
                self._open_mongo_storage(
                    uri_env=audit.mongo_uri_env,
                    database=audit.mongo_db or "",
                    auth_mode=audit.mongo_auth_mode,
                    token_resource=audit.mongo_oidc_token_resource,
                    client_id=audit.mongo_oidc_client_id,
                    max_pool_size=audit.mongo_max_pool_size,
                    label="audit mongo_uri_env",
                ),
                None,
            )
        if audit.storage_backend == "postgres":
            return (
                self._open_postgres_storage(
                    dsn_env=audit.postgres_dsn_env,
                    schema=audit.postgres_schema,
                    table_prefix=audit.postgres_table_prefix,
                    label="audit postgres_dsn_env",
                ),
                None,
            )
        http = self._open_dapr_http(audit.dapr_http_url, audit.dapr_api_token_env)
        return DaprStateLedgerStorage(audit.dapr_statestore, http=http), http

    def _build_audit_publisher(
        self,
        audit: OpsAuditConfig,
        audit_http: DaprHttpClient | None,
    ) -> EventPublisher:
        if self._transports.audit_publisher is not None:
            return self._transports.audit_publisher
        if audit.worm_backend == "none":
            return NullPublisher()
        if audit.worm_backend == "memory":
            return InMemoryWormPublisher()
        if audit.worm_backend == "azure":
            blobs = self._get_blob_client(
                account_url=audit.azure_account_url,
                conn_str_env=audit.azure_connection_string_env,
                label="audit worm azure",
            )
            return AzureBlobWormPublisher(blobs=blobs, container_name=audit.worm_container)
        if audit.worm_backend == "file":
            if audit.worm_jsonl is None:
                raise ValueError("audit.worm_jsonl is required when audit.worm_backend='file'")
            return FileWormPublisher(audit.worm_jsonl)
        http = audit_http or self._open_dapr_http(audit.dapr_http_url, audit.dapr_api_token_env)
        return DaprStateWormPublisher(
            audit.worm_statestore,
            key_prefix=audit.worm_key_prefix,
            http=http,
        )

    def build_audit_trail(self) -> OpsAuditTrail | None:
        """Build (and cache) the OpsAuditTrail sharing pooled Azure Blob clients with apps."""
        audit = self._config.audit
        if not audit.enabled:
            return None
        if self._audit_trail is not None:
            return self._audit_trail
        storage, audit_http = self._build_audit_storage(audit)
        publisher = self._build_audit_publisher(audit, audit_http)
        trail = OpsAuditTrail(
            storage=storage,
            publisher=publisher,
            app_id=audit.app_id,
            ledger_id=audit.ledger_id,
        )
        self._audit_trail = trail
        return trail

    def build_change_request_store(self) -> ChangeRequestStore | None:
        """Build (and cache) the ChangeRequestStore sharing pooled Azure Blob clients."""
        if self._transports.change_request_store is not None:
            return self._transports.change_request_store
        cr = self._config.change_requests
        if cr.backend == "none":
            return None
        if self._change_request_store is not None:
            return self._change_request_store
        if cr.backend == "memory":
            store: ChangeRequestStore = InMemoryChangeRequestStore()
        elif cr.backend == "file":
            if cr.request_dir is None:
                raise ValueError(
                    "change_requests.request_dir is required when change_requests.backend='file'"
                )
            store = FileChangeRequestStore(cr.request_dir)
        else:
            blobs = self._get_blob_client(
                account_url=cr.azure_account_url,
                conn_str_env=cr.azure_connection_string_env,
                label="change_requests azure",
            )
            store = AzureBlobChangeRequestStore(blobs=blobs, container_name=cr.container)
        self._change_request_store = store
        return store

    def build_report_store(self) -> VerificationReportStore | None:
        """Build (and cache) the VerificationReportStore sharing pooled Azure Blob clients."""
        if self._transports.report_store is not None:
            return self._transports.report_store
        rep = self._config.reports
        if rep.backend == "none":
            return None
        if self._report_store is not None:
            return self._report_store
        if rep.backend == "memory":
            store: VerificationReportStore = InMemoryReportStore(
                max_runs_per_app=rep.max_runs_per_app
            )
        elif rep.backend == "file":
            if rep.report_dir is None:
                raise ValueError("reports.report_dir is required when reports.backend='file'")
            store = FileReportStore(rep.report_dir, max_runs_per_app=rep.max_runs_per_app)
        else:
            blobs = self._get_blob_client(
                account_url=rep.azure_account_url,
                conn_str_env=rep.azure_connection_string_env,
                label="reports azure",
            )
            store = AzureBlobReportStore(
                blobs=blobs,
                container_name=rep.container,
                max_runs_per_app=rep.max_runs_per_app,
            )
        self._report_store = store
        return store
