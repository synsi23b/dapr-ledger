from __future__ import annotations

import asyncio
import json
import math
import os
from collections.abc import AsyncIterator, Callable, Collection, Mapping, Sequence
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import httpx2
from dapr_ledger import (
    AllowlistPolicy,
    DaprEventPublisher,
    DaprStateLedgerStorage,
    FileWormReader,
    Ledger,
    LedgerEntry,
    LedgerRuntime,
    LocalPemKeyResolver,
    LocalSigner,
    Reconciler,
    verify_worm_azure_blob,
    verify_worm_dapr_state,
    verify_worm_jsonl,
)
from dapr_ledger.config import (
    ENV_API_TOKEN,
    AllowlistSource,
    AzureKeyVaultResolverSpec,
    KeyResolverSpec,
    LocalKeyResolverSpec,
    NoopKeyResolverSpec,
    ReceiverClientConfig,
    resolve_app_id,
    resolve_dapr_api_token,
    resolve_dapr_http_url,
    split_env_csv,
)
from dapr_ledger.dapr_http import ApiTokenArg, validate_dapr_url, validate_path_segment
from dapr_ledger.errors import StorageUnavailableError
from dapr_ledger.models import validate_identifier
from dapr_ledger.receiver_client import CheckpointReceiverClient
from dapr_ledger.signing import KeyResolver
from dapr_ledger.worm import DEFAULT_WORM_KEY_PREFIX


def _validate_timeout_seconds(timeout_seconds: float) -> float:
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, (int, float))
        or not math.isfinite(timeout_seconds)
        or timeout_seconds <= 0
    ):
        raise ValueError(f"timeout_seconds must be finite and > 0, got {timeout_seconds!r}")
    return timeout_seconds


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _open_receiver(
    cfg: CliConfig, *, transport: httpx2.AsyncBaseTransport | None = None
) -> CheckpointReceiverClient:
    return cfg.receiver_config().build(transport=transport)


@dataclass(frozen=True)
class CliConfig:
    """Configuration for the Dapr-attached ledger CLI client."""

    dapr_http_url: str = "http://localhost:3500"
    dapr_api_token: str | None = field(default=None, repr=False)
    app_id: str = "playground-producer"
    ledger_id: str = "demo_ledger"
    statestore: str = "statestore"
    pubsub: str = "pubsub"
    topic: str = "ledger-entries"
    key_path: Path = Path(".dapr-ledger-cli/producer.pem")
    public_key_export_path: Path | None = None
    receiver_url: str = "http://localhost:8000"
    receiver_actor: str = "ledger-cli"
    receiver_bearer_token: str | None = field(default=None, repr=False)
    receiver_entra_scope: str | None = None
    receiver_roles: str | None = None
    timeout_seconds: float = 5.0

    def __post_init__(self) -> None:
        object.__setattr__(self, "dapr_http_url", validate_dapr_url(self.dapr_http_url))
        object.__setattr__(self, "receiver_url", validate_dapr_url(self.receiver_url))
        object.__setattr__(self, "app_id", validate_identifier(self.app_id, field_name="app_id"))
        object.__setattr__(
            self,
            "ledger_id",
            validate_identifier(self.ledger_id, field_name="ledger_id", is_ledger_id=True),
        )
        object.__setattr__(self, "statestore", validate_path_segment(self.statestore, "statestore"))
        object.__setattr__(self, "pubsub", validate_path_segment(self.pubsub, "pubsub"))
        object.__setattr__(self, "topic", validate_path_segment(self.topic, "topic"))
        _validate_timeout_seconds(self.timeout_seconds)

    def receiver_config(self) -> ReceiverClientConfig:
        return ReceiverClientConfig(
            receiver_url=self.receiver_url,
            bearer_token=self.receiver_bearer_token,
            entra_scope=self.receiver_entra_scope,
            actor=self.receiver_actor,
            roles=self.receiver_roles,
            timeout_seconds=self.timeout_seconds,
        )

    @classmethod
    def from_env(
        cls,
        environ: Mapping[str, str] | None = None,
        *,
        overrides: Mapping[str, Any] | None = None,
    ) -> CliConfig:
        env = os.environ if environ is None else environ
        ov = dict(overrides) if overrides else {}
        pub_export_raw = env.get("PUBLIC_KEY_EXPORT_PATH", "").strip()
        rx_cfg = ReceiverClientConfig.from_env(
            env,
            receiver_url=ov.get("receiver_url"),
            bearer_token=ov.get("receiver_bearer_token"),
            entra_scope=ov.get("receiver_entra_scope"),
            actor=ov.get("receiver_actor"),
            roles=ov.get("receiver_roles"),
            default_actor="ledger-cli",
        )
        return cls(
            dapr_http_url=(
                ov["dapr_http_url"] if "dapr_http_url" in ov else resolve_dapr_http_url(environ=env)
            ),
            dapr_api_token=resolve_dapr_api_token(
                ov["dapr_api_token"] if "dapr_api_token" in ov else ENV_API_TOKEN,
                environ=env,
            ),
            app_id=resolve_app_id(
                ov.get("app_id"),
                environ=env,
                default="playground-producer",
            ),
            ledger_id=(
                ov["ledger_id"]
                if "ledger_id" in ov
                else (env.get("LEDGER_ID", "").strip() or "demo_ledger")
            ),
            statestore=(
                ov["statestore"]
                if "statestore" in ov
                else (env.get("DAPR_STATESTORE_NAME", "").strip() or "statestore")
            ),
            pubsub=(
                ov["pubsub"]
                if "pubsub" in ov
                else (env.get("DAPR_PUBSUB_NAME", "").strip() or "pubsub")
            ),
            topic=(
                ov["topic"]
                if "topic" in ov
                else (env.get("LEDGER_TOPIC", "").strip() or "ledger-entries")
            ),
            key_path=(
                ov["key_path"]
                if "key_path" in ov
                else Path(
                    env.get("SIGNING_KEY_PATH", "").strip() or ".dapr-ledger-cli/producer.pem"
                )
            ),
            public_key_export_path=(
                ov["public_key_export_path"]
                if "public_key_export_path" in ov
                else (Path(pub_export_raw) if pub_export_raw else None)
            ),
            receiver_url=rx_cfg.receiver_url,
            receiver_actor=rx_cfg.actor,
            receiver_bearer_token=rx_cfg.bearer_token,
            receiver_entra_scope=rx_cfg.entra_scope,
            receiver_roles=rx_cfg.roles,
            timeout_seconds=(
                ov["timeout_seconds"]
                if "timeout_seconds" in ov
                else float(env.get("DAPR_TIMEOUT_SECONDS", "5.0").strip() or "5.0")
            ),
        )


@dataclass
class LedgerContext:
    """Open producer runtime and Dapr adapters for a CLI invocation."""

    config: CliConfig
    signer: LocalSigner
    storage: DaprStateLedgerStorage
    publisher: DaprEventPublisher
    runtime: LedgerRuntime
    ledger: Ledger[Any]


def parse_payload(raw: str) -> dict[str, Any]:
    """Parse a JSON object string, wrapping scalar/list/text values in {'value': ...}."""
    stripped = raw.strip()
    if not stripped:
        return {}
    try:
        parsed = json.loads(stripped)
    except ValueError:
        return {"value": raw}
    if isinstance(parsed, dict):
        return parsed
    return {"value": parsed}


def entry_to_dict(entry: LedgerEntry[Any] | dict[str, Any]) -> dict[str, Any]:
    """Serialize a LedgerEntry or fallback dict to JSON-ready dict."""
    if isinstance(entry, LedgerEntry):
        return entry.model_dump(mode="json")
    return dict(entry)


@asynccontextmanager
async def open_ledger_context(
    cfg: CliConfig,
    *,
    key_resolver: KeyResolver | None = None,
    allowed_key_ids: Collection[str] | None = None,
    transport: httpx2.AsyncBaseTransport | None = None,
) -> AsyncIterator[LedgerContext]:
    """Build and cleanly tear down a Dapr-backed LedgerRuntime context."""
    async with AsyncExitStack() as stack:
        signer = LocalSigner(cfg.key_path, public_key_export_path=cfg.public_key_export_path)
        storage = DaprStateLedgerStorage(
            store_name=cfg.statestore,
            dapr_http_url=cfg.dapr_http_url,
            api_token=cfg.dapr_api_token,
            timeout_seconds=cfg.timeout_seconds,
            transport=transport,
        )
        stack.push_async_callback(storage.close)
        publisher = DaprEventPublisher(
            dapr_http_url=cfg.dapr_http_url,
            pubsub_name=cfg.pubsub,
            api_token=cfg.dapr_api_token,
            timeout_seconds=cfg.timeout_seconds,
            transport=transport,
        )
        stack.push_async_callback(publisher.close)
        runtime = LedgerRuntime.create(
            app_id=cfg.app_id,
            storage=storage,
            signer=signer,
            publisher=publisher,
            topic=cfg.topic,
            key_resolver=key_resolver,
            allowed_key_ids=allowed_key_ids,
            background_worker=False,
        )
        stack.push_async_callback(runtime.close)
        ledger = runtime.get_ledger(cfg.ledger_id, stream_key="stream_key")
        yield LedgerContext(
            config=cfg,
            signer=signer,
            storage=storage,
            publisher=publisher,
            runtime=runtime,
            ledger=ledger,
        )


async def append_entry(
    ledger: Ledger[Any],
    cfg: CliConfig,
    *,
    stream: str,
    payload: dict[str, Any],
    actor: str,
    notes: str,
) -> LedgerEntry[Any]:
    """Append an entry via transactional DaprStateLedgerStorage and flush outbox."""
    entry = await ledger.append(payload, actor=actor, notes=notes, stream_key=stream)
    await ledger.flush(stream_keys=[stream])
    return entry


async def op_append(
    cfg: CliConfig,
    *,
    stream: str,
    payload: dict[str, Any],
    actor: str,
    notes: str,
    transport: httpx2.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Append a single signed entry to a ledger stream."""
    async with open_ledger_context(cfg, transport=transport) as ctx:
        entry = await append_entry(
            ctx.ledger,
            cfg,
            stream=stream,
            payload=payload,
            actor=actor,
            notes=notes,
        )
        return entry.model_dump(mode="json")


async def op_loop(
    cfg: CliConfig,
    *,
    stream: str,
    interval: float,
    count: int,
    actor: str,
    notes: str,
    payload_template: dict[str, Any],
    attest_every: int = 0,
    stop_on_error: bool = False,
    stop_event: asyncio.Event | None = None,
    on_tick: Callable[[dict[str, Any]], None] | None = None,
    transport: httpx2.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Repeatedly append entries on a timer interval, with optional periodic head attestations."""
    if (
        isinstance(interval, bool)
        or not isinstance(interval, (int, float))
        or not math.isfinite(interval)
        or interval < 0
    ):
        raise ValueError("interval must be finite and >= 0")
    if isinstance(count, bool) or count < 0:
        raise ValueError("count must be >= 0 (0 means infinite)")
    if isinstance(attest_every, bool) or attest_every < 0:
        raise ValueError("attest_every must be >= 0")

    stopper = stop_event or asyncio.Event()
    appended = 0
    attestations = 0
    errors: list[dict[str, Any]] = []
    tick = 0

    async with open_ledger_context(cfg, transport=transport) as ctx:
        while not stopper.is_set() and (count == 0 or tick < count):
            tick += 1
            payload = dict(payload_template)
            payload["seq"] = tick
            payload["sent_at"] = _utc_now_iso()
            try:
                entry = await append_entry(
                    ctx.ledger,
                    cfg,
                    stream=stream,
                    payload=payload,
                    actor=actor,
                    notes=f"{notes} (#{tick})",
                )
                appended += 1
                tick_event: dict[str, Any] = {
                    "event": "appended",
                    "seq": tick,
                    "stream": stream,
                    "version": entry.version,
                    "entry_hash": entry.entry_hash,
                }
                if attest_every > 0 and tick % attest_every == 0:
                    chunks = await ctx.ledger.publish_head_attestation()
                    attestations += chunks
                    tick_event["attested_chunks"] = chunks
                if on_tick is not None:
                    on_tick(tick_event)
            except Exception as exc:
                err_info = {
                    "event": "error",
                    "seq": tick,
                    "stream": stream,
                    "error_type": type(exc).__name__,
                    "detail": str(exc),
                }
                errors.append(err_info)
                if on_tick is not None:
                    on_tick(err_info)
                if stop_on_error:
                    raise

            if stopper.is_set() or (count != 0 and tick >= count):
                break
            if interval > 0:
                try:
                    await asyncio.wait_for(stopper.wait(), timeout=interval)
                except TimeoutError:
                    pass

    return {
        "app_id": cfg.app_id,
        "ledger_id": cfg.ledger_id,
        "stream": stream,
        "ticks": tick,
        "appended": appended,
        "attestations": attestations,
        "errors": errors,
    }


async def op_read(
    cfg: CliConfig,
    *,
    stream: str,
    history: bool = False,
    unverified: bool = False,
    transport: httpx2.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Read latest entry or full stream history, safely or unverified."""
    async with open_ledger_context(cfg, transport=transport) as ctx:
        if history:
            entries = (
                await ctx.ledger.get_history_unverified(stream)
                if unverified
                else await ctx.ledger.get_history(stream)
            )
            return {
                "stream": stream,
                "verified": not unverified,
                "count": len(entries),
                "entries": [entry_to_dict(e) for e in entries],
            }
        latest = (
            await ctx.ledger.get_latest_unverified(stream)
            if unverified
            else await ctx.ledger.get_latest(stream)
        )
        return {
            "stream": stream,
            "verified": not unverified,
            "entry": entry_to_dict(latest) if latest is not None else None,
        }


async def op_verify(
    cfg: CliConfig,
    *,
    stream: str | None = None,
    transport: httpx2.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Verify one stream or all streams in the configured ledger."""
    async with open_ledger_context(cfg, transport=transport) as ctx:
        if stream is not None:
            verified = await ctx.ledger.verify_stream(stream)
            tampered = [v for v in verified if v.status != "valid"]
            return {
                "scope": "stream",
                "stream": stream,
                "valid": not tampered and bool(verified),
                "count": len(verified),
                "entries": [v.model_dump(mode="json") for v in verified],
            }
        summaries = await ctx.ledger.verify_all()
        tampered_streams = [s for s in summaries if s.status != "valid"]
        return {
            "scope": "ledger",
            "ledger_id": cfg.ledger_id,
            "valid": not tampered_streams,
            "count": len(summaries),
            "streams": [s.model_dump(mode="json") for s in summaries],
        }


async def op_attest(
    cfg: CliConfig,
    *,
    transport: httpx2.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Publish signed Head Attestation event(s) for all streams in the ledger."""
    async with open_ledger_context(cfg, transport=transport) as ctx:
        events_published = await ctx.ledger.publish_head_attestation()
        return {
            "app_id": cfg.app_id,
            "ledger_id": cfg.ledger_id,
            "events_published": events_published,
        }


async def op_retry_unpublished(
    cfg: CliConfig,
    *,
    transport: httpx2.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Drain unpublished entries from producer outbox to Dapr Pub/Sub."""
    async with open_ledger_context(cfg, transport=transport) as ctx:
        flushed = await ctx.ledger.flush()
        return {
            "app_id": cfg.app_id,
            "ledger_id": cfg.ledger_id,
            "flushed": flushed,
        }


def op_key_info(cfg: CliConfig) -> dict[str, Any]:
    """Load or initialize the local ES256 key and print its key_id and public PEM."""
    signer = LocalSigner(cfg.key_path, public_key_export_path=cfg.public_key_export_path)
    return {
        "app_id": cfg.app_id,
        "ledger_id": cfg.ledger_id,
        "key_id": signer.key_id,
        "algorithm": signer.algorithm,
        "key_path": str(cfg.key_path),
        "public_key_export_path": (
            str(cfg.public_key_export_path) if cfg.public_key_export_path else None
        ),
        "public_pem": signer.public_pem.decode("ascii"),
    }


async def op_receiver(
    cfg: CliConfig,
    *,
    action: Literal["metrics", "incidents", "checkpoints", "cursor", "checkpoint"],
    stream: str | None = None,
    version: int | None = None,
    limit: int = 100,
    offset: int = 0,
    app_id: str | None = None,
    ledger_id: str | None = None,
    status: Literal["active", "halted"] | None = None,
    halted: bool | None = None,
    cursor: str | None = None,
    transport: httpx2.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Query the Checkpoint Receiver read API."""
    async with _open_receiver(cfg, transport=transport) as rx:
        if action == "metrics":
            return (await rx.get_metrics()).model_dump(mode="json")
        if action == "incidents":
            inc_page = await rx.list_incidents(
                app_id=app_id,
                ledger_id=ledger_id,
                stream_key=stream,
                halted=halted,
                limit=limit,
                offset=offset,
                cursor=cursor,
            )
            return inc_page.model_dump(mode="json")
        if action == "checkpoints":
            page = await rx.list_cursors(
                app_id=app_id, ledger_id=ledger_id, status=status, limit=limit, offset=offset
            )
            return page.model_dump(mode="json")
        if action == "cursor":
            if not stream:
                raise ValueError("stream is required for receiver cursor")
            cur, _ = await rx.get_cursor(cfg.app_id, cfg.ledger_id, stream)
            if cur is None:
                raise StorageUnavailableError(f"Stream cursor {stream!r} not found")
            return cur.model_dump(mode="json")
        if action == "checkpoint":
            if (
                not stream
                or not isinstance(version, int)
                or isinstance(version, bool)
                or version < 1
            ):
                raise ValueError(
                    "stream and positive integer version are required for receiver checkpoint"
                )
            cp = await rx.get_checkpoint(cfg.app_id, cfg.ledger_id, stream, version)
            if cp is None:
                raise StorageUnavailableError(f"Checkpoint {stream!r} v{version} not found")
            return cp.model_dump(mode="json")
    raise ValueError(f"Unsupported receiver action: {action!r}")


async def op_reconcile(
    cfg: CliConfig,
    *,
    stream: str,
    worm_jsonl: Path | None = None,
    public_key: Path | None = None,
    restore: bool = False,
    dry_run: bool = False,
    cutover_to: str | None = None,
    actor: str = "cli-operator@example.com",
    notes: str = "epoch cutover",
    allowed_key_ids: Collection[str] | None = None,
    policy: AllowlistPolicy | None = None,
    transport: httpx2.AsyncBaseTransport | None = None,
    receiver_transport: httpx2.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Diff producer storage against WORM checkpoints and optionally restore or cut over."""
    if restore and cutover_to is not None:
        raise ValueError("Cannot combine restore=True and cutover_to")
    if dry_run and not restore:
        raise ValueError("dry_run=True is only supported with restore=True")
    worm_reader = (
        FileWormReader(worm_jsonl)
        if worm_jsonl is not None
        else _open_receiver(cfg, transport=receiver_transport)
    )

    async def _run_with_storage(
        storage: DaprStateLedgerStorage, resolver: KeyResolver, ledger: Ledger[Any] | None
    ) -> dict[str, Any]:
        async with worm_reader:
            reconciler = Reconciler(
                app_id=cfg.app_id,
                producer_storage=storage,
                worm_reader=worm_reader,
                key_resolver=resolver,
                allowed_key_ids=allowed_key_ids,
                policy=policy,
            )
            rec = await reconciler.inspect(cfg.ledger_id, stream)
        rec.require_intact_worm()
        out: dict[str, Any] = {"report": rec.report.model_dump(mode="json")}
        if restore:
            res = await rec.restore(dry_run=dry_run)
            out["restore"] = res.model_dump(mode="json")
        elif cutover_to is not None and ledger is not None:
            cut = await rec.cutover(
                ledger=ledger,
                new_stream_key=cutover_to,
                actor=actor,
                notes=notes,
            )
            out["cutover"] = cut.model_dump(mode="json")
        return out

    if public_key is not None and cutover_to is None:
        resolver: KeyResolver = LocalPemKeyResolver(key_path=public_key)
        storage = DaprStateLedgerStorage(
            store_name=cfg.statestore,
            dapr_http_url=cfg.dapr_http_url,
            api_token=cfg.dapr_api_token,
            timeout_seconds=cfg.timeout_seconds,
            transport=transport,
        )
        try:
            return await _run_with_storage(storage, resolver, None)
        finally:
            await storage.close()

    resolver = LocalKeyResolverSpec(
        public_key_path=public_key,
        signing_key_path=None if public_key is not None else cfg.key_path,
    ).build()
    async with open_ledger_context(
        cfg,
        key_resolver=resolver,
        allowed_key_ids=allowed_key_ids,
        transport=transport,
    ) as ctx:
        return await _run_with_storage(ctx.storage, resolver, ctx.ledger)


def _resolve_verify_worm_key_spec(
    *,
    public_key: Path | None,
    key_vault_allowed_hosts: str | None,
    unsigned: bool,
) -> KeyResolverSpec:
    if key_vault_allowed_hosts is not None and not split_env_csv(key_vault_allowed_hosts):
        raise ValueError("--key-vault-allowed-hosts must not be blank")
    hosts = split_env_csv(key_vault_allowed_hosts)
    if unsigned:
        if hosts or public_key is not None:
            raise ValueError(
                "--unsigned cannot be combined with --public-key or --key-vault-allowed-hosts"
            )
        return NoopKeyResolverSpec()
    if hosts and public_key is not None:
        raise ValueError("--public-key cannot be combined with --key-vault-allowed-hosts")
    if not hosts and public_key is None:
        raise ValueError(
            "--public-key, --key-vault-allowed-hosts, or --unsigned is required for verify-worm"
        )
    if hosts:
        return AzureKeyVaultResolverSpec(allowed_vault_hosts=hosts)
    return LocalKeyResolverSpec(public_key_path=public_key)


def _validate_dapr_worm_inputs(
    *,
    dapr_worm_statestore: str,
    timeout_seconds: float,
    app_id: str | None,
    ledger_id: str | None,
    stream_keys: tuple[str, ...],
    dapr_http_url: str | None,
) -> tuple[str, str, str, tuple[str, ...], str]:
    store_name = validate_path_segment(dapr_worm_statestore, "dapr_worm_statestore")
    _validate_timeout_seconds(timeout_seconds)
    if not app_id:
        raise ValueError(
            "--dapr-worm-statestore requires --filter-app-id (or --app-id / DAPR_APP_ID)"
        )
    if not ledger_id:
        raise ValueError(
            "--dapr-worm-statestore requires --filter-ledger-id (or --ledger-id / LEDGER_ID)"
        )
    if not stream_keys:
        raise ValueError("--dapr-worm-statestore requires at least one --stream")
    clean_app_id = validate_identifier(app_id, field_name="app_id")
    clean_ledger_id = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
    clean_streams = tuple(validate_identifier(s, field_name="stream_key") for s in stream_keys)
    resolved_url = (
        validate_dapr_url(dapr_http_url) if dapr_http_url is not None else resolve_dapr_http_url()
    )
    return store_name, clean_app_id, clean_ledger_id, clean_streams, resolved_url


async def op_verify_worm(
    *,
    jsonl: Path | None = None,
    azure_connection_string: str | None = None,
    azure_account_url: str | None = None,
    checkpoints_container: str = "checkpoints",
    dapr_worm_statestore: str | None = None,
    worm_key_prefix: str = DEFAULT_WORM_KEY_PREFIX,
    dapr_http_url: str | None = None,
    dapr_api_token: ApiTokenArg = ENV_API_TOKEN,
    timeout_seconds: float = 5.0,
    public_key: Path | None = None,
    key_vault_allowed_hosts: str | None = None,
    unsigned: bool = False,
    allowed_key_ids: Collection[str] | None = None,
    allowlist_path: Path | None = None,
    app_id: str | None = None,
    ledger_id: str | None = None,
    stream_key: str | None = None,
    stream_keys: Sequence[str] | None = None,
    key_vault_client_factory: Callable[[str], Any] | None = None,
    dapr_transport: httpx2.AsyncBaseTransport | None = None,
) -> tuple[int, dict[str, Any]]:
    """Verify stored WORM checkpoints offline (JSONL, Azure Blob, or Dapr state store)."""
    policy = (
        AllowlistSource(allowlist_path=allowlist_path).load()
        if allowlist_path is not None
        else None
    )
    resolver_spec = _resolve_verify_worm_key_spec(
        public_key=public_key,
        key_vault_allowed_hosts=key_vault_allowed_hosts,
        unsigned=unsigned,
    )
    raw_streams = [*(stream_keys or ()), *((stream_key,) if stream_key is not None else ())]
    resolved_streams = tuple(dict.fromkeys(raw_streams))
    dapr_args: tuple[str, str, str, tuple[str, ...], str] | None = None
    single_stream: str | None = None
    if dapr_worm_statestore is not None:
        dapr_args = _validate_dapr_worm_inputs(
            dapr_worm_statestore=dapr_worm_statestore,
            timeout_seconds=timeout_seconds,
            app_id=app_id,
            ledger_id=ledger_id,
            stream_keys=resolved_streams,
            dapr_http_url=dapr_http_url,
        )
    else:
        if len(resolved_streams) > 1:
            raise ValueError(
                "Multiple --stream values are only supported with --dapr-worm-statestore"
            )
        single_stream = resolved_streams[0] if resolved_streams else None

    async with resolver_spec.open(key_client_factory=key_vault_client_factory) as resolver:
        if jsonl is not None:
            report = await verify_worm_jsonl(
                jsonl,
                key_resolver=resolver,
                policy=policy,
                app_id=app_id,
                ledger_id=ledger_id,
                stream_key=single_stream,
                allowed_key_ids=allowed_key_ids,
            )
        elif dapr_args is not None:
            store_name, dapr_app_id, dapr_ledger_id, clean_streams, resolved_dapr_url = dapr_args
            report = await verify_worm_dapr_state(
                store_name=store_name,
                app_id=dapr_app_id,
                ledger_id=dapr_ledger_id,
                stream_keys=clean_streams,
                key_resolver=resolver,
                policy=policy,
                allowed_key_ids=allowed_key_ids,
                key_prefix=worm_key_prefix,
                dapr_http_url=resolved_dapr_url,
                api_token=dapr_api_token,
                timeout_seconds=timeout_seconds,
                transport=dapr_transport,
            )
        else:
            report = await verify_worm_azure_blob(
                connection_string=azure_connection_string,
                account_url=azure_account_url,
                checkpoints_container=checkpoints_container,
                key_resolver=resolver,
                policy=policy,
                app_id=app_id,
                ledger_id=ledger_id,
                stream_key=single_stream,
                allowed_key_ids=allowed_key_ids,
            )
    return (0 if report.valid else 2), report.model_dump(mode="json")
