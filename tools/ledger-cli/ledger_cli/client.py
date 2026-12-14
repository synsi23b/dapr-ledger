from __future__ import annotations

import asyncio
import json
import math
import os
from collections.abc import AsyncIterator, Callable, Collection, Mapping
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import httpx2
from dapr_ledger import (
    AllowlistPolicy,
    DaprEventPublisher,
    DaprStateLedgerStorage,
    Ledger,
    LedgerEntry,
    LedgerRuntime,
    LedgerTamperedError,
    LocalPemKeyResolver,
    LocalSigner,
    cutover_stream_epoch,
    reconcile_stream,
    restore_stream_from_worm,
)
from dapr_ledger._dapr_http import _validate_dapr_url, _validate_path_segment
from dapr_ledger.models import (
    CheckpointRecord,
    SecurityIncident,
    StreamCursor,
    validate_identifier,
)
from dapr_ledger.signing import KeyResolver
from dapr_ledger.storage import _encode_seg
from dapr_ledger.verification import utc_now_iso


def _default_dapr_url(env: Mapping[str, str]) -> str:
    raw = env.get("DAPR_HTTP_URL", "").strip()
    if raw:
        return _validate_dapr_url(raw)
    port = env.get("DAPR_HTTP_PORT", "3500").strip() or "3500"
    if not (port.isascii() and port.isdigit() and 1 <= int(port) <= 65535):
        raise ValueError(f"Invalid DAPR_HTTP_PORT: {port!r}")
    return f"http://localhost:{int(port)}"


def _receiver_stream_path(app_id: str, ledger_id: str, stream: str) -> str:
    clean_app = validate_identifier(app_id, field_name="app_id")
    clean_ledger = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
    clean_stream = validate_identifier(stream, field_name="stream_key")
    return (
        f"/checkpoints/{_encode_seg(clean_app)}/"
        f"{_encode_seg(clean_ledger)}/{_encode_seg(clean_stream)}"
    )


@dataclass(frozen=True)
class CliConfig:
    """Configuration for the Dapr-attached ledger CLI client."""

    dapr_http_url: str = "http://localhost:3500"
    dapr_api_token: str | None = None
    app_id: str = "playground-producer"
    ledger_id: str = "demo_ledger"
    statestore: str = "statestore"
    pubsub: str = "pubsub"
    topic: str = "ledger-entries"
    key_path: Path = Path(".dapr-ledger-cli/producer.pem")
    public_key_export_path: Path | None = None
    receiver_url: str = "http://localhost:8000"
    receiver_actor: str = "ledger-cli"
    timeout_seconds: float = 5.0

    def __post_init__(self) -> None:
        object.__setattr__(self, "dapr_http_url", _validate_dapr_url(self.dapr_http_url))
        object.__setattr__(self, "receiver_url", _validate_dapr_url(self.receiver_url))
        object.__setattr__(
            self, "statestore", _validate_path_segment(self.statestore, "statestore")
        )
        object.__setattr__(self, "pubsub", _validate_path_segment(self.pubsub, "pubsub"))
        object.__setattr__(self, "topic", _validate_path_segment(self.topic, "topic"))
        if (
            isinstance(self.timeout_seconds, bool)
            or not isinstance(self.timeout_seconds, (int, float))
            or not math.isfinite(self.timeout_seconds)
            or self.timeout_seconds <= 0
        ):
            raise ValueError(
                f"timeout_seconds must be finite and > 0, got {self.timeout_seconds!r}"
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
        return cls(
            dapr_http_url=(
                ov["dapr_http_url"] if "dapr_http_url" in ov else _default_dapr_url(env)
            ),
            dapr_api_token=(
                ov["dapr_api_token"]
                if "dapr_api_token" in ov
                else (env.get("DAPR_API_TOKEN", "").strip() or None)
            ),
            app_id=(
                ov["app_id"]
                if "app_id" in ov
                else (
                    env.get("DAPR_APP_ID", "").strip()
                    or env.get("APP_ID", "").strip()
                    or "playground-producer"
                )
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
            receiver_url=(
                ov["receiver_url"]
                if "receiver_url" in ov
                else (env.get("RECEIVER_URL", "").strip() or "http://localhost:8000").rstrip("/")
            ),
            receiver_actor=(
                ov["receiver_actor"]
                if "receiver_actor" in ov
                else (env.get("RECEIVER_ACTOR", "").strip() or "ledger-cli")
            ),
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
            api_token=cfg.dapr_api_token or "",
            timeout_seconds=cfg.timeout_seconds,
            transport=transport,
        )
        stack.push_async_callback(storage.close)
        publisher = DaprEventPublisher(
            dapr_http_url=cfg.dapr_http_url,
            pubsub_name=cfg.pubsub,
            api_token=cfg.dapr_api_token or "",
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
    """Append an entry via transactional DaprStateLedgerStorage."""
    return await ledger.append(payload, actor=actor, notes=notes, stream_key=stream)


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
            payload["sent_at"] = utc_now_iso()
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
        tampered = [s for s in summaries if s.status != "valid"]
        return {
            "scope": "ledger",
            "ledger_id": cfg.ledger_id,
            "valid": not tampered,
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
        published = await ctx.ledger.retry_unpublished()
        return {
            "app_id": cfg.app_id,
            "ledger_id": cfg.ledger_id,
            "retried_published": published,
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
    transport: httpx2.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Query the Checkpoint Receiver read API."""
    base = cfg.receiver_url.rstrip("/")
    if action == "metrics":
        path = "/metrics"
        params: dict[str, Any] | None = None
    elif action == "incidents":
        path = "/incidents"
        params = {"limit": limit}
    elif action == "checkpoints":
        path = "/checkpoints"
        params = {"limit": limit, "offset": offset}
        if app_id is not None:
            params["app_id"] = app_id
        if ledger_id is not None:
            params["ledger_id"] = ledger_id
        if status is not None:
            params["status"] = status
    elif action == "cursor":
        if not stream:
            raise ValueError("stream is required for receiver cursor")
        path = _receiver_stream_path(cfg.app_id, cfg.ledger_id, stream)
        params = None
    elif action == "checkpoint":
        if not stream or not isinstance(version, int) or isinstance(version, bool) or version < 1:
            raise ValueError(
                "stream and positive integer version are required for receiver checkpoint"
            )
        path = f"{_receiver_stream_path(cfg.app_id, cfg.ledger_id, stream)}/{version}"
        params = None
    else:
        raise ValueError(f"Unsupported receiver action: {action!r}")

    headers = {"X-Actor": cfg.receiver_actor}
    async with httpx2.AsyncClient(
        base_url=base,
        timeout=cfg.timeout_seconds,
        transport=transport,
    ) as client:
        resp = await client.get(path, params=params, headers=headers)
        resp.raise_for_status()
        data = resp.json()
        if isinstance(data, list):
            return {"count": len(data), "items": data}
        if isinstance(data, dict):
            return data
        return {"result": data}


async def _fetch_worm_from_receiver(
    cfg: CliConfig,
    *,
    stream: str,
    transport: httpx2.AsyncBaseTransport | None = None,
) -> tuple[list[CheckpointRecord], StreamCursor | None, SecurityIncident | None]:
    stream_path = _receiver_stream_path(cfg.app_id, cfg.ledger_id, stream)
    headers = {"X-Actor": cfg.receiver_actor}
    async with httpx2.AsyncClient(
        base_url=cfg.receiver_url.rstrip("/"),
        timeout=cfg.timeout_seconds,
        transport=transport,
    ) as client:
        cur_resp = await client.get(
            stream_path,
            headers=headers,
        )
        cursor: StreamCursor | None = None
        if cur_resp.status_code != 404:
            cur_resp.raise_for_status()
            cursor = StreamCursor.model_validate(cur_resp.json())

        halt_incident: SecurityIncident | None = None
        inc_resp = await client.get("/incidents", params={"limit": 1000}, headers=headers)
        if inc_resp.status_code != 404:
            inc_resp.raise_for_status()
            for item in inc_resp.json():
                inc = SecurityIncident.model_validate(item)
                if (
                    inc.halted
                    and inc.app_id == cfg.app_id
                    and inc.ledger_id == cfg.ledger_id
                    and inc.stream_key == stream
                ):
                    halt_incident = inc
                    break

        fetched: dict[int, CheckpointRecord] = {}
        start_ver: int | None = None
        end_ver = 0

        async def _probe(ver: int) -> CheckpointRecord | None:
            if ver < 1:
                return None
            if ver in fetched:
                return fetched[ver]
            cp_resp = await client.get(f"{stream_path}/{ver}", headers=headers)
            if cp_resp.status_code == 404:
                return None
            cp_resp.raise_for_status()
            rec = CheckpointRecord.model_validate(cp_resp.json())
            fetched[ver] = rec
            return rec

        def _adopt_bounds(rec: CheckpointRecord) -> None:
            nonlocal start_ver, end_ver
            rec_start = max(1, rec.start_version)
            start_ver = rec_start if start_ver is None else min(start_ver, rec_start)
            end_ver = max(end_ver, rec.entry.version)

        if cursor is not None and cursor.last_version >= 1:
            last_rec = await _probe(cursor.last_version)
            if last_rec is None:
                raise LedgerTamperedError(
                    stream, [f"missing_worm_checkpoint:v{cursor.last_version}"]
                )
            _adopt_bounds(last_rec)

        candidates = [1]
        if cursor is not None:
            candidates.append(cursor.start_version)
        if halt_incident is not None and halt_incident.version is not None:
            candidates.append(halt_incident.version)

        for cand in candidates:
            if cand < 1:
                continue
            if start_ver is not None and start_ver <= cand <= end_ver:
                continue
            rec = await _probe(cand)
            if rec is not None:
                _adopt_bounds(rec)

        if start_ver is not None:
            while await _probe(end_ver + 1) is not None:
                end_ver += 1

            for ver in range(start_ver, end_ver + 1):
                if await _probe(ver) is None:
                    raise LedgerTamperedError(stream, [f"missing_worm_checkpoint:v{ver}"])

            min_rec_start = min(max(1, r.start_version) for r in fetched.values())
            if min_rec_start < start_ver:
                for ver in range(min_rec_start, start_ver):
                    if await _probe(ver) is None:
                        raise LedgerTamperedError(stream, [f"missing_worm_checkpoint:v{ver}"])

        records = sorted(fetched.values(), key=lambda r: r.entry.version)
        return records, cursor, halt_incident


def _load_worm_from_jsonl(
    path: Path, *, app_id: str, ledger_id: str, stream: str
) -> list[CheckpointRecord]:
    records: list[CheckpointRecord] = []
    for line in path.read_bytes().splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        rec = CheckpointRecord.model_validate_json(stripped)
        if (
            rec.entry.app_id == app_id
            and rec.entry.ledger_id == ledger_id
            and rec.entry.stream_key == stream
        ):
            records.append(rec)
    return records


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
    cursor: StreamCursor | None = None
    halt_incident: SecurityIncident | None = None
    if worm_jsonl is not None:
        worm_records = _load_worm_from_jsonl(
            worm_jsonl, app_id=cfg.app_id, ledger_id=cfg.ledger_id, stream=stream
        )
    else:
        worm_records, cursor, halt_incident = await _fetch_worm_from_receiver(
            cfg, stream=stream, transport=receiver_transport
        )

    async def _run_with_storage(
        storage: DaprStateLedgerStorage, resolver: KeyResolver, ledger: Ledger[Any] | None
    ) -> dict[str, Any]:
        report = await reconcile_stream(
            app_id=cfg.app_id,
            ledger_id=cfg.ledger_id,
            stream_key=stream,
            producer_storage=storage,
            worm_checkpoints=worm_records,
            key_resolver=resolver,
            cursor=cursor,
            halt_incident=halt_incident,
            allowed_key_ids=allowed_key_ids,
            policy=policy,
        )
        out: dict[str, Any] = {"report": report.model_dump(mode="json")}
        if restore:
            res = await restore_stream_from_worm(
                ledger_id=cfg.ledger_id,
                stream_key=stream,
                producer_storage=storage,
                worm_checkpoints=worm_records,
                key_resolver=resolver,
                dry_run=dry_run,
                app_id=cfg.app_id,
                allowed_key_ids=allowed_key_ids,
                policy=policy,
            )
            out["restore"] = res.model_dump(mode="json")
        elif cutover_to is not None and ledger is not None:
            cut = await cutover_stream_epoch(
                ledger=ledger,
                old_stream_key=stream,
                new_stream_key=cutover_to,
                worm_checkpoints=worm_records,
                key_resolver=resolver,
                actor=actor,
                notes=notes,
                halt_incident=halt_incident,
                allowed_key_ids=allowed_key_ids,
                policy=policy,
            )
            out["cutover"] = cut.model_dump(mode="json")
        return out

    if public_key is not None and cutover_to is None:
        resolver = LocalPemKeyResolver(key_path=public_key)
        storage = DaprStateLedgerStorage(
            store_name=cfg.statestore,
            dapr_http_url=cfg.dapr_http_url,
            api_token=cfg.dapr_api_token or "",
            timeout_seconds=cfg.timeout_seconds,
            transport=transport,
        )
        try:
            return await _run_with_storage(storage, resolver, None)
        finally:
            await storage.close()

    signer_probe = LocalSigner(cfg.key_path, public_key_export_path=cfg.public_key_export_path)
    resolver = (
        LocalPemKeyResolver(key_path=public_key)
        if public_key is not None
        else LocalPemKeyResolver(inline_pems={signer_probe.key_id: signer_probe.public_pem})
    )
    async with open_ledger_context(
        cfg,
        key_resolver=resolver,
        allowed_key_ids=allowed_key_ids,
        transport=transport,
    ) as ctx:
        return await _run_with_storage(ctx.storage, resolver, ctx.ledger)
