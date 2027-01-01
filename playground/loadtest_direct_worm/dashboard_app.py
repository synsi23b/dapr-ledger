"""Single read-only dashboard server backed directly by MongoDB and optional WORM Blob storage.

Reads live state with no peer-to-peer HTTP fan-out:
- ``latencystats`` ledger (one uncontended stream per writer replica: startup baseline + telemetry)
- ``stress_ledger/hot-stream`` (single-stream max-contention recent winners & attempts-to-win)
- ``ledger_alpha`` & ``ledger_beta`` (20-stream contended ledgers)
- Optional read-only WORM Blob browser (raw bytes, parsed JSON, and WORM vs MongoDB comparison)
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import math
import os
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import uvicorn
from common import (
    LoadtestConfig,
    parse_attempts_from_notes,
    parse_winner_from_notes,
    utc_iso,
)
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse

from dapr_ledger.azure import AzureBlobClient, is_azure_error
from dapr_ledger.mongo import MongoLedgerStorage

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("playground.loadtest_direct_worm.dashboard")

INDEX_CACHE_TTL_SECONDS = 1.0
MAX_READ_CONCURRENCY = 16
STRESS_RECENT_LIMIT = 20
MAX_WORM_SCAN = 10_000
DEFAULT_WORM_LIMIT = 200
MAX_WORM_LIMIT = 500
MAX_WORM_PATH_LEN = 512
DASHBOARD_HTML_PATH = Path(__file__).with_name("dashboard.html")


def _parse_latency_ms(value: Any, *, default: float = -1.0) -> float:
    if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value):
        return float(value)
    return default


def _parse_age_seconds(ts: str | None) -> float | None:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return max(0.0, round((datetime.now(UTC) - dt).total_seconds(), 1))
    except ValueError:
        return None


def _doc_payload(doc: dict[str, Any] | None) -> dict[str, Any]:
    if not doc:
        return {}
    raw = doc.get("p")
    if isinstance(raw, dict):
        return raw
    raw_v = doc.get("payload")
    return raw_v if isinstance(raw_v, dict) else {}


def _doc_notes(doc: dict[str, Any] | None) -> str:
    if not doc:
        return ""
    val = doc.get("n") if "n" in doc else doc.get("notes")
    return str(val or "")


def _doc_version(doc: dict[str, Any] | None) -> int:
    if not doc:
        return 0
    val = doc.get("v") if "v" in doc else doc.get("version")
    return int(val) if isinstance(val, int) and not isinstance(val, bool) else 0


def _weighted_avg(pairs: list[tuple[float | None, int]]) -> float | None:
    num = 0.0
    den = 0
    for avg, weight in pairs:
        if avg is not None and weight > 0:
            num += float(avg) * weight
            den += weight
    return round(num / den, 2) if den > 0 else None


def _validate_worm_path(raw: str, *, allow_empty: bool, allow_trailing_slash: bool) -> str:
    value = raw or ""
    if not value:
        if allow_empty:
            return ""
        raise ValueError("path must not be empty")
    if len(value) > MAX_WORM_PATH_LEN:
        raise ValueError(f"path exceeds maximum length of {MAX_WORM_PATH_LEN}")
    if value.startswith("/"):
        raise ValueError("path must not start with '/'")
    if "\\" in value:
        raise ValueError("path must not contain backslashes")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
        raise ValueError("path must not contain control characters")
    if not allow_trailing_slash and value.endswith("/"):
        raise ValueError("blob path must not end with '/'")
    trimmed = value[:-1] if allow_trailing_slash and value.endswith("/") else value
    for seg in trimmed.split("/"):
        if not seg:
            raise ValueError("path must not contain empty segments")
        if seg in (".", ".."):
            raise ValueError("path must not contain traversal segments")
    return value


def _fmt_dt(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        dt = value if value.tzinfo is not None else value.replace(tzinfo=UTC)
        return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")
    if isinstance(value, str):
        return value
    return str(value)


def _json_safe(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, datetime):
        return _fmt_dt(value)
    if isinstance(value, (bytes, bytearray)):
        return value.hex()
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    return str(value)


def _build_breadcrumbs(container: str, prefix: str) -> list[dict[str, str]]:
    crumbs = [{"label": container, "prefix": ""}]
    if not prefix:
        return crumbs
    acc = ""
    for part in prefix.strip("/").split("/"):
        if not part:
            continue
        acc = f"{acc}{part}/"
        crumbs.append({"label": unquote(part), "prefix": acc})
    return crumbs


def _parse_blob_path_info(name: str) -> dict[str, Any]:
    parts = name.split("/")
    if len(parts) == 4 and parts[3].endswith(".json"):
        stem = parts[3][:-5]
        if stem.isdigit():
            return {
                "app_id": unquote(parts[0]),
                "ledger_id": unquote(parts[1]),
                "stream_key": unquote(parts[2]),
                "filename": parts[3],
                "version": int(stem),
                "layout": "<container>/<app_id>/<ledger_id>/<stream_key>/<version:010d>.json",
                "write_condition": "If-None-Match: *",
            }
    return {
        "filename": parts[-1],
        "segments": [unquote(p) for p in parts],
    }


class DashboardReader:
    """Read-only MongoDB and optional Azure Blob reader powering the single dashboard."""

    def __init__(
        self,
        cfg: LoadtestConfig,
        *,
        database: Any = None,
        blob_service_client: Any = None,
    ) -> None:
        self.cfg = cfg
        self._external_db = database
        self._external_blob_service = blob_service_client
        self._mongo_client: Any = None
        self._db: Any = None
        self._storage: MongoLedgerStorage | None = None
        self._blob_client: AzureBlobClient | None = None
        self._cache: tuple[float, dict[str, Any]] | None = None
        self._cache_lock = asyncio.Lock()

    @property
    def worm_configured(self) -> bool:
        return self._blob_client is not None

    async def start(self) -> None:
        try:
            if self._db is None:
                if self._external_db is not None:
                    self._db = self._external_db
                else:
                    from pymongo import AsyncMongoClient

                    self._mongo_client = AsyncMongoClient(
                        self.cfg.mongo_uri, maxPoolSize=self.cfg.mongo_max_pool_size
                    )
                    self._db = self._mongo_client[self.cfg.mongo_db]
                self._storage = MongoLedgerStorage(self._db, auto_create_indexes=False)
            if self._blob_client is None and (
                self._external_blob_service is not None
                or self.cfg.azure_connection_string
                or self.cfg.azure_account_url
            ):
                self._blob_client = AzureBlobClient(
                    connection_string=self.cfg.azure_connection_string,
                    account_url=self.cfg.azure_account_url,
                    blob_service_client=self._external_blob_service,
                    caller_name="DashboardReader",
                )
        except BaseException:
            await self.stop()
            raise
        logger.info(
            "Dashboard reader connected to %s (stats=%s stress=%s/%s multi=%s worm=%s)",
            self.cfg.mongo_db,
            self.cfg.stats_ledger_id,
            self.cfg.stress_ledger_id,
            self.cfg.stress_stream_key,
            ",".join(self.cfg.ledger_ids),
            self.cfg.worm_target_label if self.worm_configured else "disabled",
        )

    async def stop(self) -> None:
        if self._blob_client is not None:
            with contextlib.suppress(Exception):
                await self._blob_client.close()
            self._blob_client = None
        if self._mongo_client is not None:
            with contextlib.suppress(Exception):
                await self._mongo_client.close()
            self._mongo_client = None
        self._db = None
        self._storage = None

    async def read_snapshot(self, *, force: bool = False) -> dict[str, Any]:
        if self._db is None:
            await self.start()
        now = time.monotonic()
        if (
            not force
            and self._cache is not None
            and (now - self._cache[0]) < INDEX_CACHE_TTL_SECONDS
        ):
            return self._cache[1]
        async with self._cache_lock:
            now = time.monotonic()
            if (
                not force
                and self._cache is not None
                and (now - self._cache[0]) < INDEX_CACHE_TTL_SECONDS
            ):
                return self._cache[1]
            data = await self._query_all()
            self._cache = (time.monotonic(), data)
            return data

    async def _query_all(self) -> dict[str, Any]:
        if self._db is None or self._storage is None:
            raise RuntimeError("DashboardReader is not started")
        db = self._db
        cursors_col = db[self._storage.cursors_collection]
        sem = asyncio.Semaphore(MAX_READ_CONCURRENCY)

        replicas_data, stress_data, multi_data = await asyncio.gather(
            self._query_stats_ledger(db, cursors_col, sem),
            self._query_stress_ledger(db, cursors_col),
            self._query_multi_ledgers(db, cursors_col, sem),
        )

        total_index = (
            replicas_data["total_index"] + stress_data["current_index"] + multi_data["total_index"]
        )
        total_published = (
            replicas_data["total_published"]
            + stress_data["published_through"]
            + multi_data["total_published"]
        )
        total_lag = replicas_data["total_lag"] + stress_data["lag"] + multi_data["total_lag"]

        total_replicas = len(replicas_data["replicas"])
        active_count = replicas_data["active_count"]
        completed_count = replicas_data["completed_count"]
        if total_replicas == 0:
            run_state = "idle"
        elif active_count == 0 and completed_count == total_replicas:
            run_state = "completed"
        elif active_count > 0 and completed_count > 0:
            run_state = "draining"
        elif active_count > 0:
            run_state = "running"
        else:
            run_state = "stale"

        return {
            "app_id": self.cfg.app_id,
            "mode": "direct-to-worm-unsigned",
            "duration_seconds": self.cfg.duration_seconds,
            "worm_configured": self.worm_configured,
            "worm_target": self.cfg.worm_target_label,
            "checkpoints_container": self.cfg.checkpoints_container,
            "stats_ledger_id": self.cfg.stats_ledger_id,
            "stress_ledger_id": self.cfg.stress_ledger_id,
            "stress_stream_key": self.cfg.stress_stream_key,
            "ledger_ids": list(self.cfg.ledger_ids),
            "streams_per_ledger": self.cfg.streams_per_ledger,
            "totals": {
                "total_index": total_index,
                "total_published": total_published,
                "total_lag": total_lag,
                "active_replicas": active_count,
                "completed_replicas": completed_count,
                "total_replicas": total_replicas,
                "run_state": run_state,
                "startup_baseline_avg_ms": replicas_data["startup_baseline_avg_ms"],
                "uncontended_avg_ms": replicas_data["uncontended_avg_ms"],
                "multi_stream_avg_ms": replicas_data["multi_stream_avg_ms"],
                "stress_avg_ms": replicas_data["stress_avg_ms"],
                "worm_write_avg_ms": replicas_data["worm_write_avg_ms"],
                "total_wins": replicas_data["total_wins"],
                "total_conflicts": replicas_data["total_conflicts"],
                "total_errors": replicas_data["total_errors"],
            },
            "replicas": replicas_data["replicas"],
            "stats_ledger": {
                "ledger_id": self.cfg.stats_ledger_id,
                "total_index": replicas_data["total_index"],
                "total_published": replicas_data["total_published"],
                "total_lag": replicas_data["total_lag"],
            },
            "stress": stress_data,
            "multi_ledgers": multi_data,
            "updated_at": utc_iso(),
        }

    async def _query_stats_ledger(
        self, db: Any, cursors_col: Any, sem: asyncio.Semaphore
    ) -> dict[str, Any]:
        lid = self.cfg.stats_ledger_id
        col = db[lid]
        stream_keys = sorted(str(k) for k in await col.distinct("sk"))
        cursor_docs = await cursors_col.find({"ledger_id": lid}).to_list()
        cursor_map = {str(d["stream_key"]): d for d in cursor_docs if "stream_key" in d}

        async def _fetch_latest(sk: str) -> dict[str, Any] | None:
            async with sem:
                return await col.find_one(
                    {"sk": sk},
                    projection={"v": 1, "n": 1, "p": 1, "ts": 1},
                    sort=[("v", -1)],
                )

        latest_docs = await asyncio.gather(*(_fetch_latest(sk) for sk in stream_keys))
        stale_threshold = max(30.0, self.cfg.stats_interval_seconds * 3.0)

        replicas: list[dict[str, Any]] = []
        total_index = 0
        total_published = 0
        total_lag = 0
        active_count = 0
        completed_count = 0
        total_wins = 0
        total_conflicts = 0
        total_errors = 0
        baseline_pairs: list[tuple[float | None, int]] = []
        uncontended_pairs: list[tuple[float | None, int]] = []
        multi_pairs: list[tuple[float | None, int]] = []
        stress_pairs: list[tuple[float | None, int]] = []
        worm_pairs: list[tuple[float | None, int]] = []

        for sk, doc in zip(stream_keys, latest_docs, strict=True):
            cur = cursor_map.get(sk) or {}
            ver = _doc_version(doc)
            pub_through = int(cur.get("published_through") or 0)
            lag = max(0, ver - pub_through)
            payload = _doc_payload(doc)
            kind = str(payload.get("kind") or "")
            ts = str(doc.get("ts") or "") if doc else None
            age_s = _parse_age_seconds(ts)
            if kind in ("completed_stats", "final_stats"):
                status = "completed"
                completed_count += 1
            elif age_s is not None and age_s <= stale_threshold:
                status = "active"
                active_count += 1
            else:
                status = "stale"

            baseline = payload.get("startup_baseline") or {}
            uncontended = payload.get("uncontended_stats_writes") or {}
            multi = payload.get("multi_stream") or {}
            stress = payload.get("stress") or {}
            worm_writes = payload.get("worm_writes") or {}
            raw_worm_last = (
                payload["worm_write_latency_ms"]
                if "worm_write_latency_ms" in payload
                else worm_writes.get("last_latency_ms")
            )
            worm_write_latency_ms = _parse_latency_ms(raw_worm_last)

            wins = int(payload.get("wins") or 0)
            conflicts = int(payload.get("conflicts") or 0)
            errors = int(payload.get("errors") or 0)
            total_index += ver
            total_published += pub_through
            total_lag += lag
            total_wins += wins
            total_conflicts += conflicts
            total_errors += errors

            baseline_pairs.append((baseline.get("avg_ms"), int(baseline.get("samples") or 0)))
            uncontended_pairs.append(
                (uncontended.get("avg_latency_ms"), int(uncontended.get("wins") or 0))
            )
            multi_pairs.append((multi.get("avg_latency_ms"), int(multi.get("wins") or 0)))
            stress_pairs.append((stress.get("avg_latency_ms"), int(stress.get("wins") or 0)))
            worm_pairs.append(
                (worm_writes.get("avg_latency_ms"), int(worm_writes.get("wins") or 0))
            )

            replicas.append(
                {
                    "replica": sk,
                    "status": status,
                    "stats_version": ver,
                    "published_through": pub_through,
                    "lag": lag,
                    "kind": kind,
                    "age_seconds": age_s,
                    "timestamp": ts,
                    "startup_baseline": baseline,
                    "uncontended_stats_writes": uncontended,
                    "multi_stream": multi,
                    "stress": stress,
                    "worm_write_latency_ms": worm_write_latency_ms,
                    "worm_writes": worm_writes,
                    "wins": wins,
                    "conflicts": conflicts,
                    "errors": errors,
                    "avg_latency_ms": payload.get("avg_latency_ms"),
                    "p95_ms": payload.get("p95_ms"),
                    "avg_attempts_to_win": payload.get("avg_attempts_to_win"),
                    "max_attempts_to_win": int(payload.get("max_attempts_to_win") or 0),
                    "writes_per_second": payload.get("writes_per_second"),
                    "outbox_ticks": int(payload.get("outbox_ticks") or 0),
                    "outbox_errors": int(payload.get("outbox_errors") or 0),
                    "uptime_seconds": payload.get("uptime_seconds"),
                }
            )

        return {
            "replicas": replicas,
            "total_index": total_index,
            "total_published": total_published,
            "total_lag": total_lag,
            "active_count": active_count,
            "completed_count": completed_count,
            "total_wins": total_wins,
            "total_conflicts": total_conflicts,
            "total_errors": total_errors,
            "startup_baseline_avg_ms": _weighted_avg(baseline_pairs),
            "uncontended_avg_ms": _weighted_avg(uncontended_pairs),
            "multi_stream_avg_ms": _weighted_avg(multi_pairs),
            "stress_avg_ms": _weighted_avg(stress_pairs),
            "worm_write_avg_ms": _weighted_avg(worm_pairs),
        }

    async def _query_stress_ledger(self, db: Any, cursors_col: Any) -> dict[str, Any]:
        lid = self.cfg.stress_ledger_id
        sk = self.cfg.stress_stream_key
        cur_doc = await cursors_col.find_one({"ledger_id": lid, "stream_key": sk}) or {}
        pub_through = int(cur_doc.get("published_through") or 0)
        lease_owner = cur_doc.get("lease_owner")

        docs = await (
            db[lid]
            .find({"sk": sk}, sort=[("v", -1)])
            .limit(STRESS_RECENT_LIMIT)
            .to_list(length=STRESS_RECENT_LIMIT)
        )
        current_index = _doc_version(docs[0]) if docs else 0
        lag = max(0, current_index - pub_through)

        recent_wins: list[dict[str, Any]] = []
        winner_counts: dict[str, int] = {}
        attempt_vals: list[int] = []
        for doc in docs:
            payload = _doc_payload(doc)
            notes = _doc_notes(doc)
            winner = str(payload.get("winner") or parse_winner_from_notes(notes) or "")
            raw_attempts = payload.get("attempts_to_win")
            attempts = (
                int(raw_attempts)
                if isinstance(raw_attempts, int) and not isinstance(raw_attempts, bool)
                else parse_attempts_from_notes(notes)
            )
            if winner:
                winner_counts[winner] = winner_counts.get(winner, 0) + 1
            if attempts is not None:
                attempt_vals.append(attempts)
            recent_wins.append(
                {
                    "version": _doc_version(doc),
                    "winner": winner or "-",
                    "attempts_to_win": attempts,
                    "worm_write_latency_ms": _parse_latency_ms(
                        payload.get("worm_write_latency_ms")
                    ),
                    "timestamp": str(doc.get("ts") or "") if doc else None,
                    "notes": notes,
                }
            )

        return {
            "ledger_id": lid,
            "stream_key": sk,
            "current_index": current_index,
            "published_through": pub_through,
            "lag": lag,
            "lease_owner": str(lease_owner) if lease_owner else None,
            "recent_winner_counts": dict(sorted(winner_counts.items())),
            "recent_avg_attempts": (
                round(sum(attempt_vals) / len(attempt_vals), 2) if attempt_vals else None
            ),
            "recent_max_attempts": max(attempt_vals) if attempt_vals else None,
            "recent_wins": recent_wins,
        }

    async def _query_multi_ledgers(
        self, db: Any, cursors_col: Any, sem: asyncio.Semaphore
    ) -> dict[str, Any]:
        ledgers_out: list[dict[str, Any]] = []
        total_index = 0
        total_published = 0
        total_lag = 0

        for lid in self.cfg.ledger_ids:
            cursor_docs = await cursors_col.find({"ledger_id": lid}).to_list()
            cursor_map = {str(d["stream_key"]): d for d in cursor_docs if "stream_key" in d}
            col = db[lid]

            async def _fetch_latest(sk: str, _col: Any = col) -> dict[str, Any] | None:
                async with sem:
                    return await _col.find_one(
                        {"sk": sk},
                        projection={"v": 1, "n": 1, "p": 1, "ts": 1},
                        sort=[("v", -1)],
                    )

            latest_docs = await asyncio.gather(*(_fetch_latest(sk) for sk in self.cfg.stream_keys))
            streams_out: list[dict[str, Any]] = []
            ledger_index = 0
            ledger_published = 0
            ledger_lag = 0
            winner_counts: dict[str, int] = {}

            for sk, doc in zip(self.cfg.stream_keys, latest_docs, strict=True):
                cur_doc = cursor_map.get(sk) or {}
                pub_through = int(cur_doc.get("published_through") or 0)
                current_index = _doc_version(doc)
                lag = max(0, current_index - pub_through)
                notes = _doc_notes(doc)
                payload = _doc_payload(doc)
                winner = str(payload.get("winner") or parse_winner_from_notes(notes) or "")
                raw_attempts = payload.get("attempts_to_win")
                attempts = (
                    int(raw_attempts)
                    if isinstance(raw_attempts, int) and not isinstance(raw_attempts, bool)
                    else parse_attempts_from_notes(notes)
                )
                if winner:
                    winner_counts[winner] = winner_counts.get(winner, 0) + 1
                lease_owner = cur_doc.get("lease_owner")

                ledger_index += current_index
                ledger_published += pub_through
                ledger_lag += lag
                streams_out.append(
                    {
                        "stream_key": sk,
                        "current_index": current_index,
                        "published_through": pub_through,
                        "lag": lag,
                        "lease_owner": str(lease_owner) if lease_owner else None,
                        "last_winner": winner or None,
                        "last_attempts": attempts,
                        "last_worm_write_latency_ms": _parse_latency_ms(
                            payload.get("worm_write_latency_ms")
                        ),
                        "last_notes": notes,
                        "last_timestamp": str(doc.get("ts") or "") if doc else None,
                    }
                )

            total_index += ledger_index
            total_published += ledger_published
            total_lag += ledger_lag
            ledgers_out.append(
                {
                    "ledger_id": lid,
                    "total_index": ledger_index,
                    "total_published": ledger_published,
                    "total_lag": ledger_lag,
                    "winner_counts": dict(sorted(winner_counts.items())),
                    "streams": streams_out,
                }
            )

        return {
            "total_index": total_index,
            "total_published": total_published,
            "total_lag": total_lag,
            "ledgers": ledgers_out,
        }

    async def list_worm_prefix(
        self,
        prefix: str = "",
        *,
        limit: int = DEFAULT_WORM_LIMIT,
        offset: int = 0,
        order: str = "desc",
        search: str = "",
    ) -> dict[str, Any]:
        """List virtual folders and raw blobs directly beneath ``prefix``."""
        clean_prefix = _validate_worm_path(prefix, allow_empty=True, allow_trailing_slash=True)
        if order not in ("asc", "desc"):
            raise ValueError("order must be 'asc' or 'desc'")
        eff_limit = max(1, min(MAX_WORM_LIMIT, int(limit)))
        eff_offset = max(0, int(offset))
        needle = search.strip().lower()
        if self._db is None:
            await self.start()
        container_name = self.cfg.checkpoints_container
        breadcrumbs = _build_breadcrumbs(container_name, clean_prefix)
        if self._blob_client is None:
            return {
                "configured": False,
                "container": container_name,
                "target": self.cfg.worm_target_label,
                "prefix": clean_prefix,
                "breadcrumbs": breadcrumbs,
                "prefixes": [],
                "blobs": [],
                "total_prefixes": 0,
                "total_blobs": 0,
                "offset": eff_offset,
                "limit": eff_limit,
                "order": order,
                "search": search,
                "truncated": False,
                "container_missing": False,
            }

        container = self._blob_client.service.get_container_client(container_name)
        prefixes: list[dict[str, str]] = []
        blobs: list[dict[str, Any]] = []
        truncated = False
        seen = 0
        try:
            async for item in container.walk_blobs(name_starts_with=clean_prefix, delimiter="/"):
                seen += 1
                if seen > MAX_WORM_SCAN:
                    truncated = True
                    break
                name = str(item.name)
                rel = name[len(clean_prefix) :] if name.startswith(clean_prefix) else name
                if needle and needle not in rel.lower():
                    continue
                if name.endswith("/"):
                    prefixes.append({"prefix": name, "display_name": rel})
                else:
                    etag = getattr(item, "etag", None)
                    blobs.append(
                        {
                            "name": name,
                            "display_name": rel,
                            "size": getattr(item, "size", None),
                            "etag": str(etag) if etag is not None else None,
                            "last_modified": _fmt_dt(getattr(item, "last_modified", None)),
                        }
                    )
        except Exception as exc:
            if is_azure_error(exc, "ResourceNotFoundError"):
                return {
                    "configured": True,
                    "container": container_name,
                    "target": self.cfg.worm_target_label,
                    "prefix": clean_prefix,
                    "breadcrumbs": breadcrumbs,
                    "prefixes": [],
                    "blobs": [],
                    "total_prefixes": 0,
                    "total_blobs": 0,
                    "offset": eff_offset,
                    "limit": eff_limit,
                    "order": order,
                    "search": search,
                    "truncated": False,
                    "container_missing": True,
                }
            raise

        prefixes.sort(key=lambda p: p["prefix"])
        blobs.sort(key=lambda b: b["name"], reverse=(order == "desc"))
        total_blobs = len(blobs)
        page = blobs[eff_offset : eff_offset + eff_limit]
        return {
            "configured": True,
            "container": container_name,
            "target": self.cfg.worm_target_label,
            "prefix": clean_prefix,
            "breadcrumbs": breadcrumbs,
            "prefixes": prefixes,
            "blobs": page,
            "total_prefixes": len(prefixes),
            "total_blobs": total_blobs,
            "offset": eff_offset,
            "limit": eff_limit,
            "order": order,
            "search": search,
            "truncated": truncated,
            "container_missing": False,
        }

    async def read_worm_blob(self, name: str) -> dict[str, Any]:
        """Download a single WORM blob and pair it with its matching MongoDB document."""
        clean_name = _validate_worm_path(name, allow_empty=False, allow_trailing_slash=False)
        if self._db is None:
            await self.start()
        if self._blob_client is None:
            raise RuntimeError("WORM blob storage is not configured")
        container_name = self.cfg.checkpoints_container
        blob_client = self._blob_client.service.get_blob_client(container_name, clean_name)
        try:
            stream = await blob_client.download_blob()
            raw = await stream.readall()
        except Exception as exc:
            if is_azure_error(exc, "ResourceNotFoundError"):
                raise KeyError(clean_name) from exc
            raise

        props = getattr(stream, "properties", None)
        etag_val = getattr(props, "etag", None)
        last_mod = _fmt_dt(getattr(props, "last_modified", None))
        content_settings = getattr(props, "content_settings", None)
        content_type = getattr(content_settings, "content_type", None)
        version_id = getattr(props, "version_id", None)

        raw_text = raw.decode("utf-8", errors="replace")
        sha256 = hashlib.sha256(raw).hexdigest()
        try:
            parsed: Any = json.loads(raw_text)
        except (ValueError, RecursionError):
            parsed = None

        path_info = _parse_blob_path_info(clean_name)
        entry_obj = (
            parsed.get("entry")
            if isinstance(parsed, dict) and isinstance(parsed.get("entry"), dict)
            else None
        )
        ledger_id = (entry_obj or path_info).get("ledger_id")
        stream_key = (entry_obj or path_info).get("stream_key")
        version = (entry_obj or path_info).get("version")

        mongo_doc: dict[str, Any] | None = None
        if (
            self._db is not None
            and isinstance(ledger_id, str)
            and ledger_id in self.cfg.all_ledger_ids
            and isinstance(stream_key, str)
            and stream_key
            and isinstance(version, int)
            and not isinstance(version, bool)
            and version >= 1
        ):
            doc = await self._db[ledger_id].find_one({"sk": stream_key, "v": version})
            if doc is not None:
                mongo_doc = _json_safe(doc)

        return {
            "container": container_name,
            "target": self.cfg.worm_target_label,
            "name": clean_name,
            "storage_path": f"{container_name}/{clean_name}",
            "size_bytes": len(raw),
            "sha256": sha256,
            "etag": str(etag_val) if etag_val is not None else None,
            "last_modified": last_mod,
            "content_type": str(content_type) if content_type is not None else None,
            "version_id": str(version_id) if version_id is not None else None,
            "path_info": path_info,
            "raw_text": raw_text,
            "parsed": parsed,
            "mongo_doc": mongo_doc,
        }


def create_dashboard_app(
    reader: DashboardReader | None = None,
    *,
    manage_lifecycle: bool = True,
) -> FastAPI:
    """Create the FastAPI application serving the DB-backed read-only dashboard."""
    resolved_reader = reader if reader is not None else DashboardReader(LoadtestConfig.from_env())
    dashboard_html = DASHBOARD_HTML_PATH.read_text(encoding="utf-8")

    @asynccontextmanager
    async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
        if manage_lifecycle:
            await resolved_reader.start()
        try:
            yield
        finally:
            if manage_lifecycle:
                await resolved_reader.stop()

    app = FastAPI(title="dapr-ledger Direct-to-WORM Dashboard", lifespan=_lifespan)

    @app.get("/health")
    async def health() -> dict[str, Any]:
        return {"status": "ok", "role": "dashboard"}

    @app.get("/", response_class=HTMLResponse)
    @app.get("/dashboard", response_class=HTMLResponse)
    async def dashboard() -> HTMLResponse:
        return HTMLResponse(content=dashboard_html)

    @app.get("/api/dashboard")
    async def api_dashboard() -> dict[str, Any]:
        return await resolved_reader.read_snapshot()

    @app.get("/api/worm/list")
    async def api_worm_list(
        prefix: str = "",
        limit: int = Query(default=DEFAULT_WORM_LIMIT, ge=1, le=MAX_WORM_LIMIT),
        offset: int = Query(default=0, ge=0),
        order: str = Query(default="desc", pattern="^(asc|desc)$"),
        search: str = "",
    ) -> dict[str, Any]:
        try:
            return await resolved_reader.list_worm_prefix(
                prefix, limit=limit, offset=offset, order=order, search=search
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/worm/blob")
    async def api_worm_blob(name: str = Query(..., min_length=1)) -> dict[str, Any]:
        try:
            return await resolved_reader.read_worm_blob(name)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=f"Blob not found: {exc.args[0]}") from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    return app


def main() -> None:
    cfg = LoadtestConfig.from_env()
    uvicorn.run(create_dashboard_app(DashboardReader(cfg)), host=cfg.host, port=cfg.port)


if __name__ == "__main__":
    main()
