from __future__ import annotations

import copy
import json
from collections.abc import Awaitable, Callable
from types import TracebackType
from typing import Any
from urllib.parse import quote

import httpx

from dapr_ledger._dapr_http import DaprHttpClient
from dapr_ledger.errors import (
    BlobAlreadyExistsError,
    ConcurrentWriteError,
    PreconditionFailedError,
    StorageUnavailableError,
)
from dapr_ledger.models import CheckpointRecord, SecurityIncident, StreamCursor


def _encode_seg(segment: str) -> str:
    return quote(segment, safe="-_.~")


class _DaprStateHttpClient:
    """Thin shared async wrapper around Dapr State Management HTTP v1.0 APIs."""

    def __init__(
        self,
        store_name: str,
        *,
        dapr_http_url: str | None = None,
        api_token: str | None = None,
        timeout_seconds: float = 5.0,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self.store_name = store_name
        self._http = DaprHttpClient(
            dapr_http_url=dapr_http_url,
            api_token=api_token,
            timeout_seconds=timeout_seconds,
            client=client,
        )
        self.base_url = f"{self._http.dapr_http_url}/v1.0/state/{store_name}"

    async def close(self) -> None:
        await self._http.close()

    async def get(self, key: str) -> tuple[Any | None, str | None]:
        client = self._http.get_client()
        headers = self._http.build_headers() or None
        resp = await client.get(f"{self.base_url}/{quote(key, safe='')}", headers=headers)
        if resp.status_code == 204 or not resp.content:
            return None, None
        resp.raise_for_status()
        etag = resp.headers.get("etag") or resp.headers.get("ETag")
        return resp.json(), etag

    async def save(
        self,
        items: list[dict[str, Any]],
        *,
        metadata: dict[str, str] | None = None,
    ) -> None:
        client = self._http.get_client()
        headers = self._http.build_headers() or None
        params = {f"metadata.{k}": v for k, v in (metadata or {}).items()}
        resp = await client.post(
            self.base_url,
            json=items,
            params=params or None,
            headers=headers,
        )
        resp.raise_for_status()

    async def transaction(
        self,
        operations: list[dict[str, Any]],
        *,
        metadata: dict[str, str] | None = None,
    ) -> None:
        client = self._http.get_client()
        headers = self._http.build_headers() or None
        body: dict[str, Any] = {"operations": operations}
        if metadata:
            body["metadata"] = metadata
        resp = await client.post(f"{self.base_url}/transaction", json=body, headers=headers)
        resp.raise_for_status()

    async def bulk_get(self, keys: list[str]) -> dict[str, Any]:
        if not keys:
            return {}
        client = self._http.get_client()
        headers = self._http.build_headers() or None
        resp = await client.post(
            f"{self.base_url}/bulk",
            json={"keys": keys, "parallelism": 10},
            headers=headers,
        )
        resp.raise_for_status()
        items = resp.json()
        out: dict[str, Any] = {}
        if isinstance(items, list):
            for item in items:
                if not isinstance(item, dict) or item.get("error"):
                    continue
                key = item.get("key")
                if isinstance(key, str) and "data" in item and item["data"] is not None:
                    data = item["data"]
                    if isinstance(data, (bytes, bytearray)):
                        data = json.loads(data.decode("utf-8"))
                    out[key] = data
        return out


class DaprStateLedgerStorage:
    """Transactional LedgerStorage backed by Dapr State Management (/transaction + ETag)."""

    is_transactional: bool = True

    def __init__(
        self,
        store_name: str = "statestore",
        *,
        dapr_http_url: str | None = None,
        api_token: str | None = None,
        key_prefix: str = "dapr-ledger",
        timeout_seconds: float = 5.0,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self.store_name = store_name
        self.key_prefix = key_prefix
        self._http = _DaprStateHttpClient(
            store_name,
            dapr_http_url=dapr_http_url,
            api_token=api_token,
            timeout_seconds=timeout_seconds,
            client=client,
        )

    async def close(self) -> None:
        """Close any internally owned HTTP client."""
        await self._http.close()

    async def __aenter__(self) -> DaprStateLedgerStorage:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.close()

    def _head_key(self, ledger_id: str, stream_key: str) -> str:
        return f"{self.key_prefix}:head:{_encode_seg(ledger_id)}:{_encode_seg(stream_key)}"

    def _entry_key(self, ledger_id: str, stream_key: str, version: int) -> str:
        return (
            f"{self.key_prefix}:entry:{_encode_seg(ledger_id)}:"
            f"{_encode_seg(stream_key)}:{version:010d}"
        )

    def _streams_key(self, ledger_id: str) -> str:
        return f"{self.key_prefix}:streams:{_encode_seg(ledger_id)}"

    def _unpublished_key(self, ledger_id: str) -> str:
        return f"{self.key_prefix}:unpublished:{_encode_seg(ledger_id)}"

    async def ensure_indexes(self, ledger_id: str) -> None:
        return None

    async def _build_append_state(
        self,
        ledger_id: str,
        stream_key: str,
        build_doc: Callable[[int, str | None], Awaitable[dict[str, Any]]],
    ) -> tuple[dict[str, Any], str | None, list[str], list[dict[str, Any]]]:
        head, head_etag = await self._http.get(self._head_key(ledger_id, stream_key))
        if head is None:
            version = 1
            prev_hash: str | None = None
        else:
            version = int(head["version"]) + 1
            prev_hash = str(head["entry_hash"])

        doc = await build_doc(version, prev_hash)

        streams_raw, _ = await self._http.get(self._streams_key(ledger_id))
        streams: list[str] = list(streams_raw) if isinstance(streams_raw, list) else []
        if stream_key not in streams:
            streams.append(stream_key)
            streams.sort()

        unpub_raw, _ = await self._http.get(self._unpublished_key(ledger_id))
        unpub: list[dict[str, Any]] = list(unpub_raw) if isinstance(unpub_raw, list) else []
        if not any(
            item.get("stream_key") == stream_key and item.get("version") == version
            for item in unpub
        ):
            unpub.append({"stream_key": stream_key, "version": version})

        return doc, head_etag, streams, unpub

    async def append_entry(
        self,
        ledger_id: str,
        stream_key: str,
        build_doc: Callable[[int, str | None], Awaitable[dict[str, Any]]],
    ) -> dict[str, Any]:
        doc, head_etag, streams, unpub = await self._build_append_state(
            ledger_id, stream_key, build_doc
        )
        version = int(doc["version"])
        head_req: dict[str, Any] = {
            "key": self._head_key(ledger_id, stream_key),
            "value": {"version": version, "entry_hash": doc["entry_hash"]},
            "options": {"concurrency": "first-write", "consistency": "strong"},
        }
        if head_etag is not None:
            head_req["etag"] = head_etag

        ops = [
            {
                "operation": "upsert",
                "request": {
                    "key": self._entry_key(ledger_id, stream_key, version),
                    "value": doc,
                    "options": {"concurrency": "first-write", "consistency": "strong"},
                },
            },
            {"operation": "upsert", "request": head_req},
            {
                "operation": "upsert",
                "request": {"key": self._streams_key(ledger_id), "value": streams},
            },
            {
                "operation": "upsert",
                "request": {"key": self._unpublished_key(ledger_id), "value": unpub},
            },
        ]
        try:
            await self._http.transaction(ops, metadata={"partitionKey": ledger_id})
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code in (409, 412):
                raise ConcurrentWriteError(
                    f"Concurrent update detected for stream {stream_key!r}; retry."
                ) from exc
            raise
        return copy.deepcopy(doc)

    async def mark_published(self, ledger_id: str, stream_key: str, version: int) -> None:
        ekey = self._entry_key(ledger_id, stream_key, version)
        doc, etag = await self._http.get(ekey)
        if isinstance(doc, dict):
            doc["published"] = True
            item: dict[str, Any] = {"key": ekey, "value": doc}
            if etag is not None:
                item["etag"] = etag
                item["options"] = {"concurrency": "first-write", "consistency": "strong"}
            await self._http.save([item], metadata={"partitionKey": ledger_id})

        ukey = self._unpublished_key(ledger_id)
        unpub_raw, _ = await self._http.get(ukey)
        if isinstance(unpub_raw, list):
            filtered = [
                x
                for x in unpub_raw
                if not (x.get("stream_key") == stream_key and x.get("version") == version)
            ]
            await self._http.save(
                [{"key": ukey, "value": filtered}], metadata={"partitionKey": ledger_id}
            )

    async def list_unpublished(self, ledger_id: str) -> list[dict[str, Any]]:
        unpub_raw, _ = await self._http.get(self._unpublished_key(ledger_id))
        if not isinstance(unpub_raw, list) or not unpub_raw:
            return []
        keys = [
            self._entry_key(ledger_id, str(item["stream_key"]), int(item["version"]))
            for item in unpub_raw
        ]
        fetched = await self._http.bulk_get(keys)
        docs = [
            copy.deepcopy(doc)
            for k in keys
            if isinstance((doc := fetched.get(k)), dict) and doc.get("published") is False
        ]
        docs.sort(key=lambda d: (str(d.get("stream_key", "")), int(d.get("version", 0))))
        return docs

    async def get_latest(self, ledger_id: str, stream_key: str) -> dict[str, Any] | None:
        head, _ = await self._http.get(self._head_key(ledger_id, stream_key))
        if not isinstance(head, dict):
            return None
        doc, _ = await self._http.get(self._entry_key(ledger_id, stream_key, int(head["version"])))
        return copy.deepcopy(doc) if isinstance(doc, dict) else None

    async def get_history(self, ledger_id: str, stream_key: str) -> list[dict[str, Any]]:
        head, _ = await self._http.get(self._head_key(ledger_id, stream_key))
        if not isinstance(head, dict):
            return []
        max_ver = int(head["version"])
        keys = [self._entry_key(ledger_id, stream_key, v) for v in range(1, max_ver + 1)]
        fetched = await self._http.bulk_get(keys)
        docs = [copy.deepcopy(fetched[k]) for k in keys if isinstance(fetched.get(k), dict)]
        docs.sort(key=lambda d: int(d.get("version", 0)))
        return docs

    async def list_stream_keys(self, ledger_id: str) -> list[str]:
        streams_raw, _ = await self._http.get(self._streams_key(ledger_id))
        if not isinstance(streams_raw, list):
            return []
        return sorted(str(s) for s in streams_raw)


class UnsafeDaprStateLedgerStorage(DaprStateLedgerStorage):
    """Non-transactional Dapr State Store adapter (uses plain upserts instead of /transaction)."""

    is_transactional: bool = False

    async def append_entry(
        self,
        ledger_id: str,
        stream_key: str,
        build_doc: Callable[[int, str | None], Awaitable[dict[str, Any]]],
    ) -> dict[str, Any]:
        doc, _, streams, unpub = await self._build_append_state(ledger_id, stream_key, build_doc)
        version = int(doc["version"])
        await self._http.save(
            [
                {"key": self._entry_key(ledger_id, stream_key, version), "value": doc},
                {
                    "key": self._head_key(ledger_id, stream_key),
                    "value": {"version": version, "entry_hash": doc["entry_hash"]},
                },
                {"key": self._streams_key(ledger_id), "value": streams},
                {"key": self._unpublished_key(ledger_id), "value": unpub},
            ]
        )
        return copy.deepcopy(doc)


class DaprStateCheckpointStorage:
    """CheckpointStorage backed by a Dapr State Store.

    Note: Unlike AzureBlobCheckpointStorage with a locked time-based WORM policy,
    a Dapr State Store does not enforce cloud/hardware immutability. Overwrites
    are prevented only at the application layer via conditional ETag checks.
    """

    def __init__(
        self,
        store_name: str = "statestore",
        *,
        dapr_http_url: str | None = None,
        api_token: str | None = None,
        key_prefix: str = "dapr-ledger-cp",
        timeout_seconds: float = 5.0,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self.store_name = store_name
        self.key_prefix = key_prefix
        self._http = _DaprStateHttpClient(
            store_name,
            dapr_http_url=dapr_http_url,
            api_token=api_token,
            timeout_seconds=timeout_seconds,
            client=client,
        )

    async def __aenter__(self) -> DaprStateCheckpointStorage:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.close()

    def _cp_key(self, app_id: str, ledger_id: str, stream_key: str, version: int) -> str:
        return (
            f"{self.key_prefix}:cp:{_encode_seg(app_id)}:{_encode_seg(ledger_id)}:"
            f"{_encode_seg(stream_key)}:{version:010d}"
        )

    def _cursor_key(self, app_id: str, ledger_id: str, stream_key: str) -> str:
        return (
            f"{self.key_prefix}:cursor:{_encode_seg(app_id)}:"
            f"{_encode_seg(ledger_id)}:{_encode_seg(stream_key)}"
        )

    def _cursors_index_key(self) -> str:
        return f"{self.key_prefix}:cursors:index"

    def _incident_key(self, detected_at: str, incident_id: str) -> str:
        safe_ts = detected_at.replace(":", "-")
        return f"{self.key_prefix}:incident:{safe_ts}:{incident_id}"

    def _incidents_index_key(self) -> str:
        return f"{self.key_prefix}:incidents:index"

    async def close(self) -> None:
        """Close any internally owned HTTP client."""
        await self._http.close()

    async def ensure_containers(self) -> None:
        return None

    async def get_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> CheckpointRecord | None:
        try:
            data, _ = await self._http.get(self._cp_key(app_id, ledger_id, stream_key, version))
        except Exception as exc:
            raise StorageUnavailableError(
                f"Failed reading checkpoint from Dapr state: {exc}"
            ) from exc
        if data is None:
            return None
        return CheckpointRecord.model_validate(data)

    async def put_checkpoint_if_absent(self, record: CheckpointRecord) -> None:
        key = self._cp_key(
            record.entry.app_id,
            record.entry.ledger_id,
            record.entry.stream_key,
            record.entry.version,
        )
        try:
            existing, _ = await self._http.get(key)
        except Exception as exc:
            raise StorageUnavailableError(
                f"Failed checking checkpoint in Dapr state: {exc}"
            ) from exc
        if existing is not None:
            raise BlobAlreadyExistsError(f"Checkpoint already exists: {key}")

        try:
            await self._http.save(
                [
                    {
                        "key": key,
                        "value": record.model_dump(mode="json"),
                        "options": {"concurrency": "first-write", "consistency": "strong"},
                    }
                ]
            )
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code in (409, 412):
                raise BlobAlreadyExistsError(f"Checkpoint already exists: {key}") from exc
            raise StorageUnavailableError(
                f"Failed writing checkpoint to Dapr state: {exc}"
            ) from exc
        except Exception as exc:
            raise StorageUnavailableError(
                f"Failed writing checkpoint to Dapr state: {exc}"
            ) from exc

    async def get_cursor(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[StreamCursor | None, str | None]:
        try:
            data, etag = await self._http.get(self._cursor_key(app_id, ledger_id, stream_key))
        except Exception as exc:
            raise StorageUnavailableError(f"Failed reading cursor from Dapr state: {exc}") from exc
        if data is None:
            return None, None
        return StreamCursor.model_validate(data), etag

    async def put_cursor(self, cursor: StreamCursor, etag: str | None) -> str:
        key = self._cursor_key(cursor.app_id, cursor.ledger_id, cursor.stream_key)
        try:
            if etag is None:
                existing, _ = await self._http.get(key)
                if existing is not None:
                    raise PreconditionFailedError(f"Cursor already exists: {key}")
                item: dict[str, Any] = {
                    "key": key,
                    "value": cursor.model_dump(mode="json"),
                    "options": {"concurrency": "first-write", "consistency": "strong"},
                }
            else:
                item = {
                    "key": key,
                    "value": cursor.model_dump(mode="json"),
                    "etag": etag,
                    "options": {"concurrency": "first-write", "consistency": "strong"},
                }
            await self._http.save([item])
        except PreconditionFailedError:
            raise
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code in (409, 412):
                raise PreconditionFailedError(f"Cursor ETag conflict for {key}") from exc
            raise StorageUnavailableError(f"Failed writing cursor to Dapr state: {exc}") from exc
        except Exception as exc:
            raise StorageUnavailableError(f"Failed writing cursor to Dapr state: {exc}") from exc

        try:
            idx_key = self._cursors_index_key()
            idx_raw, _ = await self._http.get(idx_key)
            idx: list[str] = list(idx_raw) if isinstance(idx_raw, list) else []
            if key not in idx:
                idx.append(key)
                idx.sort()
                await self._http.save([{"key": idx_key, "value": idx}])
            _, new_etag = await self._http.get(key)
            return new_etag or ""
        except Exception as exc:
            raise StorageUnavailableError(f"Failed updating cursor index: {exc}") from exc

    async def list_cursors(self) -> list[StreamCursor]:
        try:
            idx_raw, _ = await self._http.get(self._cursors_index_key())
            if not isinstance(idx_raw, list) or not idx_raw:
                return []
            fetched = await self._http.bulk_get([str(k) for k in idx_raw])
        except Exception as exc:
            raise StorageUnavailableError(f"Failed listing cursors from Dapr state: {exc}") from exc
        cursors = [
            StreamCursor.model_validate(data) for data in fetched.values() if isinstance(data, dict)
        ]
        cursors.sort(key=lambda c: (c.app_id, c.ledger_id, c.stream_key))
        return cursors

    async def put_incident(self, incident: SecurityIncident) -> None:
        key = self._incident_key(incident.detected_at, incident.incident_id)
        try:
            await self._http.save([{"key": key, "value": incident.model_dump(mode="json")}])
            idx_key = self._incidents_index_key()
            idx_raw, _ = await self._http.get(idx_key)
            idx: list[str] = list(idx_raw) if isinstance(idx_raw, list) else []
            if key not in idx:
                idx.append(key)
                idx.sort(reverse=True)
                await self._http.save([{"key": idx_key, "value": idx}])
        except Exception as exc:
            raise StorageUnavailableError(f"Failed writing incident to Dapr state: {exc}") from exc

    async def list_incidents(self, limit: int = 100) -> list[SecurityIncident]:
        try:
            idx_raw, _ = await self._http.get(self._incidents_index_key())
            if not isinstance(idx_raw, list) or not idx_raw:
                return []
            keys = sorted((str(k) for k in idx_raw), reverse=True)[:limit]
            fetched = await self._http.bulk_get(keys)
        except Exception as exc:
            raise StorageUnavailableError(
                f"Failed listing incidents from Dapr state: {exc}"
            ) from exc
        return [
            SecurityIncident.model_validate(fetched[k])
            for k in keys
            if isinstance(fetched.get(k), dict)
        ]
