from __future__ import annotations

from collections import deque
from collections.abc import AsyncIterator, Callable, Collection, Sequence
from itertools import zip_longest
from typing import Any

from dapr_ledger.storage import PublishCursor, StoredEntry, deserialize_stored_entry

_HEAD_PAGE_SIZE = 128


def _integer(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


async def _stream_heads(
    heads: Any,
    ledger_id: str,
    stream_keys: Sequence[str] | None,
) -> AsyncIterator[dict[str, Any]]:
    # The existing (ledger_id, stream_key) indexes cover both metadata lookups.
    # Chunk explicit keys too, so the query document is independent of filter size.
    after = None
    offset = 0
    while True:
        keys = None if stream_keys is None else stream_keys[offset : offset + _HEAD_PAGE_SIZE]
        if keys is not None and not keys:
            return
        query: dict[str, Any] = {"ledger_id": ledger_id}
        if keys is not None:
            query["stream_key"] = {"$in": list(keys)}
        elif after is not None:
            query["stream_key"] = {"$gt": after}
        page = await heads.find(query, sort=[("stream_key", 1)]).limit(_HEAD_PAGE_SIZE).to_list()
        for head in page:
            if (
                isinstance(head.get("stream_key"), str)
                and _integer(head.get("head_version"))
                and head["head_version"] > 0
            ):
                yield head
        if keys is not None:
            offset += _HEAD_PAGE_SIZE
        elif len(page) < _HEAD_PAGE_SIZE:
            return
        else:
            after = page[-1]["stream_key"]


async def _read_stream(
    entries: Any,
    heads: Any,
    head: dict[str, Any],
    cursor: PublishCursor,
    after: int,
    cap: int | None,
    is_stale: Callable[[Any], bool],
) -> tuple[list[StoredEntry], int | None]:
    sk, head_ver = head["stream_key"], head["head_version"]
    start = max(after, cursor.published_through) + 1
    if start > head_ver:
        return [], None
    versions: dict[str, Any] = {"$gte": start, "$lte": head_ver}
    if cursor.extra:
        versions["$nin"] = sorted(v for v in cursor.extra if start <= v <= head_ver)
    query = entries.find({"sk": sk, "v": versions}, sort=[("v", 1)])
    docs = await (query.limit(cap) if cap is not None else query).to_list(length=cap)
    items = []
    for doc in docs:
        if not _integer(doc.get("v")):
            continue
        item = deserialize_stored_entry(doc)
        if isinstance(item, dict) and item.get("corrupted_duplicate_alias") is True:
            # Use the query identity so the outbox blocks this stream on failure.
            item = {"stream_key": sk, "version": doc["v"], "corrupted_duplicate_alias": True}
        items.append(item)
    if cap is not None and len(docs) == cap:
        last = docs[-1].get("v")
        return items, last if _integer(last) and last < head_ver else None
    if not any(doc.get("v") == head_ver for doc in docs) and is_stale(head.get("updated_at")):
        # The read skipped already published versions; use the actual tail for repair.
        latest = await entries.find_one({"sk": sk}, projection={"v": 1}, sort=[("v", -1)])
        actual = latest.get("v") if latest else 0
        if _integer(actual) and actual < head_ver:
            await heads.update_one(
                {
                    "ledger_id": head["ledger_id"],
                    "stream_key": sk,
                    "head_version": head_ver,
                    "updated_at": head.get("updated_at"),
                },
                {"$set": {"head_version": actual}},
            )
    return items, None


async def unpublished_batches(
    heads: Any,
    cursors: Any,
    entries: Any,
    ledger_id: str,
    *,
    limit: int | None,
    stream_keys: Sequence[str] | None,
    excluded: Collection[str],
    is_stale: Callable[[Any], bool],
) -> AsyncIterator[list[StoredEntry]]:
    keys = sorted(set(stream_keys)) if stream_keys is not None else None
    source = _stream_heads(heads, ledger_id, keys)
    revisit: deque[tuple[dict[str, Any], int]] = deque()
    exhausted = False
    while True:
        result: list[StoredEntry] = []
        remaining = limit or 1
        while remaining:
            selected = []
            capacity = _HEAD_PAGE_SIZE if limit is None else min(remaining, _HEAD_PAGE_SIZE)
            while len(selected) < capacity:
                head = None if exhausted else await anext(source, None)
                exhausted = head is None
                if head is not None:
                    after = 0
                elif revisit:
                    head, after = revisit.popleft()
                else:
                    break
                if head["stream_key"] not in excluded:
                    selected.append((head, after))

            if not selected:
                break
            keys_in_batch = [h["stream_key"] for h, _ in selected]
            docs = await cursors.find(
                {"ledger_id": ledger_id, "stream_key": {"$in": keys_in_batch}}
            ).to_list()
            cursor_map = {d["stream_key"]: PublishCursor.from_raw(d) for d in docs}
            rows = []
            for i, (head, after) in enumerate(selected):
                cursor = cursor_map.get(head["stream_key"], PublishCursor())
                # Reserve capacity for each selected stream before requesting its entries.
                # Spend at most one global batch across all range queries.
                count = len(selected) - i
                cap = (remaining + count - 1) // count if limit is not None else None
                items, resume = await _read_stream(
                    entries, heads, head, cursor, after, cap, is_stale
                )
                if resume is not None:
                    revisit.append((head, resume))
                rows.append(items)
                if limit is not None:
                    remaining -= len(items)
            if limit is None:
                result = [item for row in rows for item in row]
                if not result:
                    continue
                break
            result.extend(item for wave in zip_longest(*rows) for item in wave if item is not None)
        if not result:
            return
        yield result
