# Storage Backends and Pub/Sub Architecture

This document explains how `dapr-ledger` handles Pub/Sub publishing, background retries, and consumer delivery across all **Producer Storage (`LedgerStorage`)** and **Checkpoint Storage (`CheckpointStorage`)** backends, with emphasis on why `DaprStateLedgerStorage` experiences outbox congestion when publishing fails.

---

## 1. Overview: Unified Two-Head Outbox & Outbox-Only Publishing

Previously, `DaprStateLedgerStorage` stored all unpublished **Entry** pointers in a single JSON array key (`{key_prefix}:unpublished:{ledger_id}`), `PostgresLedgerStorage` stored one row per entry forever in `_published`, and `MongoLedgerStorage` inserted and deleted a per-entry pointer document in `dapr_ledger_outbox`.

All three production `LedgerStorage` backends (`DaprStateLedgerStorage`, `PostgresLedgerStorage`, and `MongoLedgerStorage`) now share the same **two-head + per-stream lease** model and **outbox-only publishing** (`inline` mode has been removed):

```text
Write head (updated only by append_entry):      stream_heads / head      -> (head_version, head_hash)
Pub cursor (updated only by background worker): pub_cursors / pub-cursor -> (published_through, extra, lease)
```

1. **Zero outbox-cursor contention on append.** `append_entry()` updates only the write head and immutable entry — never the publisher cursor or entries' `"published"` flags.
2. **O(1) cursor size forever.** Even a prolonged broker outage leaves `pub-cursor` at ~30 bytes per **Stream**, with zero append-vs-drainer contention.
3. **Strict FIFO wave draining + leases.** `Outbox.drain()` (exposed via `Ledger.flush() -> bool`) drains round-robin waves across streams (defaults `batch_size=50`, `stream_batch_size=25`, `publish_concurrency=16`), never publishing a later version of a failed stream ahead of an earlier version, and caches per-stream leases (15s TTL by default) inside `Outbox` so storage adapters stay stateless on leases.
4. **Outbox-only with wake-on-append & explicit `flush()`.** `Ledger.append()` invokes `LedgerRuntime`'s `on_append` hook (which records bounded pending streams and wakes `BackgroundWorker` with brief coalescing, backing off to `outbox_interval` on failures) and returns immediately. Scripts or CronJobs without a background worker call `await ledger.flush()`, `await runtime.flush()`, or `await runtime.close(drain=True)`.

---

## 2. How Pub/Sub Is Handled End-to-End

### Producer Write & Outbox-Only Publishing (`ledger.py`, `publisher.py`)
- `Ledger.append()` ([`src/dapr_ledger/ledger.py`](../src/dapr_ledger/ledger.py)) acquires a per-**Stream** `KeyedAsyncLock`, verifies head continuity, computes the JCS + SHA-256 `entry_hash` and `ES256` signature, and calls `storage.append_entry(ledger_id, record)` so the **Entry** is durably persisted.
- Every backend uses **outbox-only publishing**: `append()` notifies `LedgerRuntime`/`BackgroundWorker` via `on_append` (recording the stream and waking the loop) and returns immediately without blocking on Pub/Sub; `Outbox` itself stays a pure FIFO and `Stream Lease` drainer.
- Short-lived scripts or processes running with `background_worker=False` call `await ledger.flush()`, `await runtime.flush()`, `await dapr_ledger.flush()`, or `await runtime.close(drain=True)` to publish immediately via `DaprEventPublisher.publish(topic, event)` ([`src/dapr_ledger/publisher.py`](../src/dapr_ledger/publisher.py)) -> `POST /v1.0/publish/{pubsub}/{topic}`.

### Background Retry & Head Attestations (`registry.py`, `outbox.py`, `ledger.py`)
- `LedgerRuntime` ([`src/dapr_ledger/registry.py`](../src/dapr_ledger/registry.py)) auto-starts `BackgroundWorker` with defaults `outbox_interval=5.0`s, `attest_interval=300.0`s, `outbox_lease_ttl=15.0`s, and `run_on_start=True`.
- The **Outbox** loop waits on `BackgroundWorker`'s internal wake tracker (coalesced up to `min(0.1, outbox_interval)`) and sweeps all streams on timer ticks, backing off to `outbox_interval` whenever `Outbox.drain()` returns `False`.
- `Ledger.flush(stream_keys=None, batch_size=50, stream_batch_size=25, publish_concurrency=16, lease_ttl=None, use_lease=False) -> bool` delegates to `Outbox.drain(...)` ([`src/dapr_ledger/outbox.py`](../src/dapr_ledger/outbox.py)):
  - Reads unpublished **Entries** via the mandatory `LedgerStorage.list_unpublished(..., stream_keys, exclude_streams)` contract.
  - Acquires per-stream leases via stateless `LedgerStorage.try_acquire_stream_lease(...)` (2/3-TTL local cache owned by `Outbox`).
  - Publishes strictly FIFO per stream in **round-robin waves** across streams, batch-marking via `LedgerStorage.mark_published(ledger_id, stream_key, versions)`.
  - On publish or mark failure for a stream, halts that stream for the rest of the tick so later versions never jump ahead of earlier unpublished versions and returns `False`.
- The attestation loop calls `Ledger.publish_head_attestation(max_streams_per_event=500)` directly to Pub/Sub (fire-and-forget; bypasses the **Outbox**).

### Consumer Ingress & Delivery Semantics (`fastapi.py`, `subscriber.py`, `checkpoint.py`)
- `mount_dapr_pubsub` ([`src/dapr_ledger/fastapi.py`](../src/dapr_ledger/fastapi.py)) registers `GET /dapr/subscribe` and `POST {route}` with mandatory `dapr-api-token` HMAC verification and `DEFAULT_MAX_EVENT_BYTES` (`1024 * 1024`, 1 MiB) request body limit.
- Both `LedgerSubscriber` ([`src/dapr_ledger/subscriber.py`](../src/dapr_ledger/subscriber.py)) and `CheckpointReceiver` ([`src/dapr_ledger/checkpoint.py`](../src/dapr_ledger/checkpoint.py)) return a `action` mapped to `{"status": "SUCCESS" | "RETRY" | "DROP"}`:
  - `SUCCESS`: verified and accepted (or idempotent duplicate **Checkpoint**, or ignored **Head Attestation** on `LedgerSubscriber`).
  - `RETRY`: transient errors (`StorageUnavailableError`, `PreconditionFailedError`, `KeyResolutionTransientError`) or out-of-order version gap deferral in `CheckpointReceiver` — tells Dapr to redeliver.
  - `DROP`: permanent validation, signature, allowlist, schema, or tamper failure (recorded as a `SecurityIncident` + **Stream** **Halt Marker** in `CheckpointReceiver`).

### End-to-End Pub/Sub Sequence

```mermaid
sequenceDiagram
    participant Caller as "Caller"
    participant Ledger as "Ledger (ledger.py)"
    participant Store as "LedgerStorage (Two-Head)"
    participant Worker as "BackgroundWorker (registry.py)"
    participant Pub as "DaprEventPublisher / Dapr PubSub"
    participant Sub as "CheckpointReceiver / LedgerSubscriber"

    Caller->>Ledger: "append(payload, actor, notes)"
    Ledger->>Store: "append_entry(ledger_id, record) [updates write head]"
    Store-->>Ledger: "StoredLedgerEntry"
    Ledger->>Worker: "wake outbox loop (coalesced)"
    Ledger-->>Caller: "LedgerEntry (does not block on Pub/Sub)"

    loop "Wake-on-append / outbox_interval (or manual flush())"
        Worker->>Ledger: "Outbox.drain(batch_size=50, use_lease=True)"
        Ledger->>Store: "list_unpublished(ledger_id, limit=50, stream_keys, exclude)"
        Store-->>Ledger: "Round-robin FIFO wave entries"
        Ledger->>Store: "try_acquire_stream_lease(ledger_id, stream_key, worker_id)"
        Ledger->>Pub: "POST /v1.0/publish/{pubsub}/{topic}"
        alt "Publish succeeds"
            Pub-->>Ledger: "200 / 204 OK"
            Ledger->>Store: "mark_published(ledger_id, stream_key, versions)"
        else "Publish fails"
            Pub-->>Ledger: "Error / timeout"
            Note over Ledger: "Halts stream for tick; backs off to outbox_interval"
        end
    end

    Pub->>Sub: "POST {route} (CloudEvent / raw JSON)"
    alt "Verified & persisted"
        Sub-->>Pub: "{status: SUCCESS}"
    else "Transient error / version gap"
        Sub-->>Pub: "{status: RETRY}"
    else "Invalid signature / allowlist / tamper"
        Sub-->>Pub: "{status: DROP}"
    end
```

### Pub/Sub Pseudocode

```python
# Producer append (always outbox-only, src/dapr_ledger/ledger.py)
async def append(payload, actor, notes, stream_key):
    async with stream_locks.acquire(stream_key):
        version, prev_hash = verify_append_base(stream_key)
        record = sign_entry(stream_key, version, prev_hash, payload, actor, notes)
        stored = await storage.append_entry(ledger_id, record)  # updates entry + write head
        on_append(ledger_id, stream_key)  # wakes BackgroundWorker
        return to_ledger_entry(stored)

# Short-lived scripts call flush() or runtime.close(drain=True)
ok: bool = await ledger.flush()  # delegates to Outbox.drain()

# Consumer HTTP ingress (src/dapr_ledger/fastapi.py)
async def on_ledger_event(request):
    raw_bytes = read_bounded_body(request, max_event_bytes=1048576)
    result = await handler.handle_bytes(raw_bytes)
    return {"status": result.action}  # "SUCCESS" | "RETRY" | "DROP"
```

---

## 3. Producer Storage Backends (`LedgerStorage`) — Comparison Matrix

| Backend | Data Model | Outbox Storage | `append_entry` Cost ($N$ unpublished) | `mark_published` Cost ($N$ unpublished) | `list_unpublished` Query | Contention Scope During Publisher Outage | Least-Privilege / Append-Only Profile |
|---|---|---|---|---|---|---|---|
| **`DaprStateLedgerStorage`** (`dapr_state.py`) | KV keys partitioned by `ledger_id` | Immutable entries + per-stream watermark `{prefix}:pub-cursor:{ledger_id}:{stream_key}` | **$O(1)$** (`entry` + `head` only; no outbox write) | **$O(1)$** single cursor CAS (`mark_published`) | Bulk-get `head` + `pub-cursor`, round-robin `state_bulk_get` (up to `500`/batch) | **Per-Stream** only (`pub-lease` coordinates replicas; zero append-vs-drainer contention) | No DB-enforced WORM; relies on app ETag CAS |
| **`PostgresLedgerStorage`** (`postgres.py`) | Relational tables `_entries`, `_stream_heads`, `_pub_cursors`, `_snapshots` | Two-head watermark: `_stream_heads` vs `_pub_cursors` (`published_through`, `extra`, lease) | **$O(1)$** `INSERT` into `_entries` + atomic upsert on `_stream_heads` | **$O(1)$** `FOR UPDATE` watermark advance (`mark_published`) | Join O(streams) `_stream_heads` LEFT JOIN `_pub_cursors` + single `unnest` fetch | **Per-Stream** `pg_advisory_xact_lock` + lease column (zero append-vs-drainer lock contention) | `SELECT, INSERT` on `_entries`/`_snapshots`; `SELECT, INSERT, UPDATE` on heads/cursors |
| **`MongoLedgerStorage`** (`mongo.py`) | `{ledger_id}`, `{ledger_id}__snapshots`, `dapr_ledger_stream_heads`, `dapr_ledger_pub_cursors` | Two-head watermark: write-ahead `$max` head vs cursor doc (`published_through`, `extra`, lease) | **$O(1)$** write-ahead `$max` on `heads` + `insert_one` on `{ledger_id}` | **$O(1)$** CAS `update_one` on `cursors` (`mark_published`) | Read O(streams) heads + cursors + range query per behind stream | **Per-Stream** unique index + conditional lease (zero append-vs-drainer contention) | `find, insert` on ledger/snapshots; `find, insert, update` on heads/cursors |
| **`InMemoryLedgerStorage`** (`testing.py`) | `dict[ledger_id, list[dict]]` | Two-head parity: `pub_cursors` (`PublishCursor`) + `leases` | **$O(S)$** stream scan under per-stream lock | **$O(1)$** `PublishCursor.advance()` | Scan heads vs `pub_cursors` + round-robin select | **Per-Stream** `KeyedAsyncLock` | Test double only (ephemeral) |

---

## 4. Producer Storage Backend Details

### 4.1 `DaprStateLedgerStorage` ([`src/dapr_ledger/dapr_state.py`](../src/dapr_ledger/dapr_state.py))

All keys use `metadata={"partitionKey": ledger_id}`:
- `{key_prefix}:entry:{ledger_id}:{stream_key}:{version:010d}` — **immutable** **Entry** JSON (write-once; no `"published"` field; compact envelope keys `aid`, `lid`, `lmv`, `sk`, `v`, `sv`, `acr`, `act`, `n`, `ts`, `ph`, `p`, `eh`, `kid`, `alg`, `sig` with default `sv=0`, `acr=false`, and `ph=null` omitted)
- `{key_prefix}:head:{ledger_id}:{stream_key}` — `{"version": v, "entry_hash": h}`
- `{key_prefix}:streams:{ledger_id}` — JSON list of all **Stream** keys (cached in-process via `_known_streams` so steady-state appends never read it)
- `{key_prefix}:pub-cursor:{ledger_id}:{stream_key}` — `{"published_through": N}` (plus optional `"extra": [...]` for out-of-order marks, folded automatically)
- `{key_prefix}:pub-lease:{ledger_id}:{stream_key}` — `{"owner": worker_id, "expires_at": epoch_s}` (short ETag lease, 15s default TTL)
- `{key_prefix}:snapshot:{ledger_id}:{stream_key}` — latest `StreamSnapshot`

```mermaid
flowchart LR
    App["append_entry()"] -->|"/transaction (O(1))"| Entry["entry + head (immutable, no outbox key)"]
    List["list_unpublished()"] -->|"bulk_get head + pub-cursor"| Cur["pub-cursor:{stream} (~30B watermark)"]
    Lease["try_acquire_stream_lease()"] -->|"ETag CAS (15s TTL)"| LKey["pub-lease:{stream}"]
    Mark["mark_published()"] -->|"single CAS advance"| Cur
```

**How it works:**
- `append_entry()` reads `head` (and `streams` only on genesis or unseen streams) and commits `entry` + `head` in a single `/transaction` — **zero** reads or writes on `pub-cursor`, and zero `"published"` rewrites on entries.
- `mark_published(ledger_id, stream_key, versions)` accepts an `int` or `Sequence[int]` and advances `pub-cursor:{ledger}:{stream}` in a single ETag CAS (up to 10 retries) using `PublishCursor.advance()`, folding any contiguous out-of-order `"extra"` versions into `published_through`.
- `list_unpublished()` bulk-gets `head` + `pub-cursor` for the target streams (`stream_keys` minus `exclude_streams`), selects behind versions round-robin when `limit` is set, and fetches entry docs in chunks via `state_bulk_get`.
- `try_acquire_stream_lease()` is stateless on all adapters; `Outbox` caches owned leases in memory for `2/3 * ttl_seconds` so steady-state draining avoids redundant lease writes.

```python
# DaprStateLedgerStorage pseudocode
async def append_entry(ledger_id, record):
    for attempt in range(5):
        head, head_etag = state_get(head_key)
        validate_append_continuity(record.stream_key, record, head)
        ops = [
            upsert(entry_key, serialize_stored_entry(record), etag=None),  # immutable, compact keys
            upsert(head_key, {"version": record.version, "entry_hash": record.entry_hash}, etag=head_etag),
        ]
        if head is None or (ledger_id, record.stream_key) not in known_streams:
            streams, streams_etag = state_get(streams_key)
            if record.stream_key not in streams:
                ops.append(upsert(streams_key, sorted([*streams, record.stream_key]), etag=streams_etag))
        try:
            state_transaction(ops)
            known_streams.add((ledger_id, record.stream_key))
            return record
        except PreconditionFailedError:
            known_streams.discard((ledger_id, record.stream_key))
            if head_changed or attempt == 4:
                raise ConcurrentWriteError(...)

async def mark_published(ledger_id, stream_key, versions):
    for attempt in range(10):
        raw, etag = state_get(pub_cursor_key)
        updated = PublishCursor.from_raw(raw).advance(versions)
        if updated is None:
            return
        try:
            state_save(pub_cursor_key, updated.to_dict(omit_empty_extra=True), etag=etag)
            return
        except PreconditionFailedError:
            if attempt == 9: raise

async def list_unpublished(ledger_id, limit=None, stream_keys=None, exclude_streams=None):
    streams = filter_streams(stream_keys or list_stream_keys(ledger_id), exclude_streams)
    meta = chunked_bulk_get([head_key(s) for s in streams] + [pub_cursor_key(s) for s in streams])
    pairs = select_round_robin_unpublished(streams, meta, limit=limit)
    return chunked_bulk_get([entry_key(sk, v) for sk, v in pairs])
```

---

### 4.2 `PostgresLedgerStorage` ([`src/dapr_ledger/postgres.py`](../src/dapr_ledger/postgres.py))

Tables:
- `{schema}.{prefix}_entries` — `PRIMARY KEY (ledger_id, stream_key, version)`, index `(ledger_id, stream_key, version DESC)` (`SELECT, INSERT` only)
- `{schema}.{prefix}_snapshots` — `PRIMARY KEY (ledger_id, stream_key, version)` (`SELECT, INSERT` only)
- `{schema}.{prefix}_stream_heads` — `PRIMARY KEY (ledger_id, stream_key)`, updated **only by `append_entry()`** inside the same ACID transaction as `_entries` (`SELECT, INSERT, UPDATE`)
- `{schema}.{prefix}_pub_cursors` — `PRIMARY KEY (ledger_id, stream_key)`, stores `(published_through, extra, lease_owner, lease_expires_at)`, updated **only by the background worker / `flush()`** (`SELECT, INSERT, UPDATE`)

```mermaid
flowchart LR
    App["append_entry()"] -->|"pg_advisory_xact_lock(stream)"| Ent["INSERT INTO _entries + UPSERT _stream_heads"]
    Pub["mark_published()"] -->|"O(1) FOR UPDATE advance"| Cur["_pub_cursors (watermark + lease)"]
    List["list_unpublished()"] -->|"O(streams) JOIN + unnest fetch"| Ent
    List -->|"Compare head_version > published_through"| Cur
```

**How it works:**
- **Immutable audit tables:** `grant_append_only_role_sql()` keeps `_entries` and `_snapshots` strictly `SELECT, INSERT`-only while granting `SELECT, INSERT, UPDATE` (no `DELETE`) on the operational `_stream_heads` and `_pub_cursors` tables.
- Appends and background workers update separate rows in separate tables, so there is zero lock contention between producers and drainers and zero crash window.
- `try_acquire_stream_lease()` uses a single atomic `INSERT ... ON CONFLICT ... DO UPDATE ... WHERE lease expired RETURNING lease_owner`.
- `list_unpublished()` joins the two O(streams) tables, applies round-robin selection via `select_unpublished_versions()`, and fetches all requested entries in a single `JOIN unnest(...)` query.

```python
# PostgresLedgerStorage pseudocode
async def append_entry(ledger_id, record):
    async with conn.transaction():
        execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", lock_key)
        head = fetch_one("SELECT version, entry_hash FROM _entries WHERE ... ORDER BY version DESC LIMIT 1")
        validate_append_continuity(record.stream_key, record, head)
        execute("INSERT INTO _entries (...) VALUES (...)")
        execute("INSERT INTO _stream_heads (...) VALUES (...) ON CONFLICT DO UPDATE SET head_version = GREATEST(...)")

async def mark_published(ledger_id, stream_key, versions):
    async with conn.transaction():
        execute("INSERT INTO _pub_cursors (ledger_id, stream_key) VALUES (%s, %s) ON CONFLICT DO NOTHING")
        row = fetch_one("SELECT published_through, extra FROM _pub_cursors WHERE ... FOR UPDATE")
        updated = PublishCursor.from_fields(row.pt, row.extra).advance(versions)
        if updated is not None:
            execute("UPDATE _pub_cursors SET published_through=%s, extra=%s::jsonb WHERE ...")

async def list_unpublished(ledger_id, limit=None, stream_keys=None, exclude_streams=None):
    behind = fetch_all("SELECT h.stream_key, h.head_version, COALESCE(c.published_through, 0), COALESCE(c.extra, '[]') FROM _stream_heads h LEFT JOIN _pub_cursors c USING (ledger_id, stream_key) WHERE h.head_version > COALESCE(c.published_through, 0)")
    pairs = select_unpublished_versions(behind, limit=limit)
    return fetch_all("SELECT e.* FROM _entries e JOIN unnest(%s::text[], %s::integer[]) AS want ON ...")
```

---

### 4.3 `MongoLedgerStorage` ([`src/dapr_ledger/mongo.py`](../src/dapr_ledger/mongo.py))

Collections:
- `{ledger_id}` — unique index `(sk, v)` (compact **Entry** keys with default `sv=0`, `acr=false`, `ph=null` omitted; `find`, `insert` only)
- `{ledger_id}__snapshots` — unique index `(snapshot.stream_key, snapshot.version)` (`find`, `insert` only)
- `dapr_ledger_stream_heads` (configurable `heads_collection`) — one doc per stream `{ledger_id, stream_key, head_version, updated_at}`, unique index `(ledger_id, stream_key)` (`find`, `insert`, `update`)
- `dapr_ledger_pub_cursors` (configurable `cursors_collection`) — one doc per stream `{ledger_id, stream_key, published_through, extra, lease_owner, lease_expires_at}`, unique index `(ledger_id, stream_key)` (`find`, `insert`, `update`)

```mermaid
flowchart LR
    App["append_entry()"] -->|"1. Write-ahead $max head"| Heads["dapr_ledger_stream_heads (1 doc per stream)"]
    App -->|"2. insert_one (no remove needed)"| Col["{ledger_id} collection"]
    Pub["mark_published()"] -->|"CAS update_one"| Cur["dapr_ledger_pub_cursors (watermark + lease)"]
    List["list_unpublished()"] -->|"1. Compare heads vs cursors + heal stale"| Heads
    List -->|"2. Range query ($gte..$lte)"| Col
```

**How it works:**
- Requires no multi-document transactions (works on standalone MongoDB) and preserves `find, insert`-only permissions on `{ledger_id}` and `{ledger_id}__snapshots` (`grant_append_only_role_js()`).
- Because MongoDB writes span two collections without transactions, `append_entry()` does a write-ahead atomic `$max` bump on `heads_collection.head_version` before `col.insert_one(serialize_stored_entry(record))`. If a process crashes or loses a race after bumping `head_version`, `list_unpublished()` self-heals the phantom head back to the actual max version in `{ledger_id}` after `orphan_grace_seconds = 60.0`.
<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:974d319fa0c9edc9bb7374c7d235c14762f323b8c6dbb80584fbb580387ce668 -->

- Discovery walks the existing stream-head index in key order and reads publisher cursors for the selected streams. It shares the entry limit across those streams before fetching entry documents. Each flush keeps its scan position and revisits streams with more entries after giving later streams a turn. Each scan uses the heads it encounters; a concurrent append to a stream already visited can be picked up by the next flush.

<!-- /coderabbit-ai-generated:v1 -->

```python
# MongoLedgerStorage pseudocode
async def append_entry(ledger_id, record):
    head = await col.find_one({"sk": record.stream_key}, sort=[("v", -1)])
    validate_append_continuity(record.stream_key, record, head)
    await heads.update_one(
        {"ledger_id": ledger_id, "stream_key": record.stream_key},
        {"$max": {"head_version": record.version}, "$set": {"updated_at": clock()}},
        upsert=True,
    )
    try:
        await col.insert_one(serialize_stored_entry(record))
    except DuplicateKeyError:
        raise ConcurrentWriteError(...)

async def mark_published(ledger_id, stream_key, versions):
    # Up to 10 CAS retries on cursors_collection
    cur = await cursors.find_one({"ledger_id": ledger_id, "stream_key": stream_key})
    updated = PublishCursor.from_raw(cur).advance(versions)
    if updated is not None:
        await cursors.update_one(cas_filter, {"$set": updated.to_dict()})

async def list_unpublished(ledger_id, limit=None, stream_keys=None, exclude_streams=None):
    pairs = select_unpublished_versions(behind_from_heads_and_cursors, limit=limit)
    for sk, vers in grouped(pairs):
        docs = await col.find({"sk": sk, "v": {"$gte": min(vers), "$lte": max(vers)}})
        if any(v not in present for v in vers) and is_stale_head(updated_at):
            await heads.update_one({"ledger_id": ledger_id, "stream_key": sk, "head_version": head_ver}, {"$set": {"head_version": actual_max}})
```

---

### 4.4 `InMemoryLedgerStorage` ([`src/dapr_ledger/testing.py`](../src/dapr_ledger/testing.py))

Stores `self.docs: dict[str, list[dict]]`, per-stream publish cursors in `self.pub_cursors: dict[tuple[str, str], dict[str, Any]]`, and stream leases in `self.leases: dict[tuple[str, str], tuple[str, float]]`, guarded by a per-`(ledger_id, stream_key)` `KeyedAsyncLock`. Intended for unit tests and ephemeral local ledgers.

```python
# InMemoryLedgerStorage pseudocode
async def append_entry(ledger_id, record):
    async with locks.acquire((ledger_id, record.stream_key)):
        validate_append_continuity(record.stream_key, record, max_version_in_stream(docs[ledger_id]))
        docs[ledger_id].append(record)

async def mark_published(ledger_id, stream_key, versions):
    key = (ledger_id, stream_key)
    updated = PublishCursor.from_raw(pub_cursors.get(key)).advance(versions)
    if updated is not None:
        pub_cursors[key] = updated.to_dict(omit_empty_extra=True)

async def list_unpublished(ledger_id, limit=None, stream_keys=None, exclude_streams=None):
    # Filter docs where version > cursor.published_through and version not in cursor.extra
    ...
```

---

## 5. Checkpoint Receiver Storage Backends (`CheckpointStorage`)

When Dapr Pub/Sub delivers an **Entry** or **Head Attestation** to `CheckpointReceiver` ([`src/dapr_ledger/checkpoint.py`](../src/dapr_ledger/checkpoint.py)), it persists immutable **Checkpoints**, **Security Incidents**, **Halt Markers**, **Ledger Policies**, and mutable **Stream Cursors** using one of four `CheckpointStorage` adapters:

| Backend | Physical Layout | WORM / Immutability Enforcement | Cursor Concurrency | Indexing / Listing |
|---|---|---|---|---|
| **`AzureBlobCheckpointStorage`** ([`azure.py`](../src/dapr_ledger/azure.py)) | 3 containers: `checkpoints`, `incidents`, `receiver-state` | Azure Blob immutability policy + `upload_blob(..., overwrite=False, if_none_match="*")` | `if_none_match="*"` (create) or `MatchConditions.IfNotModified` with blob ETag | Native `list_blobs(name_starts_with=...)` + concurrent download (`16` workers) |
| **`FileCheckpointStorage`** ([`file_storage.py`](../src/dapr_ledger/file_storage.py)) | Append-only JSONL logs (`checkpoints.jsonl`, `incidents.jsonl`, `policies.jsonl`) + `cursors/` files | `chattr +a`-compatible `O_WRONLY \| O_APPEND`, `threading.Lock` + `fcntl.flock` + `os.fsync` | `flock` on `.cursors.lock` + SHA-256 content ETag + temp file + `os.replace` | Incremental in-memory byte-offset index (`_cp_offsets`, `_inc_offsets`, `_halt_offsets`) |
| **`DaprStateCheckpointStorage`** ([`dapr_state.py`](../src/dapr_ledger/dapr_state.py)) | Dapr State Store keys (`{prefix}:cp:...`, `cp-anchor`, `cursor`, `incident`, `halt`, `policy`) | **App-layer only** (`state_get` pre-check + `concurrency="first-write"`) | `state_save` with `concurrency="first-write"` and ETag | **Single-key JSON array CAS** (`cursors:index`, `halts:index`, `incidents:index` capped at `max_indexed_incidents=1000`) |
| **`InMemoryCheckpointStorage`** ([`testing.py`](../src/dapr_ledger/testing.py)) | In-memory dicts (`checkpoints`, `cursors`, `incidents`, `halts`, `policies`) | Dict key existence check (`BlobAlreadyExistsError`) | UUID ETag check (`PreconditionFailedError`) | In-memory dict scan |

> **Note on `DaprStateCheckpointStorage`:** Like `DaprStateLedgerStorage`, it uses `_update_index_list()` (single-key JSON array ETag CAS) for `cursors:index`, `halts:index`, and `incidents:index`, so high concurrent cursor creation or incident bursts can contend on those index keys.

```mermaid
flowchart LR
    Pub["Dapr PubSub -> POST {route}"] --> CR["CheckpointReceiver"]
    CR --> Az["AzureBlobCheckpointStorage (3 containers + if_none_match/ETag)"]
    CR --> Fs["FileCheckpointStorage (JSONL + flock + fsync + os.replace)"]
    CR --> Ds["DaprStateCheckpointStorage (ETag CAS + single-key index lists)"]
    CR --> Mem["InMemoryCheckpointStorage (unit tests)"]
```

### `CheckpointStorage` Pseudocode (`put_checkpoint_if_absent` & `put_cursor`)

```python
# AzureBlobCheckpointStorage
async def put_checkpoint_if_absent(record):
    blob.upload_blob(record.json(), overwrite=False, if_none_match="*")  # raises BlobAlreadyExistsError on 409

async def put_cursor(cursor, etag):
    if etag is None:
        blob.upload_blob(cursor.json(), overwrite=False, if_none_match="*")
    else:
        blob.upload_blob(cursor.json(), overwrite=True, etag=etag, match_condition=IfNotModified)

# FileCheckpointStorage
def put_checkpoint_if_absent_sync(record):
    with thread_lock, flock_ex(checkpoints_jsonl):
        sync_new_lines_into_offset_index()
        if key in cp_offsets: raise BlobAlreadyExistsError(...)
        offset, length = append_line_and_fsync(checkpoints_jsonl, record.json())
        cp_offsets[key] = (offset, length)

def put_cursor_sync(cursor, etag):
    with thread_lock, flock_ex(cursors_lock_file):
        existing_etag = sha256(cursor_path.read_bytes()) if cursor_path.exists() else None
        if existing_etag != etag: raise PreconditionFailedError(...)
        write_tmp_and_fsync(tmp_path, cursor.json())
        os.replace(tmp_path, cursor_path)

# DaprStateCheckpointStorage
async def put_checkpoint_if_absent(record):
    if state_get(cp_key) is not None: raise BlobAlreadyExistsError(...)
    state_save(cp_key, record, concurrency="first-write", etag=None)
    cas_advance_anchor_if_higher(cp_anchor_key, record.entry.version)
```

---

## 6. Direct-to-WORM Publishing and Scheduled Cron Verification

Small or cost-sensitive deployments can skip Azure Service Bus and an always-on `CheckpointReceiver`. In Direct-to-WORM mode (Mode B), producers swap `EventPublisher` and write signed `LedgerEntryAppendedEvent` records straight to locked WORM storage. The existing `Outbox`, per-stream leases, and `BackgroundWorker` handle retries and ordering across replicas.

You can choose from three production publishers:

- `AzureBlobWormPublisher`: writes Block Blobs to `{app_id}/{ledger_id}/{stream_key}/{version:010d}.json` with `overwrite=False` and `if_none_match="*"`. Use one container per app with a locked time-based WORM immutability policy.
- `DaprStateWormPublisher`: writes immutable keys (`{key_prefix}:{app_id}:{ledger_id}:{stream_key}:{version:010d}`) to any Dapr state store with `concurrency="first-write"`. It writes no mutable keys such as `cp-anchor`, cursors, or indexes, so it works with locked WORM stores such as `state.azure.blobstorage` v2.
- `FileWormPublisher`: appends JSON lines to a local file with `O_APPEND`, `flock`, and `fsync`. It works with `chattr +a` on Linux hosts.

Set `attest_interval=None` on producers because no live receiver consumes head attestations. A scheduled cron job inspects producer storage against WORM storage out of band:

```python
import dapr_ledger
from dapr_ledger.worm_publisher import AzureBlobWormPublisher

dapr_ledger.configure(
    storage=storage,
    signer=signer,
    publisher=AzureBlobWormPublisher(
        account_url="https://<account>.blob.core.windows.net",
        container_name="checkpoints",
    ),
    attest_interval=None,
)
```

When a write collides with an existing record (for example during a lease handover), the publisher reads the existing record back. If the signed content matches, the publisher accepts the write as idempotent (safe to repeat). If the content differs, the publisher raises `LedgerTamperedError` and does not call `mark_published`.

### Cron verifier container (`dapr-ledger-checkpoint` image)

The distroless `dapr-ledger-checkpoint` container image keeps `/app/.venv/bin/dapr-ledger-reconcile` as a second entrypoint for scheduled jobs. Pass environment variables or CLI flags to tell the job what to read and where to write watermarks:

| Question | Environment variable | CLI flag | Default or notes |
|---|---|---|---|
| Which app and ledgers to inspect | `APP_ID` or `DAPR_APP_ID`, `LEDGER_IDS` | `--app-id`, `--ledger-id` | Required |
| Which WORM store to read | `WORM_SOURCE` | `--worm-source` | `azure`, `dapr`, `jsonl`, or `receiver` |
| Where Azure WORM blobs live | `AZURE_STORAGE_ACCOUNT_URL` or `AZURE_STORAGE_CONNECTION_STRING`, `CHECKPOINTS_CONTAINER` | `--azure-account-url`, `--azure-connection-string`, `--checkpoints-container` | Container defaults to `checkpoints` |
| Where Dapr WORM keys live | `WORM_STATESTORE_NAME`, `WORM_KEY_PREFIX` | `--worm-statestore`, `--worm-key-prefix` | Defaults to `worm-statestore` and `dapr-ledger-worm` |
| Where JSONL WORM logs live | `CHECKPOINT_WORM_FILE`, `CHECKPOINT_INCIDENTS_FILE` | `--worm-jsonl`, `--incidents-jsonl` | Local file paths |
| Which producer database to read | `LEDGER_STORAGE_BACKEND` | `--storage-backend` | `postgres`, `mongo`, or `dapr` (auto-detected when DSN or URI is set) |
| Producer database connection | `POSTGRES_DSN`, `MONGO_URI` and `MONGO_DB`, or `DAPR_STATESTORE_NAME` | `--postgres-dsn`, `--mongo-uri`, `--mongo-db`, `--statestore` | Direct Postgres or Mongo needs `EXTRAS=azure,fastapi,postgres` or `mongo` at image build time |
| Where public keys live | `KEY_RESOLVER_BACKEND`, `KEY_VAULT_ALLOWED_HOSTS`, `KEY_VAULT_ALLOWED_KEY_NAMES`, `LOCAL_PUBLIC_KEY_PATH` | `--key-resolver-backend`, `--key-vault-allowed-hosts`, `--key-vault-allowed-key-names`, `--public-key-path` | `azure`, `local`, or `none` (unsigned hash-chain mode for RBAC-protected Direct-to-WORM) |
| Where the allowlist lives | `ALLOWLIST_JSON` or `ALLOWLIST_PATH`, `ALLOWED_KEY_IDS` | `--allowlist-path`, `--allowed-key-id` | Optional `ALLOWED_KEY_IDS` filters producer reads |
| How watermarks are stored | `RECONCILE_WATERMARK_BACKEND`, `WATERMARK_CONTAINER`, `RECONCILE_WATERMARK_FILE`, `WATERMARK_STATESTORE_NAME`, `WATERMARK_KEY_PREFIX` | `--watermark-backend`, `--watermark-container`, `--watermark-file`, `--watermark-statestore`, `--watermark-key-prefix` | `azure`, `file`, `dapr`, or `none`. Container defaults to `reconcile-state` |
| How alerts and replay behave | `RECONCILE_REPLAY_AHEAD`, `RECONCILE_MAX_AHEAD_AGE_SECONDS`, `RECONCILE_FAIL_ON_AHEAD`, `RECONCILE_FULL_VERIFY`, `RECONCILE_PUBLISHER_BACKEND` | `--no-replay-ahead`, `--max-ahead-age`, `--fail-on-ahead`, `--full-verify`, `--publisher-backend` | Exit code `2` on tamper, watermark mismatch, or ahead-age breach |
| How to stop a Dapr sidecar | `DAPR_SHUTDOWN_ON_EXIT` | `--shutdown-dapr-sidecar` | Set to `1` for one-shot jobs that run with `daprd` |

Direct-WORM streams always inspect signatures, hash chains, the allowlist, and per-version diffs. Pass `--full-verify` to force the same full inspection on `CheckpointRecord` streams or to bypass incremental watermarks. The default `Dockerfile` builds with `EXTRAS=azure,fastapi`, so add `postgres` or `mongo` to `--build-arg EXTRAS=...` when the cron container connects directly to those databases.

### Incremental watermarked verification

High-volume deployments with hundreds of thousands of entries per year cannot scan every historical blob on every cron tick. Enable a verification watermark (the newest inspected version and hash per stream) so each tick inspects only new data:

- Idle stream (`prod_head == watermark`): the job reads the newest producer entry, verifies the watermarked WORM record, and probes `watermark + 1` in WORM. It downloads zero older historical blobs (`< watermark`).
- Active stream (`prod_head > watermark`): the job reads producer entries from `watermark`, fetches WORM records in `(watermark, prod_head]`, probes past `prod_head`, inspects anchor continuity, and advances the watermark.
- Deep sweep (`--full-verify`): the job bypasses the incremental path, inspects every WORM record from version `1`, and cross-matches the saved watermark.

Three watermark backends are available:

- Azure Blob: set `RECONCILE_WATERMARK_BACKEND=azure` and `WATERMARK_CONTAINER=reconcile-state` (a separate non-WORM container writable only by the cron job identity). With `--worm-source azure` and `--mode verify`, the job selects `AzureBlobWormReader` (`walk_blobs` plus targeted blob point reads).
- Local JSON file: set `RECONCILE_WATERMARK_BACKEND=file` and `RECONCILE_WATERMARK_FILE=/var/lib/dapr-ledger/watermarks.json`.
- Dapr State Store: set `RECONCILE_WATERMARK_BACKEND=dapr` and `WATERMARK_STATESTORE_NAME=statestore` (with optional `WATERMARK_KEY_PREFIX`, default `dapr-ledger-wm`).

Run the commands below in your scheduled job definition:

```bash
# Frequent incremental run (for example every 10 minutes)
/app/.venv/bin/dapr-ledger-reconcile \
  --mode verify \
  --no-replay-ahead \
  --worm-source azure \
  --watermark-backend azure \
  --watermark-container reconcile-state \
  --max-ahead-age 600 \
  --json

# Periodic deep sweep (for example monthly)
/app/.venv/bin/dapr-ledger-reconcile \
  --mode verify \
  --no-replay-ahead \
  --worm-source azure \
  --watermark-backend azure \
  --watermark-container reconcile-state \
  --full-verify \
  --json
```
