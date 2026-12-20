# Storage Backends and Pub/Sub Architecture

This document explains how `dapr-ledger` handles Pub/Sub publishing, background retries, and consumer delivery across all **Producer Storage (`LedgerStorage`)** and **Checkpoint Storage (`CheckpointStorage`)** backends, with emphasis on why `DaprStateLedgerStorage` experiences outbox congestion when publishing fails.

---

## 1. Overview: Why `DaprStateLedgerStorage` Congests on Publisher Failure

In `DaprStateLedgerStorage` ([`src/dapr_ledger/dapr_state.py`](../src/dapr_ledger/dapr_state.py)), all unpublished **Entry** pointers for an entire **Ledger** are stored inside a **single JSON array key**:

```text
{key_prefix}:unpublished:{ledger_id}   (metadata: {"partitionKey": ledger_id})
```

Each element is `{"stream_key": "...", "version": ...}`. When Dapr Pub/Sub is healthy, `Ledger.append()` publishes inline and `mark_published()` immediately removes the pointer. When the publisher fails or slows down:

1. **Unpublished pointers accumulate in one key.** Every `append_entry()` performs `GET` (entire array + ETag) -> appends `{"stream_key", "version"}` -> `/transaction` upsert with `concurrency="first-write"` and ETag CAS (up to `max_retries = 5` on `PreconditionFailedError`).
2. **$O(N)$ payload read/write per append.** As the backlog $N$ grows, every new **Entry** on *any* **Stream** in that **Ledger** must read, serialize, and rewrite the entire $N$-item array.
3. **Ledger-wide ETag contention.** Concurrent appenders on completely unrelated **Streams**—as well as `BackgroundWorker` calling `mark_published()`—race on the same `{key_prefix}:unpublished:{ledger_id}` ETag, causing retries and eventual `ConcurrentWriteError`.
4. **$O(N^2)$ total transfer on recovery.** `Ledger.retry_unpublished()` publishes **Entries** sequentially and calls `mark_published()` after each one. Each `mark_published()` runs `_update_index_list()`, which reads, filters, and CAS-writes the entire remaining array again: $\sum_{k=1}^{N} k = O(N^2)$ bytes transferred.

---

## 2. How Pub/Sub Is Handled End-to-End

### Producer Write & Inline Publish (`ledger.py`, `publisher.py`)
- `Ledger.append()` ([`src/dapr_ledger/ledger.py`](../src/dapr_ledger/ledger.py)) acquires a per-**Stream** `KeyedAsyncLock`, verifies head continuity, computes the JCS + SHA-256 `entry_hash` and `ES256` signature, and calls `storage.append_entry(ledger_id, record)` so the **Entry** is durably persisted and queued in the **Outbox**.
- It then immediately attempts an inline publish via `DaprEventPublisher.publish(topic, event)` ([`src/dapr_ledger/publisher.py`](../src/dapr_ledger/publisher.py)) -> `POST /v1.0/publish/{pubsub}/{topic}` (optionally passing `ordering_metadata_key` = `{app_id}/{ledger_id}/{stream_key}`). `NullPublisher` is a no-op for local or publish-disabled setups.
- If `publish()` succeeds, `Ledger.append()` calls `storage.mark_published(ledger_id, stream_key, version)`.
- If `publish()` or `mark_published()` raises any `Exception`, `Ledger.append()` logs `"Deferred publish..."` and **still returns the `LedgerEntry`** (at-least-once outbox pattern).

### Background Retry & Head Attestations (`registry.py`, `ledger.py`)
- `LedgerRuntime` ([`src/dapr_ledger/registry.py`](../src/dapr_ledger/registry.py)) auto-starts `BackgroundWorker` with defaults `outbox_interval=5.0`s, `attest_interval=300.0`s, and `run_on_start=True`.
- The **Outbox** loop calls `Ledger.retry_unpublished(batch_size=200)`:
  - Loops calling `storage.list_unpublished(ledger_id, limit=batch_size + len(failed))`.
  - For each **Entry** not in the in-run `failed` set: builds `LedgerEntryAppendedEvent`, calls `publisher.publish()`, then calls `storage.mark_published()`.
  - On error, adds `(stream_key, version)` to `failed` so later **Entries** in the same tick are still attempted; stops when fewer than `query_limit` docs are returned or `0` new **Entries** were attempted.
- The attestation loop calls `Ledger.publish_head_attestation(max_streams_per_event=500)` directly to Pub/Sub (fire-and-forget; bypasses the **Outbox**).

### Consumer Ingress & Delivery Semantics (`fastapi.py`, `subscriber.py`, `checkpoint.py`)
- `mount_dapr_pubsub` ([`src/dapr_ledger/fastapi.py`](../src/dapr_ledger/fastapi.py)) registers `GET /dapr/subscribe` and `POST {route}` with optional `dapr-api-token` HMAC verification and `DEFAULT_MAX_EVENT_BYTES` (`1024 * 1024`, 1 MiB) request body limit.
- Both `LedgerSubscriber` ([`src/dapr_ledger/subscriber.py`](../src/dapr_ledger/subscriber.py)) and `CheckpointReceiver` ([`src/dapr_ledger/checkpoint.py`](../src/dapr_ledger/checkpoint.py)) return a `action` mapped to `{"status": "SUCCESS" | "RETRY" | "DROP"}`:
  - `SUCCESS`: verified and accepted (or idempotent duplicate **Checkpoint**, or ignored **Head Attestation** on `LedgerSubscriber`).
  - `RETRY`: transient errors (`StorageUnavailableError`, `PreconditionFailedError`, `KeyResolutionTransientError`) or out-of-order version gap deferral in `CheckpointReceiver` — tells Dapr to redeliver.
  - `DROP`: permanent validation, signature, allowlist, schema, or tamper failure (recorded as a `SecurityIncident` + **Stream** **Halt Marker** in `CheckpointReceiver`).

### End-to-End Pub/Sub Sequence

```mermaid
sequenceDiagram
    participant Caller as "Caller"
    participant Ledger as "Ledger (ledger.py)"
    participant Store as "LedgerStorage (Outbox)"
    participant Pub as "DaprEventPublisher / Dapr PubSub"
    participant Worker as "BackgroundWorker (registry.py)"
    participant Sub as "CheckpointReceiver / LedgerSubscriber"

    Caller->>Ledger: "append(payload, actor, notes)"
    Ledger->>Store: "append_entry(ledger_id, record) [queued in outbox]"
    Store-->>Ledger: "StoredLedgerEntry"
    Ledger->>Pub: "POST /v1.0/publish/{pubsub}/{topic}"

    alt "Inline publish succeeds"
        Pub-->>Ledger: "200 / 204 OK"
        Ledger->>Store: "mark_published(ledger_id, stream_key, version)"
        Ledger-->>Caller: "LedgerEntry"
    else "Inline publish fails"
        Pub-->>Ledger: "Error / timeout"
        Note over Ledger: "Logs 'Deferred publish...' and returns LedgerEntry"
        Ledger-->>Caller: "LedgerEntry"
        loop "Every outbox_interval (default 5.0s)"
            Worker->>Ledger: "retry_unpublished(batch_size=200)"
            Ledger->>Store: "list_unpublished(ledger_id, limit=200+failed)"
            Store-->>Ledger: "Unpublished entries"
            Ledger->>Pub: "POST /v1.0/publish/{pubsub}/{topic}"
            Pub-->>Ledger: "200 / 204 OK"
            Ledger->>Store: "mark_published(ledger_id, stream_key, version)"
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
# Producer inline append + publish (src/dapr_ledger/ledger.py)
async def append(payload, actor, notes, stream_key):
    async with stream_locks.acquire(stream_key):
        version, prev_hash = verify_append_base(stream_key)
        record = sign_entry(stream_key, version, prev_hash, payload, actor, notes)
        stored = await storage.append_entry(ledger_id, record)  # durable + outbox
        try:
            await publisher.publish(topic_name, build_event(stored))
            await storage.mark_published(ledger_id, stream_key, stored.version)
        except Exception as exc:
            logger.warning("Deferred publish for %s v%s: %s", stream_key, stored.version, exc)
        return to_ledger_entry(stored)

# BackgroundWorker outbox drain (src/dapr_ledger/ledger.py)
async def retry_unpublished(batch_size=200):
    retried, failed = 0, set()
    while True:
        query_limit = batch_size + len(failed)
        docs = await storage.list_unpublished(ledger_id, limit=query_limit)
        if not docs:
            break
        attempted = 0
        for doc in docs:
            key = (doc.stream_key, doc.version)
            if key in failed:
                continue
            attempted += 1
            try:
                await publisher.publish(topic_name, build_event(doc))
                await storage.mark_published(ledger_id, doc.stream_key, doc.version)
                retried += 1
            except Exception:
                failed.add(key)  # skip in this tick, continue remaining docs
        if len(docs) < query_limit or attempted == 0:
            break
    return retried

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
| **`DaprStateLedgerStorage`** (`dapr_state.py`) | KV keys partitioned by `ledger_id` | Single JSON array key `{prefix}:unpublished:{ledger_id}` | **$O(N)$** read + CAS write in `/transaction` | **$O(N)$** read + CAS write via `_update_index_list` (**$O(N^2)$** drain) | Read full array + chunked `state_bulk_get` (up to `500`/batch) | **Ledger-wide** ETag lock across all **Streams** and `BackgroundWorker` | No DB-enforced WORM; relies on app ETag CAS |
| **`PostgresLedgerStorage`** (`postgres.py`) | Relational tables `_entries`, `_published`, `_snapshots` | Anti-join: rows in `_entries` absent from `_published` | **$O(1)$** `INSERT` into `_entries` | **$O(1)$** `INSERT ... ON CONFLICT DO NOTHING` into `_published` | `LEFT JOIN ... WHERE p.version IS NULL ORDER BY stream_key, version LIMIT ...` | **Per-Stream** `pg_advisory_xact_lock` only (zero cross-**Stream** contention) | `SELECT, INSERT` only (`grant_append_only_role_sql`) |
| **`MongoLedgerStorage`** (`mongo.py`) | Collection `{ledger_id}`, `{ledger_id}__snapshots`, `dapr_ledger_outbox` | One small pointer doc per unpublished **Entry** in `dapr_ledger_outbox` | **$O(1)$** write-ahead outbox `insert_one` + entry `insert_one` | **$O(1)$** `delete_many` on `{ledger_id, stream_key, version}` | Indexed `outbox.find({ledger_id})` + per-pointer `find_one` | **Per-Stream** unique index `(stream_key, version)` (zero cross-**Stream** contention) | `find, insert` on ledger; `find, insert, remove` on outbox (`grant_append_only_role_js`) |
| **`InMemoryLedgerStorage`** (`testing.py`) | `dict[ledger_id, list[dict]]` | Inline `"published": False` flag on each dict | **$O(S)$** stream scan under per-stream lock | **$O(E)$** linear scan of ledger list | **$O(E)$** linear scan + sort | **Per-Stream** `KeyedAsyncLock` | Test double only (ephemeral) |

---

## 4. Producer Storage Backend Details

### 4.1 `DaprStateLedgerStorage` ([`src/dapr_ledger/dapr_state.py`](../src/dapr_ledger/dapr_state.py))

All keys use `metadata={"partitionKey": ledger_id}`:
- `{key_prefix}:entry:{ledger_id}:{stream_key}:{version:010d}` — **Entry** JSON + `"published": false/true`
- `{key_prefix}:head:{ledger_id}:{stream_key}` — `{"version": v, "entry_hash": h}`
- `{key_prefix}:streams:{ledger_id}` — JSON list of all **Stream** keys (same single-key CAS pattern when onboarding new **Streams**)
- `{key_prefix}:unpublished:{ledger_id}` — **single JSON list** of `{"stream_key", "version"}`
- `{key_prefix}:snapshot:{ledger_id}:{stream_key}` — latest `StreamSnapshot`

```mermaid
flowchart TD
    WA["Writer A (Stream 1): append_entry()"] -->|"1. GET unpublished + ETag"| UKey["Single Key: {prefix}:unpublished:{ledger_id} (N items)"]
    WB["Writer B (Stream 2): append_entry()"] -->|"1. GET unpublished + ETag"| UKey
    BG["BackgroundWorker: mark_published()"] -->|"1. GET unpublished + ETag"| UKey

    UKey -->|"2. All race on same ETag"| CAS["3. /transaction or state_save (first-write CAS, max_retries=5)"]
    CAS -->|"ETag mismatch (409/412)"| Retry["Retry loop -> ConcurrentWriteError after 5 failures"]
    CAS -->|"Success: rewrites entire N-item array"| Amp["O(N) per op / O(N^2) total transfer to drain N entries"]
```

**How it works:**
- `append_entry()` reads `head`, `streams`, and `unpublished` with their ETags, appends the new pointer to the `unpublished` list, and executes a single Dapr `/transaction` upserting `entry`, `head`, `unpublished`, and (if new) `streams`. Up to `max_retries = 5` on `PreconditionFailedError`.
- `mark_published()` first sets `doc["published"] = True` on the entry key (up to 5 CAS retries), then calls `_update_index_list()` on `{prefix}:unpublished:{ledger_id}` to read, filter out `(stream_key, version)`, and save the entire list (up to 5 CAS retries).
- `list_unpublished()` reads the full `unpublished` array, deduplicates and sorts `(stream_key, version)` pairs, and fetches entries via `state_bulk_get` in chunks of `min(500, max(limit, 64))` (or `_BULK_GET_CHUNK_SIZE = 500` when `limit is None`).

```python
# DaprStateLedgerStorage pseudocode
async def append_entry(ledger_id, record):
    for attempt in range(5):
        head, head_etag = state_get(head_key)
        validate_append_continuity(record.stream_key, record, head)
        streams, streams_etag = state_get(streams_key)
        unpub, unpub_etag = state_get(unpublished_key)       # O(N) read
        unpub.append({"stream_key": record.stream_key, "version": record.version})
        ops = [
            upsert(entry_key, {**record, "published": False}, etag=None),
            upsert(head_key, {"version": record.version, "entry_hash": record.entry_hash}, etag=head_etag),
            upsert(unpublished_key, unpub, etag=unpub_etag), # O(N) write, ledger-wide ETag
        ]
        if record.stream_key not in streams:
            ops.append(upsert(streams_key, sorted([*streams, record.stream_key]), etag=streams_etag))
        try:
            state_transaction(ops)
            return record
        except PreconditionFailedError:
            if head_changed or attempt == 4:
                raise ConcurrentWriteError(...)

async def mark_published(ledger_id, stream_key, version):
    cas_set_field(entry_key, "published", True, max_retries=5)
    # _update_index_list: reads entire array, filters 1 item, CAS-writes entire array
    for attempt in range(5):
        unpub, etag = state_get(unpublished_key)             # O(N) read
        filtered = [x for x in unpub if (x["stream_key"], x["version"]) != (stream_key, version)]
        if len(filtered) == len(unpub):
            return
        try:
            state_save(unpublished_key, filtered, etag=etag) # O(N) write
            return
        except PreconditionFailedError:
            if attempt == 4: raise

async def list_unpublished(ledger_id, limit=None):
    unpub, _ = state_get(unpublished_key)
    keys = [entry_key(x["stream_key"], x["version"]) for x in sorted_unique(unpub)]
    return chunked_bulk_get(keys, chunk_size=min(500, max(limit, 64)), filter_published_false=True)
```

---

### 4.2 `PostgresLedgerStorage` ([`src/dapr_ledger/postgres.py`](../src/dapr_ledger/postgres.py))

Tables:
- `{schema}.{prefix}_entries` — `PRIMARY KEY (ledger_id, stream_key, version)`, index `(ledger_id, stream_key, version DESC)`
- `{schema}.{prefix}_published` — `PRIMARY KEY (ledger_id, stream_key, version)`, `FOREIGN KEY` to `_entries`
- `{schema}.{prefix}_snapshots` — `PRIMARY KEY (ledger_id, stream_key, version)`

```mermaid
flowchart LR
    App["append_entry()"] -->|"pg_advisory_xact_lock(stream)"| Ent["INSERT INTO _entries"]
    Pub["mark_published()"] -->|"O(1) INSERT ON CONFLICT DO NOTHING"| Ptbl["INSERT INTO _published"]
    List["list_unpublished()"] -->|"LEFT JOIN ... WHERE p.version IS NULL"| Ent
    List -->|"Anti-join"| Ptbl
```

**How it works:**
- **Append-only role capable:** `grant_append_only_role_sql()` grants only `SELECT` and `INSERT` (no `UPDATE` or `DELETE`).
- `append_entry()` acquires a per-**Stream** transaction advisory lock (`hashtextextended("{schema}/{prefix}/{ledger_id}/{stream_key}", 0)`), checks the stream head, and executes `INSERT INTO _entries`. It never touches any outbox table or other **Streams**, so publisher outages cause **zero write congestion**.
- `mark_published()` executes an $O(1)$ idempotent `INSERT INTO _published ... ON CONFLICT DO NOTHING`.
- **Trade-off:** `list_unpublished()` runs a `LEFT JOIN _published p USING (ledger_id, stream_key, version) WHERE e.ledger_id = %s AND p.version IS NULL ORDER BY e.stream_key ASC, e.version ASC LIMIT %s`. Scan cost scales with total entries in the **Ledger**, though returned rows are bounded by `LIMIT`.

```python
# PostgresLedgerStorage pseudocode
async def append_entry(ledger_id, record):
    async with conn.transaction():
        execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", f"{schema}/{prefix}/{ledger_id}/{record.stream_key}")
        head = fetch_one("SELECT version, entry_hash FROM _entries WHERE ledger_id=%s AND stream_key=%s ORDER BY version DESC LIMIT 1")
        validate_append_continuity(record.stream_key, record, head)
        execute("INSERT INTO _entries (...) VALUES (...)")  # O(1), no outbox touch

async def mark_published(ledger_id, stream_key, version):
    execute("INSERT INTO _published (ledger_id, stream_key, version) VALUES (%s, %s, %s) ON CONFLICT DO NOTHING")

async def list_unpublished(ledger_id, limit=None):
    return fetch_all(
        "SELECT e.* FROM _entries e LEFT JOIN _published p USING (ledger_id, stream_key, version) "
        "WHERE e.ledger_id = %s AND p.version IS NULL ORDER BY e.stream_key ASC, e.version ASC LIMIT %s"
    )
```

---

### 4.3 `MongoLedgerStorage` ([`src/dapr_ledger/mongo.py`](../src/dapr_ledger/mongo.py))

Collections:
- `{ledger_id}` — unique index `(stream_key, version)` (`find`, `insert` only)
- `{ledger_id}__snapshots` — unique index `(snapshot.stream_key, snapshot.version)` (`find`, `insert` only)
- `dapr_ledger_outbox` (configurable `outbox_collection`) — one small pointer doc `{ledger_id, stream_key, version, entry_hash, created_at}` per unpublished **Entry**; unique index `(ledger_id, stream_key, version, entry_hash)` and index `(ledger_id, stream_key, version)` (`find`, `insert`, `remove`)

```mermaid
flowchart LR
    App["append_entry()"] -->|"1. Write-ahead pointer"| Out["dapr_ledger_outbox (1 doc per entry)"]
    App -->|"2. insert_one (delete pointer on DuplicateKeyError)"| Col["{ledger_id} collection"]
    Pub["mark_published()"] -->|"delete_many({ledger_id, stream_key, version})"| Out
    List["list_unpublished()"] -->|"1. find({ledger_id}) sorted"| Out
    List -->|"2. find_one + orphan GC (60s grace)"| Col
```

**How it works:**
- Requires no multi-document transactions and no `update` permission (`grant_append_only_role_js()`).
- Because each unpublished **Entry** has its own independent pointer document, both `append_entry()` and `mark_published()` are $O(1)$ with **zero cross-Stream contention** during publisher outages.
- `list_unpublished()` reads sorted outbox pointers in pages, point-fetches each **Entry** from `{ledger_id}`, and self-heals stale orphan pointers (after `orphan_grace_seconds = 60.0`) or `entry_hash` mismatches from lost concurrent-write races.

```python
# MongoLedgerStorage pseudocode
async def append_entry(ledger_id, record):
    head = await col.find_one({"stream_key": record.stream_key}, sort=[("version", -1)])
    validate_append_continuity(record.stream_key, record, head)
    ptr = {"ledger_id": ledger_id, "stream_key": record.stream_key, "version": record.version, "entry_hash": record.entry_hash}
    await outbox.insert_one({**ptr, "created_at": clock()})   # write-ahead pointer
    try:
        await col.insert_one(record)                         # immutable insert
    except DuplicateKeyError:
        await outbox.delete_one(ptr)
        raise ConcurrentWriteError(...)

async def mark_published(ledger_id, stream_key, version):
    await outbox.delete_many({"ledger_id": ledger_id, "stream_key": stream_key, "version": version})

async def list_unpublished(ledger_id, limit=None):
    for ptr in outbox.find({"ledger_id": ledger_id}, sort=[("stream_key", 1), ("version", 1)], limit=limit):
        doc = await col.find_one({"stream_key": ptr.stream_key, "version": ptr.version})
        if doc is None and (now - ptr.created_at) >= orphan_grace_seconds:
            await outbox.delete_one(ptr)  # GC orphan pointer
        elif doc and doc.entry_hash != ptr.entry_hash:
            await outbox.delete_one(ptr)  # GC losing fork pointer
        elif doc:
            yield doc
```

---

### 4.4 `InMemoryLedgerStorage` ([`src/dapr_ledger/testing.py`](../src/dapr_ledger/testing.py))

Stores `self.docs: dict[str, list[dict]]` with an inline `"published": False/True` field on each entry dict, guarded by a per-`(ledger_id, stream_key)` `KeyedAsyncLock`. Intended for unit tests and ephemeral local ledgers.

```python
# InMemoryLedgerStorage pseudocode
async def append_entry(ledger_id, record):
    async with locks.acquire((ledger_id, record.stream_key)):
        validate_append_continuity(record.stream_key, record, max_version_in_stream(docs[ledger_id]))
        docs[ledger_id].append({**record, "published": False})

async def mark_published(ledger_id, stream_key, version):
    for doc in docs.get(ledger_id, []):
        if doc["stream_key"] == stream_key and doc["version"] == version:
            doc["published"] = True; return

async def list_unpublished(ledger_id, limit=None):
    matches = sorted([d for d in docs[ledger_id] if d["published"] is False], key=(stream_key, version))
    return matches[:limit]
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

async def put_cursor(cursor, etag):
    if etag is None and state_get(cursor_key) is not None:
        raise PreconditionFailedError(...)
    _update_index_list(cursors_index_key, add_if_missing=cursor_key)  # single-key CAS
    state_save(cursor_key, cursor, concurrency="first-write", etag=etag)
```
