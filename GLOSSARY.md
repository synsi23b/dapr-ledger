# dapr-ledger

Tamper-evident audit ledger and independent write-once checkpoint receiver for distributed applications.

## Language

**Ledger**:
A named collection of **Streams** owned by one application.
_Avoid_: Table, bucket, topic.

**Stream**:
One ordered, append-only sequence of **Entries** identified by a stream key inside a **Ledger**.
_Avoid_: Log, chain, sequence.

**Entry**:
A single versioned, signed (or unsigned hash-chained in Mode B with `NoopSigner`) record appended to a **Stream**, cryptographically linked to the previous **Entry**.
_Avoid_: Row, event, message.

**Compensating Entry**:
A signed **Entry** appended to an intact **Stream** to reverse or adjust the business value of an earlier valid **Entry**.
_Avoid_: Storno, rollback, undo, hotfix.

**Checkpoint**:
An immutable receipt written to write-once storage after an independent receiver verifies an **Entry**.
_Avoid_: Receipt, snapshot, record.

**Checkpoint Chain**:
The ordered sequence of **Checkpoints** for one **Stream**, where each **Checkpoint** hashes the previous **Checkpoint**.
_Avoid_: Audit trail, WORM log.

**WORM Stream**:
The authoritative set of **Checkpoints** (Mode A) or direct `LedgerEntryAppendedEvent` records (Mode B) persisted in write-once-read-many storage for a single **Stream**.
_Avoid_: Backup, archive.

**Stream Cursor**:
A mutable pointer tracking the latest accepted **Checkpoint** version and status for a **Stream**.
_Avoid_: Pointer, offset, bookmark.

**Publish Cursor**:
A mutable producer-side watermark tracking which **Entries** of a **Stream** were published to Pub/Sub or Direct-to-WORM storage.
_Avoid_: Stream Cursor, pub cursor, outbox offset, published flag.

**Stream Lease**:
A time-bounded ownership claim on one **Stream** held by a producer worker while draining unpublished **Entries**.
_Avoid_: Outbox lock, worker lock.

**Halt Marker**:
A write-once flag persisted when a **Security Incident** freezes a **Stream** against further writes.
_Avoid_: Lock, stop flag.

**Security Incident**:
An immutable record of a rejected, forged, rolled-back, or forked **Entry** detected by the receiver.
_Avoid_: Alert, error log.

**Reconciliation**:
Comparing producer **Stream** history against the authoritative **WORM Stream** to detect rollbacks, forks, or tampering and guide recovery.
_Avoid_: Sync, diff.

**Allowlist**:
The authorization policy declaring which applications, **Ledgers**, and signing keys the receiver trusts.
_Avoid_: ACL, whitelist, config.

**Stream Snapshot**:
A signed summary of a verified **Stream** head at one version, used to skip replaying older **Entries** on cold reads.
_Avoid_: Checkpoint, bookmark, cache.

**Epoch Cutover**:
Starting a fresh **Stream** at version 1 whose genesis **Entry** cryptographically anchors to the last verified **Checkpoint** of a halted **Stream**.
_Avoid_: Migration, reset, stream fork, epoch restart, roll-over.

**Chain Reset**:
An explicit opt-in **Entry** at a version above 1 with `prev_hash=null` that continues an active **Stream** in place after tampering on an opted-in **Ledger**.
_Avoid_: Silent overwrite, fork, in-place rewrite.

**Chain Reset Seal**:
A write-once **Ledger** marker that permanently locks out future **Chain Resets** once a **Ledger** starts in strict mode or transitions from opted-in to strict mode.
_Avoid_: Policy lock, opt-out toggle, reset flag.

**WORM Generation**:
An isolated write-once storage lineage started when an operator intentionally replaces or resets producer storage while keeping prior **WORM Streams** sealed.
_Avoid_: WORM reset, container wipe, epoch restart.

**Head Attestation**:
A signed summary of a producer's current **Stream** heads for one **Ledger**, sent periodically so the receiver can detect rollbacks and missing **Streams**.
_Avoid_: Heartbeat, state dump, sync message.

**Schema Version**:
An unsigned integer (`0..65535`, signed inside each **Entry** hash) identifying which Pydantic payload model version produced the **Entry** so historical and evolved **Entries** deserialize cleanly.
_Avoid_: Format version, module version, migration ID.

**Direct-to-WORM**:
A deployment mode where producer outboxes write signed (or optional unsigned hash-chained) **Entries** straight to write-once storage without a message broker or `CheckpointReceiver`.
_Avoid_: Serverless mode, brokerless mode, direct blob mode.

**Verification Watermark**:
A mutable, monotonically advancing per-**Stream** record of the newest **Entry** version and hash inspected by a scheduled cron verifier.
_Avoid_: Stream Cursor, Publish Cursor, checkpoint offset, bookmark.

**Subject**:
An identity (such as a user or operator) mapped to an opaque subject identifier and a dedicated encryption key so its personal data in **Entries** can be made unreadable without altering **Streams**.
_Avoid_: User, person, identity, PII owner.

**Crypto-Shredding**:
Destroying a **Subject**'s mapping and encryption key so all personal data encrypted for that **Subject** in **Entries** and **WORM Streams** becomes permanently unreadable while hash chains and signatures stay valid.
_Avoid_: Deletion, purge, anonymization, hard delete.
