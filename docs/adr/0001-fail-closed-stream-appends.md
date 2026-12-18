# Keep stream appends fail-closed and rotate WORM generations on intentional database resets

Producer storage tampering or unexpected row loss raises `LedgerTamperedError` or `LedgerRollbackError` and blocks further appends to that `stream_key`. A `Ledger` never appends onto a broken hash chain, and `CheckpointReceiver` never clears an immutable `Halt Marker` in place. When an operator intentionally resets or replaces producer storage without restoring old history, the operator starts a new WORM generation instead.

## Considered alternatives

We evaluated four alternatives for keeping writes available or avoiding recovery friction during storage incidents:

- Appending onto a tampered stream fails at `CheckpointReceiver`, which halts on `fork_detected` or `prev_hash_mismatch` and drops every subsequent entry from WORM. Appending after a rollback also creates a fork that blocks `restore_stream_from_worm`, while appending onto altered data signs tampered history.
- Appending a compensating entry reverses an earlier valid business value on an intact stream, and it cannot repair a broken hash link.
- Storing a mutable stream-epoch alias table inside producer storage puts that pointer in the same database that an attacker altered.
- Adding an un-halt flag to `CheckpointReceiver` collides with write-once WORM paths and lets a compromised receiver configuration hide real tampering.

## Consequences

These rules isolate integrity failures to one stream and define recovery for both single-stream and whole-database incidents:

- Unauthenticated Pub/Sub events never halt a stream, and runtime `SELECT, INSERT` (`find, insert`) database roles prevent application code from mutating stored entries.
- Privileged database tampering blocks only the affected `stream_key`, while other streams in the `Ledger` continue and `Epoch Cutover` keeps the same collection.
- Services that cannot fail a request during a stream halt can catch `LedgerTamperedError` and append `v1` records to a separate quarantine `Ledger`. When application queries on a new `Ledger` cannot split across stream keys, teams can opt in to ledger-scoped in-place `Chain Reset` continuation as recorded in [ADR 0004](0004-ledger-scoped-one-way-chain-reset-seal.md).
- Intentional database resets rotate `CHECKPOINTS_CONTAINER` and `INCIDENTS_CONTAINER` (or JSONL file paths) to a new WORM generation. If the replacement database is a non-empty backup, set `expected_start_versions` to `"any"` in the allowlist.
