# dapr-ledger: security review

**Scope:** all of `src/dapr_ledger` (about 3.5k LOC), the reference server, the Dockerfile, the Dapr components and the CI workflows, originally reviewed at commit `76ed7a5`.
**Assumption:** the pub/sub broker keeps message integrity.
**Threat actors considered:**
- **DB attacker:** can write to the producer's DB or state store, but has no signing key. This is the actor the ledger exists to catch.
- **Co-tenant producer:** a legitimate producer on the shared `ledger-entries` topic.
- **Network attacker:** can reach the receiver over the network.
- **Receiver-state attacker:** can write to the receiver's mutable storage.

## Summary

| # | Sev | Finding | Actor |
|---|-----|---------|-------|
| H1 | High | The receiver halts a stream **before** it checks the signature | Co-tenant producer, network attacker |
| H2 | High | "Safe" reads miss rollback, truncation and deletion | DB attacker |
| H3 | High | Reads never check `app_id` / `ledger_id` / `stream_key`, so one chain can be swapped for another | DB attacker |
| M1 | Med | ECDSA signature malleability lets anyone halt a stream | Anyone who can publish |
| M2 | Med | Normal pub/sub behaviour (out-of-order or lost messages) halts streams or stalls them silently | None (normal operation) |
| M3 | Med | Insecure defaults in the library and the reference server | Network attacker |
| M4 | Med | The hash covers the *schema-normalized* payload, not the stored bytes | DB attacker |
| M5 | Med | Receiver cursors can be reset, which allows a silent new start (re-genesis) | Receiver-state attacker |
| L1–L7 | Low | JCS edge cases, incident flooding, identifier hygiene, truncated key IDs, read-API authorization, supply chain | various |

---

## High

### H1: Stream halt happens before authentication

> [!NOTE]
> **Status: fixed.** Authentication (version/algorithm, then the allowlist mapping `app_id` to its own `key_ids`, then the signature) now runs before any stream state is touched. Only validly signed conflicts halt a stream; everything else becomes a non-halting incident with a size-capped raw event. Per-app keys are the producer authentication. Tests are in [tests/test_hardening.py](tests/test_hardening.py).

Originally, failures in [src/dapr_ledger/checkpoint.py](src/dapr_ledger/checkpoint.py) called `_drop_with_incident(...)` with the default `halt_stream=True`:
- `unsupported_event_version_or_algorithm`
- `missing_actor_or_notes`
- `unauthorized_*`
- `signature_invalid`
- `unknown_signing_key`

All of them happened **before or instead of** a successful signature check. The `app_id/ledger_id/stream_key` that got halted came straight from the unauthenticated event. A halt is permanent: every later legitimate event becomes `stream_halted`, and an operator has to fix it by hand.

Even if the broker keeps integrity, two attackers could still do this:
- **Every producer on the shared topic.** Producer A could halt producer B's streams with an unsigned event.
- **Anyone who can reach port 8000** when `APP_API_TOKEN` is unset (previously the default in [src/dapr_ledger/reference/app.py](src/dapr_ledger/reference/app.py)). This skips the pub/sub entirely.

**Fix:**
- Only halt on events that are **validly signed by a key allowlisted for that `app_id`**. That covers equivocation, `prev_hash` conflicts and conflicting duplicates. Record unauthenticated garbage as a non-halting incident, and rate-limit it.
- Make `APP_API_TOKEN` mandatory unless an explicit dev flag is set.

### H2: Safe reads do not detect rollback or truncation

> [!NOTE]
> **Status: mitigated.** There is now an in-process high-water mark (`LedgerRollbackError`, and `append()` refuses to write on top of a rolled-back head), plus a signed periodic Head Attestation that the receiver checks (`rollback_detected` / `fork_detected`). The freshness limit is documented in [README.md](README.md). Tests are in [tests/test_rollback.py](tests/test_rollback.py).

`get_latest()` / `get_history()` ([src/dapr_ledger/ledger.py](src/dapr_ledger/ledger.py)) only prove that the stored prefix is internally consistent. A DB attacker can:
- delete the last *k* entries, or
- rewind the Dapr `head` key ([src/dapr_ledger/dapr_state.py](src/dapr_ledger/dapr_state.py)), or
- delete the whole stream (the read then returns `None`).

Reads then return an older, validly signed state. For a config or permission ledger, that is the most valuable attack: it can re-enable a flag that was turned off, or restore a revoked grant. Only the receiver knows the true head, and nothing on the producer side asks it.

**Detection after the fact does work** (verified in [tests/test_rollback.py](tests/test_rollback.py)). The next append re-uses a version number that is already checkpointed with a different hash. The receiver then records an incident and halts the stream. The remaining gaps were:
- **Window:** from the rollback to the next append, reads return the old state with no signal anywhere. If that stream is never written again, nothing ever detects it.
- **Producer stays unaware:** it keeps appending on the forked chain, and those entries verify locally while the receiver drops them as `stream_halted`.
- **Misleading label:** the incident was named like a duplicate-delivery problem (`conflicting_duplicate_version`), even though it is real evidence of a fork or rollback.
- **No protection on the read path:** in that window, the application acts on the stale value.

**Fix:**
- Add an in-process monotonic high-water mark outside the DB (`LedgerRollbackError`) and periodic signed Head Attestations (`publish_head_attestation()`).
- Document clearly that `get_latest()` gives integrity, **not freshness or completeness**.

### H3: Missing context binding on read

> [!NOTE]
> **Status: fixed.** `verify_chain(expected_app_id=, expected_ledger_id=, expected_stream_key=)` marks any entry whose own fields differ as `context_mismatch:<field>`. `Ledger` always passes them, and the `default_*` fallbacks are removed. Tests are in [tests/test_hardening.py](tests/test_hardening.py).

`verify_chain` hashed the document's **own** `app_id`, `ledger_id` and `stream_key` ([src/dapr_ledger/verification.py](src/dapr_ledger/verification.py)). It never checked that they equaled the ledger or stream that was requested. Two concrete swaps:
- **Mongo** (one collection per ledger): copy `staging` documents into the `prod` collection. `prod.get_latest()` returns the staging payload as "valid".
- **Dapr state** (the key path holds the identity, not the document): copy stream A's entries and head under stream B's keys. Reads of B return A's payload as valid.

The same applies to any two ledgers that share a signer, which is the normal setup (one key per app).

**Fix:** in `verify_chain`, require `doc.app_id == expected_app_id`, `doc.ledger_id == expected_ledger_id` and `doc.stream_key == expected_stream_key`. Mark the entry tampered otherwise. Remove the `default_*` fallbacks: a missing field counts as tampering.

## Medium

### M1: ECDSA malleability turns into a halt

> [!NOTE]
> **Status: fixed.** Equivalence now ignores the signature bytes. A real conflict is reported as `fork_detected:vN`, and a missing checkpoint as `checkpoint_missing_for_known_version:vN`. Tests are in [tests/test_rollback.py](tests/test_rollback.py).

For any valid signature `(r, s)`, the pair `(r, n−s)` is also valid. `_entries_equivalent` compared `signature` byte for byte ([src/dapr_ledger/checkpoint.py](src/dapr_ledger/checkpoint.py)). So anyone who could see and re-publish an event could send the malleated copy. It passed signature verification and then halted the stream as `conflicting_duplicate_version`. If the malleated copy won the race, the *legitimate* event was the one flagged.

**Fix:**
- Decide equivalence on `entry_hash` plus canonical entry plus `key_id` only, never on the signature bytes.

### M2: Delivery semantics vs. the state machine

> [!NOTE]
> **Status: fixed.** Unpinned streams now require `v1` by default (`"any"` in `expected_start_versions` opts in to mid-stream starts, which require non-null `prev_hash`). Stuck entry gaps and Head Attestation lag emit a deduplicated non-halting `version_gap_timeout` incident after `gap_timeout_seconds` (default `60.0`, `GAP_TIMEOUT_SECONDS`) while keeping `RETRY` active; [dapr/components/resiliency.yaml](dapr/components/resiliency.yaml) bumps `maxRetries` to 10 so retries exceed the timeout. `DaprEventPublisher` accepts `ordering_metadata_key` (`SessionId` / `partitionKey`) for per-stream broker ordering. Tests are in [tests/test_delivery_semantics.py](tests/test_delivery_semantics.py).

- **Out-of-order delivery:** with no start pin, the first event seen for a stream became genesis ([src/dapr_ledger/checkpoint.py](src/dapr_ledger/checkpoint.py)). If v2 arrived before v1, the stream started at v2 and v1 then halted it. Redis Streams with several consumers, and Service Bus without sessions, do not guarantee order. `maxConcurrentHandlers: 4` makes this more likely.
- **Lost messages:** a gap returns `RETRY` (originally 5 retries in [dapr/components/resiliency.yaml](dapr/components/resiliency.yaml)). After that the message goes to the DLQ, and **every later event also retries into the DLQ forever**. No incident was ever raised. Suppressing a single message therefore silenced the witness for that stream.

**Fix:**
- Make "unpinned → v1 required" the default, with explicit opt-in (`"any"` or numeric pin) for other start versions.
- Raise an incident when a gap or lag is older than a time limit.
- Support and document per-stream ordering via sessions or partition keys.

### M3: Insecure defaults

> [!NOTE]
> **Status: fixed.** `AllowlistPolicy.from_env()` is now strict, and the permissive variant is `from_env_insecure_dev()`. There is a Key Vault `allowed_vault_hosts` option. The reference server refuses memory storage, dev auth modes and a missing `APP_API_TOKEN` unless `DAPR_LEDGER_INSECURE_DEV=1` is set. The hard-coded secret is gone; header trust moved to an explicit `insecure-headers` mode. `READ_ROLE` is enforced (L6), there is a 1 MiB body limit and `/incidents?limit` is capped at 1000 (part of L2), and the container runs as non-root ([Dockerfile](Dockerfile)). Tests are in [tests/test_reference_app.py](tests/test_reference_app.py) and [tests/test_hardening.py](tests/test_hardening.py).

- `AllowlistPolicy.from_env()` previously fell back to `allow_all_local=True` when the environment was empty ([src/dapr_ledger/checkpoint.py](src/dapr_ledger/checkpoint.py)). The README production example used this together with `AzureKeyVaultKeyResolver`, which accepted **any https host** in `key_id` ([src/dapr_ledger/azure.py](src/dapr_ledger/azure.py)). The result was SSRF from the receiver, plus key material controlled by the attacker if any host answered.
- The reference server defaulted to ([src/dapr_ledger/reference/auth.py](src/dapr_ledger/reference/auth.py), [src/dapr_ledger/reference/config.py](src/dapr_ledger/reference/config.py)):
  - `AUTH_MODE=local`, trusting raw `X-Actor` or `X-MS-CLIENT-PRINCIPAL` headers and using a hard-coded HS256 secret
  - `memory` storage, so a restart wiped the cursors and any version was accepted as a new genesis
  - no app token, binding `0.0.0.0`, running as root in the container

**Fix:**
- Fail closed: make `from_env()` strict, and rename the permissive variant to `from_env_insecure_dev()`.
- Give the Key Vault resolver a host allowlist.
- Refuse to start with dev auth, `memory` storage or no `APP_API_TOKEN` unless `DAPR_LEDGER_INSECURE_DEV=1` is set.
- Add `USER` to [Dockerfile](Dockerfile).

### M4: Hashing schema-normalized data

> [!NOTE]
> **Status: fixed.** `verify_chain()` now hashes the raw stored `payload` exactly as written, running `schema.model_validate()` separately as a non-cryptographic check. Extra or type-coerced fields in storage fail hash verification (`entry_hash_mismatch`), while adding optional default fields to schemas preserves verification of historical entries. Tests are in [tests/test_hardening.py](tests/test_hardening.py).
When `schema=` is set, `verify_chain` hashes `schema.model_validate(raw).model_dump()` instead of the stored payload ([src/dapr_ledger/verification.py](src/dapr_ledger/verification.py)). A stored document can therefore carry extra keys or coerced types (`"false"` instead of `false`) and still verify as `valid`. The typed return value hides this, but:
- raw consumers, `list_streams()` and `verify_all().payload` show the modified data;
- schema evolution, such as a new field with a default, makes **every old entry fail verification**.

**Fix:** hash the raw stored `payload` exactly as written. Run schema validation as a separate, non-cryptographic check.

### M5: Receiver cursor integrity

> [!NOTE]
> **Status: fixed.** When a cursor is missing or stale/rewound behind WORM (`_fast_forward_stale_cursor`), the receiver probes WORM checkpoints (`1`, `entry.version - 1`, `entry.version`, `pinned`, `cursor.last_version + 1`, or `head.version` in attestation checks), scans forward to the contiguous tip (`_MAX_WORM_RECOVERY_SCAN = 10_000`), and advances the cursor before applying the state machine or reporting a fork/rollback. Replaying an older version after cursor loss restores the cursor to the true WORM tip rather than rewinding it. Note: `DaprStateCheckpointStorage` retains a pre-check before `first-write` because some Dapr state stores (e.g. `state.redis`) ignore `first-write` when no ETag is supplied. Tests are in [tests/test_hardening.py](tests/test_hardening.py).
Cursors live in the **mutable** `receiver-state` container, and nothing reconciles them with the WORM checkpoints. If a cursor is deleted, the next event goes through `_handle_empty_stream`. That event becomes a new genesis with `prev_checkpoint_hash=None` at any version, as long as that version's checkpoint blob does not exist yet.

There are also races:
- The stream lock is per process, so several replicas only have ETags to protect them.
- `DaprStateCheckpointStorage.put_checkpoint_if_absent` and `put_cursor(etag=None)` do get-then-save, which is not atomic ([src/dapr_ledger/dapr_state.py](src/dapr_ledger/dapr_state.py)).

**Fix:** when the cursor is missing and `version > 1`, require that the checkpoint for `version-1` exists in WORM, rebuild the cursor from it, or raise an incident.

## Low

- **L1: JCS conformance.** *(Fixed in [src/dapr_ledger/jcs.py](src/dapr_ledger/jcs.py), [src/dapr_ledger/verification.py](src/dapr_ledger/verification.py), [tests/test_jcs.py](tests/test_jcs.py), [tests/test_hardening.py](tests/test_hardening.py).)*
  - Rejects integers outside `[-(2^53 - 1), 2^53 - 1]`, lone UTF-16 surrogates (in values and dict keys), and nesting deeper than 64 levels.
  - `verify_entry()` and `verify_head_attestation()` convert canonicalization errors into `non_canonical_payload` so malformed events `DROP` cleanly instead of causing 500s.
- **L2: Incident flooding.** *(Fixed in [src/dapr_ledger/checkpoint.py](src/dapr_ledger/checkpoint.py), [src/dapr_ledger/dapr_state.py](src/dapr_ledger/dapr_state.py), [src/dapr_ledger/reference/app.py](src/dapr_ledger/reference/app.py), [tests/test_dapr_state.py](tests/test_dapr_state.py).)*
  - Unauthenticated incidents cap `raw_event` at 4 KB; the reference server limits event payloads to 1 MiB and caps `/incidents?limit=` at 1000; `DaprStateCheckpointStorage` caps its rolling incident index at `max_indexed_incidents` (default 1000).
- **L3: Identifier hygiene.** *(Fixed in [src/dapr_ledger/models.py](src/dapr_ledger/models.py), [src/dapr_ledger/storage.py](src/dapr_ledger/storage.py), [src/dapr_ledger/ledger.py](src/dapr_ledger/ledger.py), [src/dapr_ledger/registry.py](src/dapr_ledger/registry.py), [src/dapr_ledger/mongo.py](src/dapr_ledger/mongo.py), [src/dapr_ledger/reference/app.py](src/dapr_ledger/reference/app.py), [tests/test_hardening.py](tests/test_hardening.py).)*
  - Enforces `^[A-Za-z0-9._-]{1,128}$` (excluding `.` and `..`, and `system.*` for `ledger_id`) across models, producer APIs, MongoDB storage, and reference server paths; `_encode_seg()` percent-encodes `.` and `..` as `%2E`.
- **L4: Short key IDs.** *(Fixed in [src/dapr_ledger/signing.py](src/dapr_ledger/signing.py), [tests/test_hardening.py](tests/test_hardening.py).)*
  - Uses the full 64-hex SHA-256 fingerprint for `local-es256-<sha256>`, creates private key files atomically with `0o600`, and removes filename-stem aliasing in `LocalPemKeyResolver`.
- **L5: Unauthenticated fields.** *(Documented in [README.md](README.md).)*
  - Clarifies that `actor` is asserted by the calling service under its key and `CheckpointRecord` blobs rely on locked WORM storage.
- **L6: Read-API authorization.** *(Fixed in [src/dapr_ledger/reference/auth.py](src/dapr_ledger/reference/auth.py) and documented in [README.md](README.md).)*
  - Enforces optional `READ_ROLE` on read endpoints and documents ingress isolation requirements when `AUTH_MODE=easyauth` or `TRUST_EASY_AUTH=true`.
- **L7: Supply chain and CI.** *(Smoke test fixed in [.github/workflows/publish-testpypi.yml](.github/workflows/publish-testpypi.yml); action SHA and base-image digest pinning left as operational preference.)*
  - Fixed `signer.verify()` in the TestPyPI smoke check to use `verify_es256_signature()`.

## What's done well
- Real RFC 8785 canonicalization with UTF-16 key ordering; SHA-256 over canonical bytes; signatures over the digest.
- Strict P1363 handling (exact 64 bytes, `b64decode(validate=True)`); the algorithm is pinned to ES256 in both the producer and the receiver.
- Key Vault key IDs must be versioned; the reference server forces a strict allowlist with Azure keys.
- WORM writes use `If-None-Match: *`; cursors use ETag CAS; path segments are percent-encoded to be injective.
- Transactional outbox with a `published` flag and retries; non-transactional storage needs an explicit `*_unsafe` opt-in.
- `hmac.compare_digest` for the app token; JWT audience and issuer are checked; only the expected algorithm is allowed per mode.

## Suggested fix order
1. **H1 + M1:** halt only on validly signed conflicts, and decide equivalence by `entry_hash`. This removes almost all of the DoS surface. *(Done)*
2. **H3:** check context binding in `verify_chain`. This is a small change. *(Done)*
3. **H2:** add a receiver-anchored read or attestation/high-water mark, and document the freshness gap prominently. *(Done)*
4. **M3:** make the library and the reference server fail closed. *(Done)*
5. **M2:** require `v1` on unpinned streams, raise incidents on persistent gaps, and document/support broker ordering. *(Done)*
6. **M4, M5, L1–L7:** fixed/documented (except action SHA and base-image digest pinning in L7). *(Done)*
