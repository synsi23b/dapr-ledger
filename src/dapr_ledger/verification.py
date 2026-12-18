from __future__ import annotations

import base64
import hashlib
import json
import logging
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import TYPE_CHECKING, Any, Literal, cast

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from pydantic import ValidationError

from dapr_ledger._internal import _cap_str, normalize_timestamp, parse_utc_timestamp
from dapr_ledger.allowlist import AllowlistDenialReason, AllowlistPolicy
from dapr_ledger.errors import KeyNotFoundError, LedgerTamperedError
from dapr_ledger.jcs import canonicalize
from dapr_ledger.models import (
    MAX_SCHEMA_VERSION,
    POLICY_OPT_IN_HASH,
    POLICY_SEALED_HASH,
    POLICY_STREAM_KEY,
    CheckpointRecord,
    HeadAttestationData,
    HeadAttestationEvent,
    LedgerEntryAppendedEvent,
    LedgerEntryData,
    SchemaSpec,
    StoredLedgerEntry,
    StreamSnapshot,
    StreamSnapshotData,
    compile_schema_table,
    resolve_schema_for_version,
)
from dapr_ledger.signing import KeyResolver

if TYPE_CHECKING:
    from dapr_ledger.storage import LedgerStorage

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class EntryVerificationResult:
    """Outcome of canonical hashing and ES256 proof verification for one Ledger Entry."""

    entry_hash: str
    digest: bytes
    tamper_reasons: list[str]

    @property
    def is_valid(self) -> bool:
        return not self.tamper_reasons


@dataclass(frozen=True)
class ChainEntryResult:
    """Outcome of Chain Verification for one stored Ledger Entry in a Ledger Stream."""

    doc: dict[str, Any]
    status: Literal["valid", "tampered"]
    tamper_reasons: list[str]


def _valid_schema_version(value: Any) -> bool:
    return (
        isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= MAX_SCHEMA_VERSION
    )


def _extract_schema_version(
    entry: LedgerEntryData | StoredLedgerEntry | Mapping[str, Any],
) -> Any:
    if isinstance(entry, (LedgerEntryData, StoredLedgerEntry)):
        return entry.schema_version
    return entry["schema_version"] if "schema_version" in entry else 0


def _extract_allow_chain_reset(
    entry: LedgerEntryData | StoredLedgerEntry | Mapping[str, Any],
) -> Any:
    if isinstance(entry, (LedgerEntryData, StoredLedgerEntry)):
        return entry.allow_chain_reset
    return entry["allow_chain_reset"] if "allow_chain_reset" in entry else False


def _valid_allow_chain_reset(value: Any) -> bool:
    return isinstance(value, bool)


def _entry_to_canonical_dict(
    entry: LedgerEntryData | StoredLedgerEntry | Mapping[str, Any],
) -> dict[str, Any]:
    val = entry.get if isinstance(entry, Mapping) else lambda k, d=None: getattr(entry, k, d)
    sv = _extract_schema_version(entry)
    if not _valid_schema_version(sv):
        raise ValueError(f"Invalid schema_version: {sv!r}")
    acr = _extract_allow_chain_reset(entry)
    if not _valid_allow_chain_reset(acr):
        raise ValueError(f"Invalid allow_chain_reset: {acr!r}")
    return {
        "app_id": val("app_id"),
        "ledger_id": val("ledger_id"),
        "ledger_module_version": val("ledger_module_version"),
        "stream_key": val("stream_key"),
        "version": val("version"),
        "schema_version": sv,
        "allow_chain_reset": acr,
        "actor": val("actor"),
        "notes": val("notes"),
        "timestamp": normalize_timestamp(val("timestamp")),
        "prev_hash": val("prev_hash"),
        "payload": val("payload"),
    }


def canonical_entry_digest(
    entry: LedgerEntryData | StoredLedgerEntry | Mapping[str, Any],
) -> bytes:
    """Compute the SHA-256 digest over the RFC 8785 (JCS) canonical Ledger Entry."""
    entry_obj = _entry_to_canonical_dict(entry)
    return hashlib.sha256(canonicalize(entry_obj)).digest()


def verify_es256_signature(
    public_key: ec.EllipticCurvePublicKey, digest: bytes, sig_b64: str
) -> bool:
    """Verify a base64-encoded 64-byte IEEE P1363 (r || s) ES256 proof."""
    if not isinstance(public_key, ec.EllipticCurvePublicKey) or not isinstance(
        public_key.curve, ec.SECP256R1
    ):
        return False
    try:
        signature = base64.b64decode(sig_b64, validate=True)
    except Exception:
        return False
    if len(signature) != 64:
        return False
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    der_sig = utils.encode_dss_signature(r, s)
    try:
        public_key.verify(der_sig, digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        return True
    except InvalidSignature:
        return False


async def verify_entry(
    entry: LedgerEntryData | StoredLedgerEntry | Mapping[str, Any],
    *,
    entry_hash: str,
    key_id: str,
    algorithm: str,
    signature: str,
    key_resolver: KeyResolver,
    allowed_key_ids: Collection[str] | None = None,
) -> EntryVerificationResult:
    """Verify a single Ledger Entry's canonical SHA-256 hash and ES256 proof."""
    raw_ts = (
        entry.timestamp
        if isinstance(entry, (LedgerEntryData, StoredLedgerEntry))
        else entry.get("timestamp")
    )
    try:
        normalize_timestamp(raw_ts)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return EntryVerificationResult(
            entry_hash="", digest=b"", tamper_reasons=["invalid_timestamp"]
        )
    if not _valid_schema_version(_extract_schema_version(entry)):
        return EntryVerificationResult(
            entry_hash="", digest=b"", tamper_reasons=["schema_version_missing_or_invalid"]
        )
    if not _valid_allow_chain_reset(_extract_allow_chain_reset(entry)):
        return EntryVerificationResult(
            entry_hash="", digest=b"", tamper_reasons=["allow_chain_reset_invalid"]
        )
    try:
        digest = canonical_entry_digest(entry)
    except (TypeError, ValueError):
        return EntryVerificationResult(
            entry_hash="", digest=b"", tamper_reasons=["non_canonical_payload"]
        )
    return await _verify_digest(
        digest,
        claimed_hash=entry_hash,
        hash_mismatch_reason="entry_hash_mismatch",
        key_id=key_id,
        algorithm=algorithm,
        signature=signature,
        key_resolver=key_resolver,
        allowed_key_ids=allowed_key_ids,
    )


def canonical_attestation_digest(data: HeadAttestationData) -> bytes:
    """Compute the SHA-256 digest over the RFC 8785 (JCS) canonical Head Attestation body."""
    return hashlib.sha256(canonicalize(data.model_dump(mode="json", exclude_none=True))).digest()


async def verify_head_attestation(
    data: HeadAttestationData,
    *,
    attestation_hash: str,
    key_id: str,
    algorithm: str,
    signature: str,
    key_resolver: KeyResolver,
) -> EntryVerificationResult:
    """Verify a Head Attestation's canonical SHA-256 hash and ES256 proof."""
    try:
        digest = canonical_attestation_digest(data)
    except (TypeError, ValueError):
        return EntryVerificationResult(
            entry_hash="",
            digest=b"",
            tamper_reasons=["non_canonical_payload"],
        )
    return await _verify_digest(
        digest,
        claimed_hash=attestation_hash,
        hash_mismatch_reason="attestation_hash_mismatch",
        key_id=key_id,
        algorithm=algorithm,
        signature=signature,
        key_resolver=key_resolver,
    )


def canonical_snapshot_digest(data: StreamSnapshotData) -> bytes:
    """Compute the SHA-256 digest over the RFC 8785 (JCS) canonical Stream Snapshot body."""
    return hashlib.sha256(canonicalize(data.model_dump(mode="json", exclude_none=True))).digest()


async def verify_stream_snapshot(
    snapshot: StreamSnapshot,
    *,
    key_resolver: KeyResolver,
    expected_app_id: str | None = None,
    expected_ledger_id: str | None = None,
    expected_stream_key: str | None = None,
    allowed_key_ids: Collection[str] | None = None,
) -> EntryVerificationResult:
    """Verify a Stream Snapshot's context, timestamp, canonical SHA-256 hash, and ES256 proof."""
    data = snapshot.snapshot
    pre_reasons: list[str] = []
    for field, actual, expected in (
        ("app_id", data.app_id, expected_app_id),
        ("ledger_id", data.ledger_id, expected_ledger_id),
        ("stream_key", data.stream_key, expected_stream_key),
    ):
        if expected is not None and actual != expected:
            pre_reasons.append(f"context_mismatch:{field}")
    try:
        normalize_timestamp(data.created_at)
    except (TypeError, ValueError):
        pre_reasons.append("timestamp_missing_or_invalid")

    try:
        digest = canonical_snapshot_digest(data)
    except (TypeError, ValueError):
        return EntryVerificationResult(
            entry_hash="",
            digest=b"",
            tamper_reasons=[*pre_reasons, "non_canonical_payload"],
        )
    res = await _verify_digest(
        digest,
        claimed_hash=snapshot.snapshot_hash,
        hash_mismatch_reason="snapshot_hash_mismatch",
        key_id=snapshot.key_id,
        algorithm=snapshot.algorithm,
        signature=snapshot.signature,
        key_resolver=key_resolver,
        allowed_key_ids=allowed_key_ids,
    )
    if not pre_reasons:
        return res
    return EntryVerificationResult(
        entry_hash=res.entry_hash,
        digest=res.digest,
        tamper_reasons=[*pre_reasons, *res.tamper_reasons],
    )


async def _verify_digest(
    digest: bytes,
    *,
    claimed_hash: str,
    hash_mismatch_reason: str,
    key_id: str,
    algorithm: str,
    signature: str,
    key_resolver: KeyResolver,
    allowed_key_ids: Collection[str] | None = None,
) -> EntryVerificationResult:
    computed_hash = digest.hex()
    if algorithm != "ES256":
        return EntryVerificationResult(computed_hash, digest, ["unsupported_algorithm"])
    if claimed_hash != computed_hash:
        return EntryVerificationResult(computed_hash, digest, [hash_mismatch_reason])
    if allowed_key_ids is not None and key_id not in allowed_key_ids:
        return EntryVerificationResult(computed_hash, digest, ["unauthorized_key_id"])
    try:
        pub_key = await key_resolver.get_public_key(key_id)
    except KeyNotFoundError:
        return EntryVerificationResult(computed_hash, digest, ["unknown_signing_key"])
    if not verify_es256_signature(pub_key, digest, signature):
        return EntryVerificationResult(computed_hash, digest, ["signature_invalid"])
    return EntryVerificationResult(computed_hash, digest, [])


async def verify_chain(
    docs: Sequence[StoredLedgerEntry | Mapping[str, Any]],
    *,
    key_resolver: KeyResolver,
    schema: SchemaSpec | None = None,
    expected_start_version: int = 1,
    expected_app_id: str | None = None,
    expected_ledger_id: str | None = None,
    expected_stream_key: str | None = None,
    allowed_key_ids: Collection[str] | None = None,
    allow_chain_reset: bool | Collection[int] = False,
) -> list[ChainEntryResult]:
    """Replay and verify version continuity, prev_hash links, schema, and proofs.

    `expected_*` bind every entry to the ledger/stream being read, so a validly signed chain
    copied from another app, ledger or stream (same signing key) is reported as tampered.
    """
    schema_table, _, _ = compile_schema_table(schema)
    expected_context = {
        "app_id": expected_app_id,
        "ledger_id": expected_ledger_id,
        "stream_key": expected_stream_key,
    }
    results: list[ChainEntryResult] = []
    allowed_set = frozenset(allowed_key_ids) if allowed_key_ids is not None else None
    expected_version = expected_start_version
    expected_prev_hash: str | None = None
    seen_any = False

    for raw in docs:
        doc = raw.model_dump(mode="json") if isinstance(raw, StoredLedgerEntry) else dict(raw)
        reasons: list[str] = [
            f"context_mismatch:{field}"
            for field, expected in expected_context.items()
            if expected is not None and doc.get(field) != expected
        ]
        version = doc.get("version")
        valid_ver = isinstance(version, int) and not isinstance(version, bool)
        if not valid_ver or version != expected_version:
            reasons.append(f"version_gap:expected_{expected_version}_got_{version}")

        raw_acr = doc["allow_chain_reset"] if "allow_chain_reset" in doc else False
        valid_acr = _valid_allow_chain_reset(raw_acr)
        if not valid_acr:
            reasons.append("allow_chain_reset_invalid")

        reset_ver_ok = (
            allow_chain_reset
            if isinstance(allow_chain_reset, bool)
            else (valid_ver and version in allow_chain_reset)
        )
        is_chain_reset = bool(
            reset_ver_ok
            and valid_acr
            and raw_acr
            and valid_ver
            and version > 1
            and doc.get("prev_hash") is None
        )
        if (
            not is_chain_reset
            and (seen_any or expected_start_version == 1)
            and doc.get("prev_hash") != expected_prev_hash
        ):
            reasons.append("prev_hash_mismatch")

        raw_sv = doc["schema_version"] if "schema_version" in doc else 0
        valid_sv = _valid_schema_version(raw_sv)
        if not valid_sv:
            reasons.append("schema_version_missing_or_invalid")

        raw_payload = doc.get("payload")
        if not isinstance(raw_payload, dict):
            reasons.append("schema_violation")
            canonical_payload: dict[str, Any] = {}
        else:
            canonical_payload = raw_payload
            if schema_table is not None and valid_sv:
                model_cls = resolve_schema_for_version(schema_table, raw_sv)
                if model_cls is None:
                    reasons.append("schema_violation")
                else:
                    try:
                        model_cls.model_validate(raw_payload)
                    except ValidationError:
                        reasons.append("schema_violation")

        raw_notes = doc.get("notes")
        if not isinstance(raw_notes, str) or not raw_notes.strip() or len(raw_notes) > 500:
            reasons.append("notes_missing_or_invalid")

        raw_actor = doc.get("actor")
        if not isinstance(raw_actor, str) or not raw_actor.strip() or len(raw_actor) > 512:
            reasons.append("actor_missing_or_invalid")

        ts_raw = doc.get("timestamp")
        try:
            ts_iso = normalize_timestamp(ts_raw)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            reasons.append("timestamp_missing_or_invalid")
            ts_iso = ""

        if ts_iso and valid_sv and valid_acr:
            canonical_entry = {
                "app_id": doc.get("app_id"),
                "ledger_id": doc.get("ledger_id"),
                "ledger_module_version": doc.get("ledger_module_version"),
                "stream_key": doc.get("stream_key"),
                "version": version,
                "schema_version": raw_sv,
                "allow_chain_reset": raw_acr,
                "actor": raw_actor if isinstance(raw_actor, str) else "",
                "notes": raw_notes if isinstance(raw_notes, str) else "",
                "timestamp": ts_iso,
                "prev_hash": doc.get("prev_hash"),
                "payload": canonical_payload,
            }
            check = await verify_entry(
                canonical_entry,
                entry_hash=str(doc.get("entry_hash", "")),
                key_id=str(doc.get("key_id", "")),
                algorithm=str(doc.get("algorithm", "")),
                signature=str(doc.get("signature", "")),
                key_resolver=key_resolver,
                allowed_key_ids=allowed_set,
            )
            reasons.extend(check.tamper_reasons)

        status: Literal["valid", "tampered"] = "valid" if not reasons else "tampered"
        results.append(ChainEntryResult(doc=doc, status=status, tamper_reasons=reasons))

        seen_any = True
        expected_version = (version + 1) if valid_ver else expected_version + 1
        expected_prev_hash = doc.get("entry_hash")

    return results


def compute_checkpoint_hash(
    *,
    entry_hash: str,
    prev_checkpoint_hash: str | None,
    start_version: int,
    key_id: str,
    algorithm: str,
    signature: str,
    chain_reset: bool = False,
) -> str:
    """Compute the deterministic SHA-256 hash of a checkpoint chain record."""
    if not isinstance(chain_reset, bool):
        raise TypeError("chain_reset must be a bool")
    payload: dict[str, Any] = {
        "format_version": 1,
        "entry_hash": entry_hash,
        "prev_checkpoint_hash": prev_checkpoint_hash,
        "start_version": start_version,
        "key_id": key_id,
        "algorithm": algorithm,
        "signature": signature,
    }
    if chain_reset:
        payload["chain_reset"] = True
    return hashlib.sha256(canonicalize(payload)).hexdigest()


def safe_compute_checkpoint_hash(
    *,
    entry_hash: str,
    prev_checkpoint_hash: str | None,
    start_version: int,
    key_id: str,
    algorithm: str,
    signature: str,
    chain_reset: bool = False,
) -> str | None:
    """Compute a checkpoint hash, returning None when canonicalization rejects inputs."""
    try:
        return compute_checkpoint_hash(
            entry_hash=entry_hash,
            prev_checkpoint_hash=prev_checkpoint_hash,
            start_version=start_version,
            key_id=key_id,
            algorithm=algorithm,
            signature=signature,
            chain_reset=chain_reset,
        )
    except (TypeError, ValueError, RecursionError):
        return None


async def verify_producer_policy_snapshot(
    storage: LedgerStorage,
    *,
    app_id: str,
    ledger_id: str,
    key_resolver: KeyResolver,
    allowed_key_ids: Collection[str] | None = None,
    policy: AllowlistPolicy | None = None,
) -> Literal["unset", "opt_in", "sealed"]:
    """Read and verify the signed producer-side ledger policy snapshot."""
    snap = await storage.get_latest_snapshot(ledger_id, POLICY_STREAM_KEY)
    if snap is None:
        return "unset"
    snap_check = await verify_stream_snapshot(
        snap,
        key_resolver=key_resolver,
        expected_app_id=app_id,
        expected_ledger_id=ledger_id,
        expected_stream_key=POLICY_STREAM_KEY,
        allowed_key_ids=allowed_key_ids,
    )
    reasons = list(snap_check.tamper_reasons)
    if policy is not None:
        decision = policy.is_authorized(app_id, ledger_id, snap.key_id)
        if not decision:
            reasons.append(decision.detail or "unauthorized_producer")
    if reasons:
        raise LedgerTamperedError(POLICY_STREAM_KEY, [f"policy:{r}" for r in reasons])
    ver, eh = snap.snapshot.version, snap.snapshot.entry_hash
    if ver == 1 and eh == POLICY_OPT_IN_HASH:
        return "opt_in"
    if ver == 2 and eh == POLICY_SEALED_HASH:
        return "sealed"
    raise LedgerTamperedError(POLICY_STREAM_KEY, ["policy:invalid_policy_state"])


def _normalized_entry_dict(entry: LedgerEntryData) -> dict[str, Any]:
    dumped = entry.model_dump(mode="json")
    try:
        dumped["timestamp"] = normalize_timestamp(entry.timestamp)
    except (TypeError, ValueError):
        pass
    return dumped


def checkpoint_records_equivalent(
    a: CheckpointRecord, b: CheckpointRecord | LedgerEntryAppendedEvent
) -> bool:
    """Return whether two checkpoint/event records carry identical signed entry content."""
    if a.entry_hash != b.entry_hash or a.key_id != b.key_id or a.algorithm != b.algorithm:
        return False
    try:
        return canonicalize(_normalized_entry_dict(a.entry)) == canonicalize(
            _normalized_entry_dict(b.entry)
        )
    except (TypeError, ValueError, RecursionError):
        return False


def checkpoint_matches_event(
    existing: CheckpointRecord, incoming: LedgerEntryAppendedEvent
) -> bool:
    """Same signed entry content. Signature bytes are ignored on purpose: ECDSA signatures are
    malleable ((r, s) and (r, n - s) are both valid), and the incoming one is already verified."""
    return checkpoint_records_equivalent(existing, incoming)


class DropReason(StrEnum):
    """Reason why an incoming Entry was dropped before delivery to the application handler."""

    INVALID_EVENT_PAYLOAD = "invalid_event_payload"
    INVALID_EVENT_SCHEMA = "invalid_event_schema"
    UNSUPPORTED_VERSION_OR_ALGORITHM = "unsupported_event_version_or_algorithm"
    UNAUTHORIZED_APP_ID = "unauthorized_app_id"
    UNAUTHORIZED_LEDGER_ID = "unauthorized_ledger_id"
    UNAUTHORIZED_KEY_ID = "unauthorized_key_id"
    NON_CANONICAL_PAYLOAD = "non_canonical_payload"
    ENTRY_HASH_MISMATCH = "entry_hash_mismatch"
    UNKNOWN_SIGNING_KEY = "unknown_signing_key"
    SIGNATURE_INVALID = "signature_invalid"
    MISSING_ACTOR_OR_NOTES = "missing_actor_or_notes"
    INVALID_TIMESTAMP = "invalid_timestamp"
    INVALID_PAYLOAD_SCHEMA = "invalid_payload_schema"


@dataclass(frozen=True, slots=True)
class VerifiedEntry:
    """Verified incoming Entry envelope preserving the original raw dict."""

    event: LedgerEntryAppendedEvent
    raw_event: dict[str, Any]


@dataclass(frozen=True, slots=True)
class VerifiedHeadAttestation:
    """Verified incoming Head Attestation envelope preserving the original raw dict."""

    event: HeadAttestationEvent
    raw_event: dict[str, Any]
    attested_at_iso: str
    attested_at: datetime


@dataclass(frozen=True, slots=True)
class IgnoredEvent:
    """Non-error skipped envelope such as an ignored Ledger or Head Attestation."""

    detail: Literal["ignored_ledger", "ignored_head_attestation"]
    raw_event: dict[str, Any]


@dataclass(frozen=True, slots=True)
class RejectedEvent:
    """Typed rejection outcome for an invalid or unauthorized incoming envelope."""

    reason: DropReason | str
    detail: str
    raw_event: dict[str, Any]
    event: LedgerEntryAppendedEvent | HeadAttestationEvent | None = None
    event_id: str | None = None
    key_id: str | None = None


IncomingResult = VerifiedEntry | VerifiedHeadAttestation | IgnoredEvent | RejectedEvent


def _reject_json_constant(value: str) -> Any:
    raise ValueError(f"Invalid JSON constant: {value}")


def _tamper_to_reason(reason: str) -> DropReason | str:
    if reason == "unsupported_algorithm":
        return DropReason.UNSUPPORTED_VERSION_OR_ALGORITHM
    if reason == "attestation_hash_mismatch":
        return reason
    try:
        return DropReason(reason)
    except ValueError:
        return DropReason.SIGNATURE_INVALID


def _reject(
    reason: DropReason | str,
    detail: str,
    raw_event: Any,
    event: LedgerEntryAppendedEvent | HeadAttestationEvent | None = None,
) -> RejectedEvent:
    safe_raw = raw_event if isinstance(raw_event, dict) else {"raw": raw_event}
    raw_eid = safe_raw.get("event_id")
    return RejectedEvent(
        reason=reason,
        detail=detail,
        raw_event=safe_raw,
        event=event,
        event_id=event.event_id
        if event is not None
        else (raw_eid if isinstance(raw_eid, str) else None),
        key_id=event.key_id if event is not None else None,
    )


def _authorize_producer(
    app_id: str,
    ledger_id: str,
    key_id: str,
    *,
    policy: AllowlistPolicy | None = None,
    expected_app_ids: Collection[str] | None = None,
    allowed_key_ids: Collection[str] | None = None,
) -> tuple[DropReason, str] | None:
    if policy is not None:
        decision = policy.is_authorized(app_id, ledger_id, key_id)
        if not decision:
            reason = cast(AllowlistDenialReason, decision.reason)
            return DropReason(reason.value), cast(str, decision.detail)
    if expected_app_ids is not None and app_id not in expected_app_ids:
        return DropReason.UNAUTHORIZED_APP_ID, f"unauthorized_app_id:{app_id}"
    if allowed_key_ids is not None and key_id not in allowed_key_ids:
        return DropReason.UNAUTHORIZED_KEY_ID, f"unauthorized_key_id:{_cap_str(key_id) or ''}"
    return None


async def verify_incoming_entry(
    raw_event: dict[str, Any],
    *,
    key_resolver: KeyResolver,
    policy: AllowlistPolicy | None = None,
    ledger_ids: Collection[str] | None = None,
    expected_app_ids: Collection[str] | None = None,
    allowed_key_ids: Collection[str] | None = None,
) -> VerifiedEntry | IgnoredEvent | RejectedEvent:
    """Validate, authorize, and cryptographically verify an unwrapped Entry event dict."""
    if policy is not None and (expected_app_ids is not None or allowed_key_ids is not None):
        raise ValueError("Cannot pass both policy and expected_app_id/allowed_key_ids")
    if not isinstance(raw_event, dict):
        return _reject(DropReason.INVALID_EVENT_PAYLOAD, "invalid_event_payload", raw_event)
    try:
        event = LedgerEntryAppendedEvent.model_validate(raw_event)
    except ValidationError as exc:
        return _reject(
            DropReason.INVALID_EVENT_SCHEMA, f"invalid_event_schema:{exc.error_count()}", raw_event
        )

    entry = event.entry
    if ledger_ids is not None and entry.ledger_id not in ledger_ids:
        return IgnoredEvent(detail="ignored_ledger", raw_event=raw_event)
    if event.event_version != 1 or event.algorithm != "ES256":
        return _reject(
            DropReason.UNSUPPORTED_VERSION_OR_ALGORITHM,
            "unsupported_event_version_or_algorithm",
            raw_event,
            event,
        )

    auth_err = _authorize_producer(
        entry.app_id,
        entry.ledger_id,
        event.key_id,
        policy=policy,
        expected_app_ids=expected_app_ids,
        allowed_key_ids=allowed_key_ids,
    )
    if auth_err is not None:
        return _reject(auth_err[0], auth_err[1], raw_event, event)

    check = await verify_entry(
        entry,
        entry_hash=event.entry_hash,
        key_id=event.key_id,
        algorithm=event.algorithm,
        signature=event.signature,
        key_resolver=key_resolver,
    )
    if not check.is_valid:
        reason_str = check.tamper_reasons[0]
        return _reject(_tamper_to_reason(reason_str), reason_str, raw_event, event)
    if not entry.actor.strip() or not entry.notes.strip():
        return _reject(
            DropReason.MISSING_ACTOR_OR_NOTES, "missing_actor_or_notes", raw_event, event
        )
    return VerifiedEntry(event=event, raw_event=raw_event)


async def verify_incoming_attestation(
    raw_event: dict[str, Any],
    *,
    key_resolver: KeyResolver,
    policy: AllowlistPolicy | None = None,
) -> VerifiedHeadAttestation | RejectedEvent:
    """Validate, authorize, and cryptographically verify an unwrapped Head Attestation dict."""
    if not isinstance(raw_event, dict):
        return _reject(DropReason.INVALID_EVENT_PAYLOAD, "invalid_event_payload", raw_event)
    try:
        event = HeadAttestationEvent.model_validate(raw_event)
    except ValidationError as exc:
        return _reject(
            "invalid_attestation_schema",
            f"invalid_attestation_schema:{exc.error_count()}",
            raw_event,
        )

    data = event.attestation
    if event.event_version != 1 or event.algorithm != "ES256":
        return _reject(
            DropReason.UNSUPPORTED_VERSION_OR_ALGORITHM,
            "attestation_rejected:unsupported_attestation_version_or_algorithm",
            raw_event,
            event,
        )
    if (
        (data.chunk_index is None) != (data.total_chunks is None)
        or (
            data.chunk_index is not None
            and data.total_chunks is not None
            and data.chunk_index >= data.total_chunks
        )
        or (data.total_chunks is not None and data.total_chunks > 1 and not data.batch_id)
    ):
        return _reject(
            "invalid_attestation_chunks",
            "attestation_rejected:invalid_attestation_chunks",
            raw_event,
            event,
        )
    try:
        attested_at_iso, attested_at_dt = parse_utc_timestamp(data.attested_at)
    except (TypeError, ValueError):
        return _reject(
            DropReason.INVALID_TIMESTAMP,
            "attestation_rejected:invalid_attested_at",
            raw_event,
            event,
        )

    auth_err = _authorize_producer(data.app_id, data.ledger_id, event.key_id, policy=policy)
    if auth_err is not None:
        return _reject(auth_err[0], f"attestation_rejected:{auth_err[1]}", raw_event, event)

    check = await verify_head_attestation(
        data,
        attestation_hash=event.attestation_hash,
        key_id=event.key_id,
        algorithm=event.algorithm,
        signature=event.signature,
        key_resolver=key_resolver,
    )
    if not check.is_valid:
        tamper = check.tamper_reasons[0]
        return _reject(
            _tamper_to_reason(tamper), f"attestation_rejected:{tamper}", raw_event, event
        )
    return VerifiedHeadAttestation(event, raw_event, attested_at_iso, attested_at_dt)


async def verify_incoming(
    payload: Any,
    *,
    key_resolver: KeyResolver,
    policy: AllowlistPolicy | None = None,
    ledger_ids: Collection[str] | None = None,
    expected_app_ids: Collection[str] | None = None,
    allowed_key_ids: Collection[str] | None = None,
    accept_attestations: bool = False,
) -> IncomingResult:
    """Decode raw bytes or CloudEvent payloads and verify Entry or Head Attestation envelopes."""
    if policy is not None and (expected_app_ids is not None or allowed_key_ids is not None):
        raise ValueError("Cannot pass both policy and expected_app_id/allowed_key_ids")

    body = payload
    if isinstance(payload, (bytes, bytearray, memoryview)):
        raw_bytes = bytes(payload)
        try:
            body = json.loads(raw_bytes, parse_constant=_reject_json_constant)
        except (ValueError, RecursionError):
            logger.warning("Malformed JSON body (%d bytes)", len(raw_bytes))
            return _reject(
                DropReason.INVALID_EVENT_PAYLOAD,
                "invalid_event_payload",
                {"raw": raw_bytes[:4096].decode("utf-8", errors="replace")},
            )

    raw_event = body.get("data", body) if isinstance(body, dict) else body
    if not isinstance(raw_event, dict):
        return _reject(DropReason.INVALID_EVENT_PAYLOAD, "invalid_event_payload", {"raw": body})
    if raw_event.get("event_type") == "head_attestation":
        if not accept_attestations:
            return IgnoredEvent(detail="ignored_head_attestation", raw_event=raw_event)
        return await verify_incoming_attestation(
            raw_event, key_resolver=key_resolver, policy=policy
        )
    return await verify_incoming_entry(
        raw_event,
        key_resolver=key_resolver,
        policy=policy,
        ledger_ids=ledger_ids,
        expected_app_ids=expected_app_ids,
        allowed_key_ids=allowed_key_ids,
    )
