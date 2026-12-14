from __future__ import annotations

import base64
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

import httpx2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from dapr_ledger import LocalSigner, __version__
from dapr_ledger._dapr_http import _validate_path_segment
from dapr_ledger.models import LedgerEntryAppendedEvent, LedgerEntryData
from dapr_ledger.signing import compute_local_key_id
from dapr_ledger.verification import canonical_entry_digest, normalize_timestamp, utc_now_iso

from ledger_cli.client import CliConfig, append_entry, entry_to_dict, open_ledger_context


def _encode_seg(segment: str) -> str:
    if segment in (".", ".."):
        return "%2E" * len(segment)
    return quote(segment, safe="-_.~")


def _head_key(ledger_id: str, stream_key: str, *, key_prefix: str = "dapr-ledger") -> str:
    return f"{key_prefix}:head:{_encode_seg(ledger_id)}:{_encode_seg(stream_key)}"


def _entry_key(
    ledger_id: str, stream_key: str, version: int, *, key_prefix: str = "dapr-ledger"
) -> str:
    return f"{key_prefix}:entry:{_encode_seg(ledger_id)}:{_encode_seg(stream_key)}:{version:010d}"


class _EphemeralSigner:
    """In-memory EC P-256 signer representing an untrusted / rogue key."""

    algorithm: str = "ES256"

    def __init__(self) -> None:
        self._private_key = ec.generate_private_key(ec.SECP256R1())
        self.public_key = self._private_key.public_key()
        self.key_id, self.public_pem = compute_local_key_id(self.public_key)

    async def sign(self, digest: bytes) -> bytes:
        der_sig = self._private_key.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        r, s = utils.decode_dss_signature(der_sig)
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")


class _DaprRawClient:
    """Minimal raw Dapr HTTP v1.0 client for crafting forged events and mutating state."""

    def __init__(
        self,
        cfg: CliConfig,
        *,
        transport: httpx2.AsyncBaseTransport | None = None,
    ) -> None:
        self._cfg = cfg
        self._client = httpx2.AsyncClient(
            base_url=cfg.dapr_http_url.rstrip("/"),
            timeout=cfg.timeout_seconds,
            transport=transport,
        )

    async def __aenter__(self) -> _DaprRawClient:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self._client.aclose()

    def _headers(self) -> dict[str, str]:
        if self._cfg.dapr_api_token:
            return {"dapr-api-token": self._cfg.dapr_api_token}
        return {}

    async def publish(self, event_body: dict[str, Any]) -> None:
        pubsub = _validate_path_segment(self._cfg.pubsub, "pubsub")
        topic = _validate_path_segment(self._cfg.topic, "topic")
        url = f"/v1.0/publish/{quote(pubsub, safe='')}/{quote(topic, safe='')}"
        resp = await self._client.post(url, json=event_body, headers=self._headers())
        resp.raise_for_status()

    async def state_get(self, key: str, *, ledger_id: str) -> tuple[Any, str | None]:
        store = _validate_path_segment(self._cfg.statestore, "statestore")
        key_clean = _validate_path_segment(key, "key")
        url = f"/v1.0/state/{quote(store, safe='')}/{quote(key_clean, safe='')}"
        resp = await self._client.get(
            url,
            params={"metadata.partitionKey": ledger_id},
            headers=self._headers(),
        )
        if resp.status_code in (204, 404):
            return None, None
        resp.raise_for_status()
        if not resp.content:
            return None, None
        return resp.json(), resp.headers.get("ETag")

    async def state_save(
        self, key: str, value: Any, *, ledger_id: str, etag: str | None = None
    ) -> None:
        store = _validate_path_segment(self._cfg.statestore, "statestore")
        url = f"/v1.0/state/{quote(store, safe='')}"
        item: dict[str, Any] = {"key": key, "value": value}
        if etag is not None:
            item["etag"] = etag
        resp = await self._client.post(
            url,
            json=[item],
            params={"metadata.partitionKey": ledger_id},
            headers=self._headers(),
        )
        resp.raise_for_status()

    async def state_delete(self, key: str, *, ledger_id: str) -> None:
        store = _validate_path_segment(self._cfg.statestore, "statestore")
        key_clean = _validate_path_segment(key, "key")
        url = f"/v1.0/state/{quote(store, safe='')}/{quote(key_clean, safe='')}"
        resp = await self._client.delete(
            url,
            params={"metadata.partitionKey": ledger_id},
            headers=self._headers(),
        )
        resp.raise_for_status()


@dataclass(frozen=True)
class AttackResult:
    """Structured summary of a simulated bad-actor attack."""

    scenario: str
    stream: str
    expected_outcome: str
    details: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "scenario": self.scenario,
            "stream": self.stream,
            "expected_outcome": self.expected_outcome,
            "details": self.details,
        }


async def _sign_entry_event(
    entry_data: LedgerEntryData,
    signer: LocalSigner | _EphemeralSigner,
) -> LedgerEntryAppendedEvent:
    digest = canonical_entry_digest(entry_data)
    sig_bytes = await signer.sign(digest)
    return LedgerEntryAppendedEvent(
        event_version=1,
        event_id=digest.hex(),
        entry=entry_data,
        entry_hash=digest.hex(),
        key_id=signer.key_id,
        algorithm=signer.algorithm,
        signature=base64.b64encode(sig_bytes).decode("ascii"),
    )


async def _latest_or_none(
    cfg: CliConfig, stream: str, *, transport: httpx2.AsyncBaseTransport | None
) -> dict[str, Any] | None:
    async with open_ledger_context(cfg, transport=transport) as ctx:
        raw = await ctx.ledger.get_latest_unverified(stream)
        if raw is None:
            return None
        return entry_to_dict(raw)


def _next_entry_fields(
    latest: dict[str, Any] | None, *, version_override: int | None
) -> tuple[int, str | None]:
    if version_override is not None:
        if latest is not None and version_override == int(latest["version"]) + 1:
            return version_override, latest["entry_hash"]
        prev_hash = (
            None
            if version_override == 1
            else (
                latest["prev_hash"]
                if latest is not None and version_override == int(latest["version"])
                else "f" * 64
            )
        )
        return version_override, prev_hash
    if latest is None:
        return 1, None
    return int(latest["version"]) + 1, str(latest["entry_hash"])


async def attack_bad_signature(
    cfg: CliConfig,
    *,
    stream: str,
    version: int | None = None,
    payload: dict[str, Any] | None = None,
    actor: str = "mallory@example.com",
    notes: str = "attack: corrupted ES256 signature",
    transport: httpx2.AsyncBaseTransport | None = None,
) -> AttackResult:
    """Publish an entry with a valid hash but corrupted ES256 signature bytes."""
    latest = await _latest_or_none(cfg, stream, transport=transport)
    target_ver, prev_hash = _next_entry_fields(latest, version_override=version)
    signer = LocalSigner(cfg.key_path)
    entry_data = LedgerEntryData(
        app_id=cfg.app_id,
        ledger_id=cfg.ledger_id,
        ledger_module_version=__version__,
        stream_key=stream,
        version=target_ver,
        actor=actor,
        notes=notes,
        timestamp=utc_now_iso(),
        prev_hash=prev_hash,
        payload=payload or {"attack": "bad-signature", "seq": target_ver},
    )
    event = await _sign_entry_event(entry_data, signer)
    raw_sig = bytearray(base64.b64decode(event.signature))
    raw_sig[0] ^= 0xFF
    forged = event.model_dump(mode="json")
    forged["signature"] = base64.b64encode(bytes(raw_sig)).decode("ascii")

    async with _DaprRawClient(cfg, transport=transport) as raw:
        await raw.publish(forged)

    return AttackResult(
        scenario="bad-signature",
        stream=stream,
        expected_outcome="DROP (non-halting incident: signature_invalid)",
        details={
            "version": target_ver,
            "entry_hash": event.entry_hash,
            "key_id": signer.key_id,
        },
    )


async def attack_tamper_hash(
    cfg: CliConfig,
    *,
    stream: str,
    version: int | None = None,
    payload: dict[str, Any] | None = None,
    actor: str = "mallory@example.com",
    notes: str = "attack: payload mutated after signing",
    transport: httpx2.AsyncBaseTransport | None = None,
) -> AttackResult:
    """Sign an entry, mutate its payload in transit without updating entry_hash, and publish."""
    latest = await _latest_or_none(cfg, stream, transport=transport)
    target_ver, prev_hash = _next_entry_fields(latest, version_override=version)
    signer = LocalSigner(cfg.key_path)
    entry_data = LedgerEntryData(
        app_id=cfg.app_id,
        ledger_id=cfg.ledger_id,
        ledger_module_version=__version__,
        stream_key=stream,
        version=target_ver,
        actor=actor,
        notes=notes,
        timestamp=utc_now_iso(),
        prev_hash=prev_hash,
        payload=payload or {"amount": 10},
    )
    event = await _sign_entry_event(entry_data, signer)
    forged = event.model_dump(mode="json")
    forged["entry"]["payload"]["tampered"] = True

    async with _DaprRawClient(cfg, transport=transport) as raw:
        await raw.publish(forged)

    return AttackResult(
        scenario="tamper-hash",
        stream=stream,
        expected_outcome="DROP (non-halting incident: entry_hash_mismatch)",
        details={
            "version": target_ver,
            "claimed_entry_hash": event.entry_hash,
            "mutated_payload": forged["entry"]["payload"],
        },
    )


async def attack_untrusted_key(
    cfg: CliConfig,
    *,
    stream: str,
    version: int | None = None,
    payload: dict[str, Any] | None = None,
    actor: str = "rogue-pod@example.com",
    notes: str = "attack: signed by rogue ephemeral key",
    transport: httpx2.AsyncBaseTransport | None = None,
) -> AttackResult:
    """Publish a self-consistent entry signed by a fresh rogue P-256 key not in allowlist."""
    latest = await _latest_or_none(cfg, stream, transport=transport)
    target_ver, prev_hash = _next_entry_fields(latest, version_override=version)
    rogue = _EphemeralSigner()
    entry_data = LedgerEntryData(
        app_id=cfg.app_id,
        ledger_id=cfg.ledger_id,
        ledger_module_version=__version__,
        stream_key=stream,
        version=target_ver,
        actor=actor,
        notes=notes,
        timestamp=utc_now_iso(),
        prev_hash=prev_hash,
        payload=payload or {"attack": "untrusted-key"},
    )
    event = await _sign_entry_event(entry_data, rogue)

    async with _DaprRawClient(cfg, transport=transport) as raw:
        await raw.publish(event.model_dump(mode="json"))

    return AttackResult(
        scenario="untrusted-key",
        stream=stream,
        expected_outcome="DROP (non-halting incident: unauthorized_key_id or unknown_signing_key)",
        details={
            "version": target_ver,
            "rogue_key_id": rogue.key_id,
            "entry_hash": event.entry_hash,
        },
    )


async def attack_spoof_app(
    cfg: CliConfig,
    *,
    stream: str,
    target_app: str = "spoofed-app",
    target_ledger: str | None = None,
    version: int | None = None,
    payload: dict[str, Any] | None = None,
    actor: str = "impersonator@example.com",
    notes: str = "attack: impersonate another app_id/ledger_id",
    transport: httpx2.AsyncBaseTransport | None = None,
) -> AttackResult:
    """Sign an entry with the local key while claiming a different app_id or ledger_id."""
    signer = LocalSigner(cfg.key_path)
    target_ver = version or 1
    claimed_ledger = target_ledger or cfg.ledger_id
    entry_data = LedgerEntryData(
        app_id=target_app,
        ledger_id=claimed_ledger,
        ledger_module_version=__version__,
        stream_key=stream,
        version=target_ver,
        actor=actor,
        notes=notes,
        timestamp=utc_now_iso(),
        prev_hash=None if target_ver == 1 else "a" * 64,
        payload=payload or {"attack": "spoof-app", "target_app": target_app},
    )
    event = await _sign_entry_event(entry_data, signer)

    async with _DaprRawClient(cfg, transport=transport) as raw:
        await raw.publish(event.model_dump(mode="json"))

    return AttackResult(
        scenario="spoof-app",
        stream=stream,
        expected_outcome=(
            "DROP (non-halting incident: unauthorized_app_id / unauthorized_ledger_id / "
            "unauthorized_key_id)"
        ),
        details={
            "claimed_app_id": target_app,
            "claimed_ledger_id": claimed_ledger,
            "version": target_ver,
            "signer_key_id": signer.key_id,
        },
    )


async def attack_fork(
    cfg: CliConfig,
    *,
    stream: str,
    version: int | None = None,
    payload: dict[str, Any] | None = None,
    actor: str = "compromised-writer@example.com",
    notes: str = "attack: conflicting entry at existing version",
    transport: httpx2.AsyncBaseTransport | None = None,
) -> AttackResult:
    """Publish a validly signed conflicting entry at an already-committed version (halts stream)."""
    async with open_ledger_context(cfg, transport=transport) as ctx:
        history = await ctx.ledger.get_history_unverified(stream)
        if not history:
            raise ValueError(f"Stream {stream!r} has no existing entries to fork; append one first")
        docs = [entry_to_dict(item) for item in history]
        target_doc = (
            docs[-1]
            if version is None
            else next((d for d in docs if int(d["version"]) == version), None)
        )
        if target_doc is None:
            raise ValueError(f"Version v{version} not found in stream {stream!r}")

        target_ver = int(target_doc["version"])
        prev_hash = target_doc.get("prev_hash")
        entry_data = LedgerEntryData(
            app_id=cfg.app_id,
            ledger_id=cfg.ledger_id,
            ledger_module_version=__version__,
            stream_key=stream,
            version=target_ver,
            actor=actor,
            notes=notes,
            timestamp=utc_now_iso(),
            prev_hash=prev_hash,
            payload=payload or {"forked": True, "original_hash": target_doc["entry_hash"]},
        )
        event = await _sign_entry_event(entry_data, ctx.signer)

    async with _DaprRawClient(cfg, transport=transport) as raw:
        await raw.publish(event.model_dump(mode="json"))

    return AttackResult(
        scenario="fork",
        stream=stream,
        expected_outcome=f"DROP + HALT STREAM (incident: fork_detected:v{target_ver})",
        details={
            "forked_version": target_ver,
            "original_entry_hash": target_doc["entry_hash"],
            "conflicting_entry_hash": event.entry_hash,
        },
    )


async def attack_prev_hash_mismatch(
    cfg: CliConfig,
    *,
    stream: str,
    payload: dict[str, Any] | None = None,
    actor: str = "compromised-writer@example.com",
    notes: str = "attack: valid signature with wrong prev_hash",
    transport: httpx2.AsyncBaseTransport | None = None,
) -> AttackResult:
    """Publish a validly signed next version whose prev_hash does not match the stream head."""
    latest = await _latest_or_none(cfg, stream, transport=transport)
    if latest is None:
        raise ValueError(
            f"Stream {stream!r} has no existing entries; append at least one entry first"
        )
    next_ver = int(latest["version"]) + 1
    signer = LocalSigner(cfg.key_path)
    entry_data = LedgerEntryData(
        app_id=cfg.app_id,
        ledger_id=cfg.ledger_id,
        ledger_module_version=__version__,
        stream_key=stream,
        version=next_ver,
        actor=actor,
        notes=notes,
        timestamp=utc_now_iso(),
        prev_hash="0" * 64,
        payload=payload or {"attack": "prev-hash-mismatch"},
    )
    event = await _sign_entry_event(entry_data, signer)

    async with _DaprRawClient(cfg, transport=transport) as raw:
        await raw.publish(event.model_dump(mode="json"))

    return AttackResult(
        scenario="prev-hash-mismatch",
        stream=stream,
        expected_outcome="DROP + HALT STREAM (incident: prev_hash_mismatch)",
        details={
            "version": next_ver,
            "expected_prev_hash": latest["entry_hash"],
            "forged_prev_hash": "0" * 64,
            "entry_hash": event.entry_hash,
        },
    )


async def attack_version_gap(
    cfg: CliConfig,
    *,
    stream: str,
    skip: int = 5,
    payload: dict[str, Any] | None = None,
    actor: str = "out-of-order@example.com",
    notes: str = "attack: out-of-order version gap",
    transport: httpx2.AsyncBaseTransport | None = None,
) -> AttackResult:
    """Publish a validly signed future version skipping intermediate versions."""
    if skip < 2:
        raise ValueError("skip must be >= 2 to create a version gap")
    latest = await _latest_or_none(cfg, stream, transport=transport)
    base_ver = int(latest["version"]) if latest is not None else 0
    target_ver = base_ver + skip
    signer = LocalSigner(cfg.key_path)
    entry_data = LedgerEntryData(
        app_id=cfg.app_id,
        ledger_id=cfg.ledger_id,
        ledger_module_version=__version__,
        stream_key=stream,
        version=target_ver,
        actor=actor,
        notes=notes,
        timestamp=utc_now_iso(),
        prev_hash="b" * 64,
        payload=payload or {"attack": "version-gap", "skipped_to": target_ver},
    )
    event = await _sign_entry_event(entry_data, signer)

    async with _DaprRawClient(cfg, transport=transport) as raw:
        await raw.publish(event.model_dump(mode="json"))

    return AttackResult(
        scenario="version-gap",
        stream=stream,
        expected_outcome=(
            "RETRY (gaps_deferred incremented; non-halting version_gap_timeout incident "
            "after GAP_TIMEOUT_SECONDS)"
        ),
        details={
            "previous_version": base_ver,
            "published_version": target_ver,
            "entry_hash": event.entry_hash,
        },
    )


async def attack_tamper_storage(
    cfg: CliConfig,
    *,
    stream: str,
    version: int | None = None,
    payload: dict[str, Any] | None = None,
    transport: httpx2.AsyncBaseTransport | None = None,
) -> AttackResult:
    """Directly mutate an entry in Dapr State Store without updating its hash or signature."""
    async with _DaprRawClient(cfg, transport=transport) as raw:
        target_ver = version
        if target_ver is None:
            head, _ = await raw.state_get(_head_key(cfg.ledger_id, stream), ledger_id=cfg.ledger_id)
            if not isinstance(head, dict) or not isinstance(head.get("version"), int):
                raise ValueError(f"Stream {stream!r} has no head in Dapr state store")
            target_ver = int(head["version"])

        ekey = _entry_key(cfg.ledger_id, stream, target_ver)
        doc, etag = await raw.state_get(ekey, ledger_id=cfg.ledger_id)
        if not isinstance(doc, dict):
            raise ValueError(f"Entry {stream!r} v{target_ver} not found in Dapr state store")

        original_payload = doc.get("payload")
        mutated = dict(doc)
        if payload is not None:
            mutated["payload"] = payload
        else:
            new_payload = dict(original_payload) if isinstance(original_payload, dict) else {}
            new_payload["tampered_in_storage"] = True
            mutated["payload"] = new_payload

        await raw.state_save(ekey, mutated, ledger_id=cfg.ledger_id, etag=etag)

    return AttackResult(
        scenario="tamper-storage",
        stream=stream,
        expected_outcome="Safe read / verify raises LedgerTamperedError on next producer check",
        details={
            "version": target_ver,
            "state_key": ekey,
            "original_payload": original_payload,
            "mutated_payload": mutated["payload"],
        },
    )


async def attack_rollback_storage(
    cfg: CliConfig,
    *,
    stream: str,
    to_version: int | None = None,
    attest: bool = False,
    then_append: bool = False,
    actor: str = "rollback-attacker@example.com",
    notes: str = "post-rollback write",
    transport: httpx2.AsyncBaseTransport | None = None,
) -> AttackResult:
    """Roll back the stream head in Dapr State Store and delete newer entries."""
    async with _DaprRawClient(cfg, transport=transport) as raw:
        hkey = _head_key(cfg.ledger_id, stream)
        head, head_etag = await raw.state_get(hkey, ledger_id=cfg.ledger_id)
        if not isinstance(head, dict) or not isinstance(head.get("version"), int):
            raise ValueError(f"Stream {stream!r} has no head in Dapr state store")
        current_ver = int(head["version"])
        target_ver = (current_ver - 1) if to_version is None else to_version
        if target_ver < 0 or target_ver >= current_ver:
            raise ValueError(
                f"to_version must be between 0 and {current_ver - 1} for stream at v{current_ver}"
            )

        if target_ver == 0:
            await raw.state_delete(hkey, ledger_id=cfg.ledger_id)
            new_head: dict[str, Any] | None = None
        else:
            target_doc, _ = await raw.state_get(
                _entry_key(cfg.ledger_id, stream, target_ver),
                ledger_id=cfg.ledger_id,
            )
            if not isinstance(target_doc, dict) or not isinstance(
                target_doc.get("entry_hash"), str
            ):
                raise ValueError(f"Target rollback entry v{target_ver} missing in Dapr state store")
            new_head = {
                "version": target_ver,
                "entry_hash": target_doc["entry_hash"],
            }
            await raw.state_save(hkey, new_head, ledger_id=cfg.ledger_id, etag=head_etag)

        deleted_versions: list[int] = []
        for ver in range(target_ver + 1, current_ver + 1):
            await raw.state_delete(_entry_key(cfg.ledger_id, stream, ver), ledger_id=cfg.ledger_id)
            deleted_versions.append(ver)

    attest_chunks = 0
    post_append: dict[str, Any] | None = None
    if attest or then_append:
        async with open_ledger_context(cfg, transport=transport) as ctx:
            if attest:
                attest_chunks = await ctx.ledger.publish_head_attestation()
            if then_append:
                entry = await append_entry(
                    ctx.ledger,
                    cfg,
                    stream=stream,
                    payload={"after_rollback": True, "replaced_version": target_ver + 1},
                    actor=actor,
                    notes=notes,
                )
                post_append = {
                    "version": entry.version,
                    "entry_hash": entry.entry_hash,
                    "timestamp": normalize_timestamp(entry.timestamp),
                }

    outcomes: list[str] = ["Producer state rolled back"]
    if attest:
        outcomes.append(
            "Head attestation published (receiver records rollback_detected & HALTS stream "
            "once missing entry age > ATTESTATION_CLOCK_SKEW_SECONDS)"
        )
    if then_append:
        outcomes.append(
            f"Appended replacement v{target_ver + 1} (receiver records fork_detected & HALTS)"
        )

    return AttackResult(
        scenario="rollback-storage",
        stream=stream,
        expected_outcome="; ".join(outcomes),
        details={
            "previous_version": current_ver,
            "rolled_back_to_version": target_ver,
            "deleted_versions": deleted_versions,
            "new_head": new_head,
            "attestation_events_published": attest_chunks,
            "post_rollback_append": post_append,
        },
    )


async def attack_malformed(
    cfg: CliConfig,
    *,
    stream: str,
    extra_bytes: int = 0,
    transport: httpx2.AsyncBaseTransport | None = None,
) -> AttackResult:
    """Publish a schema-invalid event payload (optionally oversized) to Dapr Pub/Sub."""
    if extra_bytes < 0:
        raise ValueError("extra_bytes must be >= 0")
    junk_body: dict[str, Any] = {
        "event_type": "ledger_entry_appended",
        "event_version": 1,
        "event_id": f"malformed-{stream}",
        "entry": {"stream_key": stream, "bad": True},
    }
    if extra_bytes > 0:
        junk_body["padding"] = "X" * extra_bytes

    async with _DaprRawClient(cfg, transport=transport) as raw:
        await raw.publish(junk_body)

    return AttackResult(
        scenario="malformed",
        stream=stream,
        expected_outcome=(
            "DROP (non-halting incident: invalid_event_schema:*; stored raw_event capped at 4 KB)"
        ),
        details={
            "stream": stream,
            "extra_bytes": extra_bytes,
        },
    )
