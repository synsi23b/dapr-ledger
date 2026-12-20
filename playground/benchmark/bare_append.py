"""Minimal, unsafe MongoDB + Dapr Pub/Sub + local ES256 append-and-publish baseline."""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import UTC, datetime
from typing import Any

import httpx2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils


async def bare_append_and_publish(
    collection: Any,
    http_client: httpx2.AsyncClient,
    publish_url: str,
    private_key: ec.EllipticCurvePrivateKey,
    key_id: str,
    *,
    app_id: str,
    ledger_id: str,
    stream_key: str,
    payload: dict[str, Any],
    actor: str,
    notes: str,
) -> dict[str, Any]:
    """Append a signed entry to MongoDB and publish it to Dapr Pub/Sub without safety checks."""
    latest = await collection.find_one({"stream_key": stream_key}, sort=[("version", -1)])
    version = 1 if latest is None else latest["version"] + 1
    prev_hash = None if latest is None else latest["entry_hash"]
    ts = datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    entry: dict[str, Any] = {"app_id": app_id, "ledger_id": ledger_id, "stream_key": stream_key}
    entry |= {"ledger_module_version": "0.3.0", "version": version, "schema_version": 0}
    entry |= {"allow_chain_reset": False, "actor": actor, "notes": notes, "timestamp": ts}
    entry |= {"prev_hash": prev_hash, "payload": payload}
    canonical = json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    digest = hashlib.sha256(canonical.encode()).digest()
    entry_hash = digest.hex()
    der_sig = private_key.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    r, s = utils.decode_dss_signature(der_sig)
    signature = base64.b64encode(r.to_bytes(32, "big") + s.to_bytes(32, "big")).decode("ascii")
    proof = {
        "entry_hash": entry_hash,
        "key_id": key_id,
        "algorithm": "ES256",
        "signature": signature,
    }
    doc = {**entry, **proof}
    await collection.insert_one(doc)
    event = {"event_type": "ledger_entry_appended", "event_version": 1, "event_id": entry_hash}
    event |= {"entry": entry, **proof}
    (await http_client.post(publish_url, json=event)).raise_for_status()
    return doc
