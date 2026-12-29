from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import os
import shutil
import sys
import time
import uuid
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx2

import dapr_ledger
from dapr_ledger import (
    DaprEventPublisher,
    DaprStateLedgerStorage,
    LedgerRuntime,
    LocalPemKeyResolver,
    LocalSigner,
    NullPublisher,
)
from dapr_ledger._internal import normalize_timestamp, utc_now_iso
from dapr_ledger.models import (
    AllowlistConfig,
    AppAllowlistEntry,
    LedgerEntryAppendedEvent,
    LedgerEntryData,
    validate_identifier,
)
from dapr_ledger.storage import stored_entry_to_dict
from dapr_ledger.verification import canonical_entry_digest


def _atomic_write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.{uuid.uuid4().hex}.tmp"
    text = json.dumps(payload, indent=2) + "\n"
    try:
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def add_key_to_allowlist(
    *,
    key_path: Path,
    public_key_export: Path | None,
    allowlist_path: Path,
    app_id: str,
    ledger_id: str,
) -> dict[str, Any]:
    """Create/load a LocalSigner and add its key_id to allowlist.json while keeping old keys."""
    signer = LocalSigner(key_path, public_key_export_path=public_key_export)
    if allowlist_path.exists():
        cfg = AllowlistConfig.model_validate_json(allowlist_path.read_text(encoding="utf-8"))
    else:
        cfg = AllowlistConfig(allow_all_local=False)

    entry = cfg.apps.get(app_id)
    if entry is None:
        entry = AppAllowlistEntry(ledgers=[ledger_id], key_ids=[signer.key_id])
    else:
        ledgers = list(entry.ledgers)
        if ledger_id not in ledgers:
            ledgers.append(ledger_id)
        key_ids = list(entry.key_ids)
        if signer.key_id not in key_ids:
            key_ids.append(signer.key_id)
        entry = entry.model_copy(update={"ledgers": ledgers, "key_ids": key_ids})

    cfg.apps[app_id] = entry
    cfg.allow_all_local = False
    _atomic_write_json(allowlist_path, cfg.model_dump(mode="json"))
    return {
        "app_id": app_id,
        "ledger_id": ledger_id,
        "added_key_id": signer.key_id,
        "all_key_ids": list(entry.key_ids),
        "allowlist_path": str(allowlist_path),
    }


def set_expected_start_any(
    *,
    allowlist_path: Path,
    app_id: str,
    ledger_id: str,
) -> dict[str, Any]:
    """Set expected_start_versions[app/ledger/*] = 'any' in allowlist.json."""
    from dapr_ledger.models import validate_identifier

    app_clean = validate_identifier(app_id, field_name="app_id")
    ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
    cfg = AllowlistConfig.model_validate_json(allowlist_path.read_text(encoding="utf-8"))
    pattern = f"{app_clean}/{ledger_clean}/*"
    cfg.expected_start_versions[pattern] = "any"
    _atomic_write_json(allowlist_path, cfg.model_dump(mode="json"))
    return {
        "pattern": pattern,
        "expected_start_versions": dict(cfg.expected_start_versions),
        "allowlist_path": str(allowlist_path),
    }


def set_storage_access(*, path: Path, mode: str) -> dict[str, Any]:
    """Lock or unlock a WORM directory using chmod 0o000 / 0o700."""
    if mode == "locked":
        os.chmod(path, 0o000)
    elif mode == "open":
        os.chmod(path, 0o700)
    else:
        raise ValueError(f"Unsupported mode: {mode!r}")
    return {"path": str(path), "mode": mode}


def wipe_cursors(*, checkpoint_dir: Path) -> dict[str, Any]:
    """Delete mutable cursor files under checkpoint_dir/cursors while keeping WORM JSONL."""
    cursors_dir = checkpoint_dir / "cursors"
    removed = 0
    if cursors_dir.exists():
        for child in list(cursors_dir.iterdir()):
            if child.is_dir():
                shutil.rmtree(child)
            else:
                child.unlink()
            removed += 1
    return {
        "cursors_dir": str(cursors_dir),
        "removed_entries": removed,
        "checkpoints_jsonl_exists": (checkpoint_dir / "checkpoints.jsonl").is_file(),
    }


def tamper_worm_jsonl(*, checkpoints_jsonl: Path) -> dict[str, Any]:
    """Mutate a saved WORM checkpoint payload in place without updating hashes or signatures."""
    lines = [
        line for line in checkpoints_jsonl.read_text(encoding="utf-8").splitlines() if line.strip()
    ]
    if not lines:
        raise ValueError(f"No checkpoints found in {checkpoints_jsonl}")
    target_idx = 1 if len(lines) >= 2 else 0
    rec = json.loads(lines[target_idx])
    payload = rec.get("entry", {}).get("payload", {})
    original_payload = dict(payload) if isinstance(payload, dict) else {}
    mutated_payload = dict(original_payload)
    mutated_payload["amount"] = 999999
    mutated_payload["worm_tampered"] = True
    rec["entry"]["payload"] = mutated_payload
    lines[target_idx] = json.dumps(rec, separators=(",", ":"), ensure_ascii=False)

    tmp = checkpoints_jsonl.parent / f".{checkpoints_jsonl.name}.{uuid.uuid4().hex}.tmp"
    try:
        tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
        os.replace(tmp, checkpoints_jsonl)
    finally:
        tmp.unlink(missing_ok=True)

    return {
        "checkpoints_jsonl": str(checkpoints_jsonl),
        "tampered_line": target_idx + 1,
        "version": rec.get("entry", {}).get("version"),
        "original_payload": original_payload,
        "mutated_payload": mutated_payload,
    }


def prepare_gen2_dir(*, gen2_dir: Path) -> dict[str, Any]:
    """Create a fresh WORM generation directory with owner-only permissions."""
    gen2_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(gen2_dir, 0o700)
    return {"gen2_dir": str(gen2_dir), "ready": True}


def set_fm7_mode(
    *,
    config_path: Path,
    signing_key_path: str,
    key_resolver: str,
    schema_mode: str,
) -> dict[str, Any]:
    """Persist FM7 producer runtime configuration."""
    if key_resolver not in ("single", "directory"):
        raise ValueError(f"Unsupported key_resolver: {key_resolver!r}")
    if schema_mode not in ("v1", "v2_strict", "v2_compat"):
        raise ValueError(f"Unsupported schema_mode: {schema_mode!r}")
    cfg = {
        "signing_key_path": signing_key_path,
        "key_resolver": key_resolver,
        "schema_mode": schema_mode,
    }
    _atomic_write_json(config_path, cfg)
    return cfg


async def check_readyz(*, url: str, expect_status: int) -> tuple[int, dict[str, Any]]:
    target = f"{url.rstrip('/')}/readyz"
    async with httpx2.AsyncClient(timeout=3.0) as client:
        resp = await client.get(target)
        try:
            body: Any = resp.json()
        except ValueError:
            body = resp.text
        out = {"url": target, "status_code": resp.status_code, "body": body}
        return (0 if resp.status_code == expect_status else 1), out


async def wait_cursor(
    *,
    receiver_url: str,
    app_id: str,
    ledger_id: str,
    stream: str,
    expected_status: str,
    min_version: int,
    timeout_seconds: float,
) -> dict[str, Any]:
    clean_app = validate_identifier(app_id, field_name="app_id")
    clean_ledger = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
    clean_stream = validate_identifier(stream, field_name="stream_key")
    path = (
        f"/checkpoints/{quote(clean_app, safe='')}/"
        f"{quote(clean_ledger, safe='')}/"
        f"{quote(clean_stream, safe='')}"
    )
    deadline = time.monotonic() + timeout_seconds
    last_body: Any = None
    async with httpx2.AsyncClient(base_url=receiver_url.rstrip("/"), timeout=3.0) as client:
        while time.monotonic() < deadline:
            try:
                resp = await client.get(path, headers={"X-Actor": "lab-helper"})
                if resp.status_code == 200:
                    data = resp.json()
                    last_body = data
                    if (
                        data.get("status") == expected_status
                        and int(data.get("last_version", 0)) >= min_version
                    ):
                        return data
            except httpx2.HTTPError as exc:
                last_body = str(exc)
            await asyncio.sleep(0.5)
    raise TimeoutError(
        f"Timed out waiting for {clean_stream} status={expected_status} "
        f"last_version>={min_version}; last={last_body!r}"
    )


async def fm1_rotated_append(
    *,
    dapr_url: str,
    app_id: str,
    ledger_id: str,
    stream: str,
    key_path: Path,
    public_key_export: Path,
    public_keys_dir: Path,
) -> dict[str, Any]:
    """Append an entry signed by a newly rotated key not yet added to allowlist.json."""
    async with contextlib.AsyncExitStack() as stack:
        signer = LocalSigner(key_path, public_key_export_path=public_key_export)
        storage = DaprStateLedgerStorage(store_name="statestore", dapr_http_url=dapr_url)
        stack.push_async_callback(storage.close)
        publisher = DaprEventPublisher(dapr_http_url=dapr_url, pubsub_name="pubsub")
        stack.push_async_callback(publisher.close)
        resolver = LocalPemKeyResolver(key_path=public_keys_dir)
        runtime = LedgerRuntime.create(
            app_id=app_id,
            storage=storage,
            signer=signer,
            publisher=publisher,
            topic="ledger-entries",
            key_resolver=resolver,
            background_worker=False,
        )
        stack.push_async_callback(runtime.close)
        ledger = runtime.get_ledger(ledger_id, stream_key="stream")
        entry = await ledger.append(
            {
                "stream": stream,
                "order": "fm1-rotated-key",
                "amount": 300,
                "ts": utc_now_iso(),
            },
            actor="rotated-pod@example.com",
            notes="FM1 append with unallowlisted rotated key",
        )
        await ledger.flush()
        return {
            "app_id": app_id,
            "ledger_id": ledger_id,
            "stream": stream,
            "version": entry.version,
            "entry_hash": entry.entry_hash,
            "key_id": entry.key_id,
        }


async def fm2_create_gap(
    *,
    dapr_url: str,
    app_id: str,
    ledger_id: str,
    stream: str,
    key_path: Path,
    gap_timeout: float,
) -> dict[str, Any]:
    """Create lost-in-transit versions in DB (empty outbox), then publish a future version."""
    async with contextlib.AsyncExitStack() as stack:
        signer = LocalSigner(key_path)
        storage = DaprStateLedgerStorage(store_name="statestore", dapr_http_url=dapr_url)
        stack.push_async_callback(storage.close)
        null_pub = NullPublisher()
        rt_lost = LedgerRuntime.create(
            app_id=app_id,
            storage=storage,
            signer=signer,
            publisher=null_pub,
            topic="ledger-entries",
            background_worker=False,
        )
        lost_versions: list[int] = []
        try:
            ledger_lost = rt_lost.get_ledger(ledger_id, stream_key="stream")
            for idx in range(2):
                e = await ledger_lost.append(
                    {
                        "stream": stream,
                        "step": f"lost-in-bus-{idx + 1}",
                        "ts": utc_now_iso(),
                    },
                    actor="producer@example.com",
                    notes="FM2 simulated lost pubsub message",
                )
                await storage.mark_published(ledger_id, stream, e.version)
                lost_versions.append(e.version)
        finally:
            await rt_lost.close()

        real_pub = DaprEventPublisher(dapr_http_url=dapr_url, pubsub_name="pubsub")
        stack.push_async_callback(real_pub.close)
        rt_ahead = LedgerRuntime.create(
            app_id=app_id,
            storage=storage,
            signer=signer,
            publisher=real_pub,
            topic="ledger-entries",
            background_worker=False,
        )
        stack.push_async_callback(rt_ahead.close)
        ledger_ahead = rt_ahead.get_ledger(ledger_id, stream_key="stream")
        future_entry = await ledger_ahead.append(
            {
                "stream": stream,
                "step": "delivered-out-of-order",
                "ts": utc_now_iso(),
            },
            actor="producer@example.com",
            notes="FM2 out-of-order future entry",
        )
        await ledger_ahead.flush()
        await asyncio.sleep(gap_timeout + 1.5)
        entry_data = LedgerEntryData(
            app_id=future_entry.app_id,
            ledger_id=future_entry.ledger_id,
            ledger_module_version=future_entry.ledger_module_version or dapr_ledger.__version__,
            stream_key=future_entry.stream_key,
            version=future_entry.version,
            schema_version=future_entry.schema_version,
            allow_chain_reset=future_entry.allow_chain_reset,
            actor=future_entry.actor,
            notes=future_entry.notes,
            timestamp=normalize_timestamp(future_entry.timestamp),
            prev_hash=future_entry.prev_hash,
            payload=dict(future_entry.payload),
        )
        digest = canonical_entry_digest(entry_data)
        event = LedgerEntryAppendedEvent(
            event_version=1,
            event_id=digest.hex(),
            entry=entry_data,
            entry_hash=future_entry.entry_hash,
            key_id=future_entry.key_id,
            algorithm=future_entry.algorithm,
            signature=future_entry.signature,
        )
        await real_pub.publish("ledger-entries", event)
        return {
            "stream": stream,
            "lost_in_bus_versions": lost_versions,
            "delivered_ahead_version": future_entry.version,
            "gap_timeout_waited_seconds": gap_timeout + 1.5,
        }


async def fm6_diff(
    *,
    dapr_url: str,
    receiver_url: str,
    app_id: str,
    ledger_id: str,
    stream: str,
) -> dict[str, Any]:
    """Compare producer state entries against WORM checkpoints version by version."""
    from dapr_ledger.models import validate_identifier

    app_clean = validate_identifier(app_id, field_name="app_id")
    ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
    stream_clean = validate_identifier(stream, field_name="stream_key")
    storage = DaprStateLedgerStorage(store_name="statestore", dapr_http_url=dapr_url)
    try:
        prod_docs = await storage.get_history(ledger_clean, stream_clean)
    finally:
        await storage.close()

    prod_by_ver: dict[int, dict[str, Any]] = {}
    for raw in prod_docs:
        doc = stored_entry_to_dict(raw)
        ver = doc.get("version")
        if isinstance(ver, int) and not isinstance(ver, bool):
            prod_by_ver[ver] = doc
    worm_by_ver: dict[int, dict[str, Any]] = {}
    base = (
        f"/checkpoints/{quote(app_clean, safe='')}/"
        f"{quote(ledger_clean, safe='')}/"
        f"{quote(stream_clean, safe='')}"
    )
    async with httpx2.AsyncClient(base_url=receiver_url.rstrip("/"), timeout=5.0) as client:
        for ver in sorted(prod_by_ver):
            resp = await client.get(f"{base}/{ver}", headers={"X-Actor": "lab-helper"})
            if resp.status_code == 200:
                worm_by_ver[ver] = resp.json()
            elif resp.status_code != 404:
                resp.raise_for_status()

    diffs: list[dict[str, Any]] = []
    for ver in sorted(set(prod_by_ver) | set(worm_by_ver)):
        p_doc = prod_by_ver.get(ver)
        w_rec = worm_by_ver.get(ver)
        p_payload = p_doc.get("payload") if p_doc else None
        w_payload = w_rec.get("entry", {}).get("payload") if w_rec else None
        diffs.append(
            {
                "version": ver,
                "payload_matches_worm": p_payload == w_payload,
                "producer_payload": p_payload,
                "worm_payload": w_payload,
                "producer_entry_hash": p_doc.get("entry_hash") if p_doc else None,
                "worm_entry_hash": w_rec.get("entry_hash") if w_rec else None,
            }
        )
    return {
        "app_id": app_id,
        "ledger_id": ledger_id,
        "stream": stream,
        "versions": diffs,
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Failure-modes playground helper")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_rz = sub.add_parser("check-readyz")
    p_rz.add_argument("--url", default="http://checkpoint-receiver:8000")
    p_rz.add_argument("--expect-status", type=int, default=200)

    p_wc = sub.add_parser("wait-cursor")
    p_wc.add_argument("--receiver-url", default="http://checkpoint-receiver:8000")
    p_wc.add_argument("--app-id", default="playground-producer")
    p_wc.add_argument("--ledger-id", default="demo_ledger")
    p_wc.add_argument("--stream", required=True)
    p_wc.add_argument("--status", choices=("active", "halted"), required=True)
    p_wc.add_argument("--min-version", type=int, required=True)
    p_wc.add_argument("--timeout", type=float, default=30.0)

    p_ak = sub.add_parser("allowlist-add-key")
    p_ak.add_argument("--key-path", type=Path, required=True)
    p_ak.add_argument("--public-key-export", type=Path)
    p_ak.add_argument("--allowlist-path", type=Path, required=True)
    p_ak.add_argument("--app-id", default="playground-producer")
    p_ak.add_argument("--ledger-id", default="demo_ledger")

    p_sa = sub.add_parser("allowlist-set-start-any")
    p_sa.add_argument("--allowlist-path", type=Path, required=True)
    p_sa.add_argument("--app-id", default="playground-producer")
    p_sa.add_argument("--ledger-id", default="demo_ledger")

    p_fm1 = sub.add_parser("fm1-rotated-append")
    p_fm1.add_argument("--dapr-url", default="http://producer-dapr:3500")
    p_fm1.add_argument("--app-id", default="playground-producer")
    p_fm1.add_argument("--ledger-id", default="demo_ledger")
    p_fm1.add_argument("--stream", required=True)
    p_fm1.add_argument("--key-path", type=Path, required=True)
    p_fm1.add_argument("--public-key-export", type=Path, required=True)
    p_fm1.add_argument("--public-keys-dir", type=Path, required=True)

    p_fm2 = sub.add_parser("fm2-create-gap")
    p_fm2.add_argument("--dapr-url", default="http://producer-dapr:3500")
    p_fm2.add_argument("--app-id", default="playground-producer")
    p_fm2.add_argument("--ledger-id", default="demo_ledger")
    p_fm2.add_argument("--stream", required=True)
    p_fm2.add_argument("--key-path", type=Path, required=True)
    p_fm2.add_argument("--gap-timeout", type=float, default=5.0)

    p_fm6 = sub.add_parser("fm6-diff")
    p_fm6.add_argument("--dapr-url", default="http://producer-dapr:3500")
    p_fm6.add_argument("--receiver-url", default="http://checkpoint-receiver:8000")
    p_fm6.add_argument("--app-id", default="playground-producer")
    p_fm6.add_argument("--ledger-id", default="demo_ledger")
    p_fm6.add_argument("--stream", required=True)

    p_fm8 = sub.add_parser("fm8-set-storage-access")
    p_fm8.add_argument("--path", type=Path, required=True)
    p_fm8.add_argument("--mode", choices=("locked", "open"), required=True)

    p_fm9w = sub.add_parser("fm9-wipe-cursors")
    p_fm9w.add_argument("--checkpoint-dir", type=Path, required=True)

    p_fm9t = sub.add_parser("fm9-tamper-worm")
    p_fm9t.add_argument("--checkpoints-jsonl", type=Path, required=True)

    p_fm9g = sub.add_parser("fm9-prepare-gen2")
    p_fm9g.add_argument("--gen2-dir", type=Path, required=True)

    p_fm7 = sub.add_parser("fm7-set-mode")
    p_fm7.add_argument("--config-path", type=Path, required=True)
    p_fm7.add_argument("--signing-key-path", required=True)
    p_fm7.add_argument("--key-resolver", choices=("single", "directory"), required=True)
    p_fm7.add_argument("--schema-mode", choices=("v1", "v2_strict", "v2_compat"), required=True)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.cmd == "check-readyz":
        rc, out = asyncio.run(check_readyz(url=args.url, expect_status=args.expect_status))
        print(json.dumps(out, indent=2))
        return rc
    if args.cmd == "wait-cursor":
        out = asyncio.run(
            wait_cursor(
                receiver_url=args.receiver_url,
                app_id=args.app_id,
                ledger_id=args.ledger_id,
                stream=args.stream,
                expected_status=args.status,
                min_version=args.min_version,
                timeout_seconds=args.timeout,
            )
        )
        print(json.dumps(out, indent=2))
        return 0
    if args.cmd == "allowlist-add-key":
        out = add_key_to_allowlist(
            key_path=args.key_path,
            public_key_export=args.public_key_export,
            allowlist_path=args.allowlist_path,
            app_id=args.app_id,
            ledger_id=args.ledger_id,
        )
        print(json.dumps(out, indent=2))
        return 0
    if args.cmd == "allowlist-set-start-any":
        out = set_expected_start_any(
            allowlist_path=args.allowlist_path,
            app_id=args.app_id,
            ledger_id=args.ledger_id,
        )
        print(json.dumps(out, indent=2))
        return 0
    if args.cmd == "fm1-rotated-append":
        out = asyncio.run(
            fm1_rotated_append(
                dapr_url=args.dapr_url,
                app_id=args.app_id,
                ledger_id=args.ledger_id,
                stream=args.stream,
                key_path=args.key_path,
                public_key_export=args.public_key_export,
                public_keys_dir=args.public_keys_dir,
            )
        )
        print(json.dumps(out, indent=2))
        return 0
    if args.cmd == "fm2-create-gap":
        out = asyncio.run(
            fm2_create_gap(
                dapr_url=args.dapr_url,
                app_id=args.app_id,
                ledger_id=args.ledger_id,
                stream=args.stream,
                key_path=args.key_path,
                gap_timeout=args.gap_timeout,
            )
        )
        print(json.dumps(out, indent=2))
        return 0
    if args.cmd == "fm6-diff":
        out = asyncio.run(
            fm6_diff(
                dapr_url=args.dapr_url,
                receiver_url=args.receiver_url,
                app_id=args.app_id,
                ledger_id=args.ledger_id,
                stream=args.stream,
            )
        )
        print(json.dumps(out, indent=2))
        return 0
    if args.cmd == "fm8-set-storage-access":
        out = set_storage_access(path=args.path, mode=args.mode)
        print(json.dumps(out, indent=2))
        return 0
    if args.cmd == "fm9-wipe-cursors":
        out = wipe_cursors(checkpoint_dir=args.checkpoint_dir)
        print(json.dumps(out, indent=2))
        return 0
    if args.cmd == "fm9-tamper-worm":
        out = tamper_worm_jsonl(checkpoints_jsonl=args.checkpoints_jsonl)
        print(json.dumps(out, indent=2))
        return 0
    if args.cmd == "fm9-prepare-gen2":
        out = prepare_gen2_dir(gen2_dir=args.gen2_dir)
        print(json.dumps(out, indent=2))
        return 0
    if args.cmd == "fm7-set-mode":
        out = set_fm7_mode(
            config_path=args.config_path,
            signing_key_path=args.signing_key_path,
            key_resolver=args.key_resolver,
            schema_mode=args.schema_mode,
        )
        print(json.dumps(out, indent=2))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
