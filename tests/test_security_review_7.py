from __future__ import annotations

import asyncio
import base64
import hashlib
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import httpx2
from pydantic import BaseModel, ValidationError

from dapr_ledger.allowlist import AllowlistPolicy
from dapr_ledger.checkpoint import CheckpointReceiver
from dapr_ledger.errors import LedgerTamperedError
from dapr_ledger.incidents import cap_raw_event
from dapr_ledger.jcs import canonicalize
from dapr_ledger.ledger import Ledger
from dapr_ledger.models import (
    AllowlistConfig,
    AppAllowlistEntry,
    CheckpointRecord,
    HeadAttestationData,
    HeadAttestationEvent,
    LedgerEntryAppendedEvent,
    LedgerEntryData,
    SecurityIncident,
    StreamCursor,
    StreamHead,
    StreamSnapshotData,
)
from dapr_ledger.receiver_client import CheckpointReceiverClient
from dapr_ledger.reconcile import Reconciler
from dapr_ledger.reconcile_io import (
    GateTransports,
    ReconcileGateConfig,
    open_gate_resources,
)
from dapr_ledger.schema import MAX_SCHEMA_VERSION, LedgerSchema
from dapr_ledger.signing import LocalSigner, SignerKeyResolver
from dapr_ledger.storage import checkpoint_blob_name
from dapr_ledger.testing import (
    InMemoryCheckpointStorage,
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)
from dapr_ledger.verification import compute_checkpoint_hash
from dapr_ledger.worm_readers import AzureBlobWormReader, FileWormReader


def _make_checkpoints(
    docs: list[dict[str, Any]], *, start_version: int = 1
) -> list[CheckpointRecord]:
    records: list[CheckpointRecord] = []
    prev_cp_hash: str | None = None
    now = "2026-12-18T00:00:00Z"
    for doc in docs:
        is_reset = bool(
            doc.get("version", 1) > 1
            and doc.get("prev_hash") is None
            and doc.get("allow_chain_reset") is True
        )
        entry = LedgerEntryData(
            app_id=doc["app_id"],
            ledger_id=doc["ledger_id"],
            ledger_module_version=doc["ledger_module_version"],
            stream_key=doc["stream_key"],
            version=doc["version"],
            schema_version=doc.get("schema_version", 0),
            allow_chain_reset=bool(doc.get("allow_chain_reset") is True),
            actor=doc["actor"],
            notes=doc["notes"],
            timestamp=doc["timestamp"],
            prev_hash=doc.get("prev_hash"),
            payload=doc["payload"],
        )
        cp_hash = compute_checkpoint_hash(
            entry_hash=doc["entry_hash"],
            prev_checkpoint_hash=prev_cp_hash,
            start_version=start_version,
            key_id=doc["key_id"],
            algorithm=doc["algorithm"],
            signature=doc["signature"],
            chain_reset=is_reset,
        )
        rec = CheckpointRecord(
            entry=entry,
            entry_hash=doc["entry_hash"],
            key_id=doc["key_id"],
            algorithm=doc["algorithm"],
            signature=doc["signature"],
            start_version=start_version,
            chain_reset=is_reset,
            prev_checkpoint_hash=prev_cp_hash,
            checkpoint_hash=cp_hash,
            accepted_at=now,
        )
        records.append(rec)
        prev_cp_hash = cp_hash
    return records


def _write_jsonl(path: Path, records: list[CheckpointRecord]) -> None:
    lines = [r.model_dump_json() for r in records]
    path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


class TestSecurityReview7(unittest.IsolatedAsyncioTestCase):
    async def test_f1_verify_gate_detects_in_place_payload_tamper_and_historical_row_loss(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            signer = LocalSigner(Path(td) / "k.pem")
            resolver = SignerKeyResolver(signer)
            storage = InMemoryLedgerStorage()
            ledger: Ledger[dict[str, Any]] = Ledger(
                storage=storage,
                publisher=InMemoryEventPublisher(),
                app_id="app1",
                ledger_id="led1",
                stream_key="s1",
                signer=signer,
            )
            e1 = await ledger.append({"a": 1}, actor="u", notes="n1", stream_key="s1")
            e2 = await ledger.append({"a": 2}, actor="u", notes="n2", stream_key="s1")

            cps = _make_checkpoints([e1.model_dump(mode="json"), e2.model_dump(mode="json")])
            jsonl = Path(td) / "checkpoints.jsonl"
            _write_jsonl(jsonl, cps)

            # 1. Tamper v2["payload"] in-place keeping head entry_hash intact (prod_ver == worm_ver)
            for d in storage.docs["led1"]:
                if d["stream_key"] == "s1" and d["version"] == 2:
                    d["payload"] = {"a": 999}

            report = await Reconciler(
                app_id="app1",
                worm_reader=FileWormReader(jsonl),
                producer_storage=storage,
                key_resolver=resolver,
            ).verify(["led1"], replay_ahead=False)
            self.assertFalse(report.ok)
            self.assertEqual(report.ledgers[0].streams[0].status, "tampered")

            # 2. Restore v2, append v3 (producer ahead of WORM v2), and delete v1 historical row
            for d in storage.docs["led1"]:
                if d["stream_key"] == "s1" and d["version"] == 2:
                    d["payload"] = {"a": 2}
            await ledger.append({"a": 3}, actor="u", notes="n3", stream_key="s1")
            storage.docs["led1"] = [
                d
                for d in storage.docs["led1"]
                if not (d["stream_key"] == "s1" and d["version"] == 1)
            ]

            report2 = await Reconciler(
                app_id="app1",
                worm_reader=FileWormReader(jsonl),
                producer_storage=storage,
                key_resolver=resolver,
            ).verify(["led1"], replay_ahead=False)
            self.assertFalse(report2.ok)
            self.assertEqual(report2.ledgers[0].streams[0].status, "tampered")

    async def test_f1_receiver_worm_reader_heals_spoofed_or_deleted_mutable_cursors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            signer = LocalSigner(Path(td) / "k.pem")
            resolver = SignerKeyResolver(signer)
            storage = InMemoryLedgerStorage()
            ledger: Ledger[dict[str, Any]] = Ledger(
                storage=storage,
                publisher=InMemoryEventPublisher(),
                app_id="app1",
                ledger_id="led1",
                stream_key="s1",
                signer=signer,
            )
            e1 = await ledger.append({"a": 1}, actor="u", notes="n1", stream_key="s-spoof")
            e2 = await ledger.append({"a": 2}, actor="u", notes="n2", stream_key="s-spoof")
            cps_spoof = _make_checkpoints([e1.model_dump(mode="json"), e2.model_dump(mode="json")])

            d1 = await ledger.append({"b": 1}, actor="u", notes="n1", stream_key="s-del")
            d2 = await ledger.append({"b": 2}, actor="u", notes="n2", stream_key="s-del")
            d3 = await ledger.append({"b": 3}, actor="u", notes="n3", stream_key="s-del")
            cps_del = _make_checkpoints(
                [
                    d1.model_dump(mode="json"),
                    d2.model_dump(mode="json"),
                    d3.model_dump(mode="json"),
                ]
            )

            # Roll back s-del in producer to v1 and delete its mutable cursor
            storage.docs["led1"] = [
                d
                for d in storage.docs["led1"]
                if not (d["stream_key"] == "s-del" and d["version"] in (2, 3))
            ]

            # Deleted mutable cursor where producer and WORM are in sync at v1
            i1 = await ledger.append({"i": 1}, actor="u", notes="n1", stream_key="s-del-sync")
            cps_sync = _make_checkpoints([i1.model_dump(mode="json")])

            # Also a WORM-halted stream s-halted whose mutable cursor was deleted
            h1 = await ledger.append({"c": 1}, actor="u", notes="n1", stream_key="s-halted")
            cps_halted = _make_checkpoints([h1.model_dump(mode="json")])
            halt_inc = SecurityIncident(
                incident_id="inc-halt-1",
                detected_at="2026-12-18T00:00:00Z",
                reason="fork_detected:v1",
                app_id="app1",
                ledger_id="led1",
                stream_key="s-halted",
                version=1,
                halted=True,
                raw_event={},
            )

            cp_map: dict[tuple[str, int], CheckpointRecord] = {
                ("s-spoof", 1): cps_spoof[0],
                ("s-spoof", 2): cps_spoof[1],
                ("s-del", 1): cps_del[0],
                ("s-del", 2): cps_del[1],
                ("s-del", 3): cps_del[2],
                ("s-del-sync", 1): cps_sync[0],
                ("s-halted", 1): cps_halted[0],
            }

            def handler(request: httpx2.Request) -> httpx2.Response:
                if request.url.path == "/checkpoints":
                    if request.url.params.get("ledger_id") == "led-rst":
                        return httpx2.Response(
                            200,
                            json={
                                "items": [],
                                "total": 0,
                                "limit": 1000,
                                "offset": 0,
                                "has_more": False,
                            },
                        )
                    return httpx2.Response(
                        200,
                        json={
                            "items": [
                                {
                                    "app_id": "app1",
                                    "ledger_id": "led1",
                                    "stream_key": "s-spoof",
                                    "start_version": 1,
                                    "last_version": 999,
                                    "last_entry_hash": "0" * 64,
                                    "last_checkpoint_hash": "0" * 64,
                                    "status": "active",
                                    "updated_at": cps_spoof[0].accepted_at,
                                },
                                {
                                    "app_id": "app1",
                                    "ledger_id": "led1",
                                    "stream_key": "s-phantom",
                                    "start_version": 1,
                                    "last_version": 1,
                                    "last_entry_hash": "f" * 64,
                                    "last_checkpoint_hash": "f" * 64,
                                    "status": "active",
                                    "updated_at": cps_spoof[0].accepted_at,
                                },
                            ],
                            "total": 2,
                            "limit": 1000,
                            "offset": 0,
                            "has_more": False,
                        },
                    )
                if request.url.path.startswith(
                    "/checkpoints/app1/led1/"
                ) or request.url.path.startswith("/checkpoints/app1/led-rst/"):
                    parts = request.url.path.split("/")
                    if len(parts) == 6:
                        sk, ver_s = parts[4], parts[5]
                        rec = cp_map.get((sk, int(ver_s)))
                        if rec is not None:
                            return httpx2.Response(200, json=rec.model_dump(mode="json"))
                    return httpx2.Response(404)
                if request.url.path == "/incidents":
                    return httpx2.Response(
                        200,
                        json={
                            "items": [halt_inc.model_dump(mode="json")],
                            "total": 1,
                            "limit": 1000,
                            "offset": 0,
                            "has_more": False,
                        },
                    )
                return httpx2.Response(404)

            reader = CheckpointReceiverClient(
                "http://127.0.0.1:8080",
                transport=httpx2.MockTransport(handler),
            )
            cursors = await reader.list_stream_cursors("app1", "led1")
            by_sk = {c.stream_key: c for c in cursors}
            self.assertNotIn("s-phantom", by_sk)
            self.assertEqual(by_sk["s-spoof"].last_version, 2)
            self.assertEqual(by_sk["s-spoof"].last_entry_hash, cps_spoof[1].entry_hash)

            report = await Reconciler(
                app_id="app1",
                worm_reader=reader,
                producer_storage=storage,
                key_resolver=resolver,
            ).verify(["led1"], replay_ahead=False)
            self.assertFalse(report.ok)
            outcomes = {s.stream_key: s for s in report.ledgers[0].streams}
            self.assertEqual(outcomes["s-spoof"].status, "in_sync")
            self.assertEqual(outcomes["s-del"].status, "rollback_detected")
            self.assertEqual(outcomes["s-del-sync"].status, "in_sync")
            self.assertEqual(outcomes["s-halted"].status, "halted")

            # Ledger-scoped chain reset exercises _verify_producer_slice reset scan
            rst_ledger: Ledger[dict[str, Any]] = Ledger(
                storage=storage,
                publisher=InMemoryEventPublisher(),
                app_id="app1",
                ledger_id="led-rst",
                stream_key="s-rst",
                signer=signer,
                on_tamper="continue",
            )
            r1 = await rst_ledger.append({"r": 1}, actor="u", notes="n1", stream_key="s-rst")
            for d in storage.docs["led-rst"]:
                if d["stream_key"] == "s-rst" and d["version"] == 1:
                    d["payload"] = {"r": 999}
            r2 = await rst_ledger.append({"r": 2}, actor="u", notes="n2", stream_key="s-rst")
            r3 = await rst_ledger.append({"r": 3}, actor="u", notes="n3", stream_key="s-rst")
            cps_rst = _make_checkpoints(
                [
                    r1.model_dump(mode="json"),
                    r2.model_dump(mode="json"),
                    r3.model_dump(mode="json"),
                ],
                start_version=1,
            )
            cp_map[("s-rst", 1)] = cps_rst[0]
            cp_map[("s-rst", 2)] = cps_rst[1]
            cp_map[("s-rst", 3)] = cps_rst[2]
            report_reset = await Reconciler(
                app_id="app1",
                worm_reader=reader,
                producer_storage=storage,
                key_resolver=resolver,
            ).verify(["led-rst"], stream_keys=["s-rst"], replay_ahead=False)
            self.assertTrue(report_reset.ok)

    async def test_f1_jsonl_duplicate_fork_and_azure_misplaced_halt_blob_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            signer = LocalSigner(Path(td) / "k.pem")
            storage = InMemoryLedgerStorage()
            ledger: Ledger[dict[str, Any]] = Ledger(
                storage=storage,
                publisher=InMemoryEventPublisher(),
                app_id="app1",
                ledger_id="led1",
                stream_key="s1",
                signer=signer,
            )
            e1 = await ledger.append({"a": 1}, actor="u", notes="n1", stream_key="s1")
            cp1 = _make_checkpoints([e1.model_dump(mode="json")])[0]

            dup_jsonl = Path(td) / "dup.jsonl"
            _write_jsonl(dup_jsonl, [cp1, cp1])
            with self.assertRaisesRegex(LedgerTamperedError, "duplicate_version:v1"):
                await FileWormReader(dup_jsonl).load_stream("app1", "led1", "s1")

            fork_jsonl = Path(td) / "fork.jsonl"
            cp_fork = cp1.model_copy(update={"entry_hash": "0" * 64})
            _write_jsonl(fork_jsonl, [cp1, cp_fork])
            with self.assertRaisesRegex(LedgerTamperedError, "fork_detected:v1"):
                await FileWormReader(fork_jsonl).load_stream("app1", "led1", "s1")

            bad_halt = SecurityIncident(
                incident_id="inc-bad",
                detected_at="2026-12-18T00:00:00Z",
                reason="fork_detected:v1",
                app_id="app1",
                ledger_id="led1",
                stream_key="s1",
                version=1,
                halted=False,
                raw_event={},
            )
            cp_blob = checkpoint_blob_name("app1", "led1", "s1", 1)

            async def fake_download(**kwargs: Any) -> list[tuple[str, bytes]]:
                prefix = kwargs["prefix"]
                if prefix.startswith("halts/"):
                    return [
                        ("halts/app1/led1/wrong.json", bad_halt.model_dump_json().encode("utf-8"))
                    ]
                return [(cp_blob, cp1.model_dump_json().encode("utf-8"))]

            try:
                from _fake_azure import FakeBlobServiceClient
            except ImportError:
                from tests._fake_azure import FakeBlobServiceClient

            az_reader = AzureBlobWormReader(
                blob_service_client=FakeBlobServiceClient(
                    {
                        "checkpoints": {},
                        "incidents": {
                            "halts/app1/led1/wrong.json": bad_halt.model_dump_json().encode("utf-8")
                        },
                    }
                )
            )
            with self.assertRaisesRegex(LedgerTamperedError, "invalid_halt_blob:"):
                await az_reader.discover_streams("app1", "led1")

            raw_cp = cp1.model_dump_json().encode("utf-8")
            az_dup = AzureBlobWormReader(blob_service_client=object())
            with (
                patch.object(
                    az_dup._blobs,
                    "download_blobs_with_prefix",
                    new=AsyncMock(return_value=[(cp_blob, raw_cp), (cp_blob, raw_cp)]),
                ),
                patch.object(
                    az_dup._blobs,
                    "download_blob",
                    new=AsyncMock(return_value=None),
                ),
            ):
                with self.assertRaisesRegex(LedgerTamperedError, "duplicate_version:v1"):
                    await az_dup.load_stream("app1", "led1", "s1")

    async def test_f2_spoofed_mutable_halted_cursor_cannot_freeze_stream_or_suppress_attestation(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            signer = LocalSigner(Path(td) / "k.pem")
            resolver = SignerKeyResolver(signer)
            prod_storage = InMemoryLedgerStorage()
            cp_storage = InMemoryCheckpointStorage()
            policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={"app1": AppAllowlistEntry(ledgers=["led1"], key_ids=[signer.key_id])}
                )
            )
            receiver = CheckpointReceiver(storage=cp_storage, key_resolver=resolver, policy=policy)
            ledger: Ledger[dict[str, Any]] = Ledger(
                storage=prod_storage,
                publisher=InMemoryEventPublisher(),
                app_id="app1",
                ledger_id="led1",
                stream_key="s1",
                signer=signer,
            )

            async def send_entry(e: Any) -> None:
                doc = e.model_dump(mode="json")
                ev = LedgerEntryAppendedEvent(
                    event_version=1,
                    event_id=doc["entry_hash"],
                    entry=LedgerEntryData(
                        app_id=doc["app_id"],
                        ledger_id=doc["ledger_id"],
                        ledger_module_version=doc["ledger_module_version"],
                        stream_key=doc["stream_key"],
                        version=doc["version"],
                        schema_version=doc.get("schema_version", 0),
                        actor=doc["actor"],
                        notes=doc["notes"],
                        timestamp=doc["timestamp"],
                        prev_hash=doc.get("prev_hash"),
                        payload=doc["payload"],
                    ),
                    entry_hash=doc["entry_hash"],
                    key_id=doc["key_id"],
                    algorithm=doc["algorithm"],
                    signature=doc["signature"],
                )
                res = await receiver.handle_event(ev.model_dump(mode="json"))
                self.assertEqual(res.action, "SUCCESS")

            e1 = await ledger.append({"a": 1}, actor="u", notes="n1", stream_key="s1")
            e2 = await ledger.append({"a": 2}, actor="u", notes="n2", stream_key="s1")
            s2_1 = await ledger.append({"b": 1}, actor="u", notes="n1", stream_key="s2")
            s2_2 = await ledger.append({"b": 2}, actor="u", notes="n2", stream_key="s2")
            for ev in (e1, e2, s2_1, s2_2):
                await send_entry(ev)

            # Spoof mutable cursors for s1, s2, and phantom s-phantom to status="halted"
            for sk, last_ver in (("s1", 2), ("s2", 2), ("s-phantom", 1)):
                cur, etag = await cp_storage.get_cursor("app1", "led1", sk)
                spoof = (
                    cur.model_copy(
                        update={
                            "status": "halted",
                            "halted_reason": "spoofed_halt",
                            "halted_at": "2026-12-18T00:00:00Z",
                        }
                    )
                    if cur is not None
                    else StreamCursor(
                        app_id="app1",
                        ledger_id="led1",
                        stream_key=sk,
                        start_version=1,
                        last_version=last_ver,
                        last_entry_hash="a" * 64,
                        last_checkpoint_hash="b" * 64,
                        status="halted",
                        halted_reason="spoofed_halt",
                        halted_at="2026-12-18T00:00:00Z",
                        updated_at="2026-12-18T00:00:00Z",
                    )
                )
                await cp_storage.put_cursor(spoof, etag=etag)

            c_s1 = await receiver.get_cursor("app1", "led1", "s1")
            self.assertIsNotNone(c_s1)
            assert c_s1 is not None
            self.assertEqual(c_s1.status, "active")
            self.assertIsNone(await receiver.get_cursor("app1", "led1", "s-phantom"))
            halted_page = await receiver.list_cursors(status="halted")
            self.assertEqual(halted_page.items, [])
            metrics = await receiver.get_metrics()
            self.assertEqual(metrics.halted_streams, 0)

            # Append v3 on s1 -> must succeed and heal mutable cursor back to active
            e3 = await ledger.append({"a": 3}, actor="u", notes="n3", stream_key="s1")
            await send_entry(e3)
            c_s1_after, _ = await cp_storage.get_cursor("app1", "led1", "s1")
            assert c_s1_after is not None
            self.assertEqual(c_s1_after.status, "active")
            self.assertEqual(c_s1_after.last_version, 3)

            # Wipe s2 from producer and send signed HeadAttestation omitting s2
            async def send_attestation(heads: list[StreamHead], attested_at: str) -> Any:
                data = HeadAttestationData(
                    app_id="app1",
                    ledger_id="led1",
                    ledger_module_version="0.1.0",
                    attested_at=attested_at,
                    heads=heads,
                )
                digest = hashlib.sha256(
                    canonicalize(data.model_dump(mode="json", exclude_none=True))
                ).digest()
                sig = base64.b64encode(await signer.sign(digest)).decode("ascii")
                att = HeadAttestationEvent(
                    event_version=1,
                    event_id=f"att-{attested_at}",
                    attestation=data,
                    attestation_hash=digest.hex(),
                    key_id=signer.key_id,
                    algorithm=signer.algorithm,
                    signature=sig,
                )
                return await receiver.handle_event(att.model_dump(mode="json"))

            att_res = await send_attestation(
                [StreamHead(stream_key="s1", version=3, entry_hash=e3.entry_hash)],
                "2099-01-01T00:01:00Z",
            )
            self.assertEqual(att_res.action, "DROP")
            halt_s2 = await cp_storage.get_halt("app1", "led1", "s2")
            self.assertIsNotNone(halt_s2)
            assert halt_s2 is not None
            self.assertEqual(halt_s2.reason, "rollback_detected:attested_missing_checkpointed_v2")

            # Follow-up attestations on genuine WORM-halted s2 (in heads and omitted) -> skipped
            att_res2 = await send_attestation(
                [
                    StreamHead(stream_key="s1", version=3, entry_hash=e3.entry_hash),
                    StreamHead(stream_key="s2", version=2, entry_hash=s2_2.entry_hash),
                ],
                "2099-01-01T00:02:00Z",
            )
            self.assertEqual(att_res2.action, "SUCCESS")
            att_res3 = await send_attestation(
                [StreamHead(stream_key="s1", version=3, entry_hash=e3.entry_hash)],
                "2099-01-01T00:03:00Z",
            )
            self.assertEqual(att_res3.action, "SUCCESS")

    async def test_f3_chain_reset_warm_and_cold_get_latest_iter_history_and_cutover(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            signer = LocalSigner(Path(td) / "k.pem")
            resolver = SignerKeyResolver(signer)
            storage = InMemoryLedgerStorage()
            pub = InMemoryEventPublisher()

            # 1. Warm pod_a caches v2; tamper v2 and delete v2 while pod_b appends chain reset at v2
            pod_a: Ledger[dict[str, Any]] = Ledger(
                storage=storage,
                publisher=pub,
                app_id="app1",
                ledger_id="led1",
                stream_key="s1",
                signer=signer,
                key_resolver=resolver,
                on_tamper="continue",
            )
            pod_b: Ledger[dict[str, Any]] = Ledger(
                storage=storage,
                publisher=pub,
                app_id="app1",
                ledger_id="led1",
                stream_key="s1",
                signer=signer,
                key_resolver=resolver,
                on_tamper="continue",
            )
            await pod_a.append({"k": 1}, actor="u", notes="n1", stream_key="s-warm")
            await pod_a.append({"k": 2}, actor="u", notes="n2", stream_key="s-warm")
            warm_before = await pod_a.get_latest("s-warm")
            assert warm_before is not None
            self.assertEqual(warm_before.version, 2)

            # Tamper v2 and append reset via pod_b (which creates a new v3 reset)
            for d in storage.docs["led1"]:
                if d["stream_key"] == "s-warm" and d["version"] == 2:
                    d["notes"] = "tampered"
            r3 = await pod_b.append({"k": 3}, actor="u", notes="n3-reset", stream_key="s-warm")
            self.assertEqual(r3.version, 3)
            self.assertIsNone(r3.prev_hash)

            warm_after = await pod_a.get_latest("s-warm")
            self.assertIsNotNone(warm_after)
            assert warm_after is not None
            self.assertEqual(warm_after.version, 3)
            self.assertEqual(warm_after.entry_hash, r3.entry_hash)

            # 2. Snapshot-less cold get_latest on [v1, v2, v6(reset)] and [v50(reset)]
            c_ledger: Ledger[dict[str, Any]] = Ledger(
                storage=storage,
                publisher=pub,
                app_id="app1",
                ledger_id="led1",
                stream_key="s1",
                signer=signer,
                key_resolver=resolver,
                on_tamper="continue",
            )
            for i in range(1, 6):
                await c_ledger.append({"i": i}, actor="u", notes=f"n{i}", stream_key="s-cold")
            # Delete v3..v5 and tamper v2 -> chain reset at v6
            storage.docs["led1"] = [
                d
                for d in storage.docs["led1"]
                if not (d["stream_key"] == "s-cold" and d["version"] in (3, 4, 5))
            ]
            for d in storage.docs["led1"]:
                if d["stream_key"] == "s-cold" and d["version"] == 2:
                    d["notes"] = "tampered"
            c6 = await c_ledger.append({"i": 6}, actor="u", notes="n6-reset", stream_key="s-cold")
            self.assertEqual(c6.version, 6)
            storage.snapshots.pop(("led1", "s-cold"), None)

            cold_reader: Ledger[dict[str, Any]] = Ledger(
                storage=storage,
                publisher=pub,
                app_id="app1",
                ledger_id="led1",
                stream_key="s1",
                signer=signer,
                key_resolver=resolver,
                on_tamper="continue",
            )
            cold_latest = await cold_reader.get_latest("s-cold")
            self.assertIsNotNone(cold_latest)
            assert cold_latest is not None
            self.assertEqual(cold_latest.version, 6)

            # Single-entry [v50(reset)] without snapshots
            storage.docs["led1"].append(
                {
                    "app_id": "app1",
                    "ledger_id": "led1",
                    "ledger_module_version": "0.3.0",
                    "stream_key": "s-v50",
                    "version": 1,
                    "schema_version": 0,
                    "actor": "u",
                    "notes": "bad",
                    "timestamp": "2026-12-18T00:00:00Z",
                    "prev_hash": None,
                    "payload": {"v": 1},
                    "entry_hash": "bad",
                    "key_id": signer.key_id,
                    "algorithm": signer.algorithm,
                    "signature": "bad",
                }
            )
            # Replace with v50 reset by seeding head v49 corrupted
            storage.docs["led1"] = [
                d for d in storage.docs["led1"] if d.get("stream_key") != "s-v50"
            ]
            v50_seed = await c_ledger.append({"x": 1}, actor="u", notes="n1", stream_key="s-v50")
            doc50 = dict(v50_seed.model_dump(mode="json"))
            doc50["version"] = 49
            doc50["notes"] = "corrupted"
            storage.docs["led1"] = [
                doc50 if d.get("stream_key") == "s-v50" else d for d in storage.docs["led1"]
            ]
            e50 = await c_ledger.append({"x": 50}, actor="u", notes="n50", stream_key="s-v50")
            self.assertEqual(e50.version, 50)
            storage.docs["led1"] = [
                d
                for d in storage.docs["led1"]
                if not (d.get("stream_key") == "s-v50" and d.get("version") == 49)
            ]
            storage.snapshots.pop(("led1", "s-v50"), None)
            cold_v50 = await cold_reader.get_latest("s-v50")
            self.assertIsNotNone(cold_v50)
            assert cold_v50 is not None
            self.assertEqual(cold_v50.version, 50)

            # 3. iter_history across chain reset at v4 (page_size=3 and min_version=4)
            hist_entries = []
            for i in range(1, 4):
                hist_entries.append(
                    await c_ledger.append({"h": i}, actor="u", notes=f"h{i}", stream_key="s-hist")
                )
            for d in storage.docs["led1"]:
                if d["stream_key"] == "s-hist" and d["version"] == 3:
                    d["notes"] = "tampered"
            for i in range(4, 7):
                hist_entries.append(
                    await c_ledger.append({"h": i}, actor="u", notes=f"h{i}", stream_key="s-hist")
                )
            # Restore v3 notes so full v1..v6 is valid with reset at v4
            for d in storage.docs["led1"]:
                if d["stream_key"] == "s-hist" and d["version"] == 3:
                    d["notes"] = "h3"

            paged = [e.version async for e in cold_reader.iter_history("s-hist", page_size=3)]
            self.assertEqual(paged, [1, 2, 3, 4, 5, 6])
            from_reset = [
                e.version async for e in cold_reader.iter_history("s-hist", min_version=4)
            ]
            self.assertEqual(from_reset, [4, 5, 6])

            # 4. cutover_stream_epoch on WORM checkpoints with chain reset at v4
            worm_all = _make_checkpoints(
                [e.model_dump(mode="json") for e in hist_entries], start_version=1
            )

            strict_ledger: Ledger[dict[str, Any]] = Ledger(
                storage=storage,
                publisher=pub,
                app_id="app1",
                ledger_id="led1",
                stream_key="s1",
                signer=signer,
                key_resolver=resolver,
                on_tamper="halt",
            )
            bad_worm = [
                rec.model_copy(
                    update={
                        "chain_reset": False,
                        "checkpoint_hash": compute_checkpoint_hash(
                            entry_hash=rec.entry_hash,
                            prev_checkpoint_hash=rec.prev_checkpoint_hash,
                            start_version=rec.start_version,
                            key_id=rec.key_id,
                            algorithm=rec.algorithm,
                            signature=rec.signature,
                            chain_reset=False,
                        ),
                    }
                )
                if rec.entry.version == 4
                else rec
                for rec in worm_all
            ]
            with self.assertRaises(LedgerTamperedError):
                bad_rec = await Reconciler(
                    app_id="app1",
                    producer_storage=storage,
                    key_resolver=resolver,
                ).inspect("led1", "s-hist", worm_checkpoints=bad_worm)
                await bad_rec.cutover(
                    ledger=strict_ledger,
                    new_stream_key="s-hist-e2-fail",
                    actor="u",
                    notes="cutover",
                )
            good_rec = await Reconciler(
                app_id="app1",
                producer_storage=storage,
                key_resolver=resolver,
            ).inspect("led1", "s-hist", worm_checkpoints=worm_all)
            cut_res = await good_rec.cutover(
                ledger=strict_ledger,
                new_stream_key="s-hist-e2",
                actor="u",
                notes="cutover",
            )
            self.assertEqual(cut_res.anchored_from_version, 6)
            self.assertEqual(cut_res.genesis_version, 1)

    async def test_f4_safe_int_bounds_raw_event_bignum_summary_and_schema_lookup(self) -> None:
        class _V0(BaseModel):
            x: int

        schemas = LedgerSchema.compile([(0, _V0)])
        for bad_sv in (-1, True, MAX_SCHEMA_VERSION + 1):
            with self.assertRaises((TypeError, ValueError)):
                schemas.resolve(bad_sv)

        big = 1 << 53
        with self.assertRaises(ValidationError):
            LedgerEntryData(
                app_id="app1",
                ledger_id="led1",
                ledger_module_version="0.3.0",
                stream_key="s1",
                version=big,
                actor="u",
                notes="n",
                timestamp="2026-12-18T00:00:00Z",
                prev_hash=None,
                payload={"a": 1},
            )
        with self.assertRaises(ValidationError):
            StreamHead(stream_key="s1", version=big, entry_hash="a" * 64)
        with self.assertRaises(ValidationError):
            StreamSnapshotData(
                app_id="app1",
                ledger_id="led1",
                ledger_module_version="0.3.0",
                stream_key="s1",
                version=big,
                entry_hash="a" * 64,
                created_at="2026-12-18T00:00:00Z",
            )
        with self.assertRaises(ValidationError):
            HeadAttestationData(
                app_id="app1",
                ledger_id="led1",
                ledger_module_version="0.3.0",
                attested_at="2026-12-18T00:00:00Z",
                heads=[],
                chunk_index=big,
                total_chunks=big,
            )
        with self.assertRaises(ValidationError):
            SecurityIncident(
                incident_id="inc-1",
                detected_at="2026-12-18T00:00:00Z",
                reason="r",
                version=big,
                raw_event={},
            )
        with self.assertRaises(ValidationError):
            AllowlistConfig(expected_start_versions={"app1/led1/s1": big})

        capped = cap_raw_event({"nested": [10**400]})
        self.assertTrue(capped["truncated"])
        self.assertIsInstance(capped["prefix"], str)

        if importlib.util.find_spec("fastapi") is not None:
            from fastapi.testclient import TestClient

            from dapr_ledger.reference.app import create_app
            from dapr_ledger.reference.auth import AuthConfig, Authenticator
            from dapr_ledger.reference.config import ReferenceConfig

            with tempfile.TemporaryDirectory() as td:
                signer = LocalSigner(Path(td) / "k.pem")
                resolver = SignerKeyResolver(signer)
                cfg = ReferenceConfig(
                    insecure_dev=True,
                    auth=AuthConfig(mode="insecure-headers"),
                    app_api_token="dev-tok",
                )
                app = create_app(
                    storage=InMemoryCheckpointStorage(),
                    key_resolver=resolver,
                    policy=AllowlistPolicy(AllowlistConfig(allow_all_local=True)),
                    authenticator=Authenticator(mode="insecure-headers"),
                    config=cfg,
                )
                with TestClient(app) as client:
                    hdrs = {"X-Actor": "auditor"}
                    r1 = client.get(f"/checkpoints/app1/orders/s1/{big}", headers=hdrs)
                    self.assertEqual(r1.status_code, 422)
                    r2 = client.get(f"/checkpoints?offset={big}", headers=hdrs)
                    self.assertEqual(r2.status_code, 422)

    async def test_f5_reconcile_token_clear_config_validation_and_entra_token_lock(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            signer = LocalSigner(Path(td) / "k.pem")
            pub_path = Path(td) / "k.pub.pem"
            pub_path.write_bytes(signer.public_pem)
            jsonl = Path(td) / "cp.jsonl"
            jsonl.write_text("", encoding="utf-8")

            with patch.dict(os.environ, {"DAPR_API_TOKEN": "ambient-secret"}):
                cfg_cleared = ReconcileGateConfig.from_env_and_args(
                    ["--dapr-api-token", ""],
                    environ={
                        "APP_ID": "app1",
                        "LEDGER_IDS": "orders",
                        "WORM_SOURCE": "jsonl",
                        "CHECKPOINT_WORM_FILE": str(jsonl),
                        "KEY_RESOLVER_BACKEND": "local",
                        "LOCAL_PUBLIC_KEY_PATH": str(pub_path),
                        "ALLOW_ALL_LOCAL": "1",
                    },
                )
                cfg_omitted = ReconcileGateConfig.from_env_and_args(
                    [],
                    environ={
                        "APP_ID": "app1",
                        "LEDGER_IDS": "orders",
                        "WORM_SOURCE": "jsonl",
                        "CHECKPOINT_WORM_FILE": str(jsonl),
                        "KEY_RESOLVER_BACKEND": "local",
                        "LOCAL_PUBLIC_KEY_PATH": str(pub_path),
                        "ALLOW_ALL_LOCAL": "1",
                    },
                )
                assert cfg_cleared.dapr is not None
                assert cfg_omitted.dapr is not None
                self.assertIsNone(cfg_cleared.dapr.api_token)
                self.assertIsNone(cfg_omitted.dapr.api_token)

                async with open_gate_resources(
                    cfg_cleared,
                    transports=GateTransports(
                        dapr=httpx2.MockTransport(lambda _req: httpx2.Response(204))
                    ),
                ) as res:
                    self.assertIsNone(res.storage._http.api_token)
                    assert res.publisher is not None
                    self.assertIsNone(res.publisher.api_token)

            base_env = {
                "APP_ID": "app1",
                "LEDGER_IDS": "orders",
                "WORM_SOURCE": "receiver",
                "RECEIVER_URL": "http://127.0.0.1:8080",
                "KEY_RESOLVER_BACKEND": "local",
                "LOCAL_PUBLIC_KEY_PATH": str(pub_path),
                "ALLOW_ALL_LOCAL": "1",
            }
            for bad_args in (
                ["--http-timeout", "nan"],
                ["--http-timeout", "0"],
                ["--http-retries", "0"],
                ["--statestore", ".."],
            ):
                with self.assertRaises(ValueError):
                    ReconcileGateConfig.from_env_and_args(bad_args, environ=base_env)

            for bad_kwargs in (
                {"timeout_seconds": float("nan")},
                {"timeout_seconds": 0},
                {"max_retries": 0},
                {"max_retries": True},
                {"retry_base_delay": -0.1},
                {"bearer_token": "tok\r\nEvil: 1"},
            ):
                with self.assertRaises(ValueError):
                    CheckpointReceiverClient("http://127.0.0.1:8080", **bad_kwargs)

            if importlib.util.find_spec("fastapi") is not None:
                from dapr_ledger.reference.config import ReferenceConfig

                with self.assertRaises(ValueError):
                    ReferenceConfig.from_env({"DAPR_STATESTORE_NAME": ".."})

            class _SlowCredential:
                def __init__(self) -> None:
                    self.calls = 0

                async def get_token(self, scope: str) -> Any:
                    self.calls += 1
                    await asyncio.sleep(0.01)
                    return SimpleNamespace(token=f"tok-{scope}", expires_on=9999999999.0)

            seen_auth: list[str] = []

            def handler(request: httpx2.Request) -> httpx2.Response:
                seen_auth.append(request.headers.get("Authorization", ""))
                return httpx2.Response(404)

            cred = _SlowCredential()
            reader = CheckpointReceiverClient(
                "http://127.0.0.1:8080",
                entra_scope="api://rx/.default",
                credential=cred,
                transport=httpx2.MockTransport(handler),
            )
            await asyncio.gather(*(reader.get_cursor("app1", "led1", "s1") for _ in range(8)))
            self.assertEqual(cred.calls, 1)
            self.assertEqual(seen_auth, ["Bearer tok-api://rx/.default"] * 8)
            await reader.close()

    def test_f7_bump_version_excludes_tests_ci_matrix_and_dockerignore(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        bump_src = repo_root / "scripts" / "bump_version.sh"

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            (td_path / "scripts").mkdir()
            (td_path / "scripts" / "bump_version.sh").write_text(
                bump_src.read_text(encoding="utf-8"), encoding="utf-8"
            )
            (td_path / "src" / "dapr_ledger").mkdir(parents=True)
            (td_path / "tools" / "ledger-cli" / "ledger_cli").mkdir(parents=True)
            (td_path / "playground" / "benchmark").mkdir(parents=True)
            (td_path / "docs").mkdir()
            (td_path / "tests").mkdir()
            (td_path / "sec_reviews").mkdir()

            (td_path / "pyproject.toml").write_text('version = "0.3.0"\n', encoding="utf-8")
            (td_path / "src" / "dapr_ledger" / "version.py").write_text(
                '__version__ = "0.3.0"\n', encoding="utf-8"
            )
            (td_path / "tools" / "ledger-cli" / "pyproject.toml").write_text(
                'version = "0.3.0"\ndapr-ledger>=0.3.0\n', encoding="utf-8"
            )
            (td_path / "tools" / "ledger-cli" / "ledger_cli" / "__init__.py").write_text(
                '__version__ = "0.3.0"\n', encoding="utf-8"
            )
            (td_path / "README.md").write_text("0.3.0/0.3.0 10.3.0 0.3.01\n", encoding="utf-8")
            (td_path / "playground" / "README.md").write_text("0.3.0\n", encoding="utf-8")
            (td_path / "playground" / "benchmark" / "bare_append.py").write_text(
                'V = "0.3.0"\n', encoding="utf-8"
            )
            (td_path / "docs" / "benchmark-results.md").write_text(
                "Recorded on 0.3.0\n", encoding="utf-8"
            )
            (td_path / "tests" / "sample.py").write_text('v = "0.3.0"\n', encoding="utf-8")
            (td_path / "sec_reviews" / "security_review_7.md").write_text(
                "v = 0.3.0\n", encoding="utf-8"
            )

            git_bin = shutil.which("git")
            bash_bin = shutil.which("bash")
            assert git_bin is not None and bash_bin is not None
            subprocess.run([git_bin, "init"], cwd=td, check=True, capture_output=True)  # noqa: S603
            subprocess.run(  # noqa: S603
                [git_bin, "config", "user.email", "t@t"], cwd=td, check=True, capture_output=True
            )
            subprocess.run(  # noqa: S603
                [git_bin, "config", "user.name", "t"], cwd=td, check=True, capture_output=True
            )
            subprocess.run([git_bin, "add", "."], cwd=td, check=True, capture_output=True)  # noqa: S603

            proc = subprocess.run(  # noqa: S603
                [bash_bin, "scripts/bump_version.sh", "0.4.0"],
                cwd=td,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertEqual(
                (td_path / "README.md").read_text(encoding="utf-8"),
                "0.4.0/0.4.0 10.3.0 0.3.01\n",
            )
            self.assertEqual(
                (td_path / "playground" / "benchmark" / "bare_append.py").read_text(
                    encoding="utf-8"
                ),
                'V = "0.4.0"\n',
            )
            self.assertEqual(
                (td_path / "docs" / "benchmark-results.md").read_text(encoding="utf-8"),
                "Recorded on 0.3.0\n",
            )
            self.assertEqual(
                (td_path / "tests" / "sample.py").read_text(encoding="utf-8"),
                'v = "0.3.0"\n',
            )
            self.assertEqual(
                (td_path / "sec_reviews" / "security_review_7.md").read_text(encoding="utf-8"),
                "v = 0.3.0\n",
            )

        ci_text = (repo_root / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("tests/test_schema_versioning.py", ci_text)
        self.assertIn("tests/test_security_review_7.py", ci_text)

        dockerignore = (repo_root / ".dockerignore").read_text(encoding="utf-8").splitlines()
        self.assertIn(".worktrees", dockerignore)
        self.assertIn("sec_reviews", dockerignore)

        if os.environ.get("_NO_EXTRAS_SUBPROC") != "1":
            code = (
                "import sys, unittest\n"
                "for m in ('psycopg','psycopg_pool','pymongo','fastapi','jwt','uvicorn','azure'):\n"
                "    sys.modules[m] = None\n"
                "res = unittest.main(module=None, "
                "argv=['unittest','tests.test_schema_versioning','tests.test_security_review_7'], "
                "exit=False)\n"
                "sys.exit(0 if res.result.wasSuccessful() else 1)\n"
            )
            env = dict(os.environ)
            env["_NO_EXTRAS_SUBPROC"] = "1"
            env["PYTHONPATH"] = f"{repo_root}{os.pathsep}{repo_root / 'src'}"
            sub = subprocess.run(  # noqa: S603
                [sys.executable, "-c", code],
                cwd=repo_root,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(sub.returncode, 0, msg=sub.stdout + "\n" + sub.stderr)

    def test_bump_version_excludes_self_and_adr_docs(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        bump_src = repo_root / "scripts" / "bump_version.sh"

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            (td_path / "scripts").mkdir()
            bump_copy = td_path / "scripts" / "bump_version.sh"
            bump_copy.write_text(bump_src.read_text(encoding="utf-8"), encoding="utf-8")
            (td_path / "src" / "dapr_ledger").mkdir(parents=True)
            (td_path / "tools" / "ledger-cli" / "ledger_cli").mkdir(parents=True)
            (td_path / "playground" / "benchmark").mkdir(parents=True)
            (td_path / "docs" / "adr").mkdir(parents=True)
            (td_path / "tests").mkdir()
            (td_path / "sec_reviews").mkdir()

            (td_path / "pyproject.toml").write_text('version = "0.4.0"\n', encoding="utf-8")
            (td_path / "src" / "dapr_ledger" / "version.py").write_text(
                '__version__ = "0.4.0"\n', encoding="utf-8"
            )
            (td_path / "tools" / "ledger-cli" / "pyproject.toml").write_text(
                'version = "0.4.0"\ndapr-ledger>=0.4.0\n', encoding="utf-8"
            )
            (td_path / "tools" / "ledger-cli" / "ledger_cli" / "__init__.py").write_text(
                '__version__ = "0.4.0"\n', encoding="utf-8"
            )
            (td_path / "README.md").write_text("0.4.0\n", encoding="utf-8")
            (td_path / "playground" / "README.md").write_text("0.4.0\n", encoding="utf-8")
            (td_path / "playground" / "benchmark" / "bare_append.py").write_text(
                'V = "0.4.0"\n', encoding="utf-8"
            )
            adr_file = td_path / "docs" / "adr" / "0005-example.md"
            adr_file.write_text("dapr-ledger 0.4.0\n", encoding="utf-8")
            (td_path / "docs" / "benchmark-results.md").write_text("0.4.0\n", encoding="utf-8")
            (td_path / "tests" / "sample.py").write_text('v = "0.4.0"\n', encoding="utf-8")
            (td_path / "sec_reviews" / "review.md").write_text("0.4.0\n", encoding="utf-8")

            git_bin = shutil.which("git")
            bash_bin = shutil.which("bash")
            assert git_bin is not None and bash_bin is not None
            subprocess.run([git_bin, "init"], cwd=td, check=True, capture_output=True)  # noqa: S603
            subprocess.run(  # noqa: S603
                [git_bin, "config", "user.email", "t@t"], cwd=td, check=True, capture_output=True
            )
            subprocess.run(  # noqa: S603
                [git_bin, "config", "user.name", "t"], cwd=td, check=True, capture_output=True
            )
            subprocess.run([git_bin, "add", "."], cwd=td, check=True, capture_output=True)  # noqa: S603

            proc = subprocess.run(  # noqa: S603
                [bash_bin, "scripts/bump_version.sh", "0.4.1"],
                cwd=td,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            for rel in (
                "pyproject.toml",
                "src/dapr_ledger/version.py",
                "tools/ledger-cli/pyproject.toml",
                "tools/ledger-cli/ledger_cli/__init__.py",
                "README.md",
                "playground/README.md",
                "playground/benchmark/bare_append.py",
            ):
                self.assertIn("0.4.1", (td_path / rel).read_text(encoding="utf-8"))
            self.assertIn("0.4.0", bump_copy.read_text(encoding="utf-8"))
            self.assertEqual(adr_file.read_text(encoding="utf-8"), "dapr-ledger 0.4.0\n")

            extra_doc = td_path / "docs" / "live-guide.md"
            extra_doc.write_text("dapr-ledger 0.4.1\n", encoding="utf-8")
            subprocess.run(  # noqa: S603
                [git_bin, "add", "docs/live-guide.md"], cwd=td, check=True, capture_output=True
            )
            fail_proc = subprocess.run(  # noqa: S603
                [bash_bin, "scripts/bump_version.sh", "0.4.2"],
                cwd=td,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(fail_proc.returncode, 0)
            self.assertIn("docs/live-guide.md", fail_proc.stderr)
            self.assertIn("EXCLUDES", fail_proc.stderr)
            self.assertIn("0.4.1", (td_path / "pyproject.toml").read_text(encoding="utf-8"))
