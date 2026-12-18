from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, patch

import httpx2

from dapr_ledger.errors import LedgerTamperedError
from dapr_ledger.ledger import Ledger
from dapr_ledger.models import CheckpointRecord, LedgerEntryData, SecurityIncident
from dapr_ledger.reconcile import reconcile_ledgers
from dapr_ledger.reconcile_io import (
    AzureBlobWormReader,
    JsonlWormReader,
    ReceiverHttpWormReader,
)
from dapr_ledger.signing import LocalSigner, SignerKeyResolver
from dapr_ledger.storage import checkpoint_blob_name
from dapr_ledger.testing import InMemoryEventPublisher, InMemoryLedgerStorage
from dapr_ledger.verification import compute_checkpoint_hash


def _make_checkpoints(
    docs: list[dict[str, Any]], *, start_version: int = 1
) -> list[CheckpointRecord]:
    records: list[CheckpointRecord] = []
    prev_cp_hash: str | None = None
    now = "2026-12-18T00:00:00Z"
    for doc in docs:
        entry = LedgerEntryData(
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
        )
        cp_hash = compute_checkpoint_hash(
            entry_hash=doc["entry_hash"],
            prev_checkpoint_hash=prev_cp_hash,
            start_version=start_version,
            key_id=doc["key_id"],
            algorithm=doc["algorithm"],
            signature=doc["signature"],
        )
        rec = CheckpointRecord(
            entry=entry,
            entry_hash=doc["entry_hash"],
            key_id=doc["key_id"],
            algorithm=doc["algorithm"],
            signature=doc["signature"],
            start_version=start_version,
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

            report = await reconcile_ledgers(
                app_id="app1",
                ledger_ids=["led1"],
                worm_reader=JsonlWormReader(jsonl),
                producer_storage=storage,
                publisher=None,
                key_resolver=resolver,
                mode="verify",
                replay_ahead=False,
            )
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

            report2 = await reconcile_ledgers(
                app_id="app1",
                ledger_ids=["led1"],
                worm_reader=JsonlWormReader(jsonl),
                producer_storage=storage,
                publisher=None,
                key_resolver=resolver,
                mode="verify",
                replay_ahead=False,
            )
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
                if request.url.path.startswith("/checkpoints/app1/led1/"):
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
                        json=[halt_inc.model_dump(mode="json")],
                    )
                return httpx2.Response(404)

            reader = ReceiverHttpWormReader(
                "http://127.0.0.1:8080",
                transport=httpx2.MockTransport(handler),
            )
            cursors = await reader.list_stream_cursors("app1", "led1")
            by_sk = {c.stream_key: c for c in cursors}
            self.assertNotIn("s-phantom", by_sk)
            self.assertEqual(by_sk["s-spoof"].last_version, 2)
            self.assertEqual(by_sk["s-spoof"].last_entry_hash, cps_spoof[1].entry_hash)

            report = await reconcile_ledgers(
                app_id="app1",
                ledger_ids=["led1"],
                worm_reader=reader,
                producer_storage=storage,
                publisher=None,
                key_resolver=resolver,
                mode="verify",
                replay_ahead=False,
            )
            self.assertFalse(report.ok)
            outcomes = {s.stream_key: s for s in report.ledgers[0].streams}
            self.assertEqual(outcomes["s-spoof"].status, "in_sync")
            self.assertEqual(outcomes["s-del"].status, "rollback_detected")
            self.assertEqual(outcomes["s-del-sync"].status, "in_sync")
            self.assertEqual(outcomes["s-halted"].status, "halted")

            # allow_chain_reset=True exercises _verify_producer_gate_prefix reset scan
            rst_ledger: Ledger[dict[str, Any]] = Ledger(
                storage=storage,
                publisher=InMemoryEventPublisher(),
                app_id="app1",
                ledger_id="led1",
                stream_key="s-rst",
                signer=signer,
                on_tamper="continue",
            )
            await rst_ledger.append({"r": 1}, actor="u", notes="n1", stream_key="s-rst")
            for d in storage.docs["led1"]:
                if d["stream_key"] == "s-rst" and d["version"] == 1:
                    d["payload"] = {"r": 999}
            r2 = await rst_ledger.append({"r": 2}, actor="u", notes="n2", stream_key="s-rst")
            r3 = await rst_ledger.append({"r": 3}, actor="u", notes="n3", stream_key="s-rst")
            cps_rst = _make_checkpoints(
                [r2.model_dump(mode="json"), r3.model_dump(mode="json")], start_version=2
            )
            cp_map[("s-rst", 2)] = cps_rst[0]
            cp_map[("s-rst", 3)] = cps_rst[1]
            report_reset = await reconcile_ledgers(
                app_id="app1",
                ledger_ids=["led1"],
                worm_reader=reader,
                producer_storage=storage,
                publisher=None,
                key_resolver=resolver,
                stream_keys=["s-rst", "s-spoof"],
                mode="verify",
                replay_ahead=False,
                allow_chain_reset=True,
            )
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
                await JsonlWormReader(dup_jsonl).get_checkpoint("app1", "led1", "s1", 1)

            fork_jsonl = Path(td) / "fork.jsonl"
            cp_fork = cp1.model_copy(update={"entry_hash": "0" * 64})
            _write_jsonl(fork_jsonl, [cp1, cp_fork])
            with self.assertRaisesRegex(LedgerTamperedError, "fork_detected:v1"):
                await JsonlWormReader(fork_jsonl).get_checkpoint("app1", "led1", "s1", 1)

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

            az_reader = AzureBlobWormReader(connection_string="UseDevelopmentStorage=true")
            with patch(
                "dapr_ledger.reconcile_io.download_blobs_with_prefix",
                new=AsyncMock(side_effect=fake_download),
            ):
                with self.assertRaisesRegex(LedgerTamperedError, "invalid_halt_blob:"):
                    await az_reader.get_halt("app1", "led1", "s1")

            async def fake_dup_cp(**kwargs: Any) -> list[tuple[str, bytes]]:
                raw_cp = cp1.model_dump_json().encode("utf-8")
                return [(cp_blob, raw_cp), (cp_blob, raw_cp)]

            az_dup = AzureBlobWormReader(connection_string="UseDevelopmentStorage=true")
            with patch(
                "dapr_ledger.reconcile_io.download_blobs_with_prefix",
                new=AsyncMock(side_effect=fake_dup_cp),
            ):
                with self.assertRaisesRegex(LedgerTamperedError, "duplicate_version:v1"):
                    await az_dup.get_checkpoint("app1", "led1", "s1", 1)
