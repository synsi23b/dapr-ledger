from __future__ import annotations

import asyncio
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import json

import httpx2
from _fake_azure import FakeBlobServiceClient
from _fake_dapr import FakeDaprSidecar
from pydantic import ValidationError

from dapr_ledger import (
    AllowlistPolicy,
    CheckpointReceiver,
    Ledger,
    LocalPemKeyResolver,
    LocalSigner,
    Reconciler,
    verify_stream_checkpoints,
)
from dapr_ledger.errors import LedgerTamperedError, PreconditionFailedError
from dapr_ledger.models import (
    AllowlistConfig,
    AppAllowlistEntry,
    SecurityIncident,
    StreamCursor,
)
from dapr_ledger.receiver_client import CheckpointReceiverClient
from dapr_ledger.storage import checkpoint_blob_name, halt_blob_name, stream_blob_prefix
from dapr_ledger.testing import (
    InMemoryCheckpointStorage,
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)
from dapr_ledger.watermark import (
    AzureBlobWatermarkStore,
    DaprStateWatermarkStore,
    FileWatermarkStore,
    InMemoryWatermarkStore,
    VerificationWatermark,
)
from dapr_ledger.worm_publisher import (
    AzureBlobWormPublisher,
    InMemoryWormPublisher,
)
from dapr_ledger.worm_readers import AzureBlobWormReader
from dapr_ledger.worm_state import WormStreamCoordinator, _active_cursor

APP = "app1"
LEDGER = "orders"
STREAM = "s1"


async def _seed_stream(
    tmp: Path, count: int, *, stream_key: str = STREAM
) -> tuple[
    LocalSigner,
    LocalPemKeyResolver,
    AllowlistPolicy,
    InMemoryLedgerStorage,
    InMemoryEventPublisher,
    InMemoryCheckpointStorage,
    CheckpointReceiver,
    Ledger[Any],
]:
    signer = LocalSigner(tmp / "k.pem")
    resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
    policy = AllowlistPolicy(
        AllowlistConfig(
            apps={APP: AppAllowlistEntry(ledgers=[LEDGER], key_ids=[signer.key_id])},
        )
    )
    prod = InMemoryLedgerStorage()
    pub = InMemoryEventPublisher()
    cp = InMemoryCheckpointStorage()
    ledger = Ledger(
        app_id=APP,
        ledger_id=LEDGER,
        stream_key="stream_key",
        storage=prod,
        signer=signer,
        publisher=pub,
    )
    rx = CheckpointReceiver(
        storage=cp,
        key_resolver=resolver,
        policy=policy,
        attestation_clock_skew_seconds=0.0,
    )
    for i in range(1, count + 1):
        await ledger.append({"seq": i}, actor="alice", notes=f"v{i}", stream_key=stream_key)
    await ledger.flush()
    for ev in pub.events:
        res = await rx.handle_event(ev.model_dump(mode="json"))
        assert res.action == "SUCCESS", res
    return signer, resolver, policy, prod, pub, cp, rx, ledger


class TestSecurityReview9(unittest.IsolatedAsyncioTestCase):
    async def test_f1_heal_worm_stream_rejects_downgraded_tampered_or_missing_cursor_on_cas(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, _, _, _, _, cp, _, _ = await _seed_stream(Path(td), 3)
            cp1 = await cp.get_checkpoint(APP, LEDGER, STREAM, 1)
            cp2 = await cp.get_checkpoint(APP, LEDGER, STREAM, 2)
            cp3 = await cp.get_checkpoint(APP, LEDGER, STREAM, 3)
            assert cp1 is not None and cp2 is not None and cp3 is not None

            # Delete mutable cursor so heal_worm_stream recovers found = cp3
            cp.cursors.clear()

            coord = WormStreamCoordinator(cp)

            # 1) Downgraded cursor (v1 < found v3) on CAS conflict must raise
            cur1 = _active_cursor(cp1)
            with (
                patch(
                    "dapr_ledger.worm_state._advance_cursor_to_checkpoint",
                    return_value=(cur1, "e-stale", False),
                ),
                self.assertRaises(PreconditionFailedError),
            ):
                await coord.heal(APP, LEDGER, STREAM, hint=1)

            # 2) Tampered metadata at matching version (v3 with bogus start_version/hashes)
            tampered_cur3 = _active_cursor(cp3).model_copy(
                update={"start_version": 999, "last_entry_hash": "bogus"}
            )
            with (
                patch(
                    "dapr_ledger.worm_state._advance_cursor_to_checkpoint",
                    return_value=(tampered_cur3, "e-tamper", False),
                ),
                self.assertRaises(PreconditionFailedError),
            ):
                await coord.heal(APP, LEDGER, STREAM, hint=1)

            # 3) Missing cursor on CAS conflict during recovery must raise PreconditionFailedError
            with (
                patch(
                    "dapr_ledger.worm_state._advance_cursor_to_checkpoint",
                    return_value=(None, None, False),
                ),
                self.assertRaises(PreconditionFailedError),
            ):
                await coord.heal(APP, LEDGER, STREAM, hint=1)

            # 4) Concurrent advance to an unbacked version (v99) must raise PreconditionFailedError
            unbacked = StreamCursor(
                app_id=APP,
                ledger_id=LEDGER,
                stream_key=STREAM,
                start_version=1,
                last_version=99,
                last_entry_hash="x",
                last_checkpoint_hash="y",
                status="active",
                updated_at=cp3.accepted_at,
            )
            with (
                patch(
                    "dapr_ledger.worm_state._advance_cursor_to_checkpoint",
                    return_value=(unbacked, "e-99", False),
                ),
                self.assertRaises(PreconditionFailedError),
            ):
                await coord.heal(APP, LEDGER, STREAM, hint=1)

            # 5) Legitimate concurrent advance from v2 -> v3 matching WORM cp3 succeeds
            cur2 = _active_cursor(cp2)
            cur3 = _active_cursor(cp3)
            # Rewind cursor to v1 and cap _scan_worm_tip to v2 while concurrent writer wrote cur3
            await cp.put_cursor(cur1, None)
            with (
                patch("dapr_ledger.worm_state._checked_tip", return_value=cp2),
                patch(
                    "dapr_ledger.worm_state._advance_cursor_to_checkpoint",
                    return_value=(cur3, "e-3", False),
                ),
            ):
                st = await coord.heal(APP, LEDGER, STREAM)
            self.assertEqual(st.status, "active")
            assert st.status == "active"
            self.assertEqual(st.cursor.last_version, 3)
            self.assertEqual(st.tip.entry.version, 3)
            self.assertEqual(cur2.last_version, 2)

    async def test_f2_planted_or_expired_pending_cursor_does_not_freeze_stream_init(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            signer = LocalSigner(Path(td) / "k.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            prod = InMemoryLedgerStorage()
            pub = InMemoryEventPublisher()
            ledger = Ledger(
                app_id=APP,
                ledger_id=LEDGER,
                stream_key="stream_key",
                storage=prod,
                signer=signer,
                publisher=pub,
            )
            await ledger.append({"seq": 1}, actor="alice", notes="v1", stream_key="s-pin")
            await ledger.append({"seq": 1}, actor="alice", notes="v1", stream_key="s-stale")
            await ledger.append({"seq": 1}, actor="alice", notes="v1", stream_key="s-badts")
            await ledger.append({"seq": 1}, actor="alice", notes="v1", stream_key="s-future")
            await ledger.flush()
            ev_by_stream = {ev.entry.stream_key: ev.model_dump(mode="json") for ev in pub.events}

            # 1) Planted pending cursor with start_version=2 on default pinned-at-1 stream
            cp_pin = InMemoryCheckpointStorage()
            rx_pin = CheckpointReceiver(
                storage=cp_pin,
                key_resolver=resolver,
                policy=AllowlistPolicy(
                    AllowlistConfig(
                        apps={APP: AppAllowlistEntry(ledgers=[LEDGER], key_ids=[signer.key_id])}
                    )
                ),
            )
            await cp_pin.put_cursor(
                StreamCursor(
                    app_id=APP,
                    ledger_id=LEDGER,
                    stream_key="s-pin",
                    start_version=2,
                    last_version=0,
                    last_entry_hash="",
                    last_checkpoint_hash="",
                    status="active",
                    updated_at="2026-12-24T00:00:00Z",
                ),
                None,
            )
            res_pin = await rx_pin.handle_event(ev_by_stream["s-pin"])
            self.assertEqual(res_pin.action, "SUCCESS")
            self.assertIsNotNone(await cp_pin.get_checkpoint(APP, LEDGER, "s-pin", 1))

            # 2) Under expected_start_versions="any": expired, invalid, and far-future reservations
            #    must be overwritten cleanly rather than freezing initialization forever.
            cp_any = InMemoryCheckpointStorage()
            rx_any = CheckpointReceiver(
                storage=cp_any,
                key_resolver=resolver,
                policy=AllowlistPolicy(
                    AllowlistConfig(
                        apps={APP: AppAllowlistEntry(ledgers=[LEDGER], key_ids=[signer.key_id])},
                        expected_start_versions={"*/*/*": "any"},
                    )
                ),
            )
            for sk, bad_ts in (
                ("s-stale", "2020-01-01T00:00:00Z"),
                ("s-badts", "not-a-timestamp"),
                ("s-future", "9999-01-01T00:00:00Z"),
            ):
                await cp_any.put_cursor(
                    StreamCursor(
                        app_id=APP,
                        ledger_id=LEDGER,
                        stream_key=sk,
                        start_version=99,
                        last_version=0,
                        last_entry_hash="",
                        last_checkpoint_hash="",
                        status="active",
                        updated_at=bad_ts,
                    ),
                    None,
                )
                res = await rx_any.handle_event(ev_by_stream[sk])
                self.assertEqual(res.action, "SUCCESS", sk)
                self.assertIsNotNone(await cp_any.get_checkpoint(APP, LEDGER, sk, 1))

    async def test_f3_rewound_cursor_before_chain_reset_recovers_without_halt_or_dup_incident(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            signer = LocalSigner(Path(td) / "k.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={
                        APP: AppAllowlistEntry(
                            ledgers=[LEDGER],
                            chain_reset_ledgers=[LEDGER],
                            key_ids=[signer.key_id],
                        )
                    }
                )
            )
            prod = InMemoryLedgerStorage()
            pub = InMemoryEventPublisher()
            cp = InMemoryCheckpointStorage()
            ledger = Ledger(
                app_id=APP,
                ledger_id=LEDGER,
                stream_key="stream_key",
                storage=prod,
                signer=signer,
                publisher=pub,
                on_tamper="continue",
            )
            rx = CheckpointReceiver(storage=cp, key_resolver=resolver, policy=policy)
            await ledger.append({"seq": 1}, actor="alice", notes="v1", stream_key=STREAM)
            await ledger.flush()
            self.assertEqual(
                (await rx.handle_event(pub.events[0].model_dump(mode="json"))).action, "SUCCESS"
            )

            # Tamper v1 in producer DB so v2 is a legitimate Chain Reset (prev_hash=None)
            prod.docs[LEDGER][0]["notes"] = "tampered"
            await ledger.append({"seq": 2}, actor="alice", notes="v2-reset", stream_key=STREAM)
            await ledger.flush()
            ev2_raw = pub.events[1].model_dump(mode="json")
            self.assertEqual((await rx.handle_event(ev2_raw)).action, "SUCCESS")
            reset_incs = [
                i for i in await cp.list_incidents() if i.reason.startswith("chain_reset_detected:")
            ]
            self.assertEqual(len(reset_incs), 1)

            cp1 = await cp.get_checkpoint(APP, LEDGER, STREAM, 1)
            assert cp1 is not None

            # 1) While still opted-in, rewind mutable cursor to v1 -> redelivering v2 recovers
            #    without emitting a duplicate chain_reset_detected incident.
            _, cur_etag = await cp.get_cursor(APP, LEDGER, STREAM)
            await cp.put_cursor(_active_cursor(cp1), cur_etag)
            res_opt = await rx.handle_event(ev2_raw)
            self.assertEqual(res_opt.action, "SUCCESS")
            self.assertEqual(res_opt.detail, "recovered_existing_checkpoint")
            reset_incs_after = [
                i for i in await cp.list_incidents() if i.reason.startswith("chain_reset_detected:")
            ]
            self.assertEqual(len(reset_incs_after), 1)

            # 2) Seal the ledger (remove chain_reset_ledgers), rewind cursor to v1 -> redelivering
            #    already-checkpointed v2 must recover instead of halting with prev_hash_mismatch.
            policy.config = AllowlistConfig(
                apps={APP: AppAllowlistEntry(ledgers=[LEDGER], key_ids=[signer.key_id])}
            )
            _, cur_etag = await cp.get_cursor(APP, LEDGER, STREAM)
            await cp.put_cursor(_active_cursor(cp1), cur_etag)
            res_sealed = await rx.handle_event(ev2_raw)
            self.assertEqual(res_sealed.action, "SUCCESS")
            self.assertEqual(res_sealed.detail, "recovered_existing_checkpoint")
            self.assertIsNone(await cp.get_halt(APP, LEDGER, STREAM))

            # 3) Conflicting v2 with wrong prev_hash against existing WORM v2 -> fork_detected:v2
            #    (both matching and mismatched prev_checkpoint_hash on existing WORM v2)
            fork_prod = InMemoryLedgerStorage()
            fork_pub = InMemoryEventPublisher()
            fork_ledger = Ledger(
                app_id=APP,
                ledger_id=LEDGER,
                stream_key="stream_key",
                storage=fork_prod,
                signer=signer,
                publisher=fork_pub,
            )
            await fork_ledger.append({"seq": 10}, actor="bob", notes="alt1", stream_key=STREAM)
            await fork_ledger.append({"seq": 20}, actor="bob", notes="alt2", stream_key=STREAM)
            await fork_ledger.flush()
            fork_v2 = fork_pub.events[1].model_dump(mode="json")

            _, cur_etag = await cp.get_cursor(APP, LEDGER, STREAM)
            await cp.put_cursor(_active_cursor(cp1), cur_etag)
            res_fork = await rx.handle_event(fork_v2)
            self.assertEqual(res_fork.action, "DROP")
            self.assertEqual(res_fork.detail, "fork_detected:v2")

            # Also cover existing.prev_checkpoint_hash != prev_cp.checkpoint_hash branch
            cp_alt = InMemoryCheckpointStorage()
            rx_alt = CheckpointReceiver(storage=cp_alt, key_resolver=resolver, policy=policy)
            await cp_alt.put_checkpoint_if_absent(cp1)
            cp2_existing = await cp.get_checkpoint(APP, LEDGER, STREAM, 2)
            assert cp2_existing is not None
            await cp_alt.put_checkpoint_if_absent(
                cp2_existing.model_copy(update={"prev_checkpoint_hash": "0" * 64})
            )
            await cp_alt.put_cursor(_active_cursor(cp1), None)
            res_fork2 = await rx_alt.handle_event(fork_v2)
            self.assertEqual(res_fork2.action, "DROP")
            self.assertEqual(res_fork2.detail, "fork_detected:v2")

    async def test_f4_receiver_client_recovers_migrated_stream_with_tampered_cursor(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            signer = LocalSigner(Path(td) / "k.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={APP: AppAllowlistEntry(ledgers=[LEDGER], key_ids=[signer.key_id])},
                    expected_start_versions={"*/*/*": "any"},
                )
            )
            prod = InMemoryLedgerStorage()
            pub = InMemoryEventPublisher()
            cp = InMemoryCheckpointStorage()
            ledger = Ledger(
                app_id=APP,
                ledger_id=LEDGER,
                stream_key="stream_key",
                storage=prod,
                signer=signer,
                publisher=pub,
            )
            for i in range(1, 7):
                await ledger.append({"seq": i}, actor="alice", notes=f"v{i}", stream_key="s-mig")
            await ledger.flush()

            rx = CheckpointReceiver(storage=cp, key_resolver=resolver, policy=policy)
            # Ingest only v5 and v6 as a migrated stream (start_version=5)
            for ev in pub.events[4:]:
                self.assertEqual(
                    (await rx.handle_event(ev.model_dump(mode="json"))).action, "SUCCESS"
                )

            # Tamper mutable cursor metadata to bogus start_version/last_version and wipe producer
            cur_orig, etag = await cp.get_cursor(APP, LEDGER, "s-mig")
            assert cur_orig is not None
            await cp.put_cursor(
                cur_orig.model_copy(update={"start_version": 999, "last_version": 999}),
                etag,
            )
            # Also add a phantom cursor and a halted cursor via server fallback
            await cp.put_cursor(
                StreamCursor(
                    app_id=APP,
                    ledger_id=LEDGER,
                    stream_key="s-phantom",
                    start_version=50,
                    last_version=50,
                    last_entry_hash="a" * 64,
                    last_checkpoint_hash="b" * 64,
                    status="active",
                    updated_at=cur_orig.updated_at,
                ),
                None,
            )
            wiped_prod = InMemoryLedgerStorage()

            async def handler(request: httpx2.Request) -> httpx2.Response:
                path = request.url.path
                if path == "/checkpoints":
                    page = await rx.list_cursors(app_id=APP, ledger_id=LEDGER, limit=1000, offset=0)
                    return httpx2.Response(200, json=page.model_dump(mode="json"))
                parts = path.strip("/").split("/")
                if len(parts) == 4 and parts[0] == "checkpoints":
                    c = await rx.get_cursor(parts[1], parts[2], parts[3])
                    if c is None:
                        return httpx2.Response(404)
                    return httpx2.Response(200, json=c.model_dump(mode="json"))
                if len(parts) == 5 and parts[0] == "checkpoints":
                    rec = await rx.get_checkpoint(parts[1], parts[2], parts[3], int(parts[4]))
                    if rec is None:
                        return httpx2.Response(404)
                    return httpx2.Response(200, json=rec.model_dump(mode="json"))
                if path == "/incidents":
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
                return httpx2.Response(404)

            async with CheckpointReceiverClient(
                "http://127.0.0.1:8080",
                transport=httpx2.MockTransport(handler),
            ) as client:
                cursors = await client.list_stream_cursors(APP, LEDGER)
                by_sk = {c.stream_key: c for c in cursors}
                self.assertIn("s-mig", by_sk)
                self.assertNotIn("s-phantom", by_sk)
                self.assertEqual(by_sk["s-mig"].start_version, 5)
                self.assertEqual(by_sk["s-mig"].last_version, 6)

                report = await Reconciler(
                    app_id=APP,
                    producer_storage=wiped_prod,
                    worm_reader=client,
                    key_resolver=resolver,
                    policy=policy,
                ).verify([LEDGER], replay_ahead=False)
                self.assertFalse(report.ok)
                self.assertEqual(report.ledgers[0].streams[0].status, "rollback_detected")

    async def test_f5_reconciler_watermarks_anchored_downgrade_and_azure_halt_cache(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            signer = LocalSigner(Path(td) / "k.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})

            # 1) Missing watermark version in full_verify/is_direct fails closed (not skipped)
            prod = InMemoryLedgerStorage()
            worm_pub = InMemoryWormPublisher()
            ledger = Ledger(
                app_id=APP,
                ledger_id=LEDGER,
                stream_key="stream_key",
                storage=prod,
                signer=signer,
                publisher=worm_pub,
            )
            for i in range(1, 6):
                await ledger.append({"seq": i}, actor="alice", notes=f"v{i}", stream_key=STREAM)
            await ledger.flush()
            wm_store = InMemoryWatermarkStore()
            v3_hash = prod.docs[LEDGER][2]["entry_hash"]
            await wm_store.put_watermark(
                VerificationWatermark(
                    app_id=APP,
                    ledger_id=LEDGER,
                    stream_key=STREAM,
                    verified_version=3,
                    verified_entry_hash=v3_hash,
                    verified_at="2026-12-24T00:00:00Z",
                )
            )
            # Delete v1..v4 from WORM leaving only v5
            for v in (1, 2, 3, 4):
                del worm_pub.events[(APP, LEDGER, STREAM, v)]
            rep_miss = await Reconciler(
                app_id=APP,
                producer_storage=prod,
                worm_reader=worm_pub,
                key_resolver=resolver,
                watermark_store=wm_store,
            ).verify([LEDGER], full_verify=True)
            self.assertFalse(rep_miss.ok)
            self.assertEqual(rep_miss.ledgers[0].streams[0].status, "tampered")
            self.assertIn("missing_worm_checkpoint:v3", rep_miss.ledgers[0].streams[0].reasons)
            wm_after = await wm_store.get_watermark(APP, LEDGER, STREAM)
            assert wm_after is not None
            self.assertEqual(wm_after.verified_version, 3)

            # 2) Fast cursor-tip path enforces and persists watermarks
            class _LedgerCpReader(InMemoryCheckpointStorage):
                async def list_stream_cursors(
                    self, app_id: str, ledger_id: str
                ) -> list[StreamCursor]:
                    return [
                        c
                        for c in await self.list_cursors()
                        if c.app_id == app_id and c.ledger_id == ledger_id
                    ]

            prod2 = InMemoryLedgerStorage()
            pub2 = InMemoryEventPublisher()
            cp2 = _LedgerCpReader()
            policy2 = AllowlistPolicy(
                AllowlistConfig(
                    apps={APP: AppAllowlistEntry(ledgers=[LEDGER], key_ids=[signer.key_id])}
                )
            )
            l2 = Ledger(
                app_id=APP,
                ledger_id=LEDGER,
                stream_key="stream_key",
                storage=prod2,
                signer=signer,
                publisher=pub2,
            )
            rx2 = CheckpointReceiver(storage=cp2, key_resolver=resolver, policy=policy2)
            for i in range(1, 4):
                await l2.append({"seq": i}, actor="alice", notes=f"v{i}", stream_key=STREAM)
            await l2.flush()
            for ev in pub2.events[:2]:
                self.assertEqual(
                    (await rx2.handle_event(ev.model_dump(mode="json"))).action, "SUCCESS"
                )
            wm2 = InMemoryWatermarkStore()
            rec2 = Reconciler(
                app_id=APP,
                producer_storage=prod2,
                worm_reader=cp2,
                key_resolver=resolver,
                policy=policy2,
                watermark_store=wm2,
            )
            # Producer ahead (v3 vs WORM v2): persists watermark at v2
            r_ahead = await rec2.verify([LEDGER], replay_ahead=False)
            self.assertTrue(r_ahead.ok)
            w_v2 = await wm2.get_watermark(APP, LEDGER, STREAM)
            assert w_v2 is not None
            self.assertEqual(w_v2.verified_version, 2)
            self.assertIsNotNone(w_v2.verified_checkpoint_hash)

            # Advance WORM to v3 -> in_sync checks watermark v2 against WORM and advances to v3
            self.assertEqual(
                (await rx2.handle_event(pub2.events[2].model_dump(mode="json"))).action, "SUCCESS"
            )
            r_sync = await rec2.verify([LEDGER], replay_ahead=False)
            self.assertTrue(r_sync.ok)
            w_v3 = await wm2.get_watermark(APP, LEDGER, STREAM)
            assert w_v3 is not None
            self.assertEqual(w_v3.verified_version, 3)

            # Fast-path idle in_sync with matching watermark at v3
            r_sync2 = await rec2.verify([LEDGER], replay_ahead=False)
            self.assertTrue(r_sync2.ok)

            # Fast-path fork at worm_ver == wm_ver
            wm_fork_eq = InMemoryWatermarkStore()
            await wm_fork_eq.put_watermark(
                w_v3.model_copy(update={"verified_entry_hash": "0" * 64})
            )
            r_feq = await Reconciler(
                app_id=APP,
                producer_storage=prod2,
                worm_reader=cp2,
                key_resolver=resolver,
                policy=policy2,
                watermark_store=wm_fork_eq,
            ).verify([LEDGER], replay_ahead=False)
            self.assertFalse(r_feq.ok)
            self.assertEqual(r_feq.ledgers[0].streams[0].status, "fork_detected")

            # Fast-path fork at worm_ver > wm_ver
            wm_fork_gt = InMemoryWatermarkStore()
            await wm_fork_gt.put_watermark(
                w_v2.model_copy(update={"verified_entry_hash": "0" * 64})
            )
            r_fgt = await Reconciler(
                app_id=APP,
                producer_storage=prod2,
                worm_reader=cp2,
                key_resolver=resolver,
                policy=policy2,
                watermark_store=wm_fork_gt,
            ).verify([LEDGER], replay_ahead=False)
            self.assertFalse(r_fgt.ok)
            self.assertEqual(r_fgt.ledgers[0].streams[0].status, "fork_detected")

            # Fast-path missing WORM checkpoint at wm_ver when worm_ver > wm_ver
            cp2_key_v2 = checkpoint_blob_name(APP, LEDGER, STREAM, 2)
            saved_v2 = cp2.checkpoints.pop(cp2_key_v2)
            wm_at_v2 = InMemoryWatermarkStore()
            await wm_at_v2.put_watermark(w_v2)
            r_mgt = await Reconciler(
                app_id=APP,
                producer_storage=prod2,
                worm_reader=cp2,
                key_resolver=resolver,
                policy=policy2,
                watermark_store=wm_at_v2,
            ).verify([LEDGER], replay_ahead=False)
            self.assertFalse(r_mgt.ok)
            self.assertEqual(r_mgt.ledgers[0].streams[0].status, "tampered")
            self.assertIn("missing_worm_checkpoint:v2", r_mgt.ledgers[0].streams[0].reasons)
            cp2.checkpoints[cp2_key_v2] = saved_v2

            # Fast-path total wipe (both producer and WORM empty) caught by watermark
            r_wipe = await Reconciler(
                app_id=APP,
                producer_storage=InMemoryLedgerStorage(),
                worm_reader=_LedgerCpReader(),
                key_resolver=resolver,
                policy=policy2,
                watermark_store=wm2,
            ).verify([LEDGER], replay_ahead=False)
            self.assertFalse(r_wipe.ok)
            self.assertEqual(r_wipe.ledgers[0].streams[0].status, "rollback_detected")

            # 3) Anchored verify_stream_checkpoints rejects CheckpointRecord -> direct downgrade
            cp_v2 = await cp2.get_checkpoint(APP, LEDGER, STREAM, 2)
            assert cp_v2 is not None
            downgrade = await verify_stream_checkpoints(
                [pub2.events[2]],
                app_id=APP,
                ledger_id=LEDGER,
                stream_key=STREAM,
                key_resolver=resolver,
                anchor=(2, cp_v2.entry_hash, cp_v2.checkpoint_hash),
            )
            self.assertFalse(downgrade.report.valid)
            self.assertIn("v3:mixed_worm_record_formats", downgrade.all_reasons)

            # 4) Reused AzureBlobWormReader picks up newly written WORM halt markers on next pass
            svc = FakeBlobServiceClient()
            az_pub = AzureBlobWormPublisher(blob_service_client=svc)
            az_prod = InMemoryLedgerStorage()
            az_wm = InMemoryWatermarkStore()
            az_ledger = Ledger(
                app_id=APP,
                ledger_id=LEDGER,
                stream_key="stream_key",
                storage=az_prod,
                signer=signer,
                publisher=az_pub,
            )
            await az_ledger.append({"seq": 1}, actor="alice", notes="v1", stream_key=STREAM)
            await az_ledger.flush()
            az_reader = AzureBlobWormReader(blob_service_client=svc)
            az_rec = Reconciler(
                app_id=APP,
                producer_storage=az_prod,
                worm_reader=az_reader,
                key_resolver=resolver,
                watermark_store=az_wm,
            )
            self.assertTrue((await az_rec.verify([LEDGER])).ok)
            halt = SecurityIncident(
                incident_id="inc-halt-1",
                detected_at="2026-12-24T00:00:00Z",
                reason="fork_detected:v1",
                app_id=APP,
                ledger_id=LEDGER,
                stream_key=STREAM,
                version=1,
                halted=True,
                raw_event={},
            )
            svc.containers.setdefault("incidents", {})[halt_blob_name(APP, LEDGER, STREAM)] = (
                halt.model_dump_json().encode("utf-8")
            )
            res_halted = await az_rec.verify([LEDGER])
            self.assertFalse(res_halted.ok)
            self.assertEqual(res_halted.ledgers[0].streams[0].status, "halted")

    async def test_f7_watermark_store_corruption_and_strict_type_validation(self) -> None:
        # 1) VerificationWatermark rejects coerced bool/str/float versions
        for bad_ver in (True, "5", 1.0):
            with self.assertRaises(ValidationError):
                VerificationWatermark.model_validate(
                    {
                        "app_id": APP,
                        "ledger_id": LEDGER,
                        "stream_key": STREAM,
                        "verified_version": bad_ver,
                        "verified_entry_hash": "h1",
                        "verified_at": "2026-12-24T00:00:00Z",
                    }
                )

        with tempfile.TemporaryDirectory() as td:
            wm_path = Path(td) / "wm.json"
            fstore = FileWatermarkStore(wm_path)

            # 2) FileWatermarkStore rejects bool format_version=True
            wm_path.write_text(
                json.dumps({"format_version": True, "watermarks": {}}), encoding="utf-8"
            )
            with self.assertRaises(LedgerTamperedError):
                await fstore.list_watermarks(APP, LEDGER)

            # 3) FileWatermarkStore wraps invalid stored stream_key into LedgerTamperedError
            bad_wm = {
                "format_version": 1,
                "app_id": APP,
                "ledger_id": LEDGER,
                "stream_key": "../bad",
                "verified_version": 1,
                "verified_entry_hash": "h1",
                "verified_at": "2026-12-24T00:00:00Z",
            }
            wm_path.write_text(
                json.dumps({"format_version": 1, "watermarks": {f"{APP}:{LEDGER}:x": bad_wm}}),
                encoding="utf-8",
            )
            with self.assertRaises(LedgerTamperedError):
                await fstore.list_watermarks(APP, LEDGER)

        # 4) AzureBlobWatermarkStore wraps invalid stored stream_key into LedgerTamperedError
        svc = FakeBlobServiceClient()
        blob_name = stream_blob_prefix(APP, LEDGER, "s1", namespace="watermarks", leaf=True)
        svc.containers.setdefault("reconcile-state", {})[blob_name] = json.dumps(bad_wm).encode()
        async with AzureBlobWatermarkStore(blob_service_client=svc) as az_wm:
            with self.assertRaises(LedgerTamperedError):
                await az_wm.list_watermarks(APP, LEDGER)

        # 5) DaprStateWatermarkStore: corrupted non-list, non-string, or invalid-identifier
        #    index fails closed with LedgerTamperedError on both put_watermark and list_watermarks.
        sidecar = FakeDaprSidecar("statestore")
        async with DaprStateWatermarkStore(
            store_name="statestore",
            dapr_http_url="http://dapr.local",
            api_token=None,
            transport=sidecar.transport(),
        ) as dstore:
            idx_key = dstore._streams_key(APP, LEDGER)
            sidecar.items[idx_key] = ([123, {"bad": 1}], 1)
            with self.assertRaises(LedgerTamperedError):
                await dstore.put_watermark(
                    VerificationWatermark(
                        app_id=APP,
                        ledger_id=LEDGER,
                        stream_key=STREAM,
                        verified_version=1,
                        verified_entry_hash="h1",
                        verified_at="2026-12-24T00:00:00Z",
                    )
                )

            # Empty list -> {}
            sidecar.items[idx_key] = ([], 2)
            self.assertEqual(await dstore.list_watermarks(APP, LEDGER), {})

            # Non-list index fails closed
            sidecar.items[idx_key] = ({"wiped": True}, 3)
            with self.assertRaises(LedgerTamperedError):
                await dstore.list_watermarks(APP, LEDGER)

            # Non-string element in index fails closed
            sidecar.items[idx_key] = ([123], 4)
            with self.assertRaises(LedgerTamperedError):
                await dstore.list_watermarks(APP, LEDGER)

            # Invalid stream_key identifier in index fails closed
            sidecar.items[idx_key] = (["../evil"], 5)
            with self.assertRaises(LedgerTamperedError):
                await dstore.list_watermarks(APP, LEDGER)

    async def test_f9_attestation_check_missing_stream_recovers_after_concurrent_cursor_wipe(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            signer = LocalSigner(Path(td) / "k.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={APP: AppAllowlistEntry(ledgers=[LEDGER], key_ids=[signer.key_id])},
                    expected_start_versions={f"{APP}/{LEDGER}/s-pin": 2},
                )
            )
            prod = InMemoryLedgerStorage()
            pub = InMemoryEventPublisher()
            cp = InMemoryCheckpointStorage()
            ledger = Ledger(
                app_id=APP,
                ledger_id=LEDGER,
                stream_key="stream_key",
                storage=prod,
                signer=signer,
                publisher=pub,
            )
            rx = CheckpointReceiver(
                storage=cp,
                key_resolver=resolver,
                policy=policy,
                attestation_clock_skew_seconds=0.0,
            )
            await ledger.append({"seq": 1}, actor="alice", notes="v1", stream_key="s-default")
            await ledger.append({"seq": 1}, actor="alice", notes="v1", stream_key="s-pin")
            await ledger.append({"seq": 2}, actor="alice", notes="v2", stream_key="s-pin")
            await ledger.flush()
            # Ingest s-default v1 and s-pin v2 (pinned start=2)
            for ev in pub.events:
                if (ev.entry.stream_key, ev.entry.version) in (("s-default", 1), ("s-pin", 2)):
                    res = await rx.handle_event(ev.model_dump(mode="json"))
                    self.assertEqual(res.action, "SUCCESS")

            # Producer wipes both streams and publishes empty head attestation in the future
            prod.docs[LEDGER].clear()
            att_ev = await ledger._build_attestation("2099-01-01T00:00:00Z", [])

            # Simulate mutable cursor wipe right after list_cursors() returns
            orig_list_cursors = cp.list_cursors

            async def _list_then_wipe() -> list[StreamCursor]:
                res = await orig_list_cursors()
                cp.cursors.clear()
                return res

            with patch.object(cp, "list_cursors", _list_then_wipe):
                out = await rx.handle_event(att_ev.model_dump(mode="json"))
            self.assertEqual(out.action, "DROP")
            self.assertIsNotNone(await cp.get_halt(APP, LEDGER, "s-default"))
            self.assertIsNotNone(await cp.get_halt(APP, LEDGER, "s-pin"))

    async def test_f10_playground_run_sh_port_validation_and_coordinator_http_400(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        run_sh = repo_root / "playground" / "loadtest_dapr_store_combined" / "run.sh"
        env = {**os.environ, "LOADTEST_CONTROL_PORT": "8093' + __import__('os').system('echo PWN')"}
        proc = subprocess.run(  # noqa: S603
            ["bash", str(run_sh), "--help"],  # noqa: S607
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("LOADTEST_CONTROL_PORT", proc.stderr)

        # Both loadtest coordinators return HTTP 400 and close writer on malformed /report body
        for rel in (
            "playground/loadtest/coordinator.py",
            "playground/loadtest_dapr_store_combined/coordinator.py",
        ):
            spec = importlib.util.spec_from_file_location("coord_mod", repo_root / rel)
            assert spec is not None and spec.loader is not None
            mod = importlib.util.module_from_spec(spec)
            sys.modules[spec.name] = mod
            spec.loader.exec_module(mod)
            coord = mod.Coordinator(mod.CoordinatorConfig.from_env())
            coord.slots["w1"] = mod.WorkerSlot(
                worker_id="w1", slot_index=0, stream_start=1, stream_count=1, boot_id="b1"
            )
            bad_body = json.dumps(
                {
                    "worker_id": "w1",
                    "boot_id": "b1",
                    "report_seq": 1,
                    "step_deltas": [{}],
                }
            ).encode()
            req = (
                f"POST /report HTTP/1.1\r\nContent-Length: {len(bad_body)}\r\n\r\n".encode()
                + bad_body
            )
            reader = asyncio.StreamReader()
            reader.feed_data(req)
            reader.feed_eof()

            class _FakeWriter:
                def __init__(self) -> None:
                    self.buf = bytearray()
                    self.closed = False

                def write(self, data: bytes) -> None:
                    self.buf.extend(data)

                async def drain(self) -> None:
                    return None

                def close(self) -> None:
                    self.closed = True

            writer = _FakeWriter()
            await coord._handle_http(reader, writer)  # type: ignore[arg-type]
            self.assertTrue(writer.closed)
            self.assertTrue(writer.buf.startswith(b"HTTP/1.1 400 Bad Request"))


if __name__ == "__main__":
    unittest.main()
