from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import httpx2

from dapr_ledger import (
    AllowlistPolicy,
    CheckpointReceiver,
    Ledger,
    LocalPemKeyResolver,
    LocalSigner,
    Reconciler,
)
from dapr_ledger.errors import PreconditionFailedError
from dapr_ledger.models import (
    AllowlistConfig,
    AppAllowlistEntry,
    StreamCursor,
)
from dapr_ledger.receiver_client import CheckpointReceiverClient
from dapr_ledger.testing import (
    InMemoryCheckpointStorage,
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)
from dapr_ledger.worm_state import active_cursor, heal_worm_stream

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

            # 1) Downgraded cursor (v1 < found v3) on CAS conflict must raise
            cur1 = active_cursor(cp1)
            with (
                patch(
                    "dapr_ledger.worm_state.advance_cursor_to_checkpoint",
                    return_value=(cur1, "e-stale", False),
                ),
                self.assertRaises(PreconditionFailedError),
            ):
                await heal_worm_stream(cp, APP, LEDGER, STREAM, probe_versions=(1,))

            # 2) Tampered metadata at matching version (v3 with bogus start_version/hashes)
            tampered_cur3 = active_cursor(cp3).model_copy(
                update={"start_version": 999, "last_entry_hash": "bogus"}
            )
            with (
                patch(
                    "dapr_ledger.worm_state.advance_cursor_to_checkpoint",
                    return_value=(tampered_cur3, "e-tamper", False),
                ),
                self.assertRaises(PreconditionFailedError),
            ):
                await heal_worm_stream(cp, APP, LEDGER, STREAM, probe_versions=(1,))

            # 3) Missing cursor on CAS conflict during recovery must raise PreconditionFailedError
            with (
                patch(
                    "dapr_ledger.worm_state.advance_cursor_to_checkpoint",
                    return_value=(None, None, False),
                ),
                self.assertRaises(PreconditionFailedError),
            ):
                await heal_worm_stream(cp, APP, LEDGER, STREAM, probe_versions=(1,))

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
                    "dapr_ledger.worm_state.advance_cursor_to_checkpoint",
                    return_value=(unbacked, "e-99", False),
                ),
                self.assertRaises(PreconditionFailedError),
            ):
                await heal_worm_stream(cp, APP, LEDGER, STREAM, probe_versions=(1,))

            # 5) Legitimate concurrent advance from v2 -> v3 matching WORM cp3 succeeds
            cur2 = active_cursor(cp2)
            cur3 = active_cursor(cp3)
            # Rewind cursor to v1 and cap scan_worm_tip to v2 while concurrent writer wrote cur3
            await cp.put_cursor(cur1, None)
            with (
                patch("dapr_ledger.worm_state.checked_tip", return_value=cp2),
                patch(
                    "dapr_ledger.worm_state.advance_cursor_to_checkpoint",
                    return_value=(cur3, "e-3", False),
                ),
            ):
                st = await heal_worm_stream(cp, APP, LEDGER, STREAM, fast_forward=True)
            self.assertEqual(st.status, "active")
            assert st.cursor is not None and st.tip is not None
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
            await cp.put_cursor(active_cursor(cp1), cur_etag)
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
            await cp.put_cursor(active_cursor(cp1), cur_etag)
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
            await cp.put_cursor(active_cursor(cp1), cur_etag)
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
            await cp_alt.put_cursor(active_cursor(cp1), None)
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
                    return httpx2.Response(200, json=[])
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
                ).run_gate([LEDGER], mode="verify", replay_ahead=False)
                self.assertFalse(report.ok)
                self.assertEqual(report.ledgers[0].streams[0].status, "rollback_detected")


if __name__ == "__main__":
    unittest.main()
