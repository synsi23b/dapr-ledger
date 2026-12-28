from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from dapr_ledger.allowlist import AllowlistPolicy
from dapr_ledger.checkpoint import CheckpointReceiver
from dapr_ledger.ledger import Ledger
from dapr_ledger.models import (
    AllowlistConfig,
    AppAllowlistEntry,
    SecurityIncident,
    StreamCursor,
)
from dapr_ledger.reconcile import Reconciler
from dapr_ledger.signing import LocalPemKeyResolver, LocalSigner
from dapr_ledger.testing import (
    InMemoryCheckpointStorage,
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)
from dapr_ledger.watermark import InMemoryWatermarkStore
from dapr_ledger.worm import CursorTipWormReader, DiscoveredStreams, WormStreamTip


class TestFinding1CursorDiscoveryAndHaltTip(unittest.IsolatedAsyncioTestCase):
    async def test_discover_streams_refreshes_rewritten_cursor_against_worm(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            prod = InMemoryLedgerStorage()
            pub = InMemoryEventPublisher()
            cp = InMemoryCheckpointStorage()
            policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={"app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[signer.key_id])}
                )
            )
            rx = CheckpointReceiver(storage=cp, key_resolver=resolver, policy=policy)
            ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=prod,
                signer=signer,
                publisher=pub,
                key_resolver=resolver,
            )
            for i in range(1, 4):
                await ledger.append({"n": i}, actor="u", notes=f"v{i}", stream_key="s1")
            await ledger.flush()
            for ev in pub.events:
                self.assertEqual(
                    (await rx.handle_event(ev.model_dump(mode="json"))).action, "SUCCESS"
                )

            # Roll back producer to v1 and rewrite mutable cursor to match v1
            cp1 = await cp.get_checkpoint("app1", "orders", "s1", 1)
            assert cp1 is not None
            _, etag = await cp.get_cursor("app1", "orders", "s1")
            await cp.put_cursor(
                StreamCursor(
                    app_id="app1",
                    ledger_id="orders",
                    stream_key="s1",
                    start_version=1,
                    last_version=1,
                    last_entry_hash=cp1.entry_hash,
                    last_checkpoint_hash=cp1.checkpoint_hash,
                    status="active",
                    updated_at=cp1.accepted_at,
                ),
                etag,
            )
            prod.docs["orders"] = [d for d in prod.docs["orders"] if d["version"] == 1]

            res = await Reconciler(
                app_id="app1",
                producer_storage=prod,
                worm_reader=cp,
                key_resolver=resolver,
                policy=policy,
            ).verify(["orders"])
            self.assertFalse(res.ok)
            self.assertEqual(res.ledgers[0].streams[0].status, "rollback_detected")

    async def test_discover_streams_detects_forked_db_hash_copied_into_cursor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            prod = InMemoryLedgerStorage()
            pub = InMemoryEventPublisher()
            cp = InMemoryCheckpointStorage()
            policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={"app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[signer.key_id])}
                )
            )
            rx = CheckpointReceiver(storage=cp, key_resolver=resolver, policy=policy)
            ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=prod,
                signer=signer,
                publisher=pub,
                key_resolver=resolver,
            )
            await ledger.append({"n": 1}, actor="u", notes="orig", stream_key="s1")
            await ledger.flush()
            self.assertEqual(
                (await rx.handle_event(pub.events[0].model_dump(mode="json"))).action, "SUCCESS"
            )

            # Create a validly signed conflicting v1 and copy its hash into the mutable cursor
            fork_prod = InMemoryLedgerStorage()
            fork_pub = InMemoryEventPublisher()
            fork_ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=fork_prod,
                signer=signer,
                publisher=fork_pub,
                key_resolver=resolver,
            )
            forked = await fork_ledger.append({"n": 999}, actor="u", notes="fork", stream_key="s1")
            _, etag = await cp.get_cursor("app1", "orders", "s1")
            cur, _ = await cp.get_cursor("app1", "orders", "s1")
            assert cur is not None
            await cp.put_cursor(
                cur.model_copy(update={"last_entry_hash": forked.entry_hash}),
                etag,
            )

            res = await Reconciler(
                app_id="app1",
                producer_storage=fork_prod,
                worm_reader=cp,
                key_resolver=resolver,
                policy=policy,
            ).verify(["orders"])
            self.assertFalse(res.ok)
            self.assertEqual(res.ledgers[0].streams[0].status, "fork_detected")

    async def test_acquire_cursor_tip_honors_resolve_tip_halt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            prod = InMemoryLedgerStorage()
            policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={"app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[signer.key_id])}
                )
            )

            halt_inc = SecurityIncident(
                incident_id="inc-halt",
                detected_at="2026-12-28T00:00:00Z",
                reason="fork_detected:v1",
                app_id="app1",
                ledger_id="orders",
                stream_key="s1",
                version=1,
                halted=True,
                raw_event={},
            )
            halted_cur_with_inc = StreamCursor(
                app_id="app1",
                ledger_id="orders",
                stream_key="s1",
                start_version=1,
                last_version=1,
                last_entry_hash="a" * 64,
                last_checkpoint_hash="b" * 64,
                status="halted",
                halted_reason="fork_detected:v1",
                halted_at="2026-12-28T00:00:00Z",
                updated_at="2026-12-28T00:00:00Z",
            )
            halted_cur_no_inc = halted_cur_with_inc.model_copy(
                update={"last_version": 0, "halted_reason": None}
            )

            class _TipHaltReader(CursorTipWormReader):
                def __init__(self, tip: WormStreamTip) -> None:
                    self._tip = tip

                async def discover_streams(self, app_id: str, ledger_id: str) -> DiscoveredStreams:
                    return DiscoveredStreams.from_keys(["s1"])

                async def get_checkpoint(
                    self, app_id: str, ledger_id: str, stream_key: str, version: int
                ):
                    return None

                async def get_cursor(self, app_id: str, ledger_id: str, stream_key: str):
                    return None, None

                async def get_halt(self, app_id: str, ledger_id: str, stream_key: str):
                    return None

                async def resolve_tip(
                    self,
                    app_id: str,
                    ledger_id: str,
                    stream_key: str,
                    *,
                    probe_versions=(),
                ) -> WormStreamTip:
                    return self._tip

            for tip, expected_reason in (
                (WormStreamTip(cursor=halted_cur_with_inc, halt=halt_inc), "fork_detected:v1"),
                (WormStreamTip(cursor=halted_cur_no_inc, halt=None), "stream_halted"),
            ):
                res = await Reconciler(
                    app_id="app1",
                    producer_storage=prod,
                    worm_reader=_TipHaltReader(tip),
                    key_resolver=resolver,
                    policy=policy,
                ).verify(["orders"])
                self.assertFalse(res.ok)
                st = res.ledgers[0].streams[0]
                self.assertEqual(st.status, "halted")
                self.assertEqual(st.reasons, [expected_reason])


class _SkewedHeadLedgerStorage(InMemoryLedgerStorage):
    """Test double whose get_latest returns a different doc than get_history."""

    def __init__(self, *, latest_version: int, history_versions: set[int]) -> None:
        super().__init__()
        self._latest_version = latest_version
        self._history_versions = history_versions

    async def get_latest(self, ledger_id: str, stream_key: str):
        for d in await super().get_history(ledger_id, stream_key):
            if d.version == self._latest_version:
                return d
        return await super().get_latest(ledger_id, stream_key)

    async def get_history(self, ledger_id: str, stream_key: str, *, min_version: int = 1):
        docs = await super().get_history(ledger_id, stream_key, min_version=min_version)
        return [d for d in docs if d.version in self._history_versions]


class TestFinding2VanishingProducerHead(unittest.IsolatedAsyncioTestCase):
    async def test_restore_fails_closed_on_vanishing_producer_head(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            prod = _SkewedHeadLedgerStorage(latest_version=3, history_versions={1, 2})
            pub = InMemoryEventPublisher()
            cp = InMemoryCheckpointStorage()
            wm_store = InMemoryWatermarkStore()
            policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={"app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[signer.key_id])}
                )
            )
            rx = CheckpointReceiver(storage=cp, key_resolver=resolver, policy=policy)
            ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=prod,
                signer=signer,
                publisher=pub,
                key_resolver=resolver,
            )
            for i in range(1, 4):
                await ledger.append({"n": i}, actor="u", notes=f"v{i}", stream_key="s1")
            await ledger.flush()
            for ev in pub.events[:2]:
                self.assertEqual(
                    (await rx.handle_event(ev.model_dump(mode="json"))).action, "SUCCESS"
                )

            res = await Reconciler(
                app_id="app1",
                producer_storage=prod,
                worm_reader=cp,
                key_resolver=resolver,
                policy=policy,
                watermark_store=wm_store,
            ).restore(["orders"])
            self.assertFalse(res.ok)
            st = res.ledgers[0].streams[0]
            self.assertEqual(st.status, "tampered")
            self.assertEqual(st.reasons, ["missing_version:v3"])
            self.assertIsNone(await wm_store.get_watermark("app1", "orders", "s1"))

    async def test_verify_preserves_newer_producer_head_from_history(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            prod = _SkewedHeadLedgerStorage(latest_version=1, history_versions={1, 2})
            pub = InMemoryEventPublisher()
            cp = InMemoryCheckpointStorage()
            policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={"app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[signer.key_id])}
                )
            )
            rx = CheckpointReceiver(storage=cp, key_resolver=resolver, policy=policy)
            ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=prod,
                signer=signer,
                publisher=pub,
                key_resolver=resolver,
            )
            for i in range(1, 3):
                await ledger.append({"n": i}, actor="u", notes=f"v{i}", stream_key="s1")
            await ledger.flush()
            self.assertEqual(
                (await rx.handle_event(pub.events[0].model_dump(mode="json"))).action, "SUCCESS"
            )

            res = await Reconciler(
                app_id="app1",
                producer_storage=prod,
                worm_reader=cp,
                key_resolver=resolver,
                policy=policy,
            ).verify(["orders"], full_verify=True, replay_ahead=False)
            self.assertTrue(res.ok)
            st = res.ledgers[0].streams[0]
            self.assertEqual(st.producer_head_version, 2)
