from __future__ import annotations

import base64
import copy
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from dapr_ledger import (  # noqa: E402
    AllowlistPolicy,
    CheckpointReceiver,
    Ledger,
    LedgerRollbackError,
    LedgerTamperedError,
    LocalPemKeyResolver,
    LocalSigner,
)
from dapr_ledger.models import AllowlistConfig, AppAllowlistEntry  # noqa: E402
from dapr_ledger.testing import (  # noqa: E402
    InMemoryCheckpointStorage,
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)

P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
APP, LEDGER, STREAM = "svc", "flags", "s"


class _StaleOnceStorage(InMemoryLedgerStorage):
    """Returns a history missing the newest entry once (simulates an in-flight read race)."""

    stale_next = False

    async def get_history(self, ledger_id, stream_key, **kwargs):
        docs = await super().get_history(ledger_id, stream_key, **kwargs)
        if self.stale_next:
            self.stale_next = False
            return docs[:-1]
        return docs


def _delete_newest(storage: InMemoryLedgerStorage, count: int = 1) -> None:
    docs = storage.docs[LEDGER]
    touched: set[str] = set()
    for _ in range(count):
        victim = max(docs, key=lambda d: d["version"])
        docs.remove(victim)
        touched.add(victim["stream_key"])
    for sk in touched:
        key = (LEDGER, sk)
        if key not in storage.pub_cursors:
            continue
        remaining = [d["version"] for d in docs if d["stream_key"] == sk]
        if not remaining:
            storage.pub_cursors.pop(key, None)
        else:
            cur_pt = storage.pub_cursors[key].get("published_through", 0)
            storage.pub_cursors[key] = {"published_through": min(cur_pt, max(remaining))}


class _Base(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.signer = LocalSigner(Path(self._tmp.name) / "k.pem")
        self.storage = InMemoryLedgerStorage()
        self.pub = InMemoryEventPublisher()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def ledger(self, storage=None, pub=None) -> Ledger:
        return Ledger(
            app_id=APP,
            ledger_id=LEDGER,
            stream_key="stream_key",
            storage=storage or self.storage,
            signer=self.signer,
            publisher=pub or self.pub,
        )

    def receiver(self, *, skew: float = 0.0) -> CheckpointReceiver:
        self.cp_storage = InMemoryCheckpointStorage()
        policy = AllowlistPolicy(
            AllowlistConfig(
                apps={APP: AppAllowlistEntry(ledgers=[LEDGER], key_ids=[self.signer.key_id])},
                expected_start_versions={f"{APP}/*/*": 1},
            )
        )
        resolver = LocalPemKeyResolver(inline_pems={self.signer.key_id: self.signer.public_pem})
        return CheckpointReceiver(
            storage=self.cp_storage,
            key_resolver=resolver,
            policy=policy,
            attestation_clock_skew_seconds=skew,
        )

    async def deliver(self, rcv: CheckpointReceiver) -> list[str]:
        await self.ledger().flush()
        out = []
        for event in self.pub.events:
            out.append((await rcv.handle_event(event.model_dump(mode="json"))).detail)
        self.pub.records.clear()
        return out


class TestInMemoryRollbackGuard(_Base):
    async def test_truncation_detected_on_read_and_append_blocked(self) -> None:
        led = self.ledger()
        await led.append({"admin": True}, actor="a", notes="v1", stream_key=STREAM)
        await led.append({"admin": False}, actor="a", notes="v2", stream_key=STREAM)
        _delete_newest(self.storage)

        with self.assertRaises(LedgerRollbackError) as ctx:
            await led.get_latest(STREAM)
        self.assertIn("rollback:known_v2_got_v1", ctx.exception.reasons)
        self.assertIsInstance(ctx.exception, LedgerTamperedError)
        with self.assertRaises(LedgerRollbackError):
            await led.get_history(STREAM)
        with self.assertRaises(LedgerRollbackError):
            await led.append({"admin": True}, actor="a", notes="would fork", stream_key=STREAM)
        self.assertEqual(len(self.storage.docs[LEDGER]), 1)

    async def test_deleted_stream_detected(self) -> None:
        led = self.ledger()
        await led.append({"admin": True}, actor="a", notes="v1", stream_key=STREAM)
        self.storage.docs[LEDGER].clear()
        with self.assertRaises(LedgerRollbackError) as ctx:
            await led.get_latest(STREAM)
        self.assertIn("rollback:known_v1_got_empty", ctx.exception.reasons)

    async def test_advance_by_other_node_is_accepted(self) -> None:
        node_a, node_b = self.ledger(), self.ledger()
        await node_a.append({"n": 1}, actor="a", notes="v1", stream_key=STREAM)
        await node_b.append({"n": 2}, actor="b", notes="v2", stream_key=STREAM)
        latest = await node_a.get_latest(STREAM)
        self.assertEqual(latest.version, 2)
        await node_a.append({"n": 3}, actor="a", notes="v3", stream_key=STREAM)

    async def test_rollback_then_reappend_by_fresh_node_is_fork(self) -> None:
        warm = self.ledger()
        await warm.append({"n": 1}, actor="a", notes="v1", stream_key=STREAM)
        await warm.append({"n": 2}, actor="a", notes="v2", stream_key=STREAM)
        _delete_newest(self.storage)
        fresh = self.ledger()  # e.g. a newly started pod with no memory
        await fresh.append({"n": 20}, actor="b", notes="v2'", stream_key=STREAM)
        await fresh.append({"n": 30}, actor="b", notes="v3'", stream_key=STREAM)

        with self.assertRaises(LedgerRollbackError) as ctx:
            await warm.get_latest(STREAM)
        self.assertIn("fork:known_v2_hash_changed", ctx.exception.reasons)

    async def test_stale_read_race_is_not_reported(self) -> None:
        storage = _StaleOnceStorage()
        led = self.ledger(storage=storage)
        await led.append({"n": 1}, actor="a", notes="v1", stream_key=STREAM)
        await led.append({"n": 2}, actor="a", notes="v2", stream_key=STREAM)
        storage.stale_next = True
        latest = await led.get_latest(STREAM)  # stale v1 read, re-read verifies and returns v2
        assert latest is not None
        self.assertEqual(latest.version, 2)


class TestHeadAttestation(_Base):
    async def test_rollback_on_idle_stream_detected_by_receiver(self) -> None:
        rcv = self.receiver(skew=0)
        led = self.ledger()
        await led.append({"admin": True}, actor="a", notes="v1", stream_key=STREAM)
        await led.append({"admin": False}, actor="a", notes="v2 revoke", stream_key=STREAM)
        self.assertEqual(await self.deliver(rcv), ["checkpoint_created"] * 2)

        _delete_newest(self.storage)
        fresh = self.ledger()  # no in-memory high-water mark
        self.assertEqual(await fresh.publish_head_attestation(), 1)
        result = await rcv.handle_event({"data": self.pub.attestations[0].model_dump(mode="json")})

        self.assertEqual(result.action, "DROP")
        self.assertTrue(result.incident.reason.startswith("rollback_detected:attested_v1"))
        cursor = await rcv.get_cursor(APP, LEDGER, STREAM)
        self.assertEqual(cursor.status, "halted")

    async def test_replayed_old_attestation_is_stale_not_rollback(self) -> None:
        rcv = self.receiver(skew=60)
        led = self.ledger()
        await led.append({"n": 1}, actor="a", notes="v1", stream_key=STREAM)
        await led.publish_head_attestation()
        old_attestation = self.pub.attestations[0].model_dump(mode="json")
        await led.append({"n": 2}, actor="a", notes="v2", stream_key=STREAM)
        await self.deliver(rcv)

        result = await rcv.handle_event(old_attestation)
        self.assertEqual(result.action, "SUCCESS")
        self.assertEqual(result.detail, "attestation_checked:stale=1")
        self.assertEqual((await rcv.get_cursor(APP, LEDGER, STREAM)).status, "active")

    async def test_in_sync_ahead_and_unknown_streams(self) -> None:
        rcv = self.receiver()
        led = self.ledger()
        await led.append({"n": 1}, actor="a", notes="v1", stream_key="synced")
        await led.append({"n": 1}, actor="a", notes="v1", stream_key="ahead")
        await self.deliver(rcv)
        await led.append({"n": 2}, actor="a", notes="v2 not delivered yet", stream_key="ahead")
        await led.append({"n": 1}, actor="a", notes="never delivered", stream_key="unknown")
        self.pub.records.clear()

        await led.publish_head_attestation()
        result = await rcv.handle_event(self.pub.attestations[0].model_dump(mode="json"))
        self.assertEqual(
            result.detail, "attestation_checked:in_sync=1,producer_ahead=1,unknown_stream=1"
        )
        self.assertEqual((await rcv.get_metrics()).attestations_verified, 1)

    async def test_fork_detected_from_attestation(self) -> None:
        rcv = self.receiver()
        await self.ledger().append({"n": 1}, actor="a", notes="v1", stream_key=STREAM)
        await self.deliver(rcv)

        other_storage, other_pub = InMemoryLedgerStorage(), InMemoryEventPublisher()
        other = self.ledger(storage=other_storage, pub=other_pub)
        await other.append({"n": 999}, actor="x", notes="different v1", stream_key=STREAM)
        await other.publish_head_attestation()
        result = await rcv.handle_event(other_pub.attestations[0].model_dump(mode="json"))
        self.assertEqual(result.incident.reason, "fork_detected:attested_v1_hash_differs")

    async def test_invalid_attestation_recorded_but_never_halts(self) -> None:
        rcv = self.receiver()
        led = self.ledger()
        await led.append({"n": 1}, actor="a", notes="v1", stream_key=STREAM)
        await self.deliver(rcv)
        await led.publish_head_attestation()
        forged = self.pub.attestations[0].model_dump(mode="json")
        forged["attestation"]["heads"][0]["version"] = 1
        forged["attestation"]["heads"][0]["entry_hash"] = "00" * 32
        forged["attestation"]["attested_at"] = "2099-01-01T00:00:00Z"

        result = await rcv.handle_event(forged)
        self.assertEqual(result.action, "DROP")
        self.assertEqual(result.incident.reason, "attestation_rejected:attestation_hash_mismatch")
        self.assertEqual((await rcv.get_cursor(APP, LEDGER, STREAM)).status, "active")

    async def test_local_guard_raises_after_publishing(self) -> None:
        led = self.ledger()
        await led.append({"n": 1}, actor="a", notes="v1", stream_key=STREAM)
        await led.append({"n": 2}, actor="a", notes="v2", stream_key=STREAM)
        _delete_newest(self.storage)
        with self.assertRaises(LedgerRollbackError) as ctx:
            await led.publish_head_attestation()
        self.assertEqual(ctx.exception.reasons, [f"{STREAM}:rollback:known_v2_got_v1"])
        self.assertEqual(len(self.pub.attestations), 1)  # receiver still gets told

        # Corrupted head entry_hash and corrupted fresh_docs in StreamVerifier.guard_heads
        from unittest.mock import AsyncMock, patch

        from dapr_ledger.signing import SignerKeyResolver
        from dapr_ledger.storage import extract_stored_head
        from dapr_ledger.stream_verifier import StreamVerifier

        with self.assertRaises(ValueError):
            extract_stored_head({"version": 1, "entry_hash": ""})

        v_bad_fresh = StreamVerifier(
            self.storage,
            app_id=APP,
            ledger_id=LEDGER,
            key_resolver=SignerKeyResolver(self.signer),
            known_heads={STREAM: (2, "h2")},
        )
        with (
            patch.object(
                self.storage, "get_history", new=AsyncMock(return_value=[{"version": "bad"}])
            ),
            self.assertRaises(LedgerTamperedError),
        ):
            await v_bad_fresh.guard_heads({STREAM: (1, "h")})

        # iter_history with min_version equal to known verified head skips prefix verification
        latest_unv = await led.get_latest_unverified(STREAM)
        assert latest_unv is not None
        h1 = latest_unv.entry_hash  # type: ignore[union-attr]
        v_seeded = StreamVerifier(
            self.storage,
            app_id=APP,
            ledger_id=LEDGER,
            key_resolver=SignerKeyResolver(self.signer),
            verified_heads={STREAM: (1, h1)},
        )
        self.assertEqual(
            [e.version async for e in v_seeded.iter_history(STREAM, min_version=1)],
            [1],
        )

    async def test_attestation_chunking(self) -> None:
        led = self.ledger()
        for i in range(5):
            await led.append({"n": i}, actor="a", notes="v1", stream_key=f"s{i}")
        self.assertEqual(await led.publish_head_attestation(max_streams_per_event=2), 3)
        self.assertEqual([len(a.attestation.heads) for a in self.pub.attestations], [2, 2, 1])


class TestForkVersusDuplicate(_Base):
    async def test_malleated_signature_is_a_duplicate_not_a_halt(self) -> None:
        rcv = self.receiver()
        await self.ledger().append({"n": 1}, actor="a", notes="v1", stream_key=STREAM)
        await self.ledger().flush()
        event = self.pub.events[0].model_dump(mode="json")
        await self.deliver(rcv)

        sig = base64.b64decode(event["signature"])
        r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
        malleated = copy.deepcopy(event)
        malleated["signature"] = base64.b64encode(
            r.to_bytes(32, "big") + (P256_ORDER - s).to_bytes(32, "big")
        ).decode()
        result = await rcv.handle_event(malleated)
        self.assertEqual((result.action, result.detail), ("SUCCESS", "duplicate_accepted"))

    async def test_append_after_rollback_reports_fork(self) -> None:
        rcv = self.receiver()
        await self.ledger().append({"n": 1}, actor="a", notes="v1", stream_key=STREAM)
        await self.ledger().append({"n": 2}, actor="a", notes="v2", stream_key=STREAM)
        await self.deliver(rcv)
        _delete_newest(self.storage)
        await self.ledger().append({"n": 20}, actor="b", notes="v2'", stream_key=STREAM)
        self.assertEqual(await self.deliver(rcv), ["fork_detected:v2"])


if __name__ == "__main__":
    unittest.main()
