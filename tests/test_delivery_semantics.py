from __future__ import annotations

import base64
import sys
import tempfile
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from pydantic import ValidationError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from _fake_dapr import FakeDaprSidecar  # noqa: E402

from dapr_ledger import (  # noqa: E402
    AllowlistPolicy,
    CheckpointReceiver,
    DaprEventPublisher,
    Ledger,
    LocalPemKeyResolver,
    LocalSigner,
)
from dapr_ledger.models import AllowlistConfig, AppAllowlistEntry  # noqa: E402
from dapr_ledger.testing import (  # noqa: E402
    InMemoryCheckpointStorage,
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)

APP, LEDGER, STREAM = "svc", "flags", "s"


class _FakeClock:
    def __init__(self, initial: float = 100.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class TestDeliverySemantics(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.signer = LocalSigner(Path(self._tmp.name) / "k.pem")
        self.storage = InMemoryLedgerStorage()
        self.pub = InMemoryEventPublisher()
        self.ledger = Ledger(
            app_id=APP,
            ledger_id=LEDGER,
            stream_key="stream_key",
            storage=self.storage,
            signer=self.signer,
            publisher=self.pub,
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _receiver(
        self,
        *,
        expected_start_versions: dict[str, int | str] | None = None,
        gap_timeout_seconds: float | None = 60.0,
        clock: _FakeClock | None = None,
    ) -> CheckpointReceiver:
        self.cp_storage = InMemoryCheckpointStorage()
        policy = AllowlistPolicy(
            AllowlistConfig(
                apps={APP: AppAllowlistEntry(ledgers=[LEDGER], key_ids=[self.signer.key_id])},
                expected_start_versions=expected_start_versions or {},
            )
        )
        resolver = LocalPemKeyResolver(inline_pems={self.signer.key_id: self.signer.public_pem})
        kwargs: dict[str, object] = {
            "storage": self.cp_storage,
            "key_resolver": resolver,
            "policy": policy,
            "gap_timeout_seconds": gap_timeout_seconds,
        }
        if clock is not None:
            kwargs["clock"] = clock
        return CheckpointReceiver(**kwargs)  # type: ignore[arg-type]

    async def test_unpinned_out_of_order_v2_before_v1_retries_then_recovers(self) -> None:
        await self.ledger.append({"n": 1}, actor="a", notes="v1", stream_key=STREAM)
        await self.ledger.append({"n": 2}, actor="a", notes="v2", stream_key=STREAM)
        await self.ledger.flush()
        ev1, ev2 = [e.model_dump(mode="json") for e in self.pub.events]

        rcv = self._receiver()
        res_v2_early = await rcv.handle_event(ev2)
        self.assertEqual(
            (res_v2_early.action, res_v2_early.detail),
            ("RETRY", "waiting_for_pinned_start_version:1"),
        )
        self.assertIsNone(await rcv.get_cursor(APP, LEDGER, STREAM))

        res_v1 = await rcv.handle_event(ev1)
        self.assertEqual((res_v1.action, res_v1.detail), ("SUCCESS", "checkpoint_created"))
        res_v2_ok = await rcv.handle_event(ev2)
        self.assertEqual((res_v2_ok.action, res_v2_ok.detail), ("SUCCESS", "checkpoint_created"))

        cursor = await rcv.get_cursor(APP, LEDGER, STREAM)
        assert cursor is not None
        self.assertEqual((cursor.start_version, cursor.last_version), (1, 2))

    async def test_any_pin_and_numeric_pin_validation(self) -> None:
        await self.ledger.append({"n": 1}, actor="a", notes="v1", stream_key=STREAM)
        await self.ledger.append({"n": 2}, actor="a", notes="v2", stream_key=STREAM)
        await self.ledger.flush()
        ev1, ev2 = [e.model_dump(mode="json") for e in self.pub.events]

        # Normal mid-stream onboarding with "any"
        rcv_any = self._receiver(expected_start_versions={"*/*/*": "any"})
        res_v2 = await rcv_any.handle_event(ev2)
        self.assertEqual((res_v2.action, res_v2.detail), ("SUCCESS", "checkpoint_created"))
        res_v1_late = await rcv_any.handle_event(ev1)
        self.assertEqual(
            (res_v1_late.action, res_v1_late.detail), ("DROP", "version_before_start:1<2")
        )
        cursor = await rcv_any.get_cursor(APP, LEDGER, STREAM)
        assert cursor is not None
        self.assertEqual(cursor.status, "halted")

        # Invalid start version pins fail validation
        for bad_pin in (0, -1, True, "bad"):
            with self.subTest(bad_pin=bad_pin), self.assertRaises(ValidationError):
                AllowlistConfig(expected_start_versions={f"{APP}/*/*": bad_pin})  # type: ignore[dict-item]

        # Numeric pin > 1 rejects lower versions
        rcv_pin50 = self._receiver(expected_start_versions={f"{APP}/{LEDGER}/{STREAM}": 50})
        res_below = await rcv_pin50.handle_event(ev2)
        self.assertEqual(
            (res_below.action, res_below.detail), ("DROP", "start_version_below_pin:2<50")
        )

    async def test_non_genesis_null_prev_hash_rejected_when_signed(self) -> None:
        from dapr_ledger.verification import canonical_entry_digest

        entry_dict = {
            "app_id": APP,
            "ledger_id": LEDGER,
            "ledger_module_version": "0.1.0",
            "stream_key": STREAM,
            "version": 2,
            "actor": "a",
            "notes": "mid-stream with null prev_hash",
            "timestamp": "2026-12-12T15:30:00Z",
            "prev_hash": None,
            "payload": {"n": 2},
        }
        digest = canonical_entry_digest(entry_dict)
        sig = base64.b64encode(await self.signer.sign(digest)).decode("ascii")
        event = {
            "event_type": "ledger_entry_appended",
            "event_version": 1,
            "event_id": digest.hex(),
            "entry": entry_dict,
            "entry_hash": digest.hex(),
            "key_id": self.signer.key_id,
            "algorithm": "ES256",
            "signature": sig,
        }
        rcv = self._receiver(expected_start_versions={f"{APP}/*/*": "any"})
        res = await rcv.handle_event(event)
        self.assertEqual((res.action, res.detail), ("DROP", "invalid_non_genesis_prev_hash"))
        cursor = await rcv.get_cursor(APP, LEDGER, STREAM)
        assert cursor is not None
        self.assertEqual(cursor.status, "halted")

    async def test_entry_gap_timeout_records_once_keeps_active_and_recovers(self) -> None:
        await self.ledger.append({"n": 1}, actor="a", notes="v1", stream_key=STREAM)
        await self.ledger.append({"n": 2}, actor="a", notes="v2", stream_key=STREAM)
        await self.ledger.append({"n": 3}, actor="a", notes="v3", stream_key=STREAM)
        await self.ledger.flush()
        ev1, ev2, ev3 = [e.model_dump(mode="json") for e in self.pub.events]

        clock = _FakeClock()
        rcv = self._receiver(gap_timeout_seconds=60.0, clock=clock)
        self.assertEqual((await rcv.handle_event(ev1)).action, "SUCCESS")

        # v3 before timeout -> RETRY, no incident
        r_early = await rcv.handle_event(ev3)
        self.assertEqual(
            (r_early.action, r_early.detail, r_early.incident),
            ("RETRY", "version_gap:expected_2_got_3", None),
        )

        clock.advance(59.9)
        r_still_early = await rcv.handle_event(ev3)
        self.assertIsNone(r_still_early.incident)

        # Past 60s -> non-halting version_gap_timeout incident, still RETRY
        clock.advance(0.1)
        r_timed_out = await rcv.handle_event(ev3)
        self.assertEqual(r_timed_out.action, "RETRY")
        assert r_timed_out.incident is not None
        self.assertEqual(r_timed_out.incident.reason, "version_gap_timeout:expected_2_got_3")
        cursor = await rcv.get_cursor(APP, LEDGER, STREAM)
        assert cursor is not None
        self.assertEqual(cursor.status, "active")

        # Subsequent retry for same expected version does not duplicate incident
        clock.advance(30.0)
        r_dedup = await rcv.handle_event(ev3)
        self.assertEqual(r_dedup.action, "RETRY")
        self.assertIsNone(r_dedup.incident)
        self.assertEqual(len((await rcv.list_incidents()).items), 1)
        self.assertEqual((await rcv.get_metrics()).gap_timeouts, 1)

        # Late v2 and v3 recover cleanly and clear gap state
        self.assertEqual((await rcv.handle_event(ev2)).action, "SUCCESS")
        self.assertEqual((await rcv.handle_event(ev3)).action, "SUCCESS")
        self.assertEqual(rcv._incidents.pending_gaps, {})

    async def test_missing_genesis_gap_timeout_and_recovery(self) -> None:
        await self.ledger.append({"n": 1}, actor="a", notes="v1", stream_key=STREAM)
        await self.ledger.append({"n": 2}, actor="a", notes="v2", stream_key=STREAM)
        await self.ledger.flush()
        ev1, ev2 = [e.model_dump(mode="json") for e in self.pub.events]

        clock = _FakeClock()
        rcv = self._receiver(gap_timeout_seconds=60.0, clock=clock)
        r1 = await rcv.handle_event(ev2)
        self.assertEqual(r1.action, "RETRY")
        self.assertIsNone(r1.incident)

        clock.advance(60.0)
        r2 = await rcv.handle_event(ev2)
        self.assertEqual(r2.action, "RETRY")
        assert r2.incident is not None
        self.assertEqual(r2.incident.reason, "version_gap_timeout:expected_1_got_2")
        self.assertIsNone(await rcv.get_cursor(APP, LEDGER, STREAM))

        # Dedup on further retry
        clock.advance(10.0)
        self.assertIsNone((await rcv.handle_event(ev2)).incident)

        # Late genesis arrives and stream recovers
        self.assertEqual((await rcv.handle_event(ev1)).action, "SUCCESS")
        self.assertEqual((await rcv.handle_event(ev2)).action, "SUCCESS")
        self.assertEqual((await rcv.get_cursor(APP, LEDGER, STREAM)).last_version, 2)

    async def test_head_attestation_lag_timeout_for_tail_and_unknown_stream(self) -> None:
        await self.ledger.append({"n": 1}, actor="a", notes="v1", stream_key="tail")
        await self.ledger.append({"n": 2}, actor="a", notes="v2 lost", stream_key="tail")
        await self.ledger.flush()
        tail_v1, tail_v2 = [e.model_dump(mode="json") for e in self.pub.events]
        self.pub.records.clear()

        await self.ledger.append({"n": 1}, actor="a", notes="v1 lost", stream_key="genesis-lost")
        await self.ledger.flush()
        gen_v1 = self.pub.events[0].model_dump(mode="json")
        self.pub.records.clear()

        clock = _FakeClock()
        rcv = self._receiver(gap_timeout_seconds=60.0, clock=clock)
        self.assertEqual((await rcv.handle_event(tail_v1)).action, "SUCCESS")

        await self.ledger.publish_head_attestation()
        att = self.pub.attestations[0].model_dump(mode="json")

        # First attestation starts gap timers without incident
        res1 = await rcv.handle_event(att)
        self.assertEqual(res1.action, "SUCCESS")
        self.assertEqual(res1.detail, "attestation_checked:producer_ahead=1,unknown_stream=1")

        # After 60s, both stuck streams emit version_gap_timeout without halting
        clock.advance(60.0)
        res2 = await rcv.handle_event(att)
        self.assertEqual(res2.action, "DROP")
        self.assertEqual(res2.detail, "attestation_incidents:2:incident=2")
        reasons = sorted(inc.reason for inc in (await rcv.list_incidents()).items)
        self.assertEqual(
            reasons,
            [
                "version_gap_timeout:expected_1_attested_1",
                "version_gap_timeout:expected_2_attested_2",
            ],
        )
        tail_cursor = await rcv.get_cursor(APP, LEDGER, "tail")
        assert tail_cursor is not None
        self.assertEqual(tail_cursor.status, "active")

        # Third attestation does not duplicate incidents
        clock.advance(60.0)
        res3 = await rcv.handle_event(att)
        self.assertEqual(res3.action, "SUCCESS")
        self.assertEqual(len((await rcv.list_incidents()).items), 2)
        self.assertEqual((await rcv.get_metrics()).gap_timeouts, 2)

        # Late events recover cleanly
        self.assertEqual((await rcv.handle_event(tail_v2)).action, "SUCCESS")
        self.assertEqual((await rcv.handle_event(gen_v1)).action, "SUCCESS")
        self.assertEqual(rcv._incidents.pending_gaps, {})

    async def test_publisher_ordering_metadata(self) -> None:
        sidecar = FakeDaprSidecar()
        async with DaprEventPublisher(
            "http://dapr:3500",
            pubsub_name="pubsub",
            ordering_metadata_key="SessionId",
            transport=sidecar.transport(),
        ) as pub_ordered:
            led = Ledger(
                app_id=APP,
                ledger_id=LEDGER,
                stream_key="stream_key",
                storage=InMemoryLedgerStorage(),
                signer=self.signer,
                publisher=pub_ordered,
            )
            await led.append({"n": 1}, actor="a", notes="v1", stream_key=STREAM)
            await led.flush()
            await led.publish_head_attestation()

        self.assertEqual(len(sidecar.requests), 2)
        q_entry = parse_qs(urlparse(sidecar.requests[0][1]).query)
        q_att = parse_qs(urlparse(sidecar.requests[1][1]).query)
        self.assertEqual(q_entry, {"metadata.SessionId": [f"{APP}/{LEDGER}/{STREAM}"]})
        self.assertEqual(q_att, {"metadata.SessionId": [f"{APP}/{LEDGER}"]})

        # Default ordering_metadata_key=None sends no query parameters
        sidecar_default = FakeDaprSidecar()
        async with DaprEventPublisher(
            "http://dapr:3500",
            pubsub_name="pubsub",
            transport=sidecar_default.transport(),
        ) as pub_plain:
            led_plain = Ledger(
                app_id=APP,
                ledger_id=LEDGER,
                stream_key="stream_key",
                storage=InMemoryLedgerStorage(),
                signer=self.signer,
                publisher=pub_plain,
            )
            await led_plain.append({"n": 1}, actor="a", notes="v1", stream_key=STREAM)
            await led_plain.flush()
        self.assertEqual(urlparse(sidecar_default.requests[0][1]).query, "")


if __name__ == "__main__":
    unittest.main()
