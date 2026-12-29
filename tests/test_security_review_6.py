from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import httpx2

from dapr_ledger import (
    AllowlistPolicy,
    CheckpointReceiver,
    DaprStateCheckpointStorage,
    FileCheckpointStorage,
    Ledger,
    LedgerSubscriber,
    LocalSigner,
)
from dapr_ledger.models import AllowlistConfig, AppAllowlistEntry, SecurityIncident
from dapr_ledger.mongo import MongoLedgerStorage
from dapr_ledger.signing import SignerKeyResolver
from dapr_ledger.testing import (
    InMemoryCheckpointStorage,
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)
from dapr_ledger.verification import (
    DropReason,
    RejectedEvent,
    verify_incoming_attestation,
    verify_incoming_entry,
)


class TestSecurityReview6(unittest.IsolatedAsyncioTestCase):
    async def test_f1_halting_raw_event_capped_and_nan_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            resolver = SignerKeyResolver(signer)
            policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={
                        "app1": AppAllowlistEntry(
                            ledgers=["ldg1"],
                            key_ids=[signer.key_id],
                        )
                    }
                )
            )
            cp_storage = InMemoryCheckpointStorage()
            receiver = CheckpointReceiver(
                storage=cp_storage,
                key_resolver=resolver,
                policy=policy,
            )

            # Create v1 on two separate ledgers to produce a validly signed fork at v1
            pub_a = InMemoryEventPublisher()
            ldg_a = Ledger(
                app_id="app1",
                ledger_id="ldg1",
                stream_key="stream_key",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=pub_a,
            )
            await ldg_a.append({"v": 1}, actor="alice", notes="first", stream_key="s1")
            await ldg_a.flush()
            res_ok = await receiver.handle_event(pub_a.events[0].model_dump(mode="json"))
            self.assertEqual(res_ok.action, "SUCCESS")

            pub_b = InMemoryEventPublisher()
            ldg_b = Ledger(
                app_id="app1",
                ledger_id="ldg1",
                stream_key="stream_key",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=pub_b,
            )
            await ldg_b.append({"v": 999}, actor="mallory", notes="fork", stream_key="s1")
            await ldg_b.flush()
            fork_ev = pub_b.events[0].model_dump(mode="json")

            # 1) Unsigned > 4096-byte padding on a halting fork must still be capped
            padded_fork = dict(fork_ev)
            padded_fork["padding"] = "X" * 8192
            res_pad = await receiver.handle_event(padded_fork)
            self.assertEqual(res_pad.action, "DROP")
            self.assertIsNotNone(res_pad.incident)
            assert res_pad.incident is not None
            self.assertTrue(res_pad.incident.halted)
            self.assertTrue(res_pad.incident.raw_event.get("truncated"))

            # 2) Non-JSON-serializable extra field on a halting fork must not crash put_incident
            cp_storage2 = InMemoryCheckpointStorage()
            receiver2 = CheckpointReceiver(
                storage=cp_storage2,
                key_resolver=resolver,
                policy=policy,
            )
            await receiver2.handle_event(pub_a.events[0].model_dump(mode="json"))
            unser_fork = dict(fork_ev)
            unser_fork["bad_obj"] = object()
            res_unser = await receiver2.handle_event(unser_fork)
            self.assertEqual(res_unser.action, "DROP")
            self.assertIsNotNone(res_unser.incident)
            assert res_unser.incident is not None
            self.assertTrue(res_unser.incident.halted)
            self.assertTrue(res_unser.incident.raw_event.get("unserializable"))
            # Must serialize cleanly with strict JSON (allow_nan=False)
            json.dumps(res_unser.incident.model_dump(mode="json"), allow_nan=False)

            # 3) NaN / Infinity JSON constants rejected in handle_bytes & sanitized in handle_event
            res_nan_bytes = await receiver.handle_bytes(b'{"bad": NaN}')
            self.assertEqual(res_nan_bytes.action, "DROP")
            self.assertEqual(res_nan_bytes.detail, "invalid_event_payload")
            assert res_nan_bytes.incident is not None
            json.dumps(res_nan_bytes.incident.model_dump(mode="json"), allow_nan=False)

            res_nan_dict = await receiver.handle_event({"bad": float("nan")})
            self.assertEqual(res_nan_dict.action, "DROP")
            assert res_nan_dict.incident is not None
            self.assertTrue(res_nan_dict.incident.raw_event.get("unserializable"))
            json.dumps(res_nan_dict.incident.model_dump(mode="json"), allow_nan=False)

    async def test_f2_non_dict_inputs_and_subscriber_process_raw_event_attestation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            resolver = SignerKeyResolver(signer)
            for bad in ([], None, "x", 123):
                r1 = await verify_incoming_entry(bad, key_resolver=resolver)  # type: ignore[arg-type]
                self.assertIsInstance(r1, RejectedEvent)
                assert isinstance(r1, RejectedEvent)
                self.assertEqual(r1.reason, DropReason.INVALID_EVENT_PAYLOAD)

                r2 = await verify_incoming_attestation(bad, key_resolver=resolver)  # type: ignore[arg-type]
                self.assertIsInstance(r2, RejectedEvent)
                assert isinstance(r2, RejectedEvent)
                self.assertEqual(r2.reason, DropReason.INVALID_EVENT_PAYLOAD)

            dropped: list[object] = []

            async def _on_entry(_ev: object, _payload: object) -> None:
                raise AssertionError("should not be called")

            async def _on_drop(d: object) -> None:
                dropped.append(d)

            sub = LedgerSubscriber(
                key_resolver=resolver,
                on_entry=_on_entry,
                on_drop=_on_drop,
            )
            res = await sub.process_raw_event({"event_type": "head_attestation", "bad": 1})
            self.assertEqual(res.action, "SUCCESS")
            self.assertEqual(res.detail, "ignored_head_attestation")
            self.assertEqual(dropped, [])

    async def test_f3_mongo_outbox_reaps_nan_inf_and_future_orphans(self) -> None:
        from tests._fake_mongo import FakeAsyncDatabase as _FakeAsyncDatabase

        db = _FakeAsyncDatabase()
        now = 1000.0
        storage = MongoLedgerStorage(db, orphan_grace_seconds=60.0, clock=lambda: now)
        heads = db["dapr_ledger_stream_heads"]
        for i, bad_created in enumerate((float("nan"), float("inf"), now + 10_000.0)):
            await heads.insert_one(
                {
                    "ledger_id": "ldg1",
                    "stream_key": f"orphan-{i}",
                    "head_version": 1,
                    "updated_at": bad_created,
                }
            )
        self.assertEqual(await storage.list_unpublished("ldg1"), [])
        self.assertTrue(all(d["head_version"] == 0 for d in heads.docs))

    async def test_f4_list_incidents_rejects_negative_and_bool_limit(self) -> None:
        class _FailTransport(httpx2.AsyncBaseTransport):
            async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
                raise AssertionError(f"Unexpected HTTP call: {request.method} {request.url.path}")

        with tempfile.TemporaryDirectory() as tmp:
            mem = InMemoryCheckpointStorage()
            file_cp = FileCheckpointStorage(tmp)
            dapr_cp = DaprStateCheckpointStorage(transport=_FailTransport())
            try:
                for st in (mem, file_cp):
                    await st.put_incident(
                        SecurityIncident(
                            incident_id="inc-1",
                            detected_at="2026-12-16T00:00:00Z",
                            reason="test",
                            raw_event={},
                        )
                    )
                    await st.put_incident(
                        SecurityIncident(
                            incident_id="inc-2",
                            detected_at="2026-12-16T00:00:01Z",
                            reason="test",
                            raw_event={},
                        )
                    )
                for st in (mem, file_cp, dapr_cp):
                    for bad in (-1, True, False):
                        with self.assertRaises(ValueError):
                            await st.list_incidents(limit=bad)
                    self.assertEqual(await st.list_incidents(limit=0), [])
            finally:
                await dapr_cp.close()
                await file_cp.close()

    def test_f5_ci_base_package_tests_and_bump_version_boundaries(self) -> None:
        root = Path(__file__).resolve().parents[1]
        ci_text = (root / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        for required in (
            "tests/test_subscriber.py",
            "tests/test_imports.py",
            "tests/test_security_review_6.py",
        ):
            self.assertIn(required, ci_text)

        bump_text = (root / "scripts" / "bump_version.sh").read_text(encoding="utf-8")
        self.assertIn("(^|[^0-9.])${OLD_REGEX}([^0-9A-Za-z.-]|$)", bump_text)
        # Verify the sed command in bump_version.sh does not corrupt 10.3.0 or 0.3.01
        sample = 'version = "0.3.0"\nother = "10.3.0"\nextra = "0.3.01"\n'
        sed_bin = shutil.which("sed") or "sed"
        out = subprocess.check_output(  # noqa: S603
            [sed_bin, "-E", r"s/(^|[^0-9.])0\.3\.0([^0-9A-Za-z.-]|$)/\10.4.0\2/g"],
            input=sample,
            text=True,
        )
        self.assertIn('version = "0.4.0"', out)
        self.assertIn('other = "10.3.0"', out)
        self.assertIn('extra = "0.3.01"', out)
        # Ensure bump_version.sh actually uses -E with that boundary pattern
        self.assertIn('sed -E "s/(^|[^0-9.])${OLD_REGEX}([^0-9A-Za-z.-]|$)/', bump_text)


if __name__ == "__main__":
    unittest.main()
