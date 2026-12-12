from __future__ import annotations

import asyncio
import base64
import copy
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pydantic import BaseModel

from dapr_ledger import (  # noqa: E402
    AllowlistPolicy,
    CheckpointReceiver,
    Ledger,
    LedgerTamperedError,
    LocalPemKeyResolver,
    LocalSigner,
)
from dapr_ledger.azure import AzureKeyVaultKeyResolver  # noqa: E402
from dapr_ledger.errors import KeyNotFoundError  # noqa: E402
from dapr_ledger.models import AllowlistConfig, AppAllowlistEntry  # noqa: E402
from dapr_ledger.testing import (  # noqa: E402
    InMemoryCheckpointStorage,
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)
from dapr_ledger.verification import verify_chain  # noqa: E402

APP, LEDGER, STREAM = "victim", "flags", "s"


class TestReceiverHaltsOnlyOnSignedConflicts(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.signer = LocalSigner(Path(self._tmp.name) / "k.pem")
        self.pub = InMemoryEventPublisher()
        ledger = Ledger(
            app_id=APP,
            ledger_id=LEDGER,
            storage=InMemoryLedgerStorage(),
            signer=self.signer,
            publisher=self.pub,
        )
        await ledger.append(STREAM, {"n": 1}, actor="a", notes="v1")
        await ledger.append(STREAM, {"n": 2}, actor="a", notes="v2")
        self.ev1, self.ev2 = [e.model_dump(mode="json") for e in self.pub.events]

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def receiver(self) -> CheckpointReceiver:
        self.cp = InMemoryCheckpointStorage()
        entry = AppAllowlistEntry(ledgers=[LEDGER], key_ids=[self.signer.key_id])
        return CheckpointReceiver(
            storage=self.cp,
            key_resolver=LocalPemKeyResolver(
                inline_pems={self.signer.key_id: self.signer.public_pem}
            ),
            policy=AllowlistPolicy(AllowlistConfig(apps={APP: entry})),
        )

    async def assert_active_and_next_accepted(self, rcv: CheckpointReceiver) -> None:
        self.assertEqual((await rcv.get_cursor(APP, LEDGER, STREAM)).status, "active")
        self.assertEqual((await rcv.handle_event(self.ev2)).detail, "checkpoint_created")

    async def test_unauthenticated_junk_never_halts(self) -> None:
        cases = {
            "unauthorized_key_id:nope": {"key_id": "nope"},
            "signature_invalid": {"signature": base64.b64encode(b"\1" * 64).decode()},
            "unsupported_event_version_or_algorithm": {"algorithm": "none"},
        }
        for expected, patch in cases.items():
            with self.subTest(expected):
                rcv = self.receiver()
                await rcv.handle_event(self.ev1)
                junk = copy.deepcopy(self.ev2)
                junk.update(patch)
                result = await rcv.handle_event(junk)
                self.assertEqual((result.action, result.detail), ("DROP", expected))
                await self.assert_active_and_next_accepted(rcv)

    async def test_signed_conflict_still_halts(self) -> None:
        rcv = self.receiver()
        await rcv.handle_event(self.ev1)
        await rcv.handle_event(self.ev2)
        other_pub = InMemoryEventPublisher()
        other = Ledger(
            app_id=APP,
            ledger_id=LEDGER,
            storage=InMemoryLedgerStorage(),
            signer=self.signer,
            publisher=other_pub,
        )
        await other.append(STREAM, {"n": 99}, actor="x", notes="forked v1")
        result = await rcv.handle_event(other_pub.events[0].model_dump(mode="json"))
        self.assertEqual(result.detail, "fork_detected:v1")
        self.assertEqual((await rcv.get_cursor(APP, LEDGER, STREAM)).status, "halted")

    async def test_untrusted_raw_event_is_size_capped(self) -> None:
        rcv = self.receiver()
        junk = copy.deepcopy(self.ev1)
        junk["key_id"] = "nope"
        junk["entry"]["payload"] = {"blob": "x" * 100_000}
        result = await rcv.handle_event(junk)
        raw = result.incident.raw_event
        self.assertTrue(raw["truncated"])
        self.assertGreater(raw["size_bytes"], 100_000)
        self.assertEqual(len(raw["sha256"]), 64)
        self.assertLessEqual(len(raw["prefix"]), 4096)


class TestChainContextBinding(unittest.IsolatedAsyncioTestCase):
    """A validly signed chain copied from another ledger/stream (same key) is tampered."""

    async def test_cross_ledger_and_cross_stream_copies_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            storage = InMemoryLedgerStorage()

            def ledger(ledger_id: str) -> Ledger:
                return Ledger(
                    app_id=APP,
                    ledger_id=ledger_id,
                    storage=storage,
                    signer=signer,
                    publisher=InMemoryEventPublisher(),
                )

            prod, staging = ledger("prod"), ledger("staging")
            await prod.append("a", {"admin": False}, actor="x", notes="prod")
            await staging.append("a", {"admin": True}, actor="x", notes="staging")
            await staging.append("b", {"admin": True}, actor="x", notes="staging b")

            # Mongo-style: copy staging's documents into prod's collection
            storage._docs["prod"] = copy.deepcopy(storage._docs["staging"])
            with self.assertRaises(LedgerTamperedError) as ctx:
                await Ledger(
                    app_id=APP,
                    ledger_id="prod",
                    storage=storage,
                    signer=signer,
                    publisher=InMemoryEventPublisher(),
                ).get_latest("a")
            self.assertIn("v1:context_mismatch:ledger_id", ctx.exception.reasons)

            # Dapr-style: stream b's documents served under stream key a
            docs_b = await storage.get_history("staging", "b")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            results = await verify_chain(
                docs_b,
                key_resolver=resolver,
                expected_app_id=APP,
                expected_ledger_id="staging",
                expected_stream_key="a",
            )
            self.assertEqual(results[0].tamper_reasons, ["context_mismatch:stream_key"])


class TestRawPayloadHashing(unittest.IsolatedAsyncioTestCase):
    async def test_extra_or_coerced_fields_detected_and_schema_evolution_works(self) -> None:
        class _V1(BaseModel):
            admin: bool
            rps: int = 100

        class _V2(BaseModel):
            admin: bool
            rps: int = 100
            burst: int = 50

        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            storage = InMemoryLedgerStorage()
            pub = InMemoryEventPublisher()
            led_v1 = Ledger(
                app_id=APP,
                ledger_id=LEDGER,
                storage=storage,
                signer=signer,
                publisher=pub,
                schema=_V1,
            )
            await led_v1.append("s", _V1(admin=False, rps=200), actor="a", notes="v1")

            # Schema evolution (adding a field with a default) must still verify old entries
            led_v2 = Ledger(
                app_id=APP,
                ledger_id=LEDGER,
                storage=storage,
                signer=signer,
                publisher=pub,
                schema=_V2,
            )
            latest_v2 = await led_v2.get_latest("s")
            assert latest_v2 is not None
            self.assertEqual((latest_v2.payload.rps, latest_v2.payload.burst), (200, 50))

            # Extra injected field or coerced type in stored payload must fail hash verification
            storage._docs[LEDGER][0]["payload"]["injected"] = "evil"
            storage._docs[LEDGER][0]["payload"]["admin"] = "false"
            verified = await led_v1.verify_stream("s")
            self.assertEqual(verified[0].status, "tampered")
            self.assertIn("entry_hash_mismatch", verified[0].tamper_reasons)
            with self.assertRaises(LedgerTamperedError):
                await led_v1.get_latest("s")


class TestKeyVaultHostAllowlist(unittest.TestCase):
    def test_disallowed_host_never_contacted(self) -> None:
        contacted: list[str] = []

        def factory(vault_url: str) -> object:
            contacted.append(vault_url)
            raise AssertionError("must not create a client for a disallowed host")

        resolver = AzureKeyVaultKeyResolver(
            key_client_factory=factory, allowed_vault_hosts=["good.vault.azure.net"]
        )
        with self.assertRaises(KeyNotFoundError):
            asyncio.run(resolver.get_public_key("https://10.0.0.5/keys/k/v1"))
        self.assertEqual(contacted, [])


if __name__ == "__main__":
    unittest.main()
