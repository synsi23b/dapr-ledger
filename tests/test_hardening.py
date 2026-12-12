from __future__ import annotations

import asyncio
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
