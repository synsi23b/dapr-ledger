from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock

import httpx2
from pydantic import ValidationError

from dapr_ledger.allowlist import AllowlistPolicy
from dapr_ledger.checkpoint import CheckpointReceiver
from dapr_ledger.errors import StorageUnavailableError
from dapr_ledger.file_storage import FileCheckpointStorage
from dapr_ledger.incidents import IncidentTracker
from dapr_ledger.ledger import Ledger
from dapr_ledger.models import (
    AllowlistConfig,
    AppAllowlistEntry,
    LedgerPolicyRecord,
    SecurityIncident,
    StreamCursor,
)
from dapr_ledger.receiver_client import CheckpointReceiverClient
from dapr_ledger.reference.config import ReferenceConfig
from dapr_ledger.signing import LocalPemKeyResolver, LocalSigner, NoopKeyResolver
from dapr_ledger.testing import (
    InMemoryCheckpointStorage,
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)
from dapr_ledger.worm import WormReader


class TestFinding1UntrustedIncidentIds(unittest.IsolatedAsyncioTestCase):
    async def test_rejected_event_caps_untrusted_app_and_ledger_ids(self) -> None:
        storage = InMemoryCheckpointStorage()
        policy = AllowlistPolicy(
            AllowlistConfig(
                apps={
                    "orders-app": AppAllowlistEntry(
                        ledgers=["orders"],
                        expected_start_versions={"orders": 1},
                        key_ids=["k1"],
                    )
                }
            )
        )
        receiver = CheckpointReceiver(
            storage=storage,
            key_resolver=NoopKeyResolver(),
            policy=policy,
        )
        oversized = "a" * 500
        res = await receiver.handle_event(
            {
                "type": "com.dapr.ledger.entry.appended.v1",
                "entry": {
                    "app_id": oversized,
                    "ledger_id": "l" * 500,
                    "stream_key": "s" * 500,
                },
            }
        )
        self.assertEqual(res.action, "DROP")
        assert res.incident is not None
        self.assertLessEqual(len(res.app_id or ""), 256)
        self.assertLessEqual(len(res.ledger_id or ""), 256)
        self.assertIn("truncated", res.app_id or "")
        self.assertIn("truncated", res.ledger_id or "")

    async def test_record_incident_caps_fallback_ids_when_entry_is_none(self) -> None:
        storage = InMemoryCheckpointStorage()
        tracker = IncidentTracker(storage)
        incident = await tracker.record_incident(
            reason="invalid_signature",
            raw_event={"bad": True},
            app_id="a" * 500,
            ledger_id="l" * 500,
            stream_key="s" * 500,
            halt_stream=False,
        )
        self.assertLessEqual(len(incident.app_id or ""), 256)
        self.assertLessEqual(len(incident.ledger_id or ""), 256)
        self.assertLessEqual(len(incident.stream_key or ""), 256)
        self.assertIn("truncated", incident.app_id or "")
        self.assertIn("truncated", incident.ledger_id or "")
        self.assertIn("truncated", incident.stream_key or "")

    def test_security_incident_rejects_oversized_ids(self) -> None:
        with self.assertRaises(ValidationError):
            SecurityIncident(
                incident_id="inc-1",
                detected_at="2026-01-01T00:00:00Z",
                reason="test",
                app_id="a" * 257,
                raw_event={},
            )
        with self.assertRaises(ValidationError):
            SecurityIncident(
                incident_id="inc-2",
                detected_at="2026-01-01T00:00:00Z",
                reason="test",
                ledger_id="l" * 257,
                raw_event={},
            )
        with self.assertRaises(ValidationError):
            SecurityIncident(
                incident_id="inc-3",
                detected_at="2026-01-01T00:00:00Z",
                reason="test",
                stream_key="s" * 257,
                raw_event={},
            )


class TestFinding2FilePolicyLogAndConfig(unittest.IsolatedAsyncioTestCase):
    async def test_corrupted_policy_log_raises_storage_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            storage = FileCheckpointStorage(root)
            await storage.ensure_containers()
            storage.policies_path.write_text("{not valid json\n", encoding="utf-8")
            with self.assertRaises(StorageUnavailableError):
                await storage.get_ledger_policy("app1", "orders")

    async def test_duplicate_policy_append_is_idempotent_under_precheck(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            storage = FileCheckpointStorage(root)
            await storage.ensure_containers()
            rec = LedgerPolicyRecord(
                app_id="app1",
                ledger_id="orders",
                marker="sealed",
                recorded_at="2026-01-01T00:00:00Z",
            )
            await storage.put_ledger_policy_if_absent(rec)
            await storage.put_ledger_policy_if_absent(rec)
            lines = [
                line
                for line in storage.policies_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            self.assertEqual(len(lines), 1)
            self.assertEqual(
                await storage.get_ledger_policy("app1", "orders"), frozenset({"sealed"})
            )

    def test_reference_config_exposes_checkpoint_policies_file_and_autodetects(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            policies = Path(tmp) / "custom-policies.jsonl"
            cfg = ReferenceConfig.from_env({"CHECKPOINT_POLICIES_FILE": str(policies)})
            self.assertEqual(cfg.storage_backend, "file")
            self.assertEqual(cfg.checkpoint_policies_file, policies)
            storage = cfg.build_storage()
            self.assertIsInstance(storage, FileCheckpointStorage)
            assert isinstance(storage, FileCheckpointStorage)
            self.assertEqual(storage.policies_path, policies)

            incidents = Path(tmp) / "custom-incidents.jsonl"
            cfg_inc = ReferenceConfig.from_env({"CHECKPOINT_INCIDENTS_FILE": str(incidents)})
            self.assertEqual(cfg_inc.storage_backend, "file")


class _DictWormReader(WormReader):
    def __init__(self, storage: InMemoryCheckpointStorage) -> None:
        self._storage = storage

    async def get_cursor(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[StreamCursor | None, str | None]:
        return await self._storage.get_cursor(app_id, ledger_id, stream_key)

    async def get_checkpoint(self, app_id: str, ledger_id: str, stream_key: str, version: int):
        return await self._storage.get_checkpoint(app_id, ledger_id, stream_key, version)

    async def get_halt(self, app_id: str, ledger_id: str, stream_key: str):
        return await self._storage.get_halt(app_id, ledger_id, stream_key)


class TestFinding3CursorRecoveryAndIsolation(unittest.IsolatedAsyncioTestCase):
    async def test_get_cursor_recovers_deleted_cursor_with_pinned_start_version(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            storage = InMemoryCheckpointStorage()
            signer = LocalSigner(Path(tmp) / "k.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            pub = InMemoryEventPublisher()
            ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=pub,
            )
            for i in range(1, 6):
                await ledger.append({"n": i}, actor="u", notes=f"v{i}", stream_key="s1")
            await ledger.flush()
            policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={
                        "app1": AppAllowlistEntry(
                            ledgers=["orders"],
                            key_ids=[signer.key_id],
                        )
                    },
                    expected_start_versions={"app1/orders/s1": 5},
                )
            )
            receiver = CheckpointReceiver(
                storage=storage,
                key_resolver=resolver,
                policy=policy,
            )
            res = await receiver.handle_event(pub.events[4].model_dump(mode="json"))
            self.assertEqual(res.action, "SUCCESS", res.detail)

            # Delete mutable cursor and disable get_latest_checkpoint to force pinned recovery
            storage.cursors.clear()
            storage.get_latest_checkpoint = AsyncMock(return_value=None)  # type: ignore[method-assign]

            cur = await receiver.get_cursor("app1", "orders", "s1")
            assert cur is not None
            self.assertEqual(cur.start_version, 5)
            self.assertEqual(cur.last_version, 5)

    async def test_worm_reader_ignores_tampered_cursor_and_preserves_halt_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            storage = InMemoryCheckpointStorage()
            signer = LocalSigner(Path(tmp) / "k.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            pub = InMemoryEventPublisher()
            ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=pub,
            )
            entry = await ledger.append({"n": 1}, actor="u", notes="ok", stream_key="s1")
            await ledger.flush()
            policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={
                        "app1": AppAllowlistEntry(
                            ledgers=["orders"],
                            expected_start_versions={"orders": 1},
                            key_ids=[signer.key_id],
                        )
                    }
                )
            )
            receiver = CheckpointReceiver(
                storage=storage,
                key_resolver=resolver,
                policy=policy,
            )
            await receiver.handle_event(pub.events[-1].model_dump(mode="json"))

            # Tamper mutable cursor with bogus metadata/status
            tampered = StreamCursor(
                app_id="app1",
                ledger_id="orders",
                stream_key="s1",
                start_version=999,
                last_version=1,
                last_entry_hash="0" * 64,
                last_checkpoint_hash="0" * 64,
                status="halted",
                updated_at="2026-01-01T00:00:00Z",
            )
            _, etag = await storage.get_cursor("app1", "orders", "s1")
            await storage.put_cursor(tampered, etag)
            reader = _DictWormReader(storage)
            loaded = await reader.load_stream("app1", "orders", "s1")
            self.assertEqual(loaded.missing_versions, [])
            assert loaded.cursor is not None
            self.assertEqual(loaded.cursor.start_version, 1)
            self.assertEqual(loaded.cursor.last_version, 1)
            self.assertEqual(loaded.cursor.last_entry_hash, entry.entry_hash)
            self.assertEqual(loaded.cursor.status, "active")

            # Halt-only stream (no checkpoints) should synthesize a halted cursor
            halt_storage = InMemoryCheckpointStorage()
            await halt_storage.put_incident(
                SecurityIncident(
                    incident_id="h1",
                    detected_at="2026-01-01T00:00:00Z",
                    reason="fork_detected",
                    app_id="app1",
                    ledger_id="orders",
                    stream_key="s2",
                    version=1,
                    halted=True,
                    raw_event={},
                )
            )
            halt_reader = _DictWormReader(halt_storage)
            halt_loaded = await halt_reader.load_stream("app1", "orders", "s2")
            assert halt_loaded.cursor is not None
            self.assertEqual(halt_loaded.cursor.status, "halted")
            self.assertEqual(halt_loaded.cursor.stream_key, "s2")

    async def test_receiver_client_get_cursor_validates_schema_and_identity(self) -> None:
        bad_schema_transport = httpx2.MockTransport(
            lambda _req: httpx2.Response(200, json={"not": "a cursor"})
        )
        async with CheckpointReceiverClient(
            "http://receiver.local",
            transport=bad_schema_transport,
        ) as client:
            with self.assertRaises(StorageUnavailableError):
                await client.get_cursor("app1", "orders", "s1")

        mismatch_payload = StreamCursor(
            app_id="other-app",
            ledger_id="orders",
            stream_key="s1",
            start_version=1,
            last_version=1,
            last_entry_hash="a" * 64,
            last_checkpoint_hash="b" * 64,
            updated_at="2026-01-01T00:00:00Z",
        ).model_dump()
        mismatch_transport = httpx2.MockTransport(
            lambda _req: httpx2.Response(200, json=mismatch_payload)
        )
        async with CheckpointReceiverClient(
            "http://receiver.local",
            transport=mismatch_transport,
        ) as client:
            with self.assertRaises(StorageUnavailableError):
                await client.get_cursor("app1", "orders", "s1")


if __name__ == "__main__":
    unittest.main()
