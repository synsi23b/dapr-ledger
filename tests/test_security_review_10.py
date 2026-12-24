from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from pydantic import ValidationError

from dapr_ledger.allowlist import AllowlistPolicy
from dapr_ledger.checkpoint import CheckpointReceiver
from dapr_ledger.errors import StorageUnavailableError
from dapr_ledger.file_storage import FileCheckpointStorage
from dapr_ledger.incidents import IncidentTracker
from dapr_ledger.models import (
    AllowlistConfig,
    AppAllowlistEntry,
    LedgerPolicyRecord,
    SecurityIncident,
)
from dapr_ledger.reference.config import ReferenceConfig
from dapr_ledger.signing import NoopKeyResolver
from dapr_ledger.testing import InMemoryCheckpointStorage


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


if __name__ == "__main__":
    unittest.main()
