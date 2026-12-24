from __future__ import annotations

import unittest

from pydantic import ValidationError

from dapr_ledger.allowlist import AllowlistPolicy
from dapr_ledger.checkpoint import CheckpointReceiver
from dapr_ledger.incidents import IncidentTracker
from dapr_ledger.models import AllowlistConfig, AppAllowlistEntry, SecurityIncident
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


if __name__ == "__main__":
    unittest.main()
