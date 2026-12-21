from __future__ import annotations

import asyncio
import sys
import tempfile
import unittest
from pathlib import Path
from types import ModuleType
from typing import Any
from unittest.mock import patch

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from dapr_ledger import (  # noqa: E402
    AllowlistPolicy,
    CheckpointReceiver,
    LedgerRuntime,
    LocalPemKeyResolver,
    LocalSigner,
)
from dapr_ledger.checkpoint import _resolve_otel_meter  # noqa: E402
from dapr_ledger.errors import StorageUnavailableError  # noqa: E402
from dapr_ledger.models import AllowlistConfig, AppAllowlistEntry, MetricsSummary  # noqa: E402
from dapr_ledger.reference.app import create_app, format_prometheus_metrics  # noqa: E402
from dapr_ledger.reference.auth import Authenticator  # noqa: E402
from dapr_ledger.reference.config import ReferenceConfig  # noqa: E402
from dapr_ledger.testing import (  # noqa: E402
    InMemoryCheckpointStorage,
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)


class _FakeCounter:
    def __init__(self, name: str) -> None:
        self.name = name
        self.records: list[tuple[int, dict[str, Any] | None]] = []

    def add(self, amount: int, *, attributes: dict[str, Any] | None = None) -> None:
        self.records.append((amount, attributes))


class _FakeMeter:
    def __init__(self) -> None:
        self.counters: dict[str, _FakeCounter] = {}

    def create_counter(self, name: str) -> _FakeCounter:
        counter = _FakeCounter(name)
        self.counters[name] = counter
        return counter


class _BrokenMeter:
    def create_counter(self, name: str) -> Any:
        raise RuntimeError(f"broken meter for {name}")


class _ManualClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


class TestObservabilityAndReadiness(unittest.IsolatedAsyncioTestCase):
    async def test_zero_dep_otel_guard_injected_meter_and_sys_modules_hook(self) -> None:
        clean_modules = {
            k: v
            for k, v in sys.modules.items()
            if k != "opentelemetry" and not k.startswith("opentelemetry.")
        }
        with patch.dict(sys.modules, clean_modules, clear=True):
            self.assertIsNone(_resolve_otel_meter(None))
            self.assertNotIn("opentelemetry", sys.modules)

        with tempfile.TemporaryDirectory() as tmp:
            pub_path = Path(tmp) / "pub.pem"
            signer = LocalSigner(Path(tmp) / "priv.pem", public_key_export_path=pub_path)
            pub = InMemoryEventPublisher()
            rt = LedgerRuntime.create(
                app_id="obs-app",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=pub,
                background_worker=False,
            )
            ledger = rt.get_ledger("orders", stream_key="stream_key")
            await ledger.append({"step": 1}, actor="a", notes="v1", stream_key="s1")
            await ledger.append({"step": 2}, actor="a", notes="v2", stream_key="s1")
            await ledger.append({"step": 3}, actor="a", notes="v3", stream_key="s1")
            await ledger.flush()
            await ledger.publish_head_attestation()

            resolver = LocalPemKeyResolver(key_path=pub_path)
            policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={"obs-app": AppAllowlistEntry(ledgers=["orders"], key_ids=[signer.key_id])}
                )
            )

            # 1. Injected fake meter captures all 6 counter types + attributes
            meter = _FakeMeter()
            clock = _ManualClock()
            receiver = CheckpointReceiver(
                storage=InMemoryCheckpointStorage(),
                key_resolver=resolver,
                policy=policy,
                gap_timeout_seconds=10.0,
                clock=clock,
                meter=meter,
            )
            ev1 = pub.events[0].model_dump(mode="json")
            ev3 = pub.events[2].model_dump(mode="json")
            await receiver.handle_event(ev1)  # checkpoints_written
            await receiver.handle_event(ev1)  # duplicates_accepted
            await receiver.handle_event(ev3)  # gaps_deferred (first)
            clock.now = 15.0
            await receiver.handle_event(ev3)  # gaps_deferred + gap_timeouts + incidents_recorded
            await receiver.handle_event(
                pub.attestations[0].model_dump(mode="json")
            )  # attestations_verified
            await receiver.handle_event({"bad": "schema"})  # incidents_recorded

            self.assertEqual(
                sum(a for a, _ in meter.counters["dapr_ledger.checkpoints_written"].records), 1
            )
            self.assertEqual(
                sum(a for a, _ in meter.counters["dapr_ledger.duplicates_accepted"].records), 1
            )
            self.assertEqual(
                sum(a for a, _ in meter.counters["dapr_ledger.gaps_deferred"].records), 2
            )
            self.assertEqual(
                sum(a for a, _ in meter.counters["dapr_ledger.gap_timeouts"].records), 1
            )
            self.assertEqual(
                sum(a for a, _ in meter.counters["dapr_ledger.attestations_verified"].records), 1
            )
            inc_records = meter.counters["dapr_ledger.incidents_recorded"].records
            self.assertEqual(len(inc_records), 2)
            self.assertEqual(inc_records[0][1]["halted"], False)  # type: ignore[index]

            # 2. sys.modules["opentelemetry"] auto-discovery hook
            hook_meter = _FakeMeter()
            fake_otel = ModuleType("opentelemetry")
            fake_metrics = ModuleType("opentelemetry.metrics")
            fake_metrics.get_meter = lambda _name, _ver: hook_meter  # type: ignore[attr-defined]
            fake_otel.metrics = fake_metrics  # type: ignore[attr-defined]
            with patch.dict(
                sys.modules,
                {"opentelemetry": fake_otel, "opentelemetry.metrics": fake_metrics},
            ):
                hook_receiver = CheckpointReceiver(
                    storage=InMemoryCheckpointStorage(),
                    key_resolver=resolver,
                    policy=policy,
                )
                await hook_receiver.handle_event(ev1)
                self.assertEqual(
                    sum(
                        a for a, _ in hook_meter.counters["dapr_ledger.checkpoints_written"].records
                    ),
                    1,
                )

            # 3. Broken meter never breaks event ingestion
            broken_receiver = CheckpointReceiver(
                storage=InMemoryCheckpointStorage(),
                key_resolver=resolver,
                policy=policy,
                meter=_BrokenMeter(),
            )
            res = await broken_receiver.handle_event(ev1)
            self.assertEqual(res.action, "SUCCESS")

    def test_prometheus_metrics_and_readyz_probe(self) -> None:
        text = format_prometheus_metrics(
            MetricsSummary(
                total_streams=3,
                active_streams=2,
                halted_streams=1,
                checkpoints_written=10,
                duplicates_accepted=2,
                gaps_deferred=4,
                gap_timeouts=1,
                incidents_recorded=3,
                attestations_verified=5,
            )
        )
        self.assertIn("# TYPE dapr_ledger_streams_halted gauge", text)
        self.assertIn("dapr_ledger_streams_halted 1\n", text)
        self.assertIn("dapr_ledger_checkpoints_written_total 10\n", text)
        self.assertIn("dapr_ledger_gap_timeouts_total 1\n", text)

        with tempfile.TemporaryDirectory() as tmp:
            pub_path = Path(tmp) / "pub.pem"
            signer = LocalSigner(Path(tmp) / "priv.pem", public_key_export_path=pub_path)
            pub = InMemoryEventPublisher()
            rt = LedgerRuntime.create(
                app_id="obs-app",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=pub,
                background_worker=False,
            )
            asyncio.run(
                rt.get_ledger("orders", stream_key="stream_key").append(
                    {"v": 1}, actor="a", notes="v1", stream_key="s1"
                )
            )
            asyncio.run(rt.flush())

            fork_pub = InMemoryEventPublisher()
            fork_rt = LedgerRuntime.create(
                app_id="obs-app",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=fork_pub,
                background_worker=False,
            )
            asyncio.run(
                fork_rt.get_ledger("orders", stream_key="stream_key").append(
                    {"v": 999}, actor="m", notes="fork", stream_key="s1"
                )
            )
            asyncio.run(fork_rt.flush())

            class _FlakyStorage(InMemoryCheckpointStorage):
                fail_list = False

                async def list_cursors(self) -> list[Any]:
                    if self.fail_list:
                        raise StorageUnavailableError("storage down")
                    return await super().list_cursors()

            cp_store = _FlakyStorage()
            policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={"obs-app": AppAllowlistEntry(ledgers=["orders"], key_ids=[signer.key_id])}
                )
            )

            cfg_readyz = ReferenceConfig.from_env(
                {"DAPR_LEDGER_INSECURE_DEV": "1", "READYZ_FAIL_ON_HALTED": "true"}
            )
            self.assertTrue(cfg_readyz.readyz_fail_on_halted)

            app = create_app(
                storage=cp_store,
                key_resolver=LocalPemKeyResolver(key_path=pub_path),
                policy=policy,
                authenticator=Authenticator(mode="insecure-headers"),
                app_api_token="tok",
                read_role="Metrics.Reader",
                config=cfg_readyz,
            )

            with TestClient(app) as client:
                # /metrics/prometheus enforces auth & role
                self.assertEqual(client.get("/metrics/prometheus").status_code, 401)
                self.assertEqual(
                    client.get("/metrics/prometheus", headers={"X-Actor": "bob"}).status_code, 403
                )

                # /readyz is unauthenticated and reports ready before any halt
                r_ok = client.get("/readyz")
                self.assertEqual(r_ok.status_code, 200)
                self.assertEqual(r_ok.json()["status"], "ready")

                # Write checkpoint -> still ready
                client.post(
                    "/events/ledger-entries",
                    json={"data": pub.events[0].model_dump(mode="json")},
                    headers={"dapr-api-token": "tok"},
                )
                r_prom = client.get(
                    "/metrics/prometheus",
                    headers={"X-Actor": "alice", "X-Roles": "Metrics.Reader"},
                )
                self.assertEqual(r_prom.status_code, 200)
                self.assertTrue(r_prom.headers["content-type"].startswith("text/plain"))
                self.assertIn("dapr_ledger_checkpoints_written_total 1\n", r_prom.text)

                # Halt stream via fork: readyz returns 503 degraded when readyz_fail_on_halted=True
                client.post(
                    "/events/ledger-entries",
                    json={"data": fork_pub.events[0].model_dump(mode="json")},
                    headers={"dapr-api-token": "tok"},
                )
                r_deg = client.get("/readyz")
                self.assertEqual(r_deg.status_code, 503)
                self.assertEqual(r_deg.json()["status"], "degraded")
                self.assertEqual(r_deg.json()["halted_streams"], 1)

                # Storage unavailable -> 503 on both /readyz and /metrics/prometheus
                cp_store.fail_list = True
                r_unavail = client.get("/readyz")
                self.assertEqual(r_unavail.status_code, 503)
                self.assertEqual(r_unavail.json()["storage"], "unavailable")
                self.assertEqual(
                    client.get(
                        "/metrics/prometheus",
                        headers={"X-Actor": "alice", "X-Roles": "Metrics.Reader"},
                    ).status_code,
                    503,
                )

            # Default readyz_fail_on_halted=False returns 200 even when degraded
            cp_store.fail_list = False
            app_lenient = create_app(
                storage=cp_store,
                key_resolver=LocalPemKeyResolver(key_path=pub_path),
                policy=policy,
                authenticator=Authenticator(mode="insecure-headers"),
                app_api_token="tok",
                readyz_fail_on_halted=False,
                config=ReferenceConfig.from_env({"DAPR_LEDGER_INSECURE_DEV": "1"}),
            )
            with TestClient(app_lenient) as client:
                r_lenient = client.get("/readyz")
                self.assertEqual(r_lenient.status_code, 200)
                self.assertEqual(r_lenient.json()["status"], "degraded")


if __name__ == "__main__":
    unittest.main()
