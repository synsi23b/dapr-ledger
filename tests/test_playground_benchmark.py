from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

import httpx2
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

from dapr_ledger import LocalSigner  # noqa: E402
from dapr_ledger.models import LedgerEntryAppendedEvent  # noqa: E402
from dapr_ledger.signing import SignerKeyResolver  # noqa: E402
from dapr_ledger.verification import verify_chain  # noqa: E402
from playground.benchmark.bare_append import bare_append_and_publish  # noqa: E402
from playground.benchmark.benchmark import format_report, run_benchmark  # noqa: E402
from tests._fake_mongo import FakeAsyncDatabase as _FakeDatabase  # noqa: E402
from tests.test_sloc import count_sloc  # noqa: E402


class TestPlaygroundBenchmark(unittest.IsolatedAsyncioTestCase):
    def test_bare_append_sloc_stays_small(self) -> None:
        sloc = count_sloc(ROOT / "playground" / "benchmark" / "bare_append.py")
        self.assertLessEqual(sloc, 60, f"bare_append.py SLOC={sloc} exceeded 60")

    async def test_bare_append_produces_valid_signed_chain_and_dapr_event(self) -> None:
        db = _FakeDatabase()
        col = db["bench_bare"]
        await col.create_index([("stream_key", 1), ("version", 1)], unique=True)

        published: list[tuple[str, dict[str, Any]]] = []

        def _handler(request: httpx2.Request) -> httpx2.Response:
            published.append((str(request.url), json.loads(request.content.decode("utf-8"))))
            return httpx2.Response(204)

        transport = httpx2.MockTransport(_handler)
        with tempfile.TemporaryDirectory() as tmp:
            key_path = Path(tmp) / "bench.pem"
            signer = LocalSigner(key_path)
            private_key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
            self.assertIsInstance(private_key, ec.EllipticCurvePrivateKey)
            assert isinstance(private_key, ec.EllipticCurvePrivateKey)

            async with httpx2.AsyncClient(transport=transport) as client:
                for seq in range(1, 4):
                    doc = await bare_append_and_publish(
                        col,
                        client,
                        "http://127.0.0.1:3502/v1.0/publish/pubsub/ledger-entries",
                        private_key,
                        signer.key_id,
                        app_id="bench-producer",
                        ledger_id="bench_bare",
                        stream_key="stream-1",
                        payload={"stream": "stream-1", "seq": seq},
                        actor="bench@example.com",
                        notes="bare test",
                    )
                    self.assertEqual(doc["version"], seq)

        self.assertEqual(len(col.docs), 3)
        checked = await verify_chain(
            col.docs,
            key_resolver=SignerKeyResolver(signer),
            expected_app_id="bench-producer",
            expected_ledger_id="bench_bare",
            expected_stream_key="stream-1",
        )
        self.assertEqual([r for c in checked for r in c.tamper_reasons], [])

        self.assertEqual(len(published), 3)
        for idx, (url, body) in enumerate(published, start=1):
            self.assertTrue(url.endswith("/v1.0/publish/pubsub/ledger-entries"))
            evt = LedgerEntryAppendedEvent.model_validate(body)
            self.assertEqual(evt.entry.version, idx)
            self.assertEqual(evt.entry_hash, col.docs[idx - 1]["entry_hash"])


class TestRunBenchmark(unittest.TestCase):
    def test_run_benchmark_end_to_end_and_formatting(self) -> None:
        db = _FakeDatabase()
        db["bench_dapr_ledger"].docs.append({"stream_key": "legacy", "version": 1})
        publish_count = 0

        def _handler(request: httpx2.Request) -> httpx2.Response:
            nonlocal publish_count
            if request.method == "POST" and "/v1.0/publish/" in str(request.url):
                publish_count += 1
                return httpx2.Response(204)
            return httpx2.Response(404)

        transport = httpx2.MockTransport(_handler)
        results = run_benchmark(
            iterations=5,
            repeats=2,
            warmup=2,
            database=db,
            transport=transport,
        )

        for phase in ("end_to_end", "mongodb", "dapr_pubsub", "local_sign"):
            self.assertIn(phase, results)
            self.assertGreater(results[phase]["dapr_ledger"]["median_ms"], 0.0)
            self.assertGreater(results[phase]["bare"]["median_ms"], 0.0)
            self.assertEqual(results[phase]["dapr_ledger"]["iterations"], 5)
            self.assertEqual(results[phase]["dapr_ledger"]["repeats"], 2)

        ver = results["verification"]
        self.assertEqual(ver["dapr_ledger_docs"], 12)
        self.assertEqual(ver["bare_docs"], 12)
        self.assertTrue(ver["dapr_ledger_chain_valid"])
        self.assertTrue(ver["bare_chain_valid"])
        self.assertTrue(ver["outbox_empty"])
        self.assertEqual(len(db["bench_db_ledger"].docs), 10)
        self.assertEqual(db["bench_db_ledger"].find_one_calls, 10)

        # warmup (2*2=4) + end_to_end (5*2*2=20) + dapr_pubsub (5*2*2=20) = 44 publishes
        self.assertEqual(publish_count, 44)

        report = format_report(results)
        self.assertIn("End-to-End", report)
        self.assertIn("MongoDB", report)
        self.assertIn("Dapr Pub/Sub", report)
        self.assertIn("Local ES256", report)
        self.assertIn("outbox_empty=True", report)


if __name__ == "__main__":
    unittest.main()
