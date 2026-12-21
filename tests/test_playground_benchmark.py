from __future__ import annotations

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

import httpx2
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from pymongo.errors import DuplicateKeyError

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

from dapr_ledger import LocalSigner  # noqa: E402
from dapr_ledger.models import LedgerEntryAppendedEvent  # noqa: E402
from dapr_ledger.signing import SignerKeyResolver  # noqa: E402
from dapr_ledger.verification import verify_chain  # noqa: E402
from playground.benchmark.bare_append import bare_append_and_publish  # noqa: E402
from playground.benchmark.benchmark import format_report, run_benchmark  # noqa: E402
from tests.test_sloc import count_sloc  # noqa: E402


class _FakeAsyncCursor:
    def __init__(self, docs: list[dict[str, Any]]) -> None:
        self._docs = docs
        self._skip = 0
        self._limit: int | None = None

    def skip(self, n: int) -> _FakeAsyncCursor:
        self._skip = n
        return self

    def limit(self, n: int) -> _FakeAsyncCursor:
        self._limit = n
        return self

    async def to_list(self, length: int | None = None) -> list[dict[str, Any]]:
        sliced = self._docs[self._skip :] if self._skip > 0 else self._docs
        effective = self._limit if length is None else length
        if effective is None:
            return [copy.deepcopy(d) for d in sliced]
        return [copy.deepcopy(d) for d in sliced[:effective]]


class _FakeAsyncCollection:
    def __init__(self) -> None:
        self.docs: list[dict[str, Any]] = []
        self.indexes: list[tuple[list[tuple[str, int]], bool]] = []

    def with_options(self, *, read_preference: Any = None) -> _FakeAsyncCollection:
        return self

    async def create_index(self, keys: list[tuple[str, int]], unique: bool = False) -> str:
        self.indexes.append((list(keys), unique))
        return "idx"

    @staticmethod
    def _get_field(doc: dict[str, Any], key: str) -> Any:
        cur: Any = doc
        for part in key.split("."):
            if not isinstance(cur, dict):
                return None
            cur = cur.get(part)
        return cur

    @staticmethod
    def _matches_field(doc_val: Any, cond: Any) -> bool:
        if isinstance(cond, dict) and ("$gte" in cond or "$lte" in cond):
            if not isinstance(doc_val, (int, float)) or isinstance(doc_val, bool):
                return False
            if "$gte" in cond and doc_val < cond["$gte"]:
                return False
            if "$lte" in cond and doc_val > cond["$lte"]:
                return False
            return True
        return doc_val == cond

    def _matches(self, doc: dict[str, Any], filt: dict[str, Any]) -> bool:
        for k, v in filt.items():
            if k == "$or":
                if not any(self._matches(doc, sub) for sub in v):
                    return False
                continue
            if not self._matches_field(self._get_field(doc, k), v):
                return False
        return True

    async def find_one(
        self,
        filt: dict[str, Any],
        *,
        projection: dict[str, int] | None = None,
        sort: list[tuple[str, int]] | None = None,
    ) -> dict[str, Any] | None:
        matches = [d for d in self.docs if self._matches(d, filt)]
        if not matches:
            return None
        if sort:
            for field, direction in reversed(sort):
                matches.sort(key=lambda d: self._get_field(d, field), reverse=(direction < 0))
        chosen = copy.deepcopy(matches[0])
        if projection:
            chosen = {k: v for k, v in chosen.items() if projection.get(k)}
        return chosen

    def find(
        self,
        filt: dict[str, Any],
        *,
        sort: list[tuple[str, int]] | None = None,
    ) -> _FakeAsyncCursor:
        matches = [d for d in self.docs if self._matches(d, filt)]
        if sort:
            for field, direction in reversed(sort):
                matches.sort(key=lambda d: self._get_field(d, field), reverse=(direction < 0))
        return _FakeAsyncCursor(matches)

    async def insert_one(self, doc: dict[str, Any]) -> Any:
        for keys, unique in self.indexes:
            if not unique:
                continue
            key_tuple = tuple(self._get_field(doc, k) for k, _ in keys)
            if any(
                tuple(self._get_field(existing, k) for k, _ in keys) == key_tuple
                for existing in self.docs
            ):
                raise DuplicateKeyError("duplicate key")
        stored = copy.deepcopy(doc)
        stored.setdefault("_id", f"id-{len(self.docs) + 1}")
        doc["_id"] = stored["_id"]
        self.docs.append(stored)
        return stored["_id"]

    async def update_one(
        self,
        filt: dict[str, Any],
        update: dict[str, Any],
        *,
        upsert: bool = False,
    ) -> Any:
        from types import SimpleNamespace

        for doc in self.docs:
            if self._matches(doc, filt):
                for k, v in (update.get("$set") or {}).items():
                    doc[k] = copy.deepcopy(v)
                for k, v in (update.get("$max") or {}).items():
                    if k not in doc or v > doc[k]:
                        doc[k] = copy.deepcopy(v)
                return SimpleNamespace(matched_count=1)
        if not upsert:
            return SimpleNamespace(matched_count=0)
        new_doc = {k: copy.deepcopy(v) for k, v in filt.items() if k != "$or"}
        for k, v in (update.get("$set") or {}).items():
            new_doc[k] = copy.deepcopy(v)
        for k, v in (update.get("$max") or {}).items():
            new_doc[k] = copy.deepcopy(v)
        new_doc["_id"] = f"id-{len(self.docs) + 1}"
        self.docs.append(new_doc)
        return SimpleNamespace(matched_count=0)

    async def delete_one(self, filt: dict[str, Any]) -> None:
        for idx, doc in enumerate(self.docs):
            if self._matches(doc, filt):
                self.docs.pop(idx)
                return

    async def delete_many(self, filt: dict[str, Any]) -> None:
        self.docs = [d for d in self.docs if not self._matches(d, filt)]


class _FakeDatabase:
    def __init__(self) -> None:
        self.collections: dict[str, _FakeAsyncCollection] = {}

    def __getitem__(self, name: str) -> _FakeAsyncCollection:
        col = self.collections.get(name)
        if col is None:
            col = _FakeAsyncCollection()
            self.collections[name] = col
        return col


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
