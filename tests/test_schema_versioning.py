from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from dapr_ledger import (  # noqa: E402
    MAX_SCHEMA_VERSION,
    Ledger,
    LedgerEntry,
    LedgerEntryAppendedEvent,
    LedgerRuntime,
    LedgerSubscriber,
    LedgerTamperedError,
    LocalPemKeyResolver,
    LocalSigner,
    NullPublisher,
)
from dapr_ledger.models import (  # noqa: E402
    CheckpointRecord,
    LedgerEntryData,
    compile_schema_table,
    resolve_schema_for_version,
)
from dapr_ledger.reconcile import replay_ahead_entries, restore_stream_from_worm  # noqa: E402
from dapr_ledger.testing import InMemoryLedgerStorage  # noqa: E402
from dapr_ledger.verification import (  # noqa: E402
    canonical_entry_digest,
    compute_checkpoint_hash,
    verify_chain,
    verify_entry,
)

_HAS_PSYCOPG = importlib.util.find_spec("psycopg") is not None


class _OrderV1(BaseModel):
    order_id: str = Field(..., min_length=1)
    amount: float = Field(..., gt=0)


class _OrderV2(BaseModel):
    order_id: str = Field(..., min_length=1)
    total_cents: int = Field(..., gt=0)
    currency: str = Field(..., min_length=3, max_length=3)


class _OtherModel(BaseModel):
    other_id: str = Field(..., min_length=1)


class TestSchemaVersioning(unittest.IsolatedAsyncioTestCase):
    def test_compile_schema_table_flattening_and_validation(self) -> None:
        table, pairs, active_sv = compile_schema_table([(5, _OrderV2), (0, _OrderV1)])
        self.assertEqual(
            table,
            (_OrderV1, _OrderV1, _OrderV1, _OrderV1, _OrderV1, _OrderV2),
        )
        self.assertEqual(pairs, ((0, _OrderV1), (5, _OrderV2)))
        self.assertEqual(active_sv, 5)
        assert table is not None
        for sv in range(5):
            self.assertIs(resolve_schema_for_version(table, sv), _OrderV1)
        self.assertIs(resolve_schema_for_version(table, 5), _OrderV2)
        self.assertIs(resolve_schema_for_version(table, 99), _OrderV2)

        single_table, single_pairs, single_sv = compile_schema_table(_OrderV1)
        self.assertEqual(single_table, (_OrderV1,))
        self.assertEqual(single_pairs, ((0, _OrderV1),))
        self.assertEqual(single_sv, 0)

        bumped_table, _, bumped_sv = compile_schema_table(_OrderV1, schema_version=3)
        self.assertEqual(bumped_table, (_OrderV1, _OrderV1, _OrderV1, _OrderV1))
        self.assertEqual(bumped_sv, 3)

        gapped_table, _, gapped_sv = compile_schema_table([(2, _OrderV2)])
        self.assertEqual(gapped_table, (None, None, _OrderV2))
        self.assertEqual(gapped_sv, 2)
        assert gapped_table is not None
        self.assertIsNone(resolve_schema_for_version(gapped_table, 0))
        self.assertIsNone(resolve_schema_for_version(gapped_table, 1))
        self.assertIs(resolve_schema_for_version(gapped_table, 2), _OrderV2)

        none_table, none_pairs, none_sv = compile_schema_table(None, schema_version=4)
        self.assertIsNone(none_table)
        self.assertIsNone(none_pairs)
        self.assertEqual(none_sv, 4)

        with self.assertRaises(TypeError):
            compile_schema_table(None, schema_version=True)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            compile_schema_table(None, schema_version="1")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            compile_schema_table(None, schema_version=-1)
        with self.assertRaises(ValueError):
            compile_schema_table(None, schema_version=MAX_SCHEMA_VERSION + 1)
        with self.assertRaises(TypeError):
            compile_schema_table(dict)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            compile_schema_table("bad")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            compile_schema_table([])
        with self.assertRaises(TypeError):
            compile_schema_table([(0, _OrderV1, "extra")])  # type: ignore[list-item]
        with self.assertRaises(TypeError):
            compile_schema_table([(0, dict)])  # type: ignore[list-item]
        with self.assertRaises(ValueError):
            compile_schema_table([(0, _OrderV1), (0, _OrderV2)])
        with self.assertRaises(ValueError):
            compile_schema_table([(5, _OrderV2), (0, _OrderV1)], schema_version=4)

    async def test_stream_evolution_across_schema_versions_and_reads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pub = Path(tmp) / "pub.pem"
            signer = LocalSigner(Path(tmp) / "priv.pem", public_key_export_path=pub)
            resolver = LocalPemKeyResolver(key_path=pub)
            storage = InMemoryLedgerStorage()

            rt1 = LedgerRuntime.create(
                app_id="shop",
                storage=storage,
                signer=signer,
                publisher=NullPublisher(),
                key_resolver=resolver,
            )
            l1 = rt1.get_ledger("orders", _OrderV1, stream_key="order_id")
            self.assertEqual(l1.schema_version, 0)
            self.assertEqual(l1.schema_table, (_OrderV1,))
            self.assertIs(l1.schema_for_version(0), _OrderV1)
            e1 = await l1.append(
                _OrderV1(order_id="o-1", amount=10.5),
                actor="alice",
                notes="v1",
            )
            self.assertEqual(e1.schema_version, 0)

            rt2 = LedgerRuntime.create(
                app_id="shop",
                storage=storage,
                signer=signer,
                publisher=NullPublisher(),
                key_resolver=resolver,
            )
            l2 = rt2.get_ledger("orders", _OrderV1, schema_version=3, stream_key="order_id")
            self.assertEqual(l2.schema_version, 3)
            e2 = await l2.append(
                _OrderV1(order_id="o-1", amount=20.0),
                actor="alice",
                notes="v2-nonbreaking",
            )
            self.assertEqual(e2.schema_version, 3)

            schemas = [(5, _OrderV2), (0, _OrderV1)]
            rt3 = LedgerRuntime.create(
                app_id="shop",
                storage=storage,
                signer=signer,
                publisher=NullPublisher(),
                key_resolver=resolver,
            )
            l3 = rt3.get_ledger("orders", schemas, stream_key="order_id")
            self.assertIs(l3.schema, _OrderV2)
            self.assertEqual(l3.schema_version, 5)
            self.assertEqual(
                l3.schema_table,
                (_OrderV1, _OrderV1, _OrderV1, _OrderV1, _OrderV1, _OrderV2),
            )
            e3 = await l3.append(
                _OrderV2(order_id="o-1", total_cents=2500, currency="USD"),
                actor="bob",
                notes="v3-breaking",
            )
            self.assertEqual(e3.schema_version, 5)

            rt4 = LedgerRuntime.create(
                app_id="shop",
                storage=storage,
                signer=signer,
                publisher=NullPublisher(),
                key_resolver=resolver,
            )
            l4 = rt4.get_ledger("orders", schemas, schema_version=6, stream_key="order_id")
            e4 = await l4.append(
                _OrderV2(order_id="o-1", total_cents=3000, currency="EUR"),
                actor="bob",
                notes="v4-post-v2",
            )
            self.assertEqual(e4.schema_version, 6)

            reader = Ledger(
                app_id="shop",
                ledger_id="orders",
                stream_key="order_id",
                storage=storage,
                signer=signer,
                publisher=NullPublisher(),
                key_resolver=resolver,
                schema=schemas,
            )
            latest = await reader.get_latest("o-1")
            assert latest is not None
            self.assertEqual(latest.schema_version, 6)
            self.assertIsInstance(latest.payload, _OrderV2)

            history = await reader.get_history("o-1")
            self.assertEqual([e.schema_version for e in history], [0, 3, 5, 6])
            self.assertIsInstance(history[0].payload, _OrderV1)
            self.assertIsInstance(history[1].payload, _OrderV1)
            self.assertIsInstance(history[2].payload, _OrderV2)
            self.assertIsInstance(history[3].payload, _OrderV2)

            iterated = [e async for e in reader.iter_history("o-1", page_size=2)]
            self.assertEqual([e.schema_version for e in iterated], [0, 3, 5, 6])

            verified = await reader.verify_stream("o-1")
            self.assertTrue(all(v.status == "valid" for v in verified))

            listed = await reader.list_streams()
            self.assertEqual(len(listed), 1)
            self.assertEqual(listed[0].schema_version, 6)
            self.assertIsInstance(listed[0].payload, _OrderV2)

            summaries = await reader.verify_all()
            self.assertEqual(summaries[0].status, "valid")
            self.assertEqual(summaries[0].schema_version, 6)

            # Unregistered low schema_version fails verification and wraps as tampered
            gapped_reader = Ledger(
                app_id="shop",
                ledger_id="orders",
                stream_key="order_id",
                storage=storage,
                signer=signer,
                publisher=NullPublisher(),
                key_resolver=resolver,
                schema=[(2, _OrderV2)],
            )
            with self.assertRaises(LedgerTamperedError) as gap_ctx:
                await gapped_reader.get_history("o-1")
            self.assertIn("v1:schema_violation", gap_ctx.exception.reasons)

            gap_verified = await gapped_reader.verify_stream("o-1")
            self.assertEqual(gap_verified[0].status, "tampered")
            self.assertIn("invalid_entry_envelope", gap_verified[0].tamper_reasons)

            # Corrupted schema_version in storage yields schema_version=None in summary fallback
            storage.docs["orders"][-1]["schema_version"] = "bad"
            bad_summaries = await gapped_reader.verify_all()
            self.assertEqual(bad_summaries[0].status, "tampered")
            self.assertIsNone(bad_summaries[0].schema_version)

    async def test_reconcile_registration_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pub = Path(tmp) / "pub.pem"
            signer = LocalSigner(Path(tmp) / "priv.pem", public_key_export_path=pub)
            resolver = LocalPemKeyResolver(key_path=pub)
            storage = InMemoryLedgerStorage()

            rt = LedgerRuntime.create(
                app_id="shop",
                storage=storage,
                signer=signer,
                publisher=NullPublisher(),
                key_resolver=resolver,
            )
            untyped = rt.get_ledger("untyped", stream_key="order_id")
            self.assertIsNone(untyped.schema_for_version(0))
            self.assertIs(rt.get_ledger("untyped", _OrderV1, schema_version=2), untyped)
            self.assertEqual(untyped.schema_version, 2)
            self.assertIs(rt.get_ledger("untyped", _OrderV1, schema_version=2), untyped)
            with self.assertRaises(ValueError):
                rt.get_ledger("untyped", _OtherModel)
            with self.assertRaises(ValueError):
                rt.get_ledger("untyped", _OrderV1, schema_version=1)
            with self.assertRaises(ValueError):
                rt.get_ledger("untyped", None, schema_version=9)

            rt.get_ledger("untyped_v5", None, schema_version=5, stream_key="order_id")
            with self.assertRaises(ValueError):
                rt.get_ledger("untyped_v5", _OrderV1, schema_version=2)

            schemas = [(5, _OrderV2), (0, _OrderV1)]
            typed = rt.get_ledger("orders", schemas, stream_key="order_id")
            await typed.append(
                _OrderV2(order_id="o-1", total_cents=100, currency="USD"),
                actor="alice",
                notes="signed-v5",
            )
            # Mutating schema_version in storage breaks entry_hash
            storage.docs["orders"][0]["schema_version"] = 0
            with self.assertRaises(LedgerTamperedError) as ctx:
                await typed.get_history("o-1")
            self.assertIn("v1:entry_hash_mismatch", ctx.exception.reasons)

            # Invalid schema_version values in verify_entry and verify_chain
            raw_doc = dict(storage.docs["orders"][0])
            for bad_sv in (-1, True, "5", None, MAX_SCHEMA_VERSION + 1):
                bad_doc = dict(raw_doc, schema_version=bad_sv)
                with self.assertRaises(ValueError):
                    canonical_entry_digest(bad_doc)
                entry_res = await verify_entry(
                    bad_doc,
                    entry_hash=bad_doc["entry_hash"],
                    key_id=bad_doc["key_id"],
                    algorithm=bad_doc["algorithm"],
                    signature=bad_doc["signature"],
                    key_resolver=resolver,
                )
                self.assertEqual(entry_res.tamper_reasons, ["schema_version_missing_or_invalid"])
                chain_res = await verify_chain([bad_doc], key_resolver=resolver)
                self.assertIn("schema_version_missing_or_invalid", chain_res[0].tamper_reasons)

    async def test_subscriber_multi_schema_dispatch_and_drops(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pub = Path(tmp) / "pub.pem"
            signer = LocalSigner(Path(tmp) / "priv.pem", public_key_export_path=pub)
            resolver = LocalPemKeyResolver(key_path=pub)
            storage = InMemoryLedgerStorage()
            published: list[LedgerEntryAppendedEvent] = []

            class _CapturePublisher:
                async def publish(self, topic: str, event: LedgerEntryAppendedEvent) -> None:
                    published.append(event)

            rt = LedgerRuntime.create(
                app_id="shop",
                storage=storage,
                signer=signer,
                publisher=_CapturePublisher(),
                key_resolver=resolver,
                background_worker=False,
            )
            l_v1 = rt.get_ledger("orders", _OrderV1, stream_key="order_id")
            await l_v1.append(
                _OrderV1(order_id="o-1", amount=12.0),
                actor="alice",
                notes="v1",
            )
            await l_v1.flush()
            rt2 = LedgerRuntime.create(
                app_id="shop",
                storage=storage,
                signer=signer,
                publisher=_CapturePublisher(),
                key_resolver=resolver,
                background_worker=False,
            )
            l_v2 = rt2.get_ledger("orders", [(5, _OrderV2), (0, _OrderV1)], stream_key="order_id")
            await l_v2.append(
                _OrderV2(order_id="o-1", total_cents=1500, currency="USD"),
                actor="alice",
                notes="v2",
            )
            await l_v2.flush()

            received: list[tuple[int, Any]] = []
            sub = LedgerSubscriber(
                key_resolver=resolver,
                schema=[(5, _OrderV2), (0, _OrderV1)],
                ledger_id="orders",
                on_entry=lambda ev, payload: received.append((ev.entry.schema_version, payload)),
            )
            self.assertEqual(
                sub.schema_table,
                (_OrderV1, _OrderV1, _OrderV1, _OrderV1, _OrderV1, _OrderV2),
            )
            self.assertIs(sub.schema_for_version(0), _OrderV1)
            self.assertIs(sub.schema_for_version(5), _OrderV2)

            for ev in published:
                res = await sub.handle_event(ev.model_dump(mode="json"))
                self.assertEqual(res.action, "SUCCESS")
            self.assertEqual(received[0][0], 0)
            self.assertIsInstance(received[0][1], _OrderV1)
            self.assertEqual(received[1][0], 5)
            self.assertIsInstance(received[1][1], _OrderV2)

            # Unregistered schema_version -> DROP with unregistered_schema_version
            gapped_sub = LedgerSubscriber(
                key_resolver=resolver,
                schema=[(2, _OrderV2)],
                ledger_id="orders",
                on_entry=lambda _ev, _payload: None,
            )
            drop_unreg = await gapped_sub.handle_event(published[0].model_dump(mode="json"))
            self.assertEqual(drop_unreg.action, "DROP")
            self.assertEqual(drop_unreg.detail, "unregistered_schema_version:0")

            # Invalid payload for schema_version -> DROP with invalid_payload_schema
            bad_payload_sub = LedgerSubscriber(
                key_resolver=resolver,
                schema=[(5, _OtherModel), (0, _OrderV1)],
                ledger_id="orders",
                on_entry=lambda _ev, _payload: None,
            )
            drop_bad = await bad_payload_sub.handle_event(published[1].model_dump(mode="json"))
            self.assertEqual(drop_bad.action, "DROP")
            self.assertTrue(drop_bad.detail.startswith("invalid_payload_schema:"))

    @unittest.skipUnless(_HAS_PSYCOPG, "psycopg extra not installed")
    async def test_postgres_and_reconcile_preserve_schema_version(self) -> None:
        from dapr_ledger.postgres import PostgresLedgerStorage
        from tests.test_postgres import _FakePool

        with tempfile.TemporaryDirectory() as tmp:
            pub = Path(tmp) / "pub.pem"
            signer = LocalSigner(Path(tmp) / "priv.pem", public_key_export_path=pub)
            resolver = LocalPemKeyResolver(key_path=pub)
            pool = _FakePool()
            pg = PostgresLedgerStorage(pool=pool)

            rt = LedgerRuntime.create(
                app_id="shop",
                storage=pg,
                signer=signer,
                publisher=NullPublisher(),
                key_resolver=resolver,
            )
            ledger = rt.get_ledger(
                "orders",
                [(5, _OrderV2), (0, _OrderV1)],
                stream_key="order_id",
            )
            entry = await ledger.append(
                _OrderV2(order_id="o-1", total_cents=999, currency="USD"),
                actor="alice",
                notes="pg-v5",
            )
            self.assertEqual(entry.schema_version, 5)
            self.assertEqual(pool.entries[0]["schema_version"], 5)

            # Build WORM checkpoint from stored entry and restore into a fresh Postgres pool
            ed = LedgerEntryData(
                app_id=entry.app_id,
                ledger_id=entry.ledger_id,
                ledger_module_version=entry.ledger_module_version,
                stream_key=entry.stream_key,
                version=entry.version,
                schema_version=entry.schema_version,
                actor=entry.actor,
                notes=entry.notes,
                timestamp=entry.timestamp.isoformat().replace("+00:00", "Z"),
                prev_hash=entry.prev_hash,
                payload=entry.payload.model_dump(mode="json"),
            )
            cp_hash = compute_checkpoint_hash(
                entry_hash=entry.entry_hash,
                prev_checkpoint_hash=None,
                start_version=1,
                key_id=entry.key_id,
                algorithm=entry.algorithm,
                signature=entry.signature,
            )
            cp = CheckpointRecord(
                entry=ed,
                entry_hash=entry.entry_hash,
                checkpoint_hash=cp_hash,
                prev_checkpoint_hash=None,
                start_version=1,
                key_id=entry.key_id,
                algorithm=entry.algorithm,
                signature=entry.signature,
                accepted_at="2026-12-18T00:00:00Z",
            )

            restored_pool = _FakePool()
            restored_pg = PostgresLedgerStorage(pool=restored_pool)
            res = await restore_stream_from_worm(
                ledger_id="orders",
                stream_key="o-1",
                worm_checkpoints=[cp],
                producer_storage=restored_pg,
                key_resolver=resolver,
            )
            self.assertEqual(res.restored_versions, [1])
            self.assertEqual(restored_pool.entries[0]["schema_version"], 5)

            restored_ledger = Ledger(
                app_id="shop",
                ledger_id="orders",
                stream_key="order_id",
                storage=restored_pg,
                signer=signer,
                publisher=NullPublisher(),
                key_resolver=resolver,
                schema=[(5, _OrderV2), (0, _OrderV1)],
            )
            got = await restored_ledger.get_latest("o-1")
            assert isinstance(got, LedgerEntry)
            self.assertEqual(got.schema_version, 5)
            self.assertIsInstance(got.payload, _OrderV2)

            # Verify replay_ahead_entries preserves schema_version via stored_entry_to_event
            replayed: list[LedgerEntryAppendedEvent] = []

            class _ReplayPub:
                async def publish(self, topic: str, event: LedgerEntryAppendedEvent) -> None:
                    replayed.append(event)

            replayed_vers = await replay_ahead_entries(
                app_id="shop",
                ledger_id="orders",
                stream_key="o-1",
                producer_storage=restored_pg,
                publisher=_ReplayPub(),
                key_resolver=resolver,
                topic_name="ledger-entries",
                after_version=0,
            )
            self.assertEqual(replayed_vers, [1])
            self.assertEqual(replayed[0].entry.schema_version, 5)


if __name__ == "__main__":
    unittest.main()
