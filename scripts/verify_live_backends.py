from __future__ import annotations

import asyncio
import os
import tempfile
from pathlib import Path
from typing import Any

from pymongo import AsyncMongoClient

from dapr_ledger import (
    AllowlistPolicy,
    CheckpointReceiver,
    ConcurrentWriteError,
    DaprStateCheckpointStorage,
    DaprStateLedgerStorage,
    Ledger,
    LedgerTamperedError,
    LocalPemKeyResolver,
    LocalSigner,
    NullPublisher,
)
from dapr_ledger.models import AllowlistConfig, AppAllowlistEntry
from dapr_ledger.mongo import MongoLedgerStorage
from dapr_ledger.postgres import PostgresLedgerStorage
from dapr_ledger.testing import InMemoryEventPublisher


def _expect(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


async def _verify_dapr_state_ledger(
    *,
    dapr_http_url: str,
    api_token: str,
    signer: LocalSigner,
    pub_path: Path,
) -> None:
    print("--> Testing DaprStateLedgerStorage against live daprd + PostgreSQL")
    storage_a = DaprStateLedgerStorage(
        store_name="statestore",
        dapr_http_url=dapr_http_url,
        api_token=api_token,
        key_prefix="it-pg-ledger",
    )
    storage_b = DaprStateLedgerStorage(
        store_name="statestore",
        dapr_http_url=dapr_http_url,
        api_token=api_token,
        key_prefix="it-pg-ledger",
    )
    pub = InMemoryEventPublisher()
    resolver = LocalPemKeyResolver(key_path=pub_path)

    try:
        ledger_a = Ledger(
            app_id="it-app",
            ledger_id="orders",
            stream_key="stream_key",
            storage=storage_a,
            signer=signer,
            publisher=pub,
            key_resolver=resolver,
        )
        ledger_b = Ledger(
            app_id="it-app",
            ledger_id="orders",
            stream_key="stream_key",
            storage=storage_b,
            signer=signer,
            publisher=NullPublisher(),
            key_resolver=resolver,
        )

        v1 = await ledger_a.append({"step": 1}, actor="it", notes="v1", stream_key="stream-1")
        v2 = await ledger_a.append({"step": 2}, actor="it", notes="v2", stream_key="stream-1")
        await ledger_a.flush(stream_keys=["stream-1"])
        _expect(v1.version == 1 and v2.version == 2, "expected v1 and v2")
        _expect(len(pub.events) == 2, f"expected 2 published events, got {len(pub.events)}")
        _expect(
            len(await storage_a.list_unpublished("orders")) == 0,
            "expected 0 unpublished entries with InMemoryEventPublisher",
        )

        # Concurrent appends across distinct streams and same-stream contention
        res_other_a, res_other_b = await asyncio.gather(
            ledger_a.append({"k": "a"}, actor="it", notes="a1", stream_key="stream-a"),
            ledger_b.append({"k": "b"}, actor="it", notes="b1", stream_key="stream-b"),
        )
        _expect(
            res_other_a.version == 1 and res_other_b.version == 1,
            "expected concurrent cross-stream appends to succeed",
        )

        # Same-stream concurrency from two separate storages: either both succeed sequentially or
        # one hits ConcurrentWriteError; either way, stored history must remain valid and intact.
        race_results = await asyncio.gather(
            ledger_a.append({"w": 1}, actor="it", notes="r1", stream_key="stream-race"),
            ledger_b.append({"w": 2}, actor="it", notes="r2", stream_key="stream-race"),
            return_exceptions=True,
        )
        ok_count = 0
        for item in race_results:
            if isinstance(item, BaseException):
                _expect(
                    isinstance(item, ConcurrentWriteError),
                    f"unexpected same-stream concurrency error: {item!r}",
                )
            else:
                ok_count += 1
        _expect(ok_count >= 1, "at least one same-stream writer must succeed")

        # Outbox list_unpublished / mark_published roundtrip via NullPublisher/direct storage
        offline_ledger = Ledger(
            app_id="it-app",
            ledger_id="outbox_ledger",
            stream_key="stream_key",
            storage=storage_a,
            signer=signer,
            publisher=_FailingPublisher(),
            key_resolver=resolver,
        )
        await offline_ledger.append({"n": 1}, actor="it", notes="queued", stream_key="ob-1")
        unpub = await storage_a.list_unpublished("outbox_ledger")
        _expect(len(unpub) == 1, f"expected 1 unpublished entry, got {len(unpub)}")
        await storage_a.mark_published("outbox_ledger", "ob-1", 1)
        unpub_after = await storage_a.list_unpublished("outbox_ledger")
        _expect(len(unpub_after) == 0, f"expected 0 unpublished entries, got {len(unpub_after)}")

        # Cold get_latest on fresh Ledger, warm incremental get_latest, get_history(min_version),
        # and verify_all()
        cold_ledger = Ledger(
            app_id="it-app",
            ledger_id="orders",
            stream_key="stream_key",
            storage=storage_b,
            signer=signer,
            publisher=NullPublisher(),
            key_resolver=resolver,
        )
        latest = await cold_ledger.get_latest("stream-1")
        _expect(latest is not None and latest.version == 2, "cold get_latest should return v2")

        v3 = await ledger_a.append({"step": 3}, actor="it", notes="v3", stream_key="stream-1")
        _expect(v3.version == 3, "expected v3")
        warm_latest = await cold_ledger.get_latest("stream-1")
        _expect(
            warm_latest is not None and warm_latest.version == 3,
            "warm get_latest should return v3",
        )

        tail = await storage_b.get_history("orders", "stream-1", min_version=2)
        _expect(len(tail) == 2, f"expected 2 entries from min_version=2, got {len(tail)}")

        summaries = await cold_ledger.verify_all()
        _expect(
            all(s.status == "valid" for s in summaries),
            f"expected all streams valid, got {summaries}",
        )
    finally:
        await storage_a.close()
        await storage_b.close()


class _FailingPublisher:
    async def publish(self, topic: str, event: Any) -> None:
        raise RuntimeError(f"simulated pubsub outage for {topic}")


async def _verify_dapr_state_checkpoint(
    *,
    dapr_http_url: str,
    api_token: str,
    signer: LocalSigner,
    pub_path: Path,
) -> None:
    print("--> Testing DaprStateCheckpointStorage against live daprd + PostgreSQL")
    cp_storage = DaprStateCheckpointStorage(
        store_name="statestore",
        dapr_http_url=dapr_http_url,
        api_token=api_token,
        key_prefix="it-pg-cp",
    )
    ledger_storage = DaprStateLedgerStorage(
        store_name="statestore",
        dapr_http_url=dapr_http_url,
        api_token=api_token,
        key_prefix="it-pg-cp-prod",
    )
    pub = InMemoryEventPublisher()
    resolver = LocalPemKeyResolver(key_path=pub_path)
    policy = AllowlistPolicy(
        AllowlistConfig(
            allow_all_local=False,
            apps={
                "it-cp-app": AppAllowlistEntry(
                    ledgers=["cp_ledger"],
                    key_ids=[signer.key_id],
                )
            },
        )
    )

    try:
        ledger = Ledger(
            app_id="it-cp-app",
            ledger_id="cp_ledger",
            stream_key="stream_key",
            storage=ledger_storage,
            signer=signer,
            publisher=pub,
            key_resolver=resolver,
        )
        await ledger.append({"seq": 1}, actor="it", notes="v1", stream_key="cp-stream")
        await ledger.append({"seq": 2}, actor="it", notes="v2", stream_key="cp-stream")
        await ledger.flush()
        await ledger.publish_head_attestation()

        receiver = CheckpointReceiver(
            storage=cp_storage,
            key_resolver=resolver,
            policy=policy,
        )
        res1 = await receiver.handle_event(pub.events[0].model_dump(mode="json"))
        res2 = await receiver.handle_event(pub.events[1].model_dump(mode="json"))
        dup2 = await receiver.handle_event(pub.events[1].model_dump(mode="json"))
        att = await receiver.handle_event(pub.attestations[0].model_dump(mode="json"))

        _expect(res1.action == "SUCCESS", f"expected v1 SUCCESS, got {res1}")
        _expect(res2.action == "SUCCESS", f"expected v2 SUCCESS, got {res2}")
        _expect(
            dup2.action == "SUCCESS" and dup2.detail == "duplicate_accepted",
            f"expected duplicate_accepted, got {dup2}",
        )
        _expect(att.action == "SUCCESS", f"expected attestation SUCCESS, got {att}")

        cursors = await cp_storage.list_cursors()
        _expect(
            len(cursors) == 1 and cursors[0].last_version == 2,
            f"unexpected cursors: {cursors}",
        )
        cp2 = await receiver.get_checkpoint("it-cp-app", "cp_ledger", "cp-stream", 2)
        _expect(cp2 is not None and cp2.entry.version == 2, "expected persisted v2 checkpoint")

        # Signed conflicting fork at v2 must halt the stream
        fork_ledger = Ledger(
            app_id="it-cp-app",
            ledger_id="cp_ledger",
            stream_key="stream_key",
            storage=DaprStateLedgerStorage(
                store_name="statestore",
                dapr_http_url=dapr_http_url,
                api_token=api_token,
                key_prefix="it-pg-cp-fork",
            ),
            signer=signer,
            publisher=InMemoryEventPublisher(),
            key_resolver=resolver,
        )
        try:
            await fork_ledger.append({"seq": 1}, actor="it", notes="v1", stream_key="cp-stream")
            await fork_ledger.append(
                {"seq": 999}, actor="it", notes="forked-v2", stream_key="cp-stream"
            )
            await fork_ledger.flush()
            fork_ev = fork_ledger._publisher.events[1].model_dump(mode="json")  # type: ignore[attr-defined]
        finally:
            await fork_ledger._storage.close()  # type: ignore[attr-defined]

        fork_res = await receiver.handle_event(fork_ev)
        _expect(fork_res.action == "DROP", f"expected fork DROP, got {fork_res}")
        halt = await cp_storage.get_halt("it-cp-app", "cp_ledger", "cp-stream")
        _expect(halt is not None and halt.halted, "expected halt record in Dapr state")
        incidents = (await receiver.list_incidents(limit=10)).items
        _expect(
            any(inc.reason == "fork_detected:v2" for inc in incidents),
            f"expected fork_detected:v2 in incidents: {incidents}",
        )
    finally:
        await cp_storage.close()
        await ledger_storage.close()


async def _verify_mongo_ledger(
    *,
    mongo_url: str,
    signer: LocalSigner,
    pub_path: Path,
) -> None:
    print("--> Testing MongoLedgerStorage against live MongoDB")
    client: AsyncMongoClient[dict[str, Any]] = AsyncMongoClient(mongo_url)
    try:
        db = client["dapr_ledger_it"]
        await client.drop_database("dapr_ledger_it")
        storage = MongoLedgerStorage(db)
        resolver = LocalPemKeyResolver(key_path=pub_path)
        pub = InMemoryEventPublisher()
        ledger = Ledger(
            app_id="it-mongo-app",
            ledger_id="mongo_orders",
            stream_key="stream_key",
            storage=storage,
            signer=signer,
            publisher=pub,
            key_resolver=resolver,
        )
        await ledger.append({"v": 1}, actor="it", notes="one", stream_key="m-1")
        await ledger.append({"v": 2}, actor="it", notes="two", stream_key="m-1")
        await ledger.append({"v": 3}, actor="it", notes="three", stream_key="m-1")
        await ledger.flush()

        latest = await ledger.get_latest("m-1")
        _expect(latest is not None and latest.version == 3, "expected mongo latest v3")
        tail = await storage.get_history("mongo_orders", "m-1", min_version=2)
        _expect(len(tail) == 2, f"expected 2 mongo entries from min_version=2, got {len(tail)}")

        # Outbox tracking
        offline_ledger = Ledger(
            app_id="it-mongo-app",
            ledger_id="mongo_outbox",
            stream_key="stream_key",
            storage=storage,
            signer=signer,
            publisher=_FailingPublisher(),
            key_resolver=resolver,
        )
        await offline_ledger.append({"v": 1}, actor="it", notes="queued", stream_key="mo-1")
        _expect(len(await storage.list_unpublished("mongo_outbox")) == 1, "expected 1 unpub")
        await storage.mark_published("mongo_outbox", "mo-1", 1)
        _expect(len(await storage.list_unpublished("mongo_outbox")) == 0, "expected 0 unpub")

        # Direct DB tampering detected on cold read (MongoLedgerStorage uses compact BSON keys)
        tamper_res = await db["mongo_orders"].update_one(
            {"sk": "m-1", "v": 2},
            {"$set": {"p.v": 999}},
        )
        _expect(
            tamper_res.modified_count == 1,
            f"expected 1 modified MongoDB doc on direct tamper, got {tamper_res.modified_count}",
        )
        cold_ledger = Ledger(
            app_id="it-mongo-app",
            ledger_id="mongo_orders",
            stream_key="stream_key",
            storage=storage,
            signer=signer,
            publisher=NullPublisher(),
            key_resolver=resolver,
        )
        tamper_raised = False
        try:
            await cold_ledger.get_latest("m-1")
        except LedgerTamperedError:
            tamper_raised = True
        _expect(tamper_raised, "expected LedgerTamperedError after direct MongoDB tamper")
    finally:
        await client.close()


async def _verify_postgres_ledger(
    *,
    postgres_url: str,
    signer: LocalSigner,
    pub_path: Path,
) -> None:
    print("--> Testing PostgresLedgerStorage + SELECT/INSERT-only DB role hardening")
    import psycopg

    # 1. Provision schema and restricted append-only role as admin
    ddl = PostgresLedgerStorage.schema_ddl(schema="public", table_prefix="it_ledger")
    grant_sql = PostgresLedgerStorage.grant_append_only_role_sql(
        "ledger_writer", schema="public", table_prefix="it_ledger"
    )
    async with await psycopg.AsyncConnection.connect(postgres_url, autocommit=True) as admin_conn:
        await admin_conn.execute(
            "DO $$ BEGIN "
            "IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ledger_writer') THEN "
            "CREATE ROLE ledger_writer LOGIN PASSWORD 'writer-pass'; "
            "END IF; END $$;"
        )
        await admin_conn.execute(ddl)
        await admin_conn.execute(grant_sql)

    writer_url = postgres_url.replace(
        "://postgres:it-postgres-pass@", "://ledger_writer:writer-pass@"
    )
    _expect(writer_url != postgres_url, "expected admin credentials in POSTGRES_URL")

    # 2. Prove restricted role enforces append-only audit tables and no DELETE on heads/cursors
    async with await psycopg.AsyncConnection.connect(writer_url, autocommit=True) as check_conn:
        for forbidden_sql in (
            'UPDATE "public"."it_ledger_entries" SET notes = \'evil\'',
            'DELETE FROM "public"."it_ledger_entries"',
            'UPDATE "public"."it_ledger_snapshots" SET snapshot = \'{}\'::jsonb',
            'DELETE FROM "public"."it_ledger_snapshots"',
            'DELETE FROM "public"."it_ledger_stream_heads"',
            'DELETE FROM "public"."it_ledger_pub_cursors"',
        ):
            denied = False
            try:
                await check_conn.execute(forbidden_sql)
            except psycopg.errors.InsufficientPrivilege:
                denied = True
            _expect(denied, f"expected InsufficientPrivilege for {forbidden_sql}")

    # 3. Full ledger lifecycle running strictly as the restricted runtime role!
    storage = PostgresLedgerStorage(
        writer_url, schema="public", table_prefix="it_ledger", auto_create_tables=False
    )
    resolver = LocalPemKeyResolver(key_path=pub_path)
    pub = InMemoryEventPublisher()
    try:
        ledger = Ledger(
            app_id="it-pg-app",
            ledger_id="pg_orders",
            stream_key="stream_key",
            storage=storage,
            signer=signer,
            publisher=pub,
            key_resolver=resolver,
        )
        await ledger.append({"v": 1}, actor="it", notes="one", stream_key="p-1")
        await ledger.append({"v": 2}, actor="it", notes="two", stream_key="p-1")
        await ledger.flush()
        _expect(
            len(pub.events) == 2, f"expected 2 postgres published events, got {len(pub.events)}"
        )
        latest = await ledger.get_latest("p-1")
        _expect(latest is not None and latest.version == 2, "expected postgres latest v2")
        tail = await storage.get_history("pg_orders", "p-1", min_version=2)
        _expect(len(tail) == 1 and tail[0].version == 2, "expected min_version=2 tail")

        offline = Ledger(
            app_id="it-pg-app",
            ledger_id="pg_outbox",
            stream_key="stream_key",
            storage=storage,
            signer=signer,
            publisher=_FailingPublisher(),
            key_resolver=resolver,
        )
        await offline.append({"v": 1}, actor="it", notes="queued", stream_key="po-1")
        _expect(len(await storage.list_unpublished("pg_outbox")) == 1, "expected 1 pg unpub")
        await storage.mark_published("pg_outbox", "po-1", 1)
        _expect(len(await storage.list_unpublished("pg_outbox")) == 0, "expected 0 pg unpub")
    finally:
        await storage.close()


async def main() -> None:
    dapr_http_url = os.environ["DAPR_HTTP_URL"]
    api_token = os.environ["DAPR_API_TOKEN"]
    mongo_url = os.environ["MONGO_URL"]
    postgres_url = os.getenv("POSTGRES_URL", "").strip()

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        key_path = tmp_dir / "it.pem"
        pub_path = tmp_dir / "it.pub.pem"
        signer = LocalSigner(key_path, public_key_export_path=pub_path)

        await _verify_dapr_state_ledger(
            dapr_http_url=dapr_http_url,
            api_token=api_token,
            signer=signer,
            pub_path=pub_path,
        )
        await _verify_dapr_state_checkpoint(
            dapr_http_url=dapr_http_url,
            api_token=api_token,
            signer=signer,
            pub_path=pub_path,
        )
        await _verify_mongo_ledger(
            mongo_url=mongo_url,
            signer=signer,
            pub_path=pub_path,
        )
        if postgres_url:
            await _verify_postgres_ledger(
                postgres_url=postgres_url,
                signer=signer,
                pub_path=pub_path,
            )

    print("Live backend integration checks OK")


if __name__ == "__main__":
    asyncio.run(main())
