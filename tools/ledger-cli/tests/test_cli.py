from __future__ import annotations

import asyncio
import copy
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import httpx2
from dapr_ledger import (
    AllowlistPolicy,
    CheckpointReceiver,
    LedgerTamperedError,
    LocalPemKeyResolver,
    LocalSigner,
)
from dapr_ledger.models import AllowlistConfig, AppAllowlistEntry
from dapr_ledger.testing import InMemoryCheckpointStorage

from ledger_cli import cli
from ledger_cli.attacks import (
    attack_bad_signature,
    attack_fork,
    attack_malformed,
    attack_prev_hash_mismatch,
    attack_rollback_storage,
    attack_spoof_app,
    attack_tamper_hash,
    attack_tamper_storage,
    attack_untrusted_key,
    attack_version_gap,
)
from ledger_cli.client import (
    CliConfig,
    op_append,
    op_attest,
    op_key_info,
    op_loop,
    op_read,
    op_receiver,
    op_reconcile,
    op_retry_unpublished,
    op_verify,
    parse_payload,
)


class _EndToEndFakeDapr:
    """In-memory Dapr sidecar (State + Pub/Sub) forwarding events to a real CheckpointReceiver."""

    def __init__(
        self,
        *,
        store_name: str = "statestore",
        receiver: CheckpointReceiver | None = None,
    ) -> None:
        self.store_name = store_name
        self.receiver = receiver
        self.items: dict[str, tuple[Any, int]] = {}
        self.partitions: dict[str, str] = {}
        self.published: list[tuple[str, str, dict[str, Any]]] = []
        self.receiver_results: list[tuple[str, str]] = []
        self.drop_next_publish: bool = False

    def transport(self) -> httpx2.AsyncBaseTransport:
        return httpx2.MockTransport(self._handle)

    def _apply_upsert(
        self,
        req: dict[str, Any],
        staging: dict[str, tuple[Any, int]],
        staging_parts: dict[str, str],
        pk: str,
    ) -> bool:
        key = req["key"]
        val = copy.deepcopy(req["value"])
        opts = req.get("options") or {}
        concurrency = opts.get("concurrency")
        etag = req.get("etag")
        current = staging.get(key) if staging_parts.get(key, pk) == pk else None
        if etag is not None:
            if current is None or str(current[1]) != str(etag):
                return False
        elif concurrency == "first-write":
            if current is not None:
                return False
        next_ver = (current[1] + 1) if current is not None else 1
        staging[key] = (val, next_ver)
        staging_parts[key] = pk
        return True

    async def _handle(self, request: httpx2.Request) -> httpx2.Response:
        body: Any = None
        if request.content:
            body = json.loads(request.content.decode("utf-8"))
        path = request.url.path

        if request.method == "POST" and path.startswith("/v1.0/publish/"):
            if self.drop_next_publish:
                self.drop_next_publish = False
                return httpx2.Response(503, json={"error": "simulated_pubsub_outage"})
            parts = path[len("/v1.0/publish/") :].split("/", 1)
            if len(parts) == 2:
                self.published.append((parts[0], parts[1], body))
                if self.receiver is not None:
                    res = await self.receiver.handle_event(body)
                    self.receiver_results.append((res.action, res.detail))
                return httpx2.Response(204)

        prefix = f"/v1.0/state/{self.store_name}"
        if not path.startswith(prefix):
            return httpx2.Response(404)
        tail = path[len(prefix) :]
        pk = request.url.params.get("metadata.partitionKey", "")

        if request.method == "GET" and tail.startswith("/"):
            key = unquote(tail[1:])
            if key not in self.items or self.partitions.get(key, "") != pk:
                return httpx2.Response(204)
            val, ver = self.items[key]
            return httpx2.Response(200, json=val, headers={"ETag": str(ver)})

        if request.method == "DELETE" and tail.startswith("/"):
            key = unquote(tail[1:])
            if key in self.items and self.partitions.get(key, "") == pk:
                del self.items[key]
                del self.partitions[key]
            return httpx2.Response(204)

        if request.method == "POST" and tail == "":
            staging = copy.deepcopy(self.items)
            staging_parts = dict(self.partitions)
            for item in body:
                if not self._apply_upsert(item, staging, staging_parts, pk):
                    return httpx2.Response(409, json={"error": "etag_conflict"})
            self.items = staging
            self.partitions = staging_parts
            return httpx2.Response(204)

        if request.method == "POST" and tail == "/transaction":
            tx_pk = (body.get("metadata") or {}).get("partitionKey") or pk
            staging = copy.deepcopy(self.items)
            staging_parts = dict(self.partitions)
            for op in body.get("operations", []):
                if op.get("operation") == "upsert":
                    if not self._apply_upsert(op["request"], staging, staging_parts, tx_pk):
                        return httpx2.Response(409, json={"error": "tx_etag_conflict"})
            self.items = staging
            self.partitions = staging_parts
            return httpx2.Response(204)

        if request.method == "POST" and tail == "/bulk":
            result = []
            for key in body.get("keys", []):
                if key in self.items and self.partitions.get(key, "") == pk:
                    val, ver = self.items[key]
                    result.append({"key": key, "data": val, "etag": str(ver)})
            return httpx2.Response(200, json=result)

        return httpx2.Response(404)


class TestLedgerCli(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.key_path = root / "keys" / "producer.pem"
        self.pub_path = root / "public-keys" / "producer.pub.pem"
        self.signer = LocalSigner(self.key_path, public_key_export_path=self.pub_path)

        self.cp_storage = InMemoryCheckpointStorage()
        allowlist = AllowlistConfig(
            apps={
                "playground-producer": AppAllowlistEntry(
                    ledgers=["demo_ledger"],
                    key_ids=[self.signer.key_id],
                )
            }
        )
        self.receiver = CheckpointReceiver(
            storage=self.cp_storage,
            key_resolver=LocalPemKeyResolver(key_path=self.pub_path.parent),
            policy=AllowlistPolicy(allowlist),
            attestation_clock_skew_seconds=0.0,
            gap_timeout_seconds=15.0,
        )
        self.dapr = _EndToEndFakeDapr(receiver=self.receiver)
        self.cfg = CliConfig(
            dapr_http_url="http://localhost:3500",
            app_id="playground-producer",
            ledger_id="demo_ledger",
            key_path=self.key_path,
            public_key_export_path=self.pub_path,
        )

    async def asyncTearDown(self) -> None:
        self._tmp.cleanup()

    def test_parse_payload_and_key_info(self) -> None:
        self.assertEqual(parse_payload('{"a": 1}'), {"a": 1})
        self.assertEqual(parse_payload("42"), {"value": 42})
        self.assertEqual(parse_payload("hello"), {"value": "hello"})
        self.assertEqual(parse_payload("   "), {})

        info = op_key_info(self.cfg)
        self.assertEqual(info["key_id"], self.signer.key_id)
        self.assertEqual(info["algorithm"], "ES256")
        self.assertIn("BEGIN PUBLIC KEY", info["public_pem"])

    async def test_normal_operations_and_timer_loop(self) -> None:
        tr = self.dapr.transport()
        res1 = await op_append(
            self.cfg,
            stream="orders",
            payload={"order_id": 1},
            actor="alice@example.com",
            notes="first",
            transport=tr,
        )
        self.assertEqual(res1["version"], 1)
        self.assertEqual(len(self.dapr.published), 1)

        ticks: list[dict[str, Any]] = []
        loop_res = await op_loop(
            self.cfg,
            stream="orders",
            interval=0.0,
            count=3,
            actor="timer@example.com",
            notes="heartbeat",
            payload_template={"env": "dev"},
            attest_every=3,
            on_tick=ticks.append,
            transport=tr,
        )
        self.assertEqual(loop_res["appended"], 3)
        self.assertEqual(loop_res["attestations"], 1)
        self.assertEqual(loop_res["errors"], [])
        self.assertEqual([t["version"] for t in ticks], [2, 3, 4])

        latest = await op_read(self.cfg, stream="orders", transport=tr)
        self.assertEqual(latest["entry"]["version"], 4)
        self.assertEqual(latest["entry"]["payload"]["seq"], 3)

        history = await op_read(self.cfg, stream="orders", history=True, transport=tr)
        self.assertEqual(history["count"], 4)

        verified_stream = await op_verify(self.cfg, stream="orders", transport=tr)
        self.assertTrue(verified_stream["valid"])
        verified_all = await op_verify(self.cfg, transport=tr)
        self.assertTrue(verified_all["valid"])

        attest = await op_attest(self.cfg, transport=tr)
        self.assertEqual(attest["events_published"], 1)

        metrics = await self.receiver.get_metrics()
        self.assertEqual(metrics.checkpoints_written, 4)
        self.assertEqual(metrics.halted_streams, 0)
        self.assertEqual(metrics.attestations_verified, 2)

    async def test_retry_unpublished_drains_outbox(self) -> None:
        tr = self.dapr.transport()
        self.dapr.drop_next_publish = True
        res = await op_append(
            self.cfg,
            stream="outbox-test",
            payload={"x": 1},
            actor="alice",
            notes="outbox",
            transport=tr,
        )
        self.assertEqual(res["version"], 1)
        self.assertEqual(len(self.dapr.published), 0)

        retried = await op_retry_unpublished(self.cfg, transport=tr)
        self.assertEqual(retried["retried_published"], 1)
        cursor = await self.receiver.get_cursor("playground-producer", "demo_ledger", "outbox-test")
        self.assertIsNotNone(cursor)
        self.assertEqual(cursor.last_version, 1)

    async def test_non_halting_attacks(self) -> None:
        tr = self.dapr.transport()
        await op_append(
            self.cfg,
            stream="clean-stream",
            payload={"ok": True},
            actor="alice",
            notes="genesis",
            transport=tr,
        )

        await attack_bad_signature(self.cfg, stream="clean-stream", transport=tr)
        await attack_tamper_hash(self.cfg, stream="clean-stream", transport=tr)
        await attack_untrusted_key(self.cfg, stream="clean-stream", transport=tr)
        await attack_spoof_app(self.cfg, stream="clean-stream", target_app="other", transport=tr)
        await attack_malformed(self.cfg, stream="clean-stream", extra_bytes=6000, transport=tr)

        incidents = await self.receiver.list_incidents(limit=20)
        reasons = [inc.reason for inc in incidents]
        self.assertTrue(any(r == "signature_invalid" for r in reasons), reasons)
        self.assertTrue(any(r == "entry_hash_mismatch" for r in reasons), reasons)
        self.assertTrue(any(r.startswith("unauthorized_key_id:") for r in reasons), reasons)
        self.assertTrue(any(r.startswith("unauthorized_app_id:") for r in reasons), reasons)
        self.assertTrue(any(r.startswith("invalid_event_schema:") for r in reasons), reasons)

        # Oversized malformed raw_event is capped at 4 KB
        malformed = next(i for i in incidents if i.reason.startswith("invalid_event_schema:"))
        self.assertTrue(malformed.raw_event.get("truncated"))

        # None of those unauthenticated attacks halted the stream
        cursor = await self.receiver.get_cursor(
            "playground-producer", "demo_ledger", "clean-stream"
        )
        self.assertIsNotNone(cursor)
        self.assertEqual(cursor.status, "active")

        # Legitimate append still works!
        v2 = await op_append(
            self.cfg,
            stream="clean-stream",
            payload={"still": "active"},
            actor="alice",
            notes="v2",
            transport=tr,
        )
        self.assertEqual(v2["version"], 2)

    async def test_halting_fork_and_prev_hash_attacks(self) -> None:
        tr = self.dapr.transport()
        await op_append(
            self.cfg,
            stream="fork-stream",
            payload={"v": 1},
            actor="alice",
            notes="v1",
            transport=tr,
        )
        await attack_fork(self.cfg, stream="fork-stream", version=1, transport=tr)
        cursor_fork = await self.receiver.get_cursor(
            "playground-producer", "demo_ledger", "fork-stream"
        )
        self.assertIsNotNone(cursor_fork)
        self.assertEqual(cursor_fork.status, "halted")
        self.assertEqual(cursor_fork.halted_reason, "fork_detected:v1")

        await op_append(
            self.cfg,
            stream="prev-stream",
            payload={"v": 1},
            actor="alice",
            notes="v1",
            transport=tr,
        )
        await attack_prev_hash_mismatch(self.cfg, stream="prev-stream", transport=tr)
        cursor_prev = await self.receiver.get_cursor(
            "playground-producer", "demo_ledger", "prev-stream"
        )
        self.assertIsNotNone(cursor_prev)
        self.assertEqual(cursor_prev.status, "halted")
        self.assertEqual(cursor_prev.halted_reason, "prev_hash_mismatch")

    async def test_version_gap_attack(self) -> None:
        tr = self.dapr.transport()
        await op_append(
            self.cfg,
            stream="gap-stream",
            payload={"v": 1},
            actor="alice",
            notes="v1",
            transport=tr,
        )
        await attack_version_gap(self.cfg, stream="gap-stream", skip=5, transport=tr)
        self.assertEqual(self.dapr.receiver_results[-1][0], "RETRY")
        metrics = await self.receiver.get_metrics()
        self.assertGreaterEqual(metrics.gaps_deferred, 1)

    async def test_tamper_storage_attack_triggers_tampered_error(self) -> None:
        tr = self.dapr.transport()
        await op_append(
            self.cfg,
            stream="tamper-stream",
            payload={"amount": 100},
            actor="alice",
            notes="v1",
            transport=tr,
        )
        await attack_tamper_storage(self.cfg, stream="tamper-stream", transport=tr)
        with self.assertRaises(LedgerTamperedError):
            await op_read(self.cfg, stream="tamper-stream", transport=tr)
        verify_res = await op_verify(self.cfg, stream="tamper-stream", transport=tr)
        self.assertFalse(verify_res["valid"])

    async def test_rollback_storage_with_attestation_halts_stream(self) -> None:
        tr = self.dapr.transport()
        await op_append(
            self.cfg,
            stream="rb-stream",
            payload={"v": 1},
            actor="alice",
            notes="v1",
            transport=tr,
        )
        await op_append(
            self.cfg,
            stream="rb-stream",
            payload={"v": 2},
            actor="alice",
            notes="v2",
            transport=tr,
        )
        # Wait slightly so attested_at > v2 timestamp with attestation_clock_skew_seconds=0
        await asyncio.sleep(1.05)

        rb_res = await attack_rollback_storage(
            self.cfg,
            stream="rb-stream",
            to_version=1,
            attest=True,
            transport=tr,
        )
        self.assertEqual(rb_res.details["rolled_back_to_version"], 1)
        cursor = await self.receiver.get_cursor("playground-producer", "demo_ledger", "rb-stream")
        self.assertIsNotNone(cursor)
        self.assertEqual(cursor.status, "halted")
        self.assertTrue((cursor.halted_reason or "").startswith("rollback_detected:"))

    async def test_rollback_storage_then_append_triggers_fork_halt(self) -> None:
        tr = self.dapr.transport()
        await op_append(
            self.cfg,
            stream="rb-fork",
            payload={"v": 1},
            actor="alice",
            notes="v1",
            transport=tr,
        )
        await op_append(
            self.cfg,
            stream="rb-fork",
            payload={"v": 2},
            actor="alice",
            notes="v2",
            transport=tr,
        )
        await attack_rollback_storage(
            self.cfg,
            stream="rb-fork",
            to_version=1,
            then_append=True,
            transport=tr,
        )
        cursor = await self.receiver.get_cursor("playground-producer", "demo_ledger", "rb-fork")
        self.assertIsNotNone(cursor)
        self.assertEqual(cursor.status, "halted")
        self.assertEqual(cursor.halted_reason, "fork_detected:v2")

    async def test_receiver_client_and_cli_parser(self) -> None:
        def _recv_handler(request: httpx2.Request) -> httpx2.Response:
            self.assertEqual(request.headers.get("x-actor"), "ledger-cli")
            if request.url.path == "/metrics":
                return httpx2.Response(200, json={"total_streams": 1, "active_streams": 1})
            if request.url.path == "/incidents":
                return httpx2.Response(200, json=[{"incident_id": "inc-1"}])
            if request.url.path == "/checkpoints":
                self.assertEqual(request.url.params.get("status"), "halted")
                return httpx2.Response(
                    200,
                    json={"items": [{"stream_key": "s1", "status": "halted"}], "total": 1},
                )
            if request.url.path == "/checkpoints/playground-producer/demo_ledger/s1":
                return httpx2.Response(200, json={"last_version": 3})
            if request.url.path == "/checkpoints/playground-producer/demo_ledger/s1/3":
                return httpx2.Response(200, json={"entry_hash": "abc"})
            return httpx2.Response(404)

        tr = httpx2.MockTransport(_recv_handler)
        m = await op_receiver(self.cfg, action="metrics", transport=tr)
        self.assertEqual(m["total_streams"], 1)
        inc = await op_receiver(self.cfg, action="incidents", limit=5, transport=tr)
        self.assertEqual(inc["count"], 1)
        cps = await op_receiver(
            self.cfg, action="checkpoints", status="halted", limit=10, offset=0, transport=tr
        )
        self.assertEqual(cps["total"], 1)
        cur = await op_receiver(self.cfg, action="cursor", stream="s1", transport=tr)
        self.assertEqual(cur["last_version"], 3)
        cp = await op_receiver(self.cfg, action="checkpoint", stream="s1", version=3, transport=tr)
        self.assertEqual(cp["entry_hash"], "abc")

        # Verify parser accepts all primary commands cleanly
        parser = cli.build_parser()
        ns = parser.parse_args(
            ["--json", "loop", "--stream", "hb", "--interval", "1", "--count", "2"]
        )
        self.assertTrue(ns.json)
        self.assertEqual(ns.stream, "hb")
        self.assertEqual(ns.count, 2)

    async def test_verify_worm_cli_command(self) -> None:
        from dapr_ledger import FileCheckpointStorage

        with tempfile.TemporaryDirectory() as tmp:
            cp_dir = Path(tmp) / "worm"
            file_cp = FileCheckpointStorage(cp_dir)
            await file_cp.ensure_containers()
            allowlist = AllowlistConfig(
                apps={
                    "playground-producer": AppAllowlistEntry(
                        ledgers=["demo_ledger"],
                        key_ids=[self.signer.key_id],
                    )
                }
            )
            allowlist_path = Path(tmp) / "allowlist.json"
            allowlist_path.write_text(allowlist.model_dump_json(), encoding="utf-8")

            receiver = CheckpointReceiver(
                storage=file_cp,
                key_resolver=LocalPemKeyResolver(key_path=self.pub_path),
                policy=AllowlistPolicy(allowlist),
            )
            dapr = _EndToEndFakeDapr(receiver=receiver)
            tr = dapr.transport()
            await op_append(
                self.cfg,
                stream="worm-s1",
                payload={"ok": 1},
                actor="alice",
                notes="v1",
                transport=tr,
            )
            await op_append(
                self.cfg,
                stream="worm-s1",
                payload={"ok": 2},
                actor="alice",
                notes="v2",
                transport=tr,
            )

            parser = cli.build_parser()
            args = parser.parse_args(
                [
                    "--json",
                    "verify-worm",
                    "--jsonl",
                    str(file_cp.checkpoints_path),
                    "--public-key",
                    str(self.pub_path),
                    "--allowlist-path",
                    str(allowlist_path),
                ]
            )
            rc, out = await cli._dispatch(args, self.cfg)
            self.assertEqual(rc, 0)
            self.assertTrue(out["valid"])
            self.assertEqual(out["total_records"], 2)

            # Corrupt WORM log -> exit code 2
            with file_cp.checkpoints_path.open("ab") as fh:
                fh.write(b"{broken-line\n")
            rc_bad, out_bad = await cli._dispatch(args, self.cfg)
            self.assertEqual(rc_bad, 2)
            self.assertFalse(out_bad["valid"])

    async def test_reconcile_restore_and_cutover_via_receiver_and_jsonl(self) -> None:
        from dapr_ledger import FileCheckpointStorage

        with tempfile.TemporaryDirectory() as tmp:
            file_cp = FileCheckpointStorage(Path(tmp) / "worm")
            await file_cp.ensure_containers()
            allowlist = AllowlistConfig(
                apps={
                    "playground-producer": AppAllowlistEntry(
                        ledgers=["demo_ledger"],
                        key_ids=[self.signer.key_id],
                    )
                }
            )
            policy = AllowlistPolicy(allowlist)
            resolver = LocalPemKeyResolver(key_path=self.pub_path)
            receiver = CheckpointReceiver(storage=file_cp, key_resolver=resolver, policy=policy)
            dapr = _EndToEndFakeDapr(receiver=receiver)
            tr = dapr.transport()
            await op_append(
                self.cfg, stream="rec-s1", payload={"v": 1}, actor="a", notes="v1", transport=tr
            )
            await op_append(
                self.cfg, stream="rec-s1", payload={"v": 2}, actor="a", notes="v2", transport=tr
            )

            # Wipe v2 from Dapr state store
            del dapr.items["dapr-ledger:entry:demo_ledger:rec-s1:0000000002"]
            dapr.items["dapr-ledger:head:demo_ledger:rec-s1"] = (
                {
                    "version": 1,
                    "entry_hash": dapr.items["dapr-ledger:entry:demo_ledger:rec-s1:0000000001"][0][
                        "entry_hash"
                    ],
                },
                99,
            )

            # Diff via JSONL
            diff_res = await op_reconcile(
                self.cfg,
                stream="rec-s1",
                worm_jsonl=file_cp.checkpoints_path,
                public_key=self.pub_path,
                transport=tr,
            )
            self.assertEqual(diff_res["report"]["classification"], "rollback_detected")
            self.assertEqual(diff_res["report"]["missing_in_producer_versions"], [2])

            # Restore via receiver HTTP mock transport
            async def _recv_http(request: httpx2.Request) -> httpx2.Response:
                p = request.url.path
                if p == "/checkpoints/playground-producer/demo_ledger/rec-s1":
                    cur = await receiver.get_cursor("playground-producer", "demo_ledger", "rec-s1")
                    return (
                        httpx2.Response(200, json=cur.model_dump(mode="json"))
                        if cur
                        else httpx2.Response(404)
                    )
                if p.startswith("/checkpoints/playground-producer/demo_ledger/rec-s1/"):
                    ver = int(p.rsplit("/", 1)[-1])
                    cp = await receiver.get_checkpoint(
                        "playground-producer", "demo_ledger", "rec-s1", ver
                    )
                    return (
                        httpx2.Response(200, json=cp.model_dump(mode="json"))
                        if cp
                        else httpx2.Response(404)
                    )
                if p == "/incidents":
                    incs = await receiver.list_incidents(limit=100)
                    return httpx2.Response(200, json=[i.model_dump(mode="json") for i in incs])
                return httpx2.Response(404)

            recv_tr = httpx2.MockTransport(_recv_http)
            restore_res = await op_reconcile(
                self.cfg,
                stream="rec-s1",
                restore=True,
                transport=tr,
                receiver_transport=recv_tr,
            )
            self.assertEqual(restore_res["restore"]["restored_versions"], [2])

            read_back = await op_read(self.cfg, stream="rec-s1", transport=tr)
            self.assertEqual(read_back["entry"]["version"], 2)

            # Cutover to new epoch stream
            cut_res = await op_reconcile(
                self.cfg,
                stream="rec-s1",
                worm_jsonl=file_cp.checkpoints_path,
                cutover_to="rec-s1-epoch2",
                transport=tr,
            )
            self.assertEqual(cut_res["cutover"]["new_stream_key"], "rec-s1-epoch2")
            self.assertEqual(cut_res["cutover"]["anchored_from_version"], 2)

            # Missing checkpoint in receiver range fails loudly rather than truncating silently
            async def _missing_v2_http(request: httpx2.Request) -> httpx2.Response:
                if request.url.path.endswith("/rec-s1/2"):
                    return httpx2.Response(404)
                return await _recv_http(request)

            with self.assertRaises(LedgerTamperedError):
                await op_reconcile(
                    self.cfg,
                    stream="rec-s1",
                    transport=tr,
                    receiver_transport=httpx2.MockTransport(_missing_v2_http),
                )

            # Parser accepts --allowlist-path and --allowed-key-id on reconcile
            ns_rec = cli.build_parser().parse_args(
                [
                    "reconcile",
                    "--stream",
                    "rec-s1",
                    "--allowlist-path",
                    str(Path(tmp) / "allow.json"),
                    "--allowed-key-id",
                    self.signer.key_id,
                ]
            )
            self.assertEqual(ns_rec.allowed_key_ids, [self.signer.key_id])

    async def test_url_port_and_receiver_path_validation(self) -> None:
        with self.assertRaises(ValueError):
            CliConfig.from_env({"DAPR_HTTP_PORT": "80@evil.example:8080"})
        with self.assertRaises(ValueError):
            CliConfig.from_env({"DAPR_HTTP_PORT": "70000"})
        with self.assertRaises(ValueError):
            CliConfig(dapr_http_url="http://user@evil.example:3500")
        with self.assertRaises(ValueError):
            CliConfig(receiver_url="http://evil.example:8000?leak=1")

        seen_requests: list[str] = []

        def _spy_handler(request: httpx2.Request) -> httpx2.Response:
            seen_requests.append(request.url.path)
            return httpx2.Response(404)

        tr = httpx2.MockTransport(_spy_handler)
        with self.assertRaises(ValueError):
            await op_receiver(self.cfg, action="cursor", stream="../../incidents", transport=tr)
        with self.assertRaises(ValueError):
            await op_receiver(self.cfg, action="checkpoint", stream="a/b", version=1, transport=tr)
        self.assertEqual(seen_requests, [])


if __name__ == "__main__":
    unittest.main()
