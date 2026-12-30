from __future__ import annotations

import asyncio
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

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

_REPO_TESTS_DIR = str(Path(__file__).resolve().parents[3] / "tests")
if _REPO_TESTS_DIR not in sys.path:
    sys.path.insert(0, _REPO_TESTS_DIR)

from _fake_dapr import FakeDaprSidecar  # noqa: E402

from ledger_cli import cli  # noqa: E402
from ledger_cli.attacks import (  # noqa: E402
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
from ledger_cli.client import (  # noqa: E402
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


class _EndToEndFakeDapr(FakeDaprSidecar):
    """FakeDaprSidecar forwarding published events to a real CheckpointReceiver."""

    def __init__(
        self,
        *,
        store_name: str = "statestore",
        receiver: CheckpointReceiver | None = None,
    ) -> None:
        super().__init__(store_name=store_name)
        self.receiver = receiver
        self.receiver_results: list[tuple[str, str]] = []
        self.on_publish = self._forward_to_receiver

    async def _forward_to_receiver(self, _pubsub: str, _topic: str, body: dict[str, Any]) -> None:
        if self.receiver is not None:
            res = await self.receiver.handle_event(body)
            self.receiver_results.append((res.action, res.detail))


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
        self.assertTrue(retried["flushed"])
        cursor = await self.receiver.get_cursor("playground-producer", "demo_ledger", "outbox-test")
        self.assertIsNotNone(cursor)
        self.assertEqual(cursor.last_version, 1)

        from unittest.mock import AsyncMock, patch

        with patch.object(
            cli,
            "op_retry_unpublished",
            AsyncMock(return_value={"app_id": "a", "ledger_id": "l", "flushed": True}),
        ):
            code, payload = await cli.run_cli(["retry-unpublished"], config=self.cfg)
        self.assertEqual((code, payload["flushed"]), (0, True))
        with patch.object(
            cli,
            "op_retry_unpublished",
            AsyncMock(return_value={"app_id": "a", "ledger_id": "l", "flushed": False}),
        ):
            code, payload = await cli.run_cli(["retry-unpublished"], config=self.cfg)
        self.assertEqual((code, payload["flushed"]), (1, False))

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

        incidents = (await self.receiver.list_incidents(limit=20)).items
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
        from dapr_ledger.errors import StorageUnavailableError
        from dapr_ledger.models import CheckpointRecord, LedgerEntryData

        sample_entry = LedgerEntryData(
            app_id="playground-producer",
            ledger_id="demo_ledger",
            ledger_module_version="0.3.0",
            stream_key="s1",
            version=3,
            prev_hash="0" * 64,
            actor="alice",
            notes="n3",
            timestamp="2026-12-21T00:00:00Z",
            payload={"ok": True},
        )
        sample_cp = CheckpointRecord(
            entry=sample_entry,
            entry_hash="abc",
            checkpoint_hash="def",
            prev_checkpoint_hash="ghi",
            start_version=1,
            key_id="kid-1",
            algorithm="ES256",
            signature="sig",
            accepted_at="2026-12-21T00:00:01Z",
        )

        def _recv_handler(request: httpx2.Request) -> httpx2.Response:
            self.assertEqual(request.headers.get("x-actor"), "ledger-cli")
            if request.url.path == "/metrics":
                return httpx2.Response(
                    200,
                    json={
                        "total_streams": 1,
                        "active_streams": 1,
                        "halted_streams": 0,
                        "checkpoints_written": 0,
                        "duplicates_accepted": 0,
                        "gaps_deferred": 0,
                        "incidents_recorded": 0,
                    },
                )
            if request.url.path == "/incidents":
                return httpx2.Response(
                    200,
                    json={
                        "items": [
                            {
                                "incident_id": "inc-1",
                                "detected_at": "2026-12-21T00:00:00Z",
                                "reason": "test",
                                "halted": False,
                                "raw_event": {},
                            }
                        ],
                        "total": 1,
                        "limit": int(request.url.params.get("limit", "100")),
                        "offset": int(request.url.params.get("offset", "0")),
                        "cursor": request.url.params.get("cursor"),
                        "next_cursor": None,
                        "has_more": False,
                    },
                )
            if request.url.path == "/checkpoints":
                self.assertEqual(request.url.params.get("status"), "halted")
                return httpx2.Response(
                    200,
                    json={
                        "items": [
                            {
                                "app_id": "playground-producer",
                                "ledger_id": "demo_ledger",
                                "stream_key": "s1",
                                "start_version": 1,
                                "last_version": 3,
                                "last_entry_hash": "abc",
                                "last_checkpoint_hash": "def",
                                "status": "halted",
                                "updated_at": "2026-12-21T00:00:01Z",
                            }
                        ],
                        "total": 1,
                        "limit": 10,
                        "offset": 0,
                        "has_more": False,
                    },
                )
            if request.url.path == "/checkpoints/playground-producer/demo_ledger/s1":
                return httpx2.Response(
                    200,
                    json={
                        "app_id": "playground-producer",
                        "ledger_id": "demo_ledger",
                        "stream_key": "s1",
                        "start_version": 1,
                        "last_version": 3,
                        "last_entry_hash": "abc",
                        "last_checkpoint_hash": "def",
                        "status": "active",
                        "updated_at": "2026-12-21T00:00:01Z",
                    },
                )
            if request.url.path == "/checkpoints/playground-producer/demo_ledger/s1/3":
                return httpx2.Response(200, json=sample_cp.model_dump(mode="json"))
            return httpx2.Response(404)

        tr = httpx2.MockTransport(_recv_handler)
        m = await op_receiver(self.cfg, action="metrics", transport=tr)
        self.assertEqual(m["total_streams"], 1)
        inc = await op_receiver(self.cfg, action="incidents", limit=5, transport=tr)
        self.assertEqual(inc["total"], 1)
        self.assertEqual(len(inc["items"]), 1)
        self.assertFalse(inc["has_more"])
        cps = await op_receiver(
            self.cfg, action="checkpoints", status="halted", limit=10, offset=0, transport=tr
        )
        self.assertEqual(cps["total"], 1)
        cur = await op_receiver(self.cfg, action="cursor", stream="s1", transport=tr)
        self.assertEqual(cur["last_version"], 3)
        cp = await op_receiver(self.cfg, action="checkpoint", stream="s1", version=3, transport=tr)
        self.assertEqual(cp["entry_hash"], "abc")
        with self.assertRaises(StorageUnavailableError):
            await op_receiver(self.cfg, action="cursor", stream="missing", transport=tr)
        with self.assertRaises(StorageUnavailableError):
            await op_receiver(
                self.cfg, action="checkpoint", stream="missing", version=1, transport=tr
            )

        # Verify parser accepts all primary commands cleanly
        parser = cli.build_parser()
        ns = parser.parse_args(
            ["--json", "loop", "--stream", "hb", "--interval", "1", "--count", "2"]
        )
        self.assertTrue(ns.json)
        self.assertEqual(ns.stream, "hb")
        self.assertEqual(ns.count, 2)

        from dapr_ledger.storage import encode_incident_cursor

        seen_inc: list[dict[str, str]] = []
        tok = encode_incident_cursor("2026-12-21T00:00:00Z", "inc-1")

        def _inc_spy(request: httpx2.Request) -> httpx2.Response:
            seen_inc.append(dict(request.url.params))
            return httpx2.Response(
                200,
                json={
                    "items": [],
                    "total": 0,
                    "limit": int(request.url.params.get("limit", "100")),
                    "offset": int(request.url.params.get("offset", "0")),
                    "cursor": request.url.params.get("cursor"),
                    "next_cursor": None,
                    "has_more": False,
                },
            )

        spy_tr = httpx2.MockTransport(_inc_spy)
        res_cur = await op_receiver(
            self.cfg,
            action="incidents",
            app_id="playground-producer",
            ledger_id="demo_ledger",
            stream="s1",
            halted=True,
            limit=5,
            cursor=tok,
            transport=spy_tr,
        )
        self.assertEqual(res_cur["cursor"], tok)
        self.assertEqual(
            seen_inc[-1],
            {
                "app_id": "playground-producer",
                "ledger_id": "demo_ledger",
                "stream_key": "s1",
                "halted": "true",
                "limit": "5",
                "offset": "0",
                "cursor": tok,
            },
        )
        await op_receiver(
            self.cfg, action="incidents", halted=False, limit=10, offset=2, transport=spy_tr
        )
        self.assertEqual(seen_inc[-1], {"halted": "false", "limit": "10", "offset": "2"})

        ns_inc = parser.parse_args(
            [
                "receiver",
                "incidents",
                "--filter-app-id",
                "playground-producer",
                "--filter-ledger-id",
                "demo_ledger",
                "--stream",
                "s1",
                "--halted",
                "true",
                "--limit",
                "15",
                "--offset",
                "0",
                "--cursor",
                tok,
            ]
        )
        self.assertEqual(ns_inc.filter_app_id, "playground-producer")
        self.assertEqual(ns_inc.filter_ledger_id, "demo_ledger")
        self.assertEqual(ns_inc.stream, "s1")
        self.assertEqual(ns_inc.halted, "true")
        self.assertEqual(ns_inc.limit, 15)
        self.assertEqual(ns_inc.offset, 0)
        self.assertEqual(ns_inc.cursor, tok)

        from unittest.mock import AsyncMock, patch

        with patch("ledger_cli.cli.op_receiver", new_callable=AsyncMock) as mock_op:
            mock_op.return_value = {"items": [], "total": 0}
            rc, _ = await cli._dispatch(ns_inc, self.cfg)
            self.assertEqual(rc, 0)
            mock_op.assert_awaited_once()
            self.assertEqual(mock_op.call_args.kwargs["halted"], True)
            self.assertEqual(mock_op.call_args.kwargs["cursor"], tok)
            self.assertEqual(mock_op.call_args.kwargs["stream"], "s1")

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

            rc, out = await cli.run_cli(
                [
                    "--json",
                    "verify-worm",
                    "--jsonl",
                    str(file_cp.checkpoints_path),
                    "--public-key",
                    str(self.pub_path),
                    "--allowlist-path",
                    str(allowlist_path),
                ],
                config=self.cfg,
            )
            self.assertEqual(rc, 0)
            self.assertTrue(out["valid"])
            self.assertEqual(out["total_records"], 2)

            # Corrupt WORM log -> exit code 2
            with file_cp.checkpoints_path.open("ab") as fh:
                fh.write(b"{broken-line\n")
            rc_bad, out_bad = await cli.run_cli(
                [
                    "--json",
                    "verify-worm",
                    "--jsonl",
                    str(file_cp.checkpoints_path),
                    "--public-key",
                    str(self.pub_path),
                    "--allowlist-path",
                    str(allowlist_path),
                ],
                config=self.cfg,
            )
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
                        "eh"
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
            self.assertEqual(diff_res["report"]["status"], "rollback_detected")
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
                    inc_page = await receiver.list_incidents(limit=100)
                    return httpx2.Response(200, json=inc_page.model_dump(mode="json"))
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
        with self.assertRaises(ValueError):
            CliConfig(app_id="bad/app")
        with self.assertRaises(ValueError):
            CliConfig(ledger_id="../escape")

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

        # Finding 7: invalid dry_run / restore+cutover_to combinations fail closed before I/O
        with self.assertRaises(ValueError):
            await op_reconcile(self.cfg, stream="s1", cutover_to="s2", dry_run=True, transport=tr)
        with self.assertRaises(ValueError):
            await op_reconcile(self.cfg, stream="s1", restore=False, dry_run=True, transport=tr)
        with self.assertRaises(ValueError):
            await op_reconcile(self.cfg, stream="s1", restore=True, cutover_to="s2", transport=tr)
        self.assertEqual(seen_requests, [])

    async def test_f5_fetch_worm_from_receiver_cursor_tamper_and_incidents_limit(self) -> None:
        from dapr_ledger import LocalPemKeyResolver, Reconciler
        from dapr_ledger.models import (
            LedgerEntryAppendedEvent,
            LedgerEntryData,
            SecurityIncident,
            StreamCursor,
        )
        from dapr_ledger.receiver_client import CheckpointReceiverClient
        from dapr_ledger.testing import InMemoryLedgerStorage

        for idx in range(1, 3):
            res = await op_append(
                self.cfg,
                stream="f5-s1",
                payload={"i": idx},
                actor="ops",
                notes=f"v{idx}",
                transport=self.dapr.transport(),
            )
            ev = await op_read(self.cfg, stream="f5-s1", transport=self.dapr.transport())

            entry_data = LedgerEntryData.model_validate(ev["entry"])
            event = LedgerEntryAppendedEvent(
                event_id=f"ev-f5-{idx}",
                entry=entry_data,
                entry_hash=res["entry_hash"],
                key_id=res["key_id"],
                algorithm=res["algorithm"],
                signature=res["signature"],
            )
            await self.receiver.handle_event(event.model_dump(mode="json"))

        cp1 = await self.cp_storage.get_checkpoint(self.cfg.app_id, self.cfg.ledger_id, "f5-s1", 1)
        cp2 = await self.cp_storage.get_checkpoint(self.cfg.app_id, self.cfg.ledger_id, "f5-s1", 2)
        real_cur, _ = await self.cp_storage.get_cursor(self.cfg.app_id, self.cfg.ledger_id, "f5-s1")
        assert cp1 is not None and cp2 is not None and real_cur is not None

        inc = SecurityIncident(
            incident_id="inc-f5",
            app_id=self.cfg.app_id,
            ledger_id=self.cfg.ledger_id,
            stream_key="f5-s1",
            reason="stream_halted:fork_detected:v2",
            version=2,
            halted=True,
            detected_at="2026-01-01T00:00:00Z",
            raw_event={},
        )

        last_calls: list[tuple[str, str]] = []

        async def _run_case(cur_override: StreamCursor | None, cur_status: int = 200):
            calls: list[tuple[str, str]] = []
            nonlocal last_calls
            last_calls = calls

            async def _handler(request: httpx2.Request) -> httpx2.Response:
                p = request.url.path
                calls.append((p, str(request.url.query)))
                if p == f"/checkpoints/{self.cfg.app_id}/{self.cfg.ledger_id}/f5-s1":
                    if cur_status != 200 or cur_override is None:
                        return httpx2.Response(cur_status)
                    return httpx2.Response(200, json=cur_override.model_dump(mode="json"))
                if p == f"/checkpoints/{self.cfg.app_id}/{self.cfg.ledger_id}/f5-s1/1":
                    return httpx2.Response(200, json=cp1.model_dump(mode="json"))
                if p == f"/checkpoints/{self.cfg.app_id}/{self.cfg.ledger_id}/f5-s1/2":
                    return httpx2.Response(200, json=cp2.model_dump(mode="json"))
                if p == "/incidents":
                    return httpx2.Response(
                        200,
                        json={
                            "items": [inc.model_dump(mode="json")],
                            "total": 1,
                            "limit": 1000,
                            "offset": 0,
                            "has_more": False,
                        },
                    )
                return httpx2.Response(404)

            async with CheckpointReceiverClient(
                self.cfg.receiver_url,
                actor=self.cfg.receiver_actor,
                transport=httpx2.MockTransport(_handler),
            ) as reader:
                loaded = await Reconciler(
                    app_id=self.cfg.app_id,
                    producer_storage=InMemoryLedgerStorage(),
                    worm_reader=reader,
                    key_resolver=LocalPemKeyResolver(key_path=self.pub_path),
                ).inspect(self.cfg.ledger_id, "f5-s1")
            if loaded.report.missing_worm_versions:
                raise LedgerTamperedError(
                    "f5-s1",
                    [f"missing_worm_checkpoint:v{v}" for v in loaded.report.missing_worm_versions],
                )
            return loaded.worm_records, loaded.cursor, loaded.halt_incident, calls

        # 1. Deleted cursor (404) recovers v1..v2, halt incident, queries halted=true&limit=1000
        w404, c404, h404, calls404 = await _run_case(None, cur_status=404)
        self.assertEqual([r.entry.version for r in w404], [1, 2])
        assert c404 is not None
        self.assertEqual(c404.status, "halted")
        self.assertEqual(c404.last_version, 2)
        self.assertIsNotNone(h404)
        self.assertTrue(
            any(p == "/incidents" and "halted=true" in q and "limit=1000" in q for p, q in calls404)
        )

        # 2. Synthetic halted cursor (last_version=0) still recovers v1..v2
        w0, _, _, _ = await _run_case(real_cur.model_copy(update={"last_version": 0}))
        self.assertEqual([r.entry.version for r in w0], [1, 2])

        # 3. Downgraded cursor (last_version=1) probes forward to v2
        w1, _, _, _ = await _run_case(real_cur.model_copy(update={"last_version": 1}))
        self.assertEqual([r.entry.version for r in w1], [1, 2])

        # 4. Raised cursor (start_version=2) backfills v1
        w2, _, _, _ = await _run_case(real_cur.model_copy(update={"start_version": 2}))
        self.assertEqual([r.entry.version for r in w2], [1, 2])

        # 5. Inflated cursor (last_version=10**9) fails closed in O(1) requests
        with self.assertRaises(LedgerTamperedError):
            await _run_case(real_cur.model_copy(update={"last_version": 1_000_000_000}))
        self.assertLessEqual(len(last_calls), 8)

    async def test_f8_cli_segments_token_clear_raw_errors_and_readonly_reconcile(self) -> None:
        import os

        from dapr_ledger.errors import StorageUnavailableError

        from ledger_cli.attacks import _open_dapr_http
        from ledger_cli.client import open_ledger_context

        for kw in ({"statestore": ".."}, {"pubsub": "a\\b"}, {"topic": "."}):
            with self.assertRaises(ValueError):
                CliConfig(**kw)  # type: ignore[arg-type]

        # Clearing api_token (None) must NOT inherit DAPR_API_TOKEN from os.environ
        seen_headers: list[dict[str, str]] = []

        def _cap_handler(request: httpx2.Request) -> httpx2.Response:
            seen_headers.append({k.lower(): v for k, v in request.headers.items()})
            return httpx2.Response(204)

        prev_tok = os.environ.get("DAPR_API_TOKEN")
        os.environ["DAPR_API_TOKEN"] = "env-secret-should-not-leak"
        try:
            cfg_no_tok = CliConfig(key_path=self.cfg.key_path, dapr_api_token=None)
            async with open_ledger_context(
                cfg_no_tok, transport=httpx2.MockTransport(_cap_handler)
            ) as ctx:
                await ctx.storage.get_latest(cfg_no_tok.ledger_id, "s1")
            self.assertTrue(seen_headers)
            self.assertNotIn("dapr-api-token", seen_headers[0])
        finally:
            if prev_tok is None:
                os.environ.pop("DAPR_API_TOKEN", None)
            else:
                os.environ["DAPR_API_TOKEN"] = prev_tok

        # DaprHttpClient.state_get surfaces empty-body 401/500 instead of returning (None, None)
        def _err_handler(request: httpx2.Request) -> httpx2.Response:
            if request.url.path.endswith("/unauth"):
                return httpx2.Response(401, content=b"")
            return httpx2.Response(204, content=b"")

        async with _open_dapr_http(self.cfg, transport=httpx2.MockTransport(_err_handler)) as raw:
            self.assertEqual(
                await raw.state_get(
                    self.cfg.statestore,
                    "missing",
                    consistency=None,
                    metadata={"partitionKey": self.cfg.ledger_id},
                ),
                (None, None),
            )
            with self.assertRaises(StorageUnavailableError):
                await raw.state_get(
                    self.cfg.statestore,
                    "unauth",
                    consistency=None,
                    metadata={"partitionKey": self.cfg.ledger_id},
                )

        # Read-only op_reconcile with public_key does not require/touch key_path or export path
        with tempfile.TemporaryDirectory() as ro_tmp:
            missing_dir_key = Path(ro_tmp) / "no-such-dir" / "signer.pem"
            missing_export = Path(ro_tmp) / "no-such-dir" / "signer.pub.pem"
            worm_jsonl = Path(ro_tmp) / "empty.jsonl"
            worm_jsonl.write_text("", encoding="utf-8")
            ro_cfg = CliConfig(key_path=missing_dir_key, public_key_export_path=missing_export)
            ro_res = await op_reconcile(
                ro_cfg,
                stream="ro-empty",
                worm_jsonl=worm_jsonl,
                public_key=self.pub_path,
                transport=httpx2.MockTransport(lambda _r: httpx2.Response(204)),
            )
            self.assertEqual(ro_res["report"]["status"], "empty")
            self.assertFalse(missing_dir_key.exists())
            self.assertFalse(missing_export.exists())

    async def test_f9_verify_worm_allowlist_order_and_context_cleanup(self) -> None:
        from unittest.mock import patch

        from ledger_cli import cli
        from ledger_cli.client import open_ledger_context

        # 1. Missing allowlist fails before AzureKeyVaultKeyResolver is instantiated
        with (
            patch("dapr_ledger.azure.AzureKeyVaultKeyResolver") as mock_kv,
            self.assertRaises((OSError, ValueError)),
        ):
            await cli.run_cli(
                [
                    "verify-worm",
                    "--jsonl",
                    "dummy.jsonl",
                    "--key-vault-allowed-hosts",
                    "vault.vault.azure.net",
                    "--allowlist-path",
                    "/nonexistent/allowlist.json",
                ]
            )
        mock_kv.assert_not_called()

        # 2. open_ledger_context closes storage even when publisher.close raises
        closed: list[str] = []

        from dapr_ledger import DaprEventPublisher, DaprStateLedgerStorage

        async def _fail_pub_close(_self: Any) -> None:
            closed.append("pub")
            raise RuntimeError("pub close boom")

        async def _track_store_close(_self: Any) -> None:
            closed.append("store")

        with (
            patch.object(DaprEventPublisher, "close", new=_fail_pub_close),
            patch.object(DaprStateLedgerStorage, "close", new=_track_store_close),
            self.assertRaisesRegex(RuntimeError, "pub close boom"),
        ):
            async with open_ledger_context(self.cfg, transport=self.dapr.transport()):
                pass
        self.assertEqual(closed, ["pub", "store"])

    async def test_f11_verify_empty_stream_finite_floats_and_offline_cli_args(self) -> None:
        import os

        from ledger_cli import cli
        from ledger_cli.client import op_loop, op_verify

        # 1. op_verify(stream="") does not silently treat empty stream as whole-ledger verify
        with self.assertRaises(ValueError):
            await op_verify(self.cfg, stream="", transport=self.dapr.transport())

        # 2. Non-finite or <= 0 timeout_seconds and non-finite/negative interval rejected
        for bad_to in (0.0, -1.0, float("nan"), float("inf"), True):
            with self.assertRaises(ValueError):
                CliConfig(key_path=self.cfg.key_path, timeout_seconds=bad_to)
        for bad_iv in (-1.0, float("nan"), float("inf"), True):
            with self.assertRaises(ValueError):
                await op_loop(
                    self.cfg,
                    stream="s1",
                    interval=bad_iv,
                    count=1,
                    actor="a",
                    notes="n",
                    payload_template={},
                    transport=self.dapr.transport(),
                )

        # 3. resolve_config overrides bad env vars, and verify-worm runs completely offline
        prev_port = os.environ.get("DAPR_HTTP_PORT")
        os.environ["DAPR_HTTP_PORT"] = "not-a-port"
        try:
            args_ov = cli.build_parser().parse_args(
                [
                    "--dapr-url",
                    "http://localhost:3500",
                    "--receiver-bearer-token",
                    "cli-tok",
                    "--receiver-entra-scope",
                    "api://rx/.default",
                    "--receiver-roles",
                    "Ledger.Reader",
                    "key-info",
                ]
            )
            cfg_ov = cli.resolve_config(args_ov)
            self.assertEqual(cfg_ov.dapr_http_url, "http://localhost:3500")
            self.assertEqual(cfg_ov.receiver_bearer_token, "cli-tok")
            self.assertEqual(cfg_ov.receiver_entra_scope, "api://rx/.default")
            self.assertEqual(cfg_ov.receiver_roles, "Ledger.Reader")

            with tempfile.TemporaryDirectory() as wtmp:
                empty_jsonl = Path(wtmp) / "empty.jsonl"
                empty_jsonl.write_text("", encoding="utf-8")
                rc = await asyncio.to_thread(
                    cli.main,
                    [
                        "verify-worm",
                        "--jsonl",
                        str(empty_jsonl),
                        "--public-key",
                        str(self.pub_path),
                    ],
                )
                self.assertEqual(rc, 0)
        finally:
            if prev_port is None:
                os.environ.pop("DAPR_HTTP_PORT", None)
            else:
                os.environ["DAPR_HTTP_PORT"] = prev_port

    async def test_attack_helpers_and_validation_edges(self) -> None:
        from ledger_cli.attacks import AttackResult, _state_item
        from ledger_cli.client import op_append

        tr = self.dapr.transport()
        res = AttackResult(
            scenario="demo",
            stream="s1",
            expected_outcome="halt",
            details={"ok": True},
        )
        self.assertEqual(res.to_dict()["scenario"], "demo")
        self.assertEqual(_state_item("k1", {"v": 1}), [{"key": "k1", "value": {"v": 1}}])

        with self.assertRaisesRegex(ValueError, "has no head"):
            await attack_tamper_storage(self.cfg, stream="missing", transport=tr)
        with self.assertRaisesRegex(ValueError, "has no head"):
            await attack_rollback_storage(self.cfg, stream="missing", transport=tr)

        await op_append(
            self.cfg,
            stream="edge-s",
            payload={"step": 1},
            actor="alice",
            notes="init",
            transport=tr,
        )
        with self.assertRaisesRegex(ValueError, "not found"):
            await attack_tamper_storage(self.cfg, stream="edge-s", version=99, transport=tr)

        from ledger_cli.attacks import _next_entry_fields

        self.assertEqual(_next_entry_fields(None, version_override=None), (1, None))
        self.assertEqual(_next_entry_fields(None, version_override=1), (1, None))
        self.assertEqual(_next_entry_fields(None, version_override=3), (3, "f" * 64))
        self.assertEqual(
            _next_entry_fields(
                {"version": 2, "entry_hash": "h2", "prev_hash": "h1"}, version_override=3
            ),
            (3, "h2"),
        )
        self.assertEqual(
            _next_entry_fields(
                {"version": 2, "entry_hash": "h2", "prev_hash": "h1"}, version_override=2
            ),
            (2, "h1"),
        )
        tamper_res = await attack_tamper_storage(
            self.cfg, stream="edge-s", version=1, payload={"override": True}, transport=tr
        )
        self.assertEqual(tamper_res.details["mutated_payload"], {"override": True})
        from dapr_ledger.dapr_state import state_entry_key

        self.dapr.items[state_entry_key(self.cfg.ledger_id, "edge-s", 1)] = ({"bad": 1}, 1)
        with self.assertRaisesRegex(ValueError, "is corrupted"):
            await attack_tamper_storage(self.cfg, stream="edge-s", version=1, transport=tr)
        await op_append(
            self.cfg, stream="edge-rb", payload={"step": 1}, actor="alice", notes="1", transport=tr
        )
        await op_append(
            self.cfg, stream="edge-rb", payload={"step": 2}, actor="alice", notes="2", transport=tr
        )
        del self.dapr.items[state_entry_key(self.cfg.ledger_id, "edge-rb", 1)]
        with self.assertRaisesRegex(ValueError, "missing in Dapr state store"):
            await attack_rollback_storage(self.cfg, stream="edge-rb", to_version=1, transport=tr)
        with self.assertRaisesRegex(ValueError, "to_version must be between"):
            await attack_rollback_storage(self.cfg, stream="edge-s", to_version=1, transport=tr)

    async def test_verify_worm_and_reconcile_allow_chain_reset_cli(self) -> None:
        from dapr_ledger import AllowlistPolicy, Ledger
        from dapr_ledger.models import AllowlistConfig, AppAllowlistEntry
        from dapr_ledger.testing import InMemoryEventPublisher, InMemoryLedgerStorage

        prod = InMemoryLedgerStorage()
        pub = InMemoryEventPublisher()
        reset_policy = AllowlistPolicy(
            AllowlistConfig(
                apps={
                    self.cfg.app_id: AppAllowlistEntry(
                        ledgers=[self.cfg.ledger_id],
                        chain_reset_ledgers=[self.cfg.ledger_id],
                        key_ids=[self.signer.key_id],
                    )
                }
            )
        )
        rx = CheckpointReceiver(
            storage=self.cp_storage,
            key_resolver=LocalPemKeyResolver(
                inline_pems={self.signer.key_id: self.signer.public_pem}
            ),
            policy=reset_policy,
        )
        ldg = Ledger(
            app_id=self.cfg.app_id,
            ledger_id=self.cfg.ledger_id,
            stream_key="stream_key",
            storage=prod,
            signer=self.signer,
            publisher=pub,
            key_resolver=LocalPemKeyResolver(
                inline_pems={self.signer.key_id: self.signer.public_pem}
            ),
            on_tamper="continue",
        )
        await ldg.append({"stream_key": "cli-rst", "v": 1}, actor="a", notes="v1")
        await ldg.flush()
        prod.docs[self.cfg.ledger_id][0]["notes"] = "tampered"
        await ldg.append({"stream_key": "cli-rst", "v": 2}, actor="a", notes="v2-reset")
        await ldg.flush()
        for _, ev in pub.records:
            await rx.handle_event(ev.model_dump(mode="json"))

        c1 = await self.cp_storage.get_checkpoint(self.cfg.app_id, self.cfg.ledger_id, "cli-rst", 1)
        c2 = await self.cp_storage.get_checkpoint(self.cfg.app_id, self.cfg.ledger_id, "cli-rst", 2)
        assert c1 is not None and c2 is not None
        self.assertTrue(c2.chain_reset)
        worm_path = Path(self._tmp.name) / "cli_reset.jsonl"
        worm_path.write_text(
            c1.model_dump_json() + "\n" + c2.model_dump_json() + "\n", encoding="utf-8"
        )
        rc_ok, vw_res = await cli.run_cli(
            [
                "verify-worm",
                "--jsonl",
                str(worm_path),
                "--public-key",
                str(self.pub_path),
            ],
            config=self.cfg,
        )
        self.assertEqual(rc_ok, 0)
        self.assertTrue(vw_res["valid"])

        rec_res = await op_reconcile(
            self.cfg,
            stream="cli-rst",
            worm_jsonl=worm_path,
            public_key=self.pub_path,
            restore=True,
            transport=self.dapr.transport(),
        )
        self.assertEqual(rec_res["restore"]["restored_versions"], [1, 2])

        cut_res = await op_reconcile(
            self.cfg,
            stream="cli-rst",
            worm_jsonl=worm_path,
            public_key=self.pub_path,
            cutover_to="cli-rst-epoch2",
            transport=self.dapr.transport(),
        )
        self.assertEqual(cut_res["cutover"]["new_stream_key"], "cli-rst-epoch2")
        self.assertEqual(cut_res["cutover"]["anchored_from_version"], 2)

    async def test_f6_reconcile_jsonl_loads_halts_blocks_halted_restore_and_exits_2(self) -> None:
        from unittest.mock import AsyncMock, patch

        from dapr_ledger.models import CheckpointRecord, LedgerEntryData, SecurityIncident
        from dapr_ledger.verification import compute_checkpoint_hash

        doc = await op_append(
            self.cfg,
            stream="h-s1",
            payload={"x": 1},
            actor="u",
            notes="n1",
            transport=self.dapr.transport(),
        )
        entry = LedgerEntryData(
            app_id=doc["app_id"],
            ledger_id=doc["ledger_id"],
            ledger_module_version=doc["ledger_module_version"],
            stream_key=doc["stream_key"],
            version=doc["version"],
            schema_version=doc.get("schema_version", 0),
            actor=doc["actor"],
            notes=doc["notes"],
            timestamp=doc["timestamp"],
            prev_hash=doc.get("prev_hash"),
            payload=doc["payload"],
        )
        cp_hash = compute_checkpoint_hash(
            entry_hash=doc["entry_hash"],
            prev_checkpoint_hash=None,
            start_version=1,
            key_id=doc["key_id"],
            algorithm=doc["algorithm"],
            signature=doc["signature"],
        )
        cp1 = CheckpointRecord(
            entry=entry,
            entry_hash=doc["entry_hash"],
            key_id=doc["key_id"],
            algorithm=doc["algorithm"],
            signature=doc["signature"],
            start_version=1,
            prev_checkpoint_hash=None,
            checkpoint_hash=cp_hash,
            accepted_at="2026-12-18T00:00:00Z",
        )
        halt_inc = SecurityIncident(
            incident_id="inc-h1",
            detected_at="2026-12-18T00:00:01Z",
            reason="fork_detected:v1",
            app_id=self.cfg.app_id,
            ledger_id=self.cfg.ledger_id,
            stream_key="h-s1",
            version=1,
            halted=True,
            raw_event={},
        )
        base_dir = Path(self._tmp.name) / "f6_worm"
        base_dir.mkdir()
        cp_path = base_dir / "checkpoints.jsonl"
        inc_path = base_dir / "incidents.jsonl"
        cp_path.write_text(cp1.model_dump_json() + "\n", encoding="utf-8")
        inc_path.write_text(halt_inc.model_dump_json() + "\n", encoding="utf-8")

        res = await op_reconcile(
            self.cfg,
            stream="h-s1",
            worm_jsonl=cp_path,
            public_key=self.pub_path,
            transport=self.dapr.transport(),
        )
        self.assertEqual(res["report"]["cursor_status"], "halted")
        self.assertEqual(res["report"]["recommended_action"], "cutover_new_epoch")
        self.assertEqual(res["report"]["halt_incident_id"], "inc-h1")

        # Halted stream with in-sync producer must return exit code 2 unless cutover_to is given
        with patch("ledger_cli.cli.op_reconcile", new=AsyncMock(return_value=res)):
            rc_halted, _ = await cli.run_cli(
                ["reconcile", "--stream", "h-s1", "--worm-jsonl", str(cp_path)],
                config=self.cfg,
            )
            self.assertEqual(rc_halted, 2)
            rc_cut, _ = await cli.run_cli(
                [
                    "reconcile",
                    "--stream",
                    "h-s1",
                    "--worm-jsonl",
                    str(cp_path),
                    "--cutover-to",
                    "h-s1-e2",
                ],
                config=self.cfg,
            )
            self.assertEqual(rc_cut, 0)

        # restore=True on halted stream must raise LedgerTamperedError
        with self.assertRaisesRegex(LedgerTamperedError, "stream_halted:"):
            await op_reconcile(
                self.cfg,
                stream="h-s1",
                worm_jsonl=cp_path,
                public_key=self.pub_path,
                restore=True,
                transport=self.dapr.transport(),
            )

        # cutover_to preserves halt_incident_id in cutover metadata
        cut_res = await op_reconcile(
            self.cfg,
            stream="h-s1",
            worm_jsonl=cp_path,
            public_key=self.pub_path,
            cutover_to="h-s1-e2",
            transport=self.dapr.transport(),
        )
        self.assertEqual(cut_res["cutover"]["new_stream_key"], "h-s1-e2")

        # Corrupted/gapped checkpoints.jsonl raises LedgerTamperedError
        bad_cp = base_dir / "bad_gap.jsonl"
        cp2 = cp1.model_copy(
            update={
                "entry": cp1.entry.model_copy(update={"version": 3}),
                "prev_checkpoint_hash": cp1.checkpoint_hash,
            }
        )
        bad_cp.write_text(cp1.model_dump_json() + "\n" + cp2.model_dump_json() + "\n")
        with self.assertRaisesRegex(LedgerTamperedError, "missing_worm_checkpoint:v2"):
            await op_reconcile(
                self.cfg,
                stream="h-s1",
                worm_jsonl=bad_cp,
                public_key=self.pub_path,
                transport=self.dapr.transport(),
            )

        # Cover op_receiver filter/error edges to keep client.py well above ratchet floor
        def rx_handler(request: httpx2.Request) -> httpx2.Response:
            return httpx2.Response(
                200, json={"items": [], "total": 0, "limit": 100, "offset": 0, "has_more": False}
            )

        rx_tr = httpx2.MockTransport(rx_handler)
        await op_receiver(
            self.cfg, action="checkpoints", app_id="a1", ledger_id="l1", transport=rx_tr
        )
        with self.assertRaises(ValueError):
            await op_receiver(self.cfg, action="cursor", transport=rx_tr)
        with self.assertRaises(ValueError):
            await op_receiver(
                self.cfg, action="checkpoint", stream="s1", version=0, transport=rx_tr
            )
        with self.assertRaises(ValueError):
            await op_receiver(
                self.cfg,
                action="bogus",  # type: ignore[arg-type]
                transport=rx_tr,
            )

        from ledger_cli.client import entry_to_dict

        self.assertEqual(entry_to_dict({"raw": 1}), {"raw": 1})
        loop_kw = {
            "stream": "s1",
            "interval": 0.0,
            "actor": "a",
            "notes": "n",
            "payload_template": {"k": 1},
        }
        with self.assertRaises(ValueError):
            await op_loop(self.cfg, **loop_kw, count=-1, transport=rx_tr)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            await op_loop(self.cfg, **loop_kw, count=1, attest_every=-1, transport=rx_tr)  # type: ignore[arg-type]
        ticks: list[dict[str, object]] = []
        loop_err = await op_loop(
            self.cfg,
            stream="s1",
            interval=0.001,
            actor="a",
            notes="n",
            payload_template={"k": 1},
            count=2,
            on_tick=ticks.append,
            transport=httpx2.MockTransport(lambda _r: httpx2.Response(503)),
        )
        self.assertEqual(len(loop_err["errors"]), 2)
        self.assertEqual(ticks[0]["event"], "error")
        from dapr_ledger.errors import StorageUnavailableError

        with self.assertRaises(StorageUnavailableError):
            await op_loop(
                self.cfg,
                **loop_kw,  # type: ignore[arg-type]
                count=1,
                stop_on_error=True,
                transport=httpx2.MockTransport(lambda _r: httpx2.Response(503)),
            )

    async def test_verify_worm_unsigned_cli(self) -> None:
        import json

        from dapr_ledger import Ledger, NoopSigner
        from dapr_ledger.testing import InMemoryLedgerStorage
        from dapr_ledger.worm_publisher import FileWormPublisher

        worm_path = Path(self._tmp.name) / "unsigned.jsonl"
        prod = InMemoryLedgerStorage()
        pub = FileWormPublisher(worm_path)
        ldg = Ledger(
            app_id=self.cfg.app_id,
            ledger_id=self.cfg.ledger_id,
            stream_key="stream_key",
            storage=prod,
            signer=NoopSigner(),
            publisher=pub,
        )
        await ldg.append({"stream_key": "u1", "x": 1}, actor="a", notes="v1")
        await ldg.flush()

        rc_ok, res_ok = await cli.run_cli(
            ["verify-worm", "--jsonl", str(worm_path), "--unsigned"],
            config=self.cfg,
        )
        self.assertEqual(rc_ok, 0)
        self.assertTrue(res_ok["valid"])

        with self.assertRaisesRegex(ValueError, "cannot be combined"):
            await cli.run_cli(
                [
                    "verify-worm",
                    "--jsonl",
                    str(worm_path),
                    "--unsigned",
                    "--public-key",
                    str(self.pub_path),
                ],
                config=self.cfg,
            )

        with self.assertRaisesRegex(ValueError, "cannot be combined"):
            await cli.run_cli(
                [
                    "verify-worm",
                    "--jsonl",
                    str(worm_path),
                    "--public-key",
                    str(self.pub_path),
                    "--key-vault-allowed-hosts",
                    "vault.vault.azure.net",
                ],
                config=self.cfg,
            )

        bad_path = Path(self._tmp.name) / "unsigned_bad.jsonl"
        raw_obj = json.loads(worm_path.read_text(encoding="utf-8").strip())
        raw_obj["entry"]["payload"]["x"] = 999
        bad_path.write_text(json.dumps(raw_obj) + "\n", encoding="utf-8")
        rc_bad, res_bad = await cli.run_cli(
            ["verify-worm", "--jsonl", str(bad_path), "--unsigned"],
            config=self.cfg,
        )
        self.assertEqual(rc_bad, 2)
        self.assertFalse(res_bad["valid"])

        # Missing key source raises ValueError; Azure Blob path closes owned resolver
        with self.assertRaisesRegex(ValueError, "required for verify-worm"):
            await cli.run_cli(["verify-worm", "--jsonl", str(worm_path)])

        from unittest.mock import AsyncMock, MagicMock, patch

        fake_resolver = MagicMock()
        fake_resolver.close = AsyncMock()
        fake_report = MagicMock(valid=True)
        fake_report.model_dump.return_value = {"valid": True}
        with (
            patch(
                "dapr_ledger.config.AzureKeyVaultResolverSpec.build",
                return_value=fake_resolver,
            ),
            patch(
                "ledger_cli.client.verify_worm_azure_blob",
                new=AsyncMock(return_value=fake_report),
            ),
        ):
            rc_az, res_az = await cli.run_cli(
                [
                    "verify-worm",
                    "--azure-account-url",
                    "https://acct.blob.core.windows.net",
                    "--key-vault-allowed-hosts",
                    "vault.vault.azure.net",
                ]
            )
        self.assertEqual(rc_az, 0)
        self.assertTrue(res_az["valid"])
        fake_resolver.close.assert_awaited_once()

        # Also cover resolver without close() in finally block
        with (
            patch(
                "dapr_ledger.config.AzureKeyVaultResolverSpec.build",
                return_value=object(),
            ),
            patch(
                "ledger_cli.client.verify_worm_azure_blob",
                new=AsyncMock(return_value=fake_report),
            ),
        ):
            rc_nc, _ = await cli.run_cli(
                [
                    "verify-worm",
                    "--azure-account-url",
                    "https://acct.blob.core.windows.net",
                    "--key-vault-allowed-hosts",
                    "vault.vault.azure.net",
                ]
            )
        self.assertEqual(rc_nc, 0)

    async def test_verify_worm_rejects_blank_key_vault_hosts(self) -> None:
        from unittest.mock import AsyncMock, MagicMock, patch

        from ledger_cli.client import op_verify_worm

        with self.assertRaisesRegex(ValueError, "must not be blank"):
            await op_verify_worm(
                jsonl=Path("unused.jsonl"),
                key_vault_allowed_hosts="   ,  ",
                unsigned=True,
            )

        # Injected key_vault_client_factory seam bypasses monkeypatching AzureKeyVaultResolverSpec
        seen_urls: list[str] = []
        fake_report = MagicMock(valid=True)
        fake_report.model_dump.return_value = {"valid": True}
        with patch(
            "ledger_cli.client.verify_worm_azure_blob",
            new=AsyncMock(return_value=fake_report),
        ):
            rc, res = await op_verify_worm(
                azure_account_url="https://acct.blob.core.windows.net",
                key_vault_allowed_hosts="vault.vault.azure.net",
                key_vault_client_factory=lambda url: seen_urls.append(url) or object(),
            )
        self.assertEqual(rc, 0)
        self.assertTrue(res["valid"])

        rc_ki, ki = await cli.run_cli(["key-info"], config=self.cfg)
        self.assertEqual(rc_ki, 0)
        self.assertIn("key_id", ki)

    async def test_verify_worm_dapr_state_end_to_end_and_cli_options(self) -> None:
        import os
        from unittest.mock import AsyncMock, patch

        from dapr_ledger import Ledger, NoopSigner
        from dapr_ledger.dapr_http import ENV_API_TOKEN
        from dapr_ledger.testing import InMemoryLedgerStorage
        from dapr_ledger.worm import DEFAULT_WORM_KEY_PREFIX, worm_state_key
        from dapr_ledger.worm_publisher import DaprStateWormPublisher

        from ledger_cli.client import op_verify_worm

        # 1. Signed direct-to-WORM events across two streams + allowlist
        sidecar = FakeDaprSidecar("worm-statestore")
        tr = sidecar.transport()
        pub = DaprStateWormPublisher(
            "worm-statestore",
            dapr_http_url="http://localhost:3500",
            api_token=None,
            transport=tr,
        )
        ldg = Ledger(
            app_id=self.cfg.app_id,
            ledger_id=self.cfg.ledger_id,
            stream_key="stream_key",
            storage=InMemoryLedgerStorage(),
            signer=self.signer,
            publisher=pub,
        )
        await ldg.append({"stream_key": "s1", "n": 1}, actor="a", notes="v1")
        await ldg.append({"stream_key": "s1", "n": 2}, actor="a", notes="v2")
        await ldg.append({"stream_key": "s2", "n": 1}, actor="a", notes="v1")
        await ldg.flush()
        await pub.close()

        allowlist = AllowlistConfig(
            apps={
                self.cfg.app_id: AppAllowlistEntry(
                    ledgers=[self.cfg.ledger_id],
                    key_ids=[self.signer.key_id],
                )
            }
        )
        allowlist_path = Path(self._tmp.name) / "dapr_allowlist.json"
        allowlist_path.write_text(allowlist.model_dump_json(), encoding="utf-8")

        rc, out = await op_verify_worm(
            dapr_worm_statestore="worm-statestore",
            dapr_http_url="http://localhost:3500",
            dapr_api_token=None,
            app_id=self.cfg.app_id,
            ledger_id=self.cfg.ledger_id,
            stream_keys=["s1", "s2", "s1"],
            public_key=self.pub_path,
            allowlist_path=allowlist_path,
            dapr_transport=tr,
        )
        self.assertEqual(rc, 0)
        self.assertTrue(out["valid"])
        self.assertEqual(out["total_streams"], 2)
        self.assertEqual(out["total_records"], 3)

        # Single stream via backward-compatible stream_key parameter
        rc_one, out_one = await op_verify_worm(
            dapr_worm_statestore="worm-statestore",
            dapr_http_url="http://localhost:3500",
            dapr_api_token=None,
            app_id=self.cfg.app_id,
            ledger_id=self.cfg.ledger_id,
            stream_key="s1",
            public_key=self.pub_path,
            dapr_transport=tr,
        )
        self.assertEqual(rc_one, 0)
        self.assertEqual(out_one["total_streams"], 1)
        self.assertEqual(out_one["total_records"], 2)

        # 2. Unsigned direct-to-WORM -> valid, then mutate payload -> exit 2
        unsigned_sidecar = FakeDaprSidecar("worm-statestore")
        u_tr = unsigned_sidecar.transport()
        u_pub = DaprStateWormPublisher(
            "worm-statestore",
            dapr_http_url="http://localhost:3500",
            api_token=None,
            transport=u_tr,
        )
        u_ldg = Ledger(
            app_id=self.cfg.app_id,
            ledger_id=self.cfg.ledger_id,
            stream_key="stream_key",
            storage=InMemoryLedgerStorage(),
            signer=NoopSigner(),
            publisher=u_pub,
        )
        await u_ldg.append({"stream_key": "u1", "x": 1}, actor="a", notes="v1")
        await u_ldg.flush()
        await u_pub.close()

        rc_u, out_u = await op_verify_worm(
            dapr_worm_statestore="worm-statestore",
            dapr_http_url="http://localhost:3500",
            dapr_api_token=None,
            app_id=self.cfg.app_id,
            ledger_id=self.cfg.ledger_id,
            stream_keys=["u1"],
            unsigned=True,
            dapr_transport=u_tr,
        )
        self.assertEqual(rc_u, 0)
        self.assertTrue(out_u["valid"])

        u_key = worm_state_key(
            DEFAULT_WORM_KEY_PREFIX, self.cfg.app_id, self.cfg.ledger_id, "u1", 1
        )
        u_val, u_etag = unsigned_sidecar.items[u_key]
        u_val["entry"]["payload"]["x"] = 999
        unsigned_sidecar.items[u_key] = (u_val, u_etag)
        rc_ubad, out_ubad = await op_verify_worm(
            dapr_worm_statestore="worm-statestore",
            dapr_http_url="http://localhost:3500",
            dapr_api_token=None,
            app_id=self.cfg.app_id,
            ledger_id=self.cfg.ledger_id,
            stream_keys=["u1"],
            unsigned=True,
            dapr_transport=u_tr,
        )
        self.assertEqual(rc_ubad, 2)
        self.assertFalse(out_ubad["valid"])

        # 3. Custom and empty worm_key_prefix
        for prefix in ("custom", ""):
            p_sidecar = FakeDaprSidecar("worm-statestore")
            p_tr = p_sidecar.transport()
            p_pub = DaprStateWormPublisher(
                "worm-statestore",
                dapr_http_url="http://localhost:3500",
                api_token=None,
                key_prefix=prefix,
                transport=p_tr,
            )
            p_ldg = Ledger(
                app_id=self.cfg.app_id,
                ledger_id=self.cfg.ledger_id,
                stream_key="stream_key",
                storage=InMemoryLedgerStorage(),
                signer=self.signer,
                publisher=p_pub,
            )
            await p_ldg.append({"stream_key": "p1", "ok": True}, actor="a", notes="v1")
            await p_ldg.flush()
            await p_pub.close()

            rc_p, out_p = await op_verify_worm(
                dapr_worm_statestore="worm-statestore",
                worm_key_prefix=prefix,
                dapr_http_url="http://localhost:3500",
                dapr_api_token=None,
                app_id=self.cfg.app_id,
                ledger_id=self.cfg.ledger_id,
                stream_keys=["p1"],
                public_key=self.pub_path,
                dapr_transport=p_tr,
            )
            self.assertEqual(rc_p, 0)
            self.assertTrue(out_p["valid"])

        # 4. CLI parsing and option precedence
        spy = AsyncMock(return_value=(0, {"valid": True}))
        with patch("ledger_cli.cli.op_verify_worm", new=spy):
            # --filter-app-id / --filter-ledger-id win over globals, config, and env
            await cli.run_cli(
                [
                    "--app-id",
                    "global-app",
                    "--ledger-id",
                    "global_ledger",
                    "--dapr-url",
                    "http://dapr.local:3500/",
                    "--dapr-api-token",
                    "",
                    "--timeout",
                    "9.5",
                    "verify-worm",
                    "--dapr-worm-statestore",
                    "worm-store",
                    "--worm-key-prefix",
                    "custom",
                    "--filter-app-id",
                    "filter-app",
                    "--filter-ledger-id",
                    "filter_ledger",
                    "--stream",
                    "s1",
                    "--stream",
                    "s2",
                    "--unsigned",
                ],
                config=self.cfg,
            )
            kw = spy.call_args.kwargs
            self.assertEqual(kw["dapr_worm_statestore"], "worm-store")
            self.assertEqual(kw["worm_key_prefix"], "custom")
            self.assertEqual(kw["dapr_http_url"], "http://dapr.local:3500")
            self.assertIsNone(kw["dapr_api_token"])
            self.assertEqual(kw["timeout_seconds"], 9.5)
            self.assertEqual(kw["app_id"], "filter-app")
            self.assertEqual(kw["ledger_id"], "filter_ledger")
            self.assertEqual(kw["stream_keys"], ["s1", "s2"])

            # Fallback to config when no filter/global flags given
            await cli.run_cli(
                [
                    "verify-worm",
                    "--dapr-worm-statestore",
                    "worm-store",
                    "--stream",
                    "s1",
                    "--unsigned",
                ],
                config=self.cfg,
            )
            kw_cfg = spy.call_args.kwargs
            self.assertEqual(kw_cfg["app_id"], self.cfg.app_id)
            self.assertEqual(kw_cfg["ledger_id"], self.cfg.ledger_id)
            self.assertEqual(kw_cfg["dapr_http_url"], self.cfg.dapr_http_url)
            self.assertEqual(kw_cfg["dapr_api_token"], self.cfg.dapr_api_token)
            self.assertEqual(kw_cfg["timeout_seconds"], self.cfg.timeout_seconds)

            # Fallback to env when config=None (preserving empty WORM_KEY_PREFIX="")
            env_patch = {
                "DAPR_APP_ID": "env-app",
                "LEDGER_ID": "env_ledger",
                "WORM_KEY_PREFIX": "",
                "DAPR_TIMEOUT_SECONDS": "12.0",
            }
            with patch.dict(os.environ, env_patch, clear=False):
                await cli.run_cli(
                    [
                        "verify-worm",
                        "--dapr-worm-statestore",
                        "worm-store",
                        "--stream",
                        "s1",
                        "--unsigned",
                    ]
                )
            kw_env = spy.call_args.kwargs
            self.assertEqual(kw_env["app_id"], "env-app")
            self.assertEqual(kw_env["ledger_id"], "env_ledger")
            self.assertEqual(kw_env["worm_key_prefix"], "")
            self.assertEqual(kw_env["timeout_seconds"], 12.0)
            self.assertIs(kw_env["dapr_api_token"], ENV_API_TOKEN)

        # 5. Fail-closed validation errors
        with self.assertRaisesRegex(ValueError, "Invalid Dapr dapr_worm_statestore"):
            await op_verify_worm(
                dapr_worm_statestore="..",
                app_id="a",
                ledger_id="l",
                stream_keys=["s1"],
                unsigned=True,
            )
        for bad_to in (0.0, float("nan")):
            with self.assertRaisesRegex(ValueError, "timeout_seconds must be finite"):
                await op_verify_worm(
                    dapr_worm_statestore="worm-store",
                    app_id="a",
                    ledger_id="l",
                    stream_keys=["s1"],
                    timeout_seconds=bad_to,
                    unsigned=True,
                )
        with self.assertRaisesRegex(ValueError, "requires --filter-app-id"):
            await op_verify_worm(
                dapr_worm_statestore="worm-store",
                ledger_id="l",
                stream_keys=["s1"],
                unsigned=True,
            )
        with self.assertRaisesRegex(ValueError, "requires --filter-ledger-id"):
            await op_verify_worm(
                dapr_worm_statestore="worm-store",
                app_id="a",
                stream_keys=["s1"],
                unsigned=True,
            )
        with self.assertRaisesRegex(ValueError, "requires at least one --stream"):
            await op_verify_worm(
                dapr_worm_statestore="worm-store",
                app_id="a",
                ledger_id="l",
                unsigned=True,
            )
        with self.assertRaisesRegex(ValueError, "Multiple --stream values"):
            await op_verify_worm(
                jsonl=Path("unused.jsonl"),
                stream_keys=["s1", "s2"],
                unsigned=True,
            )

        # AzureKeyVaultKeyResolver must NOT be instantiated when validation fails
        with (
            patch("dapr_ledger.azure.AzureKeyVaultKeyResolver") as mock_kv,
            self.assertRaisesRegex(ValueError, "requires at least one --stream"),
        ):
            await op_verify_worm(
                dapr_worm_statestore="worm-store",
                app_id="a",
                ledger_id="l",
                key_vault_allowed_hosts="vault.vault.azure.net",
            )
        mock_kv.assert_not_called()

    async def test_verify_worm_dapr_state_rejects_missing_streams(self) -> None:
        from dapr_ledger import Ledger
        from dapr_ledger.testing import InMemoryLedgerStorage
        from dapr_ledger.worm import DEFAULT_WORM_KEY_PREFIX, worm_state_key
        from dapr_ledger.worm_publisher import DaprStateWormPublisher

        from ledger_cli.client import op_verify_worm

        # 1. Empty state store returns exit 2 with no_worm_records_found
        empty_tr = httpx2.MockTransport(lambda _r: httpx2.Response(204))
        rc_empty, out_empty = await op_verify_worm(
            dapr_worm_statestore="worm-statestore",
            dapr_http_url="http://localhost:3500",
            dapr_api_token=None,
            app_id=self.cfg.app_id,
            ledger_id=self.cfg.ledger_id,
            stream_keys=["typo"],
            public_key=self.pub_path,
            dapr_transport=empty_tr,
        )
        self.assertEqual(rc_empty, 2)
        self.assertFalse(out_empty["valid"])
        self.assertEqual(out_empty["total_records"], 0)
        self.assertEqual(out_empty["total_streams"], 1)
        self.assertFalse(out_empty["streams"][0]["valid"])
        self.assertEqual(
            out_empty["streams"][0]["issues"][0]["reasons"],
            ["no_worm_records_found"],
        )

        # 2. Populated store: valid stream cannot hide a mistyped second stream
        sidecar = FakeDaprSidecar("worm-statestore")
        tr = sidecar.transport()
        pub = DaprStateWormPublisher(
            "worm-statestore",
            dapr_http_url="http://localhost:3500",
            api_token=None,
            transport=tr,
        )
        ldg = Ledger(
            app_id=self.cfg.app_id,
            ledger_id=self.cfg.ledger_id,
            stream_key="stream_key",
            storage=InMemoryLedgerStorage(),
            signer=self.signer,
            publisher=pub,
        )
        await ldg.append({"stream_key": "s1", "n": 1}, actor="a", notes="v1")
        await ldg.append({"stream_key": "s1", "n": 2}, actor="a", notes="v2")
        await ldg.flush()
        await pub.close()

        rc_mix, out_mix = await op_verify_worm(
            dapr_worm_statestore="worm-statestore",
            dapr_http_url="http://localhost:3500",
            dapr_api_token=None,
            app_id=self.cfg.app_id,
            ledger_id=self.cfg.ledger_id,
            stream_keys=["s1", "typo"],
            public_key=self.pub_path,
            dapr_transport=tr,
        )
        self.assertEqual(rc_mix, 2)
        self.assertFalse(out_mix["valid"])
        self.assertEqual(out_mix["total_records"], 2)
        self.assertEqual(out_mix["total_streams"], 2)
        by_sk = {s["stream_key"]: s for s in out_mix["streams"]}
        self.assertTrue(by_sk["s1"]["valid"])
        self.assertFalse(by_sk["typo"]["valid"])
        self.assertEqual(by_sk["typo"]["record_count"], 0)
        self.assertEqual(by_sk["typo"]["issues"][0]["reasons"], ["no_worm_records_found"])

        # 3. Stream starting above v1 fails without start pin and passes with allowlist pin
        hi_sidecar = FakeDaprSidecar("worm-statestore")
        hi_sidecar.items = dict(sidecar.items)
        v1_key = worm_state_key(
            DEFAULT_WORM_KEY_PREFIX, self.cfg.app_id, self.cfg.ledger_id, "s1", 1
        )
        hi_sidecar.items.pop(v1_key)
        hi_tr = hi_sidecar.transport()

        rc_unpin, out_unpin = await op_verify_worm(
            dapr_worm_statestore="worm-statestore",
            dapr_http_url="http://localhost:3500",
            dapr_api_token=None,
            app_id=self.cfg.app_id,
            ledger_id=self.cfg.ledger_id,
            stream_keys=["s1"],
            public_key=self.pub_path,
            dapr_transport=hi_tr,
        )
        self.assertEqual(rc_unpin, 2)
        self.assertFalse(out_unpin["valid"])
        self.assertEqual(out_unpin["total_records"], 0)
        self.assertEqual(
            out_unpin["streams"][0]["issues"][0]["reasons"],
            ["no_worm_records_found"],
        )

        pin_allowlist = AllowlistConfig(
            apps={
                self.cfg.app_id: AppAllowlistEntry(
                    ledgers=[self.cfg.ledger_id],
                    key_ids=[self.signer.key_id],
                )
            },
            expected_start_versions={f"{self.cfg.app_id}/{self.cfg.ledger_id}/s1": 2},
        )
        pin_path = Path(self._tmp.name) / "pin_allowlist.json"
        pin_path.write_text(pin_allowlist.model_dump_json(), encoding="utf-8")
        rc_pin, out_pin = await op_verify_worm(
            dapr_worm_statestore="worm-statestore",
            dapr_http_url="http://localhost:3500",
            dapr_api_token=None,
            app_id=self.cfg.app_id,
            ledger_id=self.cfg.ledger_id,
            stream_keys=["s1"],
            public_key=self.pub_path,
            allowlist_path=pin_path,
            dapr_transport=hi_tr,
        )
        self.assertEqual(rc_pin, 0)
        self.assertTrue(out_pin["valid"])
        self.assertEqual(out_pin["total_records"], 1)

    async def test_verify_worm_dapr_state_validates_inputs_before_opening_resolver(self) -> None:
        import os
        from unittest.mock import patch

        from ledger_cli.client import op_verify_worm

        seen_requests: list[str] = []

        def _spy_handler(request: httpx2.Request) -> httpx2.Response:
            seen_requests.append(str(request.url))
            return httpx2.Response(204)

        spy_tr = httpx2.MockTransport(_spy_handler)
        base: dict[str, Any] = {
            "dapr_worm_statestore": "worm-store",
            "app_id": "app1",
            "ledger_id": "orders",
            "stream_keys": ["s1"],
            "dapr_http_url": "http://localhost:3500",
            "key_vault_allowed_hosts": "vault.vault.azure.net",
            "dapr_transport": spy_tr,
        }
        invalid_cases: list[dict[str, Any]] = [
            {"app_id": "bad/app"},
            {"ledger_id": "bad/ledger"},
            {"ledger_id": "system.meta"},
            {"stream_keys": [""]},
            {"stream_keys": ["a", "z/bad"]},
            {"stream_keys": None, "stream_key": "bad/stream"},
            {"dapr_http_url": "http://user@evil.example:3500"},
            {"dapr_http_url": ""},
            {"dapr_http_url": "not-a-url"},
            {"dapr_worm_statestore": ".."},
            {"timeout_seconds": 0.0},
        ]
        with patch("dapr_ledger.azure.AzureKeyVaultKeyResolver") as mock_kv:
            for override in invalid_cases:
                kwargs = {**base, **override}
                with self.subTest(override=override), self.assertRaises(ValueError):
                    await op_verify_worm(**kwargs)
            for bad_env in (
                {"DAPR_HTTP_URL": "ftp://bad.local:3500"},
                {"DAPR_HTTP_URL": "", "DAPR_HTTP_PORT": "not-a-port"},
            ):
                with (
                    self.subTest(bad_env=bad_env),
                    patch.dict(os.environ, bad_env, clear=False),
                    self.assertRaises(ValueError),
                ):
                    await op_verify_worm(**{**base, "dapr_http_url": None})
        mock_kv.assert_not_called()
        self.assertEqual(seen_requests, [])

        # Valid dapr_http_url=None branch resolves default URL and proceeds to Dapr state request
        with patch.dict(os.environ, {"DAPR_HTTP_URL": "", "DAPR_HTTP_PORT": ""}, clear=False):
            rc, out = await op_verify_worm(
                dapr_worm_statestore="worm-store",
                app_id=self.cfg.app_id,
                ledger_id=self.cfg.ledger_id,
                stream_keys=["missing"],
                dapr_http_url=None,
                dapr_api_token=None,
                public_key=self.pub_path,
                dapr_transport=spy_tr,
            )
        self.assertEqual(rc, 2)
        self.assertFalse(out["valid"])
        self.assertTrue(seen_requests)
        self.assertTrue(seen_requests[0].startswith("http://localhost:3500/"))


if __name__ == "__main__":
    unittest.main()
