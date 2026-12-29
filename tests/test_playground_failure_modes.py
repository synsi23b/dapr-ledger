from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx2

ROOT = Path(__file__).resolve().parents[1]
FM_ROOT = ROOT / "playground" / "failure-modes"

sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(FM_ROOT / "common"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import lab_helper  # noqa: E402
import producer_fm7  # noqa: E402
from _fake_dapr import FakeDaprSidecar  # noqa: E402

from dapr_ledger import (  # noqa: E402
    AllowlistPolicy,
    DaprStateLedgerStorage,
    LedgerRuntime,
    LedgerTamperedError,
    LocalPemKeyResolver,
    LocalSigner,
    verify_worm_jsonl,
)
from dapr_ledger.checkpoint import CheckpointReceiver  # noqa: E402
from dapr_ledger.errors import StorageUnavailableError  # noqa: E402
from dapr_ledger.file_storage import FileCheckpointStorage  # noqa: E402
from dapr_ledger.models import AllowlistConfig, AppAllowlistEntry  # noqa: E402
from dapr_ledger.signing import SignerKeyResolver  # noqa: E402
from dapr_ledger.testing import InMemoryLedgerStorage  # noqa: E402

EXPECTED_FM_DIRS = [
    ("1", "fm1-unauthenticated-message", "8201", "3601"),
    ("2", "fm2-message-bus-gap", "8202", "3602"),
    ("3", "fm3-unhalted-rollback", "8203", "3603"),
    ("4", "fm4-halted-rollback", "8204", "3604"),
    ("5", "fm5-fork-detected", "8205", "3605"),
    ("6", "fm6-edited-row", "8206", "3606"),
    ("7", "fm7-false-positive-config", "8207", "3607"),
    ("8", "fm8-receiver-offline", "8208", "3608"),
    ("9", "fm9-cursors-vs-worm", "8209", "3609"),
]


class TestFailureModesLayout(unittest.TestCase):
    def test_all_nine_failure_mode_dirs_and_scripts_exist_and_executable(self) -> None:
        wizard = FM_ROOT / "wizard.sh"
        self.assertTrue(wizard.is_file())
        self.assertTrue(os.access(wizard, os.X_OK), "wizard.sh must be executable")
        self.assertTrue((FM_ROOT / "Dockerfile").is_file())
        self.assertTrue((FM_ROOT / "README.md").is_file())

        seen_names: set[str] = set()
        seen_ports: set[str] = set()
        for num, dirname, recv_port, dapr_port in EXPECTED_FM_DIRS:
            fm_dir = FM_ROOT / dirname
            self.assertTrue(fm_dir.is_dir(), f"Missing directory: {fm_dir}")
            compose_file = fm_dir / "docker-compose.yml"
            create_sh = fm_dir / "create_fault.sh"
            fix_sh = fm_dir / "fix_fault.sh"
            self.assertTrue(compose_file.is_file())
            self.assertTrue(create_sh.is_file())
            self.assertTrue(fix_sh.is_file())
            self.assertTrue(os.access(create_sh, os.X_OK), f"{create_sh} must be executable")
            self.assertTrue(os.access(fix_sh, os.X_OK), f"{fix_sh} must be executable")

            text = compose_file.read_text(encoding="utf-8")
            m = re.search(r"^name:\s*(\S+)\s*$", text, re.MULTILINE)
            self.assertIsNotNone(m, f"Missing compose project name in {compose_file}")
            assert m is not None
            proj_name = m.group(1)
            self.assertEqual(proj_name, f"dapr-ledger-fm{num}")
            self.assertNotIn(proj_name, seen_names)
            seen_names.add(proj_name)

            self.assertIn(f"-{recv_port}}}:8000", text)
            self.assertIn(f"-{dapr_port}}}:3500", text)
            self.assertNotIn(recv_port, seen_ports)
            self.assertNotIn(dapr_port, seen_ports)
            seen_ports.update((recv_port, dapr_port))

            self.assertIn("dockerfile: playground/failure-modes/Dockerfile", text)
            self.assertIn("no-new-privileges:true", text)
            self.assertIn("cap_drop:", text)

    def test_wizard_help_and_list(self) -> None:
        wizard = str(FM_ROOT / "wizard.sh")
        res_help = subprocess.run(  # noqa: S603
            [wizard, "--help"], capture_output=True, text=True, check=False
        )
        self.assertEqual(res_help.returncode, 0, res_help.stderr)
        self.assertIn("Usage:", res_help.stdout)

        res_list = subprocess.run(  # noqa: S603
            [wizard, "--list"], capture_output=True, text=True, check=False
        )
        self.assertEqual(res_list.returncode, 0, res_list.stderr)
        for num, dirname, _, _ in EXPECTED_FM_DIRS:
            self.assertIn(f"[{num}]", res_list.stdout)
            self.assertIn(dirname, res_list.stdout)


class TestFailureModesHelpers(unittest.IsolatedAsyncioTestCase):
    async def test_allowlist_add_key_and_expected_start_any(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            allowlist_path = p / "allowlist.json"
            res1 = lab_helper.add_key_to_allowlist(
                key_path=p / "k1.pem",
                public_key_export=p / "pub" / "k1.pub.pem",
                allowlist_path=allowlist_path,
                app_id="playground-producer",
                ledger_id="demo_ledger",
            )
            res2 = lab_helper.add_key_to_allowlist(
                key_path=p / "k2.pem",
                public_key_export=p / "pub" / "k2.pub.pem",
                allowlist_path=allowlist_path,
                app_id="playground-producer",
                ledger_id="demo_ledger",
            )
            self.assertEqual(len(res2["all_key_ids"]), 2)
            self.assertIn(res1["added_key_id"], res2["all_key_ids"])
            self.assertIn(res2["added_key_id"], res2["all_key_ids"])

            lab_helper.set_expected_start_any(
                allowlist_path=allowlist_path,
                app_id="playground-producer",
                ledger_id="demo_ledger",
            )
            cfg = AllowlistConfig.model_validate_json(allowlist_path.read_text(encoding="utf-8"))
            self.assertEqual(
                cfg.expected_start_versions.get("playground-producer/demo_ledger/*"), "any"
            )

            # Preserves allow_unsigned=True and chain_reset_ledgers across key additions
            cfg.apps["playground-producer"] = cfg.apps["playground-producer"].model_copy(
                update={"allow_unsigned": True, "chain_reset_ledgers": ["demo_ledger"]}
            )
            allowlist_path.write_text(cfg.model_dump_json(indent=2), encoding="utf-8")
            lab_helper.add_key_to_allowlist(
                key_path=p / "k3.pem",
                public_key_export=p / "pub" / "k3.pub.pem",
                allowlist_path=allowlist_path,
                app_id="playground-producer",
                ledger_id="demo_ledger",
            )
            cfg_after = AllowlistConfig.model_validate_json(
                allowlist_path.read_text(encoding="utf-8")
            )
            self.assertTrue(cfg_after.apps["playground-producer"].allow_unsigned)
            self.assertEqual(
                cfg_after.apps["playground-producer"].chain_reset_ledgers, ["demo_ledger"]
            )

    async def test_fm8_storage_lock_and_unlock(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            worm_dir = Path(td) / "worm"
            storage = FileCheckpointStorage(worm_dir)
            await storage.ensure_containers()

            lab_helper.set_storage_access(path=worm_dir, mode="locked")
            try:
                with self.assertRaises(StorageUnavailableError):
                    await storage.list_halts()
            finally:
                lab_helper.set_storage_access(path=worm_dir, mode="open")

            self.assertEqual(await storage.list_halts(), [])

    async def test_fm9_wipe_cursors_vs_tamper_worm(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            gen1 = p / "gen1"
            pub_dir = p / "pub"
            signer = LocalSigner(p / "k1.pem", public_key_export_path=pub_dir / "k1.pub.pem")

            storage = FileCheckpointStorage(gen1)
            await storage.ensure_containers()
            policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={
                        "playground-producer": AppAllowlistEntry(
                            ledgers=["demo_ledger"], key_ids=[signer.key_id]
                        )
                    }
                )
            )
            resolver = LocalPemKeyResolver(key_path=pub_dir)
            receiver = CheckpointReceiver(storage=storage, key_resolver=resolver, policy=policy)

            from dapr_ledger.models import LedgerEntryAppendedEvent

            captured: list[LedgerEntryAppendedEvent] = []

            class _CapturePublisher:
                async def publish(self, topic: str, event: object) -> None:
                    if isinstance(event, LedgerEntryAppendedEvent):
                        captured.append(event)

            inmem = InMemoryLedgerStorage()
            rt = LedgerRuntime.create(
                app_id="playground-producer",
                storage=inmem,
                signer=signer,
                publisher=_CapturePublisher(),
                background_worker=False,
            )
            try:
                ledger = rt.get_ledger("demo_ledger", stream_key="stream")
                await ledger.append({"stream": "orders-fm9", "v": 1}, actor="a", notes="n1")
                await ledger.append({"stream": "orders-fm9", "v": 2}, actor="a", notes="n2")
            finally:
                await rt.close(drain=True)

            self.assertEqual(len(captured), 2)
            for evt in captured:
                res = await receiver.handle_bytes(evt.model_dump_json().encode("utf-8"))
                self.assertEqual(res.action, "SUCCESS")

            wipe_res = lab_helper.wipe_cursors(checkpoint_dir=gen1)
            self.assertTrue(wipe_res["checkpoints_jsonl_exists"])
            self.assertEqual(await storage.list_cursors(), [])

            ok_report = await verify_worm_jsonl(
                gen1 / "checkpoints.jsonl", key_resolver=resolver, policy=policy
            )
            self.assertTrue(ok_report.valid)

            lab_helper.tamper_worm_jsonl(checkpoints_jsonl=gen1 / "checkpoints.jsonl")
            bad_report = await verify_worm_jsonl(
                gen1 / "checkpoints.jsonl", key_resolver=resolver, policy=policy
            )
            self.assertFalse(bad_report.valid)

    async def test_fm7_false_tamper_reproduction_and_fix(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            pub = p / "pub"
            s1 = LocalSigner(p / "k1.pem", public_key_export_path=pub / "k1.pub.pem")
            s2 = LocalSigner(p / "k2.pem", public_key_export_path=pub / "k2.pub.pem")
            storage = InMemoryLedgerStorage()

            rt1 = LedgerRuntime.create(
                app_id="playground-producer",
                storage=storage,
                signer=s1,
                background_worker=False,
            )
            try:
                l1 = rt1.get_ledger("demo_ledger", producer_fm7.OrderV1, stream_key="stream")
                await l1.append(
                    producer_fm7.OrderV1(stream="orders-fm7", order_id=1, amount=100),
                    actor="a",
                    notes="n",
                )
            finally:
                await rt1.close()

            rt_bad_key = LedgerRuntime.create(
                app_id="playground-producer",
                storage=storage,
                signer=s2,
                key_resolver=SignerKeyResolver(s2),
                background_worker=False,
            )
            try:
                lk = rt_bad_key.get_ledger("demo_ledger", producer_fm7.OrderV1, stream_key="stream")
                with self.assertRaises(LedgerTamperedError) as cm_key:
                    await lk.get_history("orders-fm7")
                self.assertIn("v1:unknown_signing_key", cm_key.exception.reasons)
            finally:
                await rt_bad_key.close()

            rt_bad_schema = LedgerRuntime.create(
                app_id="playground-producer",
                storage=storage,
                signer=s2,
                key_resolver=LocalPemKeyResolver(pub),
                background_worker=False,
            )
            try:
                ls = rt_bad_schema.get_ledger(
                    "demo_ledger", producer_fm7.OrderV2Strict, stream_key="stream"
                )
                with self.assertRaises(LedgerTamperedError) as cm_schema:
                    await ls.get_history("orders-fm7")
                self.assertIn("v1:schema_violation", cm_schema.exception.reasons)
            finally:
                await rt_bad_schema.close()

            rt_ok = LedgerRuntime.create(
                app_id="playground-producer",
                storage=storage,
                signer=s2,
                key_resolver=LocalPemKeyResolver(pub),
                background_worker=False,
            )
            try:
                lok = rt_ok.get_ledger(
                    "demo_ledger", producer_fm7.OrderV2Compat, stream_key="stream"
                )
                await lok.append(
                    producer_fm7.OrderV2Compat(
                        stream="orders-fm7", order_id=2, amount=200, currency="EUR"
                    ),
                    actor="a",
                    notes="n2",
                )
                hist = await lok.get_history("orders-fm7")
                self.assertEqual(len(hist), 2)
                self.assertEqual(hist[0].payload.currency, "USD")
                self.assertEqual(hist[1].payload.currency, "EUR")
            finally:
                await rt_ok.close()

    async def test_fm6_diff_detects_tampered_dapr_state_entry(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            signer = LocalSigner(p / "k1.pem")
            sidecar = FakeDaprSidecar("statestore")
            storage = DaprStateLedgerStorage(
                store_name="statestore",
                dapr_http_url="http://dapr:3500",
                transport=sidecar.transport(),
            )
            rt = LedgerRuntime.create(
                app_id="playground-producer",
                storage=storage,
                signer=signer,
                background_worker=False,
            )
            try:
                ledger = rt.get_ledger("demo_ledger", stream_key="stream")
                e1 = await ledger.append(
                    {"stream": "orders-fm6", "order": "fm6", "amount": 100},
                    actor="a",
                    notes="v1",
                )
                e2 = await ledger.append(
                    {"stream": "orders-fm6", "order": "fm6", "amount": 250},
                    actor="a",
                    notes="v2",
                )
            finally:
                await rt.close()

            v2_key = storage.entry_key("demo_ledger", "orders-fm6", 2)
            raw_v2, ver_v2 = sidecar.items[v2_key]
            raw_v2["p"]["amount"] = 999999
            sidecar.items[v2_key] = (raw_v2, ver_v2 + 1)

            worm_records = {
                1: {
                    "entry": {"payload": dict(e1.payload)},
                    "entry_hash": e1.entry_hash,
                },
                2: {
                    "entry": {"payload": dict(e2.payload)},
                    "entry_hash": e2.entry_hash,
                },
            }

            def _worm_handler(request: httpx2.Request) -> httpx2.Response:
                prefix = "/checkpoints/playground-producer/demo_ledger/orders-fm6/"
                if request.method == "GET" and request.url.path.startswith(prefix):
                    ver = int(request.url.path.rsplit("/", 1)[-1])
                    if ver in worm_records:
                        return httpx2.Response(200, json=worm_records[ver])
                return httpx2.Response(404)

            worm_transport = httpx2.MockTransport(_worm_handler)
            orig_async_client = httpx2.AsyncClient

            def _make_storage(
                *, store_name: str = "statestore", dapr_http_url: str | None = None
            ) -> DaprStateLedgerStorage:
                return DaprStateLedgerStorage(
                    store_name=store_name,
                    dapr_http_url=dapr_http_url,
                    transport=sidecar.transport(),
                )

            def _make_client(*args: object, **kwargs: object) -> httpx2.AsyncClient:
                kwargs.setdefault("transport", worm_transport)
                return orig_async_client(*args, **kwargs)  # type: ignore[arg-type]

            with (
                patch.object(lab_helper, "DaprStateLedgerStorage", _make_storage),
                patch.object(lab_helper.httpx2, "AsyncClient", _make_client),
            ):
                diff = await lab_helper.fm6_diff(
                    dapr_url="http://dapr:3500",
                    receiver_url="http://receiver:8000",
                    app_id="playground-producer",
                    ledger_id="demo_ledger",
                    stream="orders-fm6",
                )

            self.assertEqual(len(diff["versions"]), 2)
            self.assertEqual(diff["versions"][0]["version"], 1)
            self.assertTrue(diff["versions"][0]["payload_matches_worm"])
            self.assertEqual(diff["versions"][1]["version"], 2)
            self.assertFalse(diff["versions"][1]["payload_matches_worm"])
            self.assertEqual(diff["versions"][1]["producer_payload"]["amount"], 999999)
            self.assertEqual(diff["versions"][1]["worm_payload"]["amount"], 250)


if __name__ == "__main__":
    unittest.main()
