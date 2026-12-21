from __future__ import annotations

import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from dapr_ledger import (  # noqa: E402
    AllowlistPolicy,
    CheckpointReceiver,
    Ledger,
    LocalPemKeyResolver,
    LocalSigner,
)
from dapr_ledger._internal import FailClosedReloader  # noqa: E402
from dapr_ledger.errors import KeyNotFoundError  # noqa: E402
from dapr_ledger.models import AllowlistConfig, AppAllowlistEntry  # noqa: E402
from dapr_ledger.testing import (  # noqa: E402
    InMemoryCheckpointStorage,
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)


class _ManualClock:
    def __init__(self, start: float = 100.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class TestHotReloadPolicyAndKeys(unittest.IsolatedAsyncioTestCase):
    async def test_allowlist_hot_reload_ttl_symlink_and_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # ConfigMap-style symlinked file
            v1_dir = root / "..v1"
            v2_dir = root / "..v2"
            v1_dir.mkdir()
            v2_dir.mkdir()

            cfg1 = AllowlistConfig(
                apps={"app1": AppAllowlistEntry(ledgers=["orders"], key_ids=["k1"])},
                expected_start_versions={"app1/orders/*": 1},
            )
            (v1_dir / "allowlist.json").write_text(cfg1.model_dump_json(), encoding="utf-8")
            data_link = root / "..data"
            data_link.symlink_to(v1_dir)
            allow_link = root / "allowlist.json"
            allow_link.symlink_to(data_link / "allowlist.json")

            clock = _ManualClock(10.0)
            policy = AllowlistPolicy.from_env(
                {"ALLOWLIST_PATH": str(allow_link), "ALLOWLIST_RELOAD_INTERVAL_SECONDS": "5.0"},
                clock=clock,
            )
            self.assertTrue(policy.is_authorized("app1", "orders", "k1"))
            self.assertFalse(policy.is_authorized("app2", "orders", "k2"))

            # Swap ConfigMap symlink to v2 adding app2 and pinning start version
            cfg2 = AllowlistConfig(
                apps={
                    "app1": AppAllowlistEntry(ledgers=["orders"], key_ids=["k1"]),
                    "app2": AppAllowlistEntry(ledgers=["billing"], key_ids=["k2"]),
                },
                expected_start_versions={"app1/orders/*": 1, "app2/billing/*": 10},
            )
            (v2_dir / "allowlist.json").write_text(cfg2.model_dump_json(), encoding="utf-8")
            tmp_link = root / "..data_tmp"
            tmp_link.symlink_to(v2_dir)
            os.replace(tmp_link, data_link)

            # Before TTL expires, policy keeps previous snapshot
            clock.advance(2.0)
            self.assertFalse(policy.is_authorized("app2", "billing", "k2"))

            # After TTL expires, policy reloads automatically
            clock.advance(3.5)
            self.assertTrue(policy.is_authorized("app2", "billing", "k2"))
            self.assertEqual(policy.expected_start_version("app2", "billing", "s1"), 10)

            # Mid-write corrupted JSON fails closed to last known-good policy
            (v2_dir / "allowlist.json").write_text('{"apps": ', encoding="utf-8")
            clock.advance(6.0)
            self.assertTrue(policy.is_authorized("app1", "orders", "k1"))
            self.assertTrue(policy.is_authorized("app2", "billing", "k2"))

            # Recovery after valid JSON write completes (without changing mtime requirement issues)
            cfg3 = AllowlistConfig(
                apps={"app3": AppAllowlistEntry(ledgers=["audit"], key_ids=["k3"])}
            )
            (v2_dir / "allowlist.json").write_text(cfg3.model_dump_json(), encoding="utf-8")
            clock.advance(6.0)
            self.assertTrue(policy.is_authorized("app3", "audit", "k3"))
            self.assertFalse(policy.is_authorized("app1", "orders", "k1"))

            # Strict mode refuses allow_all_local downgrade on reload
            (v2_dir / "allowlist.json").write_text(
                json.dumps({"allow_all_local": True}), encoding="utf-8"
            )
            clock.advance(6.0)
            self.assertTrue(policy.is_authorized("app3", "audit", "k3"))

            # Missing file fails closed
            (v2_dir / "allowlist.json").unlink()
            clock.advance(6.0)
            self.assertTrue(policy.is_authorized("app3", "audit", "k3"))

    async def test_local_pem_resolver_hot_reload_single_file_and_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            s1 = LocalSigner(root / "k1.pem", public_key_export_path=root / "k1.pub.pem")
            s2 = LocalSigner(root / "k2.pem", public_key_export_path=root / "k2.pub.pem")
            s3 = LocalSigner(root / "k3.pem", public_key_export_path=root / "k3.pub.pem")

            # Single-file rotation + inline PEM preservation + fail-closed mid-write
            single_pub = root / "active.pub.pem"
            single_pub.write_bytes(s1.public_pem)
            clock = _ManualClock(1.0)
            resolver = LocalPemKeyResolver(
                key_path=single_pub,
                inline_pems={"inline-s3": s3.public_pem},
                reload_interval_seconds=5.0,
                clock=clock,
            )
            self.assertIsNotNone(await resolver.get_public_key(s1.key_id))
            self.assertIsNotNone(await resolver.get_public_key("inline-s3"))

            # Mid-write corrupt PEM fails closed to s1
            single_pub.write_bytes(b"-----BEGIN PUBLIC KEY-----\ntruncated")
            clock.advance(6.0)
            self.assertIsNotNone(await resolver.get_public_key(s1.key_id))

            # Atomic rotation to s2 evicts s1 and resolves s2
            single_pub.write_bytes(s2.public_pem)
            clock.advance(6.0)
            self.assertIsNotNone(await resolver.get_public_key(s2.key_id))
            with self.assertRaises(KeyNotFoundError):
                await resolver.get_public_key(s1.key_id)

            # Directory-based hot-reload with symlink swap & fail-closed mid-write
            pub_v1 = root / "pub_v1"
            pub_v2 = root / "pub_v2"
            pub_v1.mkdir()
            pub_v2.mkdir()
            (pub_v1 / "s1.pem").write_bytes(s1.public_pem)
            dir_link = root / "pub-dir"
            dir_link.symlink_to(pub_v1)

            dir_clock = _ManualClock(50.0)
            dir_res = LocalPemKeyResolver(
                key_path=dir_link, reload_interval_seconds=5.0, clock=dir_clock
            )
            self.assertIsNotNone(await dir_res.get_public_key(s1.key_id))

            # Corrupted new file fails closed to last known-good s1
            (pub_v1 / "s2.pem").write_text("corrupt", encoding="utf-8")
            dir_clock.advance(6.0)
            self.assertIsNotNone(await dir_res.get_public_key(s1.key_id))
            with self.assertRaises(KeyNotFoundError):
                await dir_res.get_public_key(s2.key_id)

            # Fix s2.pem and swap directory symlink
            (pub_v1 / "s2.pem").unlink()
            (pub_v2 / "s1.pem").write_bytes(s1.public_pem)
            (pub_v2 / "s2.pem").write_bytes(s2.public_pem)
            tmp_dir_link = root / "pub-dir-tmp"
            tmp_dir_link.symlink_to(pub_v2)
            os.replace(tmp_dir_link, dir_link)

            dir_clock.advance(6.0)
            self.assertIsNotNone(await dir_res.get_public_key(s1.key_id))
            self.assertIsNotNone(await dir_res.get_public_key(s2.key_id))

    async def test_reference_config_and_live_receiver_onboarding(self) -> None:
        if importlib.util.find_spec("fastapi") is None or importlib.util.find_spec("jwt") is None:
            self.skipTest("fastapi extra not installed")
        from dapr_ledger.reference.config import ReferenceConfig

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            keys_dir = root / "keys"
            keys_dir.mkdir()
            s1 = LocalSigner(root / "s1.pem", public_key_export_path=keys_dir / "s1.pub.pem")
            s2 = LocalSigner(root / "s2.pem")

            allow_path = root / "allowlist.json"
            allow_path.write_text(
                AllowlistConfig(
                    apps={"app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[s1.key_id])}
                ).model_dump_json(),
                encoding="utf-8",
            )

            cfg = ReferenceConfig.from_env(
                {
                    "CHECKPOINT_STORAGE_BACKEND": "memory",
                    "ALLOWLIST_PATH": str(allow_path),
                    "ALLOWLIST_RELOAD_INTERVAL_SECONDS": "0",
                    "LOCAL_PUBLIC_KEY_PATH": str(keys_dir),
                    "LOCAL_PUBLIC_KEY_RELOAD_INTERVAL_SECONDS": "0",
                    "DAPR_LEDGER_INSECURE_DEV": "1",
                }
            )
            self.assertEqual(cfg.allowlist_reload_interval_seconds, 0.0)
            self.assertEqual(cfg.local_public_key_reload_interval_seconds, 0.0)

            cfg_disabled = ReferenceConfig.from_env(
                {
                    "ALLOWLIST_RELOAD_INTERVAL_SECONDS": "none",
                    "LOCAL_PUBLIC_KEY_RELOAD_INTERVAL_SECONDS": "disabled",
                }
            )
            self.assertIsNone(cfg_disabled.allowlist_reload_interval_seconds)
            self.assertIsNone(cfg_disabled.local_public_key_reload_interval_seconds)

            receiver = CheckpointReceiver(
                storage=InMemoryCheckpointStorage(),
                key_resolver=cfg.build_key_resolver(),
                policy=cfg.build_policy(),
            )

            pub2 = InMemoryEventPublisher()
            l2 = Ledger(
                app_id="app2",
                ledger_id="orders",
                stream_key="stream_key",
                storage=InMemoryLedgerStorage(),
                signer=s2,
                publisher=pub2,
            )
            await l2.append({"x": 1}, actor="bob", notes="init", stream_key="stream-2")
            await l2.flush()
            ev2 = pub2.events[0].model_dump(mode="json")

            # Rejected before onboarding
            res_before = await receiver.handle_event(ev2)
            self.assertEqual(res_before.action, "DROP")
            self.assertEqual(res_before.detail, "unauthorized_app_id:app2")

            # Onboard app2 + s2 public key without restarting receiver
            (keys_dir / "s2.pub.pem").write_bytes(s2.public_pem)
            allow_path.write_text(
                AllowlistConfig(
                    apps={
                        "app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[s1.key_id]),
                        "app2": AppAllowlistEntry(ledgers=["orders"], key_ids=[s2.key_id]),
                    }
                ).model_dump_json(),
                encoding="utf-8",
            )

            res_after = await receiver.handle_event(ev2)
            self.assertEqual(res_after.action, "SUCCESS")

            # FailClosedReloader edge cases and inline/missing keys_by_id
            with self.assertRaises(ValueError):
                FailClosedReloader()
            silent_reloader = FailClosedReloader(
                initial="ok",
                fingerprint=lambda: 1,
                loader=lambda _r: (_ for _ in ()).throw(ValueError("boom")),
                on_error=None,
            )
            self.assertFalse(silent_reloader.reload(force=True))
            self.assertEqual(silent_reloader.get(), "ok")

            inline_only = LocalPemKeyResolver(inline_pems={s1.key_id: s1.public_pem})
            self.assertFalse(inline_only.reload())
            missing_by_id = LocalPemKeyResolver(keys_by_id={"k-miss": root / "missing.pem"})
            with self.assertRaises(KeyNotFoundError):
                await missing_by_id.get_public_key("k-miss")


if __name__ == "__main__":
    unittest.main()
