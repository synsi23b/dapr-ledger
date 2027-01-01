from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PRIVACY_DIR = ROOT / "playground" / "privacy"

sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(PRIVACY_DIR))

import demo  # noqa: E402
import init_privacy  # noqa: E402

from dapr_ledger import (  # noqa: E402
    AllowlistPolicy,
    CheckpointReceiver,
    FileCheckpointStorage,
    InMemorySubjectStore,
    LedgerRuntime,
    LocalPemKeyResolver,
    LocalSigner,
    PrivacyManager,
)
from dapr_ledger.models import AllowlistConfig  # noqa: E402
from dapr_ledger.signing import SignerKeyResolver  # noqa: E402
from dapr_ledger.testing import InMemoryLedgerStorage  # noqa: E402


class _ReceiverPublisher:
    def __init__(self, receiver: CheckpointReceiver) -> None:
        self._receiver = receiver

    async def publish(self, topic: str, event: Any) -> None:
        payload = event.model_dump(mode="json") if hasattr(event, "model_dump") else event
        await self._receiver.handle_event(payload)

    async def close(self) -> None:
        return None


class TestPlaygroundPrivacyLayout(unittest.TestCase):
    def test_files_compose_hardening_and_help(self) -> None:
        run_sh = PRIVACY_DIR / "run_demo.sh"
        compose_path = PRIVACY_DIR / "docker-compose.yml"
        dockerfile = PRIVACY_DIR / "Dockerfile"
        readme = PRIVACY_DIR / "README.md"

        self.assertTrue(run_sh.is_file())
        self.assertTrue(os.access(run_sh, os.X_OK), "run_demo.sh must be executable")
        self.assertTrue(compose_path.is_file())
        self.assertTrue(dockerfile.is_file())
        self.assertTrue(readme.is_file())

        compose_text = compose_path.read_text(encoding="utf-8")
        self.assertIn("name: dapr-ledger-privacy", compose_text)
        self.assertIn("8150}:8000", compose_text)
        self.assertIn("3550}:3500", compose_text)
        self.assertIn("27019}:27017", compose_text)
        self.assertIn("mongo:8.0", compose_text)
        self.assertIn("[mongo]", compose_text)
        self.assertIn("read_only: true", compose_text)
        self.assertIn("no-new-privileges:true", compose_text)
        self.assertIn("cap_drop:", compose_text)

        res = subprocess.run(  # noqa: S603
            [str(run_sh), "--help"], capture_output=True, text=True, check=False
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("Usage:", res.stdout)


class TestPlaygroundPrivacyWalkthrough(unittest.IsolatedAsyncioTestCase):
    async def test_init_and_offline_walkthrough(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            key_path = base / "keys" / "producer.pem"
            pub_path = base / "public-keys" / "producer.pub.pem"
            allowlist_path = base / "config" / "allowlist.json"
            ckpt_dir = base / "checkpoint-store"
            kek_dir = base / "keys" / "keks"

            first = init_privacy.init_keys_and_allowlist(
                key_path=key_path,
                public_key_path=pub_path,
                allowlist_path=allowlist_path,
                checkpoint_dir=ckpt_dir,
                kek_dir=kek_dir,
            )
            kek_v1_before = (kek_dir / "kek-v1.bin").read_bytes()
            kek_v2_before = (kek_dir / "kek-v2.bin").read_bytes()
            self.assertEqual(len(kek_v1_before), 32)
            self.assertEqual(len(kek_v2_before), 32)

            # Second run is idempotent and preserves existing KEKs and key_id.
            second = init_privacy.init_keys_and_allowlist(
                key_path=key_path,
                public_key_path=pub_path,
                allowlist_path=allowlist_path,
                checkpoint_dir=ckpt_dir,
                kek_dir=kek_dir,
            )
            self.assertEqual(first["key_id"], second["key_id"])
            self.assertEqual((kek_dir / "kek-v1.bin").read_bytes(), kek_v1_before)
            self.assertEqual((kek_dir / "kek-v2.bin").read_bytes(), kek_v2_before)

            cfg = AllowlistConfig.model_validate_json(allowlist_path.read_text(encoding="utf-8"))
            self.assertEqual(
                cfg.apps[init_privacy.DEFAULT_APP_ID].ledgers,
                list(init_privacy.DEFAULT_LEDGERS),
            )

            signer = LocalSigner(key_path)
            wrapper = demo.load_key_wrapper(kek_dir, active_version="v1")
            privacy = PrivacyManager(InMemorySubjectStore(), key_wrapper=wrapper)
            storage = InMemoryLedgerStorage()
            ckpt_storage = FileCheckpointStorage(ckpt_dir)
            receiver = CheckpointReceiver(
                storage=ckpt_storage,
                key_resolver=LocalPemKeyResolver(pub_path),
                policy=AllowlistPolicy(cfg),
            )
            runtime = LedgerRuntime.create(
                app_id=init_privacy.DEFAULT_APP_ID,
                storage=storage,
                signer=signer,
                key_resolver=SignerKeyResolver(signer),
                publisher=_ReceiverPublisher(receiver),
                privacy=privacy,
                background_worker=False,
            )
            try:
                summary = await demo.run_walkthrough(
                    runtime=runtime,
                    privacy=privacy,
                    public_key_path=pub_path,
                    checkpoint_dir=ckpt_dir,
                )
            finally:
                await runtime.close()
                await privacy.close()

            self.assertEqual(summary["status"], "ok")
            self.assertTrue(summary["worm_valid"])
            self.assertEqual(summary["worm_total_records"], 6)
            self.assertEqual(summary["plaintext_leaks_in_worm"], [])
            self.assertEqual(summary["bob_full_name"], "Bob Sato")
            self.assertEqual(summary["shredded_profile_preview"]["full_name"], "[REDACTED]")
            self.assertEqual(summary["shredded_profile_preview"]["tier"], "enterprise")
            self.assertEqual(summary["shredded_vault_e2_preview"]["_enc"], "[REDACTED]")
            self.assertIn("epoch_cutover", summary["shredded_vault_e2_preview"])
            self.assertEqual(summary["shredded_config_preview"]["notes"], "[REDACTED]")
            self.assertEqual(
                summary["shredded_config_preview"]["payload"],
                {"stream": "feature-flags", "dark_mode": True},
            )
            self.assertEqual(
                summary["vault_cutover_stream"],
                f"{summary['alice_subject_id']}.e2",
            )


if __name__ == "__main__":
    unittest.main()
