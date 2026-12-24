from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from dapr_ledger import (
    AllowlistPolicy,
    CheckpointReceiver,
    Ledger,
    LocalPemKeyResolver,
    LocalSigner,
)
from dapr_ledger.errors import PreconditionFailedError
from dapr_ledger.models import (
    AllowlistConfig,
    AppAllowlistEntry,
    StreamCursor,
)
from dapr_ledger.testing import (
    InMemoryCheckpointStorage,
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)
from dapr_ledger.worm_state import active_cursor, heal_worm_stream

APP = "app1"
LEDGER = "orders"
STREAM = "s1"


async def _seed_stream(
    tmp: Path, count: int, *, stream_key: str = STREAM
) -> tuple[
    LocalSigner,
    LocalPemKeyResolver,
    AllowlistPolicy,
    InMemoryLedgerStorage,
    InMemoryEventPublisher,
    InMemoryCheckpointStorage,
    CheckpointReceiver,
    Ledger[Any],
]:
    signer = LocalSigner(tmp / "k.pem")
    resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
    policy = AllowlistPolicy(
        AllowlistConfig(
            apps={APP: AppAllowlistEntry(ledgers=[LEDGER], key_ids=[signer.key_id])},
        )
    )
    prod = InMemoryLedgerStorage()
    pub = InMemoryEventPublisher()
    cp = InMemoryCheckpointStorage()
    ledger = Ledger(
        app_id=APP,
        ledger_id=LEDGER,
        stream_key="stream_key",
        storage=prod,
        signer=signer,
        publisher=pub,
    )
    rx = CheckpointReceiver(
        storage=cp,
        key_resolver=resolver,
        policy=policy,
        attestation_clock_skew_seconds=0.0,
    )
    for i in range(1, count + 1):
        await ledger.append({"seq": i}, actor="alice", notes=f"v{i}", stream_key=stream_key)
    await ledger.flush()
    for ev in pub.events:
        res = await rx.handle_event(ev.model_dump(mode="json"))
        assert res.action == "SUCCESS", res
    return signer, resolver, policy, prod, pub, cp, rx, ledger


class TestSecurityReview9(unittest.IsolatedAsyncioTestCase):
    async def test_f1_heal_worm_stream_rejects_downgraded_tampered_or_missing_cursor_on_cas(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, _, _, _, _, cp, _, _ = await _seed_stream(Path(td), 3)
            cp1 = await cp.get_checkpoint(APP, LEDGER, STREAM, 1)
            cp2 = await cp.get_checkpoint(APP, LEDGER, STREAM, 2)
            cp3 = await cp.get_checkpoint(APP, LEDGER, STREAM, 3)
            assert cp1 is not None and cp2 is not None and cp3 is not None

            # Delete mutable cursor so heal_worm_stream recovers found = cp3
            cp.cursors.clear()

            # 1) Downgraded cursor (v1 < found v3) on CAS conflict must raise
            cur1 = active_cursor(cp1)
            with (
                patch(
                    "dapr_ledger.worm_state.advance_cursor_to_checkpoint",
                    return_value=(cur1, "e-stale", False),
                ),
                self.assertRaises(PreconditionFailedError),
            ):
                await heal_worm_stream(cp, APP, LEDGER, STREAM, probe_versions=(1,))

            # 2) Tampered metadata at matching version (v3 with bogus start_version/hashes)
            tampered_cur3 = active_cursor(cp3).model_copy(
                update={"start_version": 999, "last_entry_hash": "bogus"}
            )
            with (
                patch(
                    "dapr_ledger.worm_state.advance_cursor_to_checkpoint",
                    return_value=(tampered_cur3, "e-tamper", False),
                ),
                self.assertRaises(PreconditionFailedError),
            ):
                await heal_worm_stream(cp, APP, LEDGER, STREAM, probe_versions=(1,))

            # 3) Missing cursor on CAS conflict during recovery must raise PreconditionFailedError
            with (
                patch(
                    "dapr_ledger.worm_state.advance_cursor_to_checkpoint",
                    return_value=(None, None, False),
                ),
                self.assertRaises(PreconditionFailedError),
            ):
                await heal_worm_stream(cp, APP, LEDGER, STREAM, probe_versions=(1,))

            # 4) Concurrent advance to an unbacked version (v99) must raise PreconditionFailedError
            unbacked = StreamCursor(
                app_id=APP,
                ledger_id=LEDGER,
                stream_key=STREAM,
                start_version=1,
                last_version=99,
                last_entry_hash="x",
                last_checkpoint_hash="y",
                status="active",
                updated_at=cp3.accepted_at,
            )
            with (
                patch(
                    "dapr_ledger.worm_state.advance_cursor_to_checkpoint",
                    return_value=(unbacked, "e-99", False),
                ),
                self.assertRaises(PreconditionFailedError),
            ):
                await heal_worm_stream(cp, APP, LEDGER, STREAM, probe_versions=(1,))

            # 5) Legitimate concurrent advance from v2 -> v3 matching WORM cp3 succeeds
            cur2 = active_cursor(cp2)
            cur3 = active_cursor(cp3)
            # Rewind cursor to v1 and cap scan_worm_tip to v2 while concurrent writer wrote cur3
            await cp.put_cursor(cur1, None)
            with (
                patch("dapr_ledger.worm_state.checked_tip", return_value=cp2),
                patch(
                    "dapr_ledger.worm_state.advance_cursor_to_checkpoint",
                    return_value=(cur3, "e-3", False),
                ),
            ):
                st = await heal_worm_stream(cp, APP, LEDGER, STREAM, fast_forward=True)
            self.assertEqual(st.status, "active")
            assert st.cursor is not None and st.tip is not None
            self.assertEqual(st.cursor.last_version, 3)
            self.assertEqual(st.tip.entry.version, 3)
            self.assertEqual(cur2.last_version, 2)


if __name__ == "__main__":
    unittest.main()
