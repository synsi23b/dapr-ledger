from __future__ import annotations

import asyncio
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from dapr_ledger import (  # noqa: E402
    AllowlistPolicy,
    CheckpointReceiver,
    FileCheckpointStorage,
    Ledger,
    LocalPemKeyResolver,
    LocalSigner,
)
from dapr_ledger.errors import (  # noqa: E402
    BlobAlreadyExistsError,
    PreconditionFailedError,
    StorageUnavailableError,
)
from dapr_ledger.models import (  # noqa: E402
    AllowlistConfig,
    AppAllowlistEntry,
    CheckpointRecord,
    LedgerEntryData,
    SecurityIncident,
    StreamCursor,
)
from dapr_ledger.testing import InMemoryEventPublisher, InMemoryLedgerStorage  # noqa: E402


class TestFileCheckpointStorage(unittest.IsolatedAsyncioTestCase):
    async def test_end_to_end_receiver_cas_restart_and_incidents(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "cp"
            storage = FileCheckpointStorage(root)
            await storage.ensure_containers()

            signer = LocalSigner(Path(tmp) / "k.pem")
            pub = InMemoryEventPublisher()
            led = Ledger(
                app_id="orders",
                ledger_id="orders_ledger",
                stream_key="stream_key",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=pub,
            )
            policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={
                        "orders": AppAllowlistEntry(
                            ledgers=["orders_ledger"], key_ids=[signer.key_id]
                        )
                    },
                    expected_start_versions={"orders/*/*": 1},
                )
            )
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            rcv = CheckpointReceiver(
                storage=storage,
                key_resolver=resolver,
                policy=policy,
                attestation_clock_skew_seconds=0.0,
            )

            await led.append({"total": 10}, actor="alice", notes="v1", stream_key="ord-1")
            await led.append({"total": 20}, actor="alice", notes="v2", stream_key="ord-1")
            await led.flush()
            for ev in pub.events:
                res = await rcv.handle_event(ev.model_dump(mode="json"))
                self.assertEqual(res.action, "SUCCESS")

            # Duplicate accepted cleanly
            dup_res = await rcv.handle_event(pub.events[1].model_dump(mode="json"))
            self.assertEqual((dup_res.action, dup_res.detail), ("SUCCESS", "duplicate_accepted"))

            # Direct overwrite via put_checkpoint_if_absent blocked
            cp1 = await storage.get_checkpoint("orders", "orders_ledger", "ord-1", 1)
            cp2 = await storage.get_checkpoint("orders", "orders_ledger", "ord-1", 2)
            assert cp1 is not None and cp2 is not None
            with self.assertRaises(BlobAlreadyExistsError):
                await storage.put_checkpoint_if_absent(cp1)

            # Cursor ETag CAS conflicts
            cur, etag = await storage.get_cursor("orders", "orders_ledger", "ord-1")
            assert cur is not None and etag is not None
            with self.assertRaises(PreconditionFailedError):
                await storage.put_cursor(cur, None)
            with self.assertRaises(PreconditionFailedError):
                await storage.put_cursor(cur, "wrong-etag")

            # Fork event creates incident in incidents.jsonl & halts cursor
            forked = (
                pub.events[1]
                .model_copy(
                    update={
                        "entry": pub.events[1].entry.model_copy(update={"notes": "evil"}),
                    }
                )
                .model_dump(mode="json")
            )
            bad = await rcv.handle_event(forked)
            self.assertEqual(bad.action, "DROP")

            # Record additional ordered incidents for limit/descending sort check
            await storage.put_incident(
                SecurityIncident(
                    incident_id="inc-old",
                    detected_at="2020-01-01T00:00:00Z",
                    reason="old",
                    raw_event={},
                )
            )
            await storage.put_incident(
                SecurityIncident(
                    incident_id="inc-new",
                    detected_at="2099-01-01T00:00:00Z",
                    reason="new",
                    raw_event={},
                )
            )
            top2 = await storage.list_incidents(limit=2)
            self.assertEqual(top2[0].incident_id, "inc-new")
            self.assertEqual(len(top2), 2)

            # Cold restart: new FileCheckpointStorage instance rebuilds offset indexes from JSONL
            restarted = FileCheckpointStorage(root)
            self.assertEqual(
                await restarted.get_checkpoint("orders", "orders_ledger", "ord-1", 1),
                cp1,
            )
            self.assertEqual(
                await restarted.get_checkpoint("orders", "orders_ledger", "ord-1", 2),
                cp2,
            )
            self.assertEqual([c.stream_key for c in await restarted.list_cursors()], ["ord-1"])
            self.assertEqual(
                [i.incident_id for i in await restarted.list_incidents(limit=1)],
                ["inc-new"],
            )

    async def test_torn_write_self_healing_first_write_wins_and_truncation_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "cp"
            storage = FileCheckpointStorage(root)
            await storage.ensure_containers()

            def _make_cp(version: int, notes: str = "ok") -> CheckpointRecord:
                return CheckpointRecord(
                    entry=LedgerEntryData(
                        app_id="orders",
                        ledger_id="orders_ledger",
                        ledger_module_version="0.1.0",
                        stream_key="ord-1",
                        version=version,
                        actor="alice",
                        notes=notes,
                        timestamp="2026-12-12T12:00:00Z",
                        prev_hash=None if version == 1 else "a" * 64,
                        payload={"v": version},
                    ),
                    entry_hash=f"{version:064d}",
                    checkpoint_hash=f"{version + 100:064d}",
                    prev_checkpoint_hash=None,
                    start_version=1,
                    key_id="kid-1",
                    algorithm="ES256",
                    signature="c" * 88,
                    accepted_at="2026-12-12T12:00:00Z",
                )

            cp1 = _make_cp(1, notes="original")
            cp2 = _make_cp(2, notes="after-torn-write")
            await storage.put_checkpoint_if_absent(cp1)

            # Simulate an un-terminated torn write at EOF (as if power dropped mid-append)
            with storage.checkpoints_path.open("ab") as f:
                f.write(b'{"format_version":1,"torn":')

            # Next write isolates torn fragment with leading '\n' instead of truncating
            await storage.put_checkpoint_if_absent(cp2)

            # Out-of-band duplicate line at EOF does not overwrite the original first-write record
            cp1_overwrite = _make_cp(1, notes="rogue-overwrite")
            with storage.checkpoints_path.open("ab") as f:
                f.write(cp1_overwrite.model_dump_json().encode("utf-8") + b"\n")

            # Cold-started reader still indexes v1 (original), skips torn fragment, and reads v2
            cold = FileCheckpointStorage(root)
            self.assertEqual(
                (await cold.get_checkpoint("orders", "orders_ledger", "ord-1", 1)).entry.notes,
                "original",
            )
            self.assertEqual(await cold.get_checkpoint("orders", "orders_ledger", "ord-1", 2), cp2)

            # External truncation of the WORM log raises StorageUnavailableError
            storage.checkpoints_path.write_bytes(b"")
            with self.assertRaises(StorageUnavailableError):
                await storage.get_checkpoint("orders", "orders_ledger", "ord-1", 1)

    async def test_precreated_worm_files_in_non_writable_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            worm_dir = Path(tmp) / "worm"
            state_dir = Path(tmp) / "state"
            worm_dir.mkdir(mode=0o755)
            cp_file = worm_dir / "checkpoints.jsonl"
            inc_file = worm_dir / "incidents.jsonl"
            cp_file.write_bytes(b"")
            inc_file.write_bytes(b"")
            os.chmod(cp_file, 0o644)
            os.chmod(inc_file, 0o644)
            os.chmod(worm_dir, 0o555)
            try:
                storage = FileCheckpointStorage(
                    state_dir, checkpoints_path=cp_file, incidents_path=inc_file
                )
                await storage.ensure_containers()
                rec = CheckpointRecord(
                    entry=LedgerEntryData(
                        app_id="svc",
                        ledger_id="cfg",
                        ledger_module_version="0.1.0",
                        stream_key="k1",
                        version=1,
                        actor="alice",
                        notes="init",
                        timestamp="2026-12-12T12:00:00Z",
                        prev_hash=None,
                        payload={"x": 1},
                    ),
                    entry_hash="a" * 64,
                    checkpoint_hash="b" * 64,
                    prev_checkpoint_hash=None,
                    start_version=1,
                    key_id="kid-1",
                    algorithm="ES256",
                    signature="c" * 88,
                    accepted_at="2026-12-12T12:00:00Z",
                )
                await storage.put_checkpoint_if_absent(rec)
                cur = StreamCursor(
                    app_id="svc",
                    ledger_id="cfg",
                    stream_key="k1",
                    start_version=1,
                    last_version=1,
                    last_entry_hash="a" * 64,
                    last_checkpoint_hash="b" * 64,
                    updated_at="2026-12-12T12:00:00Z",
                )
                await storage.put_cursor(cur, None)
                self.assertEqual(await storage.get_checkpoint("svc", "cfg", "k1", 1), rec)
                self.assertEqual((await storage.get_cursor("svc", "cfg", "k1"))[0], cur)
            finally:
                os.chmod(worm_dir, 0o755)


class TestFileCheckpointStorageErrorPaths(unittest.IsolatedAsyncioTestCase):
    @staticmethod
    def _cp(version: int = 1, stream_key: str = "s1") -> CheckpointRecord:
        return CheckpointRecord(
            entry=LedgerEntryData(
                app_id="svc",
                ledger_id="cfg",
                ledger_module_version="0.1.0",
                stream_key=stream_key,
                version=version,
                actor="alice",
                notes="init",
                timestamp="2026-12-12T12:00:00Z",
                prev_hash=None if version == 1 else "0" * 64,
                payload={"v": version},
            ),
            entry_hash="a" * 64,
            checkpoint_hash="b" * 64,
            prev_checkpoint_hash=None,
            start_version=1,
            key_id="kid-1",
            algorithm="ES256",
            signature="c" * 88,
            accepted_at="2026-12-12T12:00:00Z",
        )

    async def test_short_write_eof_disappeared_log_and_restart_halts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "cp"
            storage = FileCheckpointStorage(root)
            await storage.ensure_containers()
            self.assertEqual(await storage.list_cursors(), [])
            self.assertEqual(await storage.list_incidents(limit=0), [])

            cp1 = self._cp(1)
            await storage.put_checkpoint_if_absent(cp1)
            inc = SecurityIncident(
                incident_id="inc-halt",
                detected_at="2026-12-12T12:05:00Z",
                reason="fork_detected:v1",
                halted=True,
                app_id="svc",
                ledger_id="cfg",
                stream_key="s1",
                raw_event={"fork": True},
            )
            await storage.put_incident(inc)

            # Restart indexes halted incident into _halt_offsets
            restarted = FileCheckpointStorage(root)
            self.assertEqual(await restarted.get_halt("svc", "cfg", "s1"), inc)
            self.assertEqual(await restarted.list_halts(), [inc])

            # Short write -> StorageUnavailableError
            with patch("dapr_ledger.file_storage.os.write", return_value=0):
                with self.assertRaisesRegex(StorageUnavailableError, "Failed writing checkpoint"):
                    await restarted.put_checkpoint_if_absent(self._cp(2))

            # Short read EOF in _read_slice -> StorageUnavailableError
            with patch("dapr_ledger.file_storage.os.read", return_value=b""):
                with self.assertRaisesRegex(StorageUnavailableError, "Unexpected EOF"):
                    await restarted.get_checkpoint("svc", "cfg", "s1", 1)

            # Disappeared WORM log -> StorageUnavailableError
            restarted.checkpoints_path.unlink()
            with self.assertRaisesRegex(StorageUnavailableError, "WORM log disappeared"):
                await restarted.get_latest_checkpoint("svc", "cfg", "s1")

            await restarted.close()

    async def test_oserror_wrapping_cursor_cleanup_and_corrupted_halts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "cp"
            storage = FileCheckpointStorage(root)
            self.assertEqual(await storage.list_cursors(), [])
            await storage.ensure_containers()

            # Subdir inside cursors_dir is skipped; vanished cursor file is skipped
            sub = storage.cursors_dir / "nested.json"
            sub.mkdir(parents=True, exist_ok=True)
            cur = StreamCursor(
                app_id="svc",
                ledger_id="cfg",
                stream_key="s1",
                start_version=1,
                last_version=1,
                last_entry_hash="a" * 64,
                last_checkpoint_hash="b" * 64,
                updated_at="2026-12-12T12:00:00Z",
            )
            await storage.put_cursor(cur, None)

            orig_read_bytes = Path.read_bytes

            def _vanishing_read(self_path: Path) -> bytes:
                if self_path.name == "s1.json":
                    raise FileNotFoundError(self_path)
                return orig_read_bytes(self_path)

            with patch.object(Path, "read_bytes", _vanishing_read):
                self.assertEqual(await storage.list_cursors(), [])

            # Failed os.replace in _put_cursor_sync unlinks temp file and wraps OSError
            with patch("dapr_ledger.file_storage.os.replace", side_effect=OSError("disk full")):
                with self.assertRaisesRegex(StorageUnavailableError, "Failed writing cursor"):
                    await storage.put_cursor(
                        cur.model_copy(update={"last_version": 2}),
                        (await storage.get_cursor("svc", "cfg", "s1"))[1],
                    )
            self.assertEqual(list((storage.cursors_dir / "svc" / "cfg").glob("*.tmp")), [])

            # OSError wrappers across methods
            with patch.object(Path, "mkdir", side_effect=OSError("mkdir fail")):
                with self.assertRaisesRegex(StorageUnavailableError, "Failed initializing"):
                    await storage.ensure_containers()
            with patch.object(storage, "_get_checkpoint_sync", side_effect=OSError("cp read fail")):
                with self.assertRaisesRegex(StorageUnavailableError, "Failed reading checkpoint"):
                    await storage.get_checkpoint("svc", "cfg", "s1", 1)
            with patch.object(
                storage, "_get_latest_checkpoint_sync", side_effect=OSError("latest fail")
            ):
                with self.assertRaisesRegex(
                    StorageUnavailableError, "Failed reading latest checkpoint"
                ):
                    await storage.get_latest_checkpoint("svc", "cfg", "s1")
            with patch.object(storage, "_get_cursor_sync", side_effect=OSError("cur read fail")):
                with self.assertRaisesRegex(StorageUnavailableError, "Failed reading cursor"):
                    await storage.get_cursor("svc", "cfg", "s1")
            with patch.object(storage, "_list_cursors_sync", side_effect=OSError("list cur fail")):
                with self.assertRaisesRegex(StorageUnavailableError, "Failed listing cursors"):
                    await storage.list_cursors()
            with patch.object(storage, "_put_incident_sync", side_effect=OSError("inc write")):
                with self.assertRaisesRegex(StorageUnavailableError, "Failed writing incident"):
                    await storage.put_incident(
                        SecurityIncident(
                            incident_id="i1",
                            detected_at="2026-12-12T12:00:00Z",
                            reason="bad",
                            raw_event={},
                        )
                    )
            with patch.object(storage, "_list_incidents_sync", side_effect=OSError("inc list")):
                with self.assertRaisesRegex(StorageUnavailableError, "Failed listing incidents"):
                    await storage.list_incidents()
            with patch.object(storage, "_get_halt_sync", side_effect=OSError("halt read")):
                with self.assertRaisesRegex(StorageUnavailableError, "Failed reading halt marker"):
                    await storage.get_halt("svc", "cfg", "s1")
            with patch.object(storage, "_list_halts_sync", side_effect=OSError("halt list")):
                with self.assertRaisesRegex(StorageUnavailableError, "Failed listing halt markers"):
                    await storage.list_halts()

            # list_halts skips corrupted halt slices cleanly
            halt_inc = SecurityIncident(
                incident_id="inc-h2",
                detected_at="2026-12-12T12:06:00Z",
                reason="fork_detected:v1",
                halted=True,
                app_id="svc",
                ledger_id="cfg",
                stream_key="s2",
                raw_event={},
            )
            await storage.put_incident(halt_inc)
            with patch("dapr_ledger.file_storage._read_slice", return_value=b"{corrupt"):
                with self.assertLogs("dapr_ledger.file_storage", level="WARNING"):
                    self.assertEqual(await storage.list_halts(), [])

    async def test_evict_corrupt_incident_does_not_block_event_loop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            storage = FileCheckpointStorage(Path(tmp) / "cp")
            await storage.ensure_containers()
            inc = SecurityIncident(
                incident_id="inc-bad",
                detected_at="2026-12-12T12:00:00Z",
                reason="bad",
                raw_event={},
            )
            await storage.put_incident(inc)
            self.assertIn("inc-bad", storage._inc_offsets)

            lock_acquired = threading.Event()
            release_lock = threading.Event()

            def _hold_lock() -> None:
                with storage._lock:
                    lock_acquired.set()
                    release_lock.wait(timeout=5.0)

            holder = threading.Thread(target=_hold_lock)
            holder.start()
            try:
                self.assertTrue(lock_acquired.wait(timeout=2.0))
                evict_task = asyncio.create_task(storage._cache_hydrated_incident("inc-bad", None))

                # Another coroutine must make progress while storage._lock is held.
                progressed = False

                async def _heartbeat() -> None:
                    nonlocal progressed
                    await asyncio.sleep(0)
                    progressed = True

                await asyncio.wait_for(_heartbeat(), timeout=1.0)
                self.assertTrue(progressed)
                self.assertFalse(evict_task.done())
            finally:
                release_lock.set()
                holder.join(timeout=2.0)

            await asyncio.wait_for(evict_task, timeout=2.0)
            self.assertNotIn("inc-bad", storage._inc_offsets)


if __name__ == "__main__":
    unittest.main()
