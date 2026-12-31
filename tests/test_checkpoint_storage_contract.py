from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _fake_azure import FakeBlobServiceClient  # noqa: E402
from _fake_dapr import FakeDaprSidecar  # noqa: E402

from dapr_ledger.azure import AzureBlobCheckpointStorage  # noqa: E402
from dapr_ledger.dapr_state import DaprStateCheckpointStorage  # noqa: E402
from dapr_ledger.errors import (  # noqa: E402
    BlobAlreadyExistsError,
    LedgerTamperedError,
    PreconditionFailedError,
    StorageUnavailableError,
)
from dapr_ledger.file_storage import FileCheckpointStorage  # noqa: E402
from dapr_ledger.models import (  # noqa: E402
    CheckpointRecord,
    LedgerEntryData,
    LedgerPolicyMarker,
    LedgerPolicyRecord,
    SecurityIncident,
    StreamCursor,
)
from dapr_ledger.storage import (  # noqa: E402
    BaseCheckpointStorage,
    checkpoint_blob_name,
    cursor_blob_name,
    halt_blob_name,
    incident_blob_name,
    policy_blob_name,
)
from dapr_ledger.testing import InMemoryCheckpointStorage  # noqa: E402
from dapr_ledger.watermark import (  # noqa: E402
    AzureBlobWatermarkStore,
    DaprStateWatermarkStore,
    FileWatermarkStore,
    InMemoryWatermarkStore,
    VerificationWatermark,
    WatermarkStore,
    _watermark_map_key,
)


def _make_cp(
    version: int = 1,
    *,
    app_id: str = "app1",
    ledger_id: str = "orders",
    stream_key: str = "s1",
) -> CheckpointRecord:
    return CheckpointRecord(
        entry=LedgerEntryData(
            app_id=app_id,
            ledger_id=ledger_id,
            ledger_module_version="0.4.1",
            stream_key=stream_key,
            version=version,
            actor="alice",
            notes=f"entry {version}",
            timestamp="2026-12-28T00:00:00Z",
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
        accepted_at="2026-12-28T00:00:00Z",
    )


def _make_cursor(
    *,
    app_id: str = "app1",
    ledger_id: str = "orders",
    stream_key: str = "s1",
    last_version: int = 1,
) -> StreamCursor:
    return StreamCursor(
        app_id=app_id,
        ledger_id=ledger_id,
        stream_key=stream_key,
        start_version=1,
        last_version=last_version,
        last_entry_hash=f"{last_version:064d}",
        last_checkpoint_hash=f"{last_version + 100:064d}",
        status="active",
        updated_at="2026-12-28T00:00:00Z",
    )


def _make_incident(
    incident_id: str = "inc-1",
    *,
    detected_at: str = "2026-12-28T00:00:00Z",
    halted: bool = False,
    app_id: str | None = "app1",
    ledger_id: str | None = "orders",
    stream_key: str | None = "s1",
    reason: str = "test_reason",
) -> SecurityIncident:
    return SecurityIncident(
        incident_id=incident_id,
        detected_at=detected_at,
        reason=reason,
        halted=halted,
        app_id=app_id,
        ledger_id=ledger_id,
        stream_key=stream_key,
        raw_event={},
    )


def _make_policy(
    marker: LedgerPolicyMarker,
    *,
    app_id: str = "app1",
    ledger_id: str = "orders",
) -> LedgerPolicyRecord:
    return LedgerPolicyRecord(
        app_id=app_id,
        ledger_id=ledger_id,
        marker=marker,
        recorded_at="2026-12-28T00:00:00Z",
    )


def _make_wm(
    version: int = 1,
    entry_hash: str = "h1",
    *,
    app_id: str = "app1",
    ledger_id: str = "orders",
    stream_key: str = "s1",
    cp_hash: str | None = None,
) -> VerificationWatermark:
    return VerificationWatermark(
        app_id=app_id,
        ledger_id=ledger_id,
        stream_key=stream_key,
        verified_version=version,
        verified_entry_hash=entry_hash,
        verified_at="2026-12-28T00:00:00Z",
        verified_checkpoint_hash=cp_hash,
    )


class _CheckpointStorageContractMixin:
    storage: BaseCheckpointStorage
    logger_name: str

    async def inject_raw_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int, raw: bytes
    ) -> None:
        raise NotImplementedError

    async def inject_raw_cursor(
        self, app_id: str, ledger_id: str, stream_key: str, raw: bytes
    ) -> None:
        raise NotImplementedError

    async def inject_raw_halt(
        self, app_id: str, ledger_id: str, stream_key: str, raw: bytes
    ) -> None:
        raise NotImplementedError

    async def inject_raw_incident(self, detected_at: str, incident_id: str, raw: bytes) -> None:
        raise NotImplementedError

    async def inject_raw_policy(
        self, app_id: str, ledger_id: str, marker: LedgerPolicyMarker, raw: bytes
    ) -> None:
        raise NotImplementedError

    async def test_checkpoints_write_once_and_identity_invariants(self) -> None:
        tc: Any = self
        st = self.storage
        await st.ensure_containers()
        await st.ensure_containers()

        tc.assertIsNone(await st.get_checkpoint("app1", "orders", "s1", 1))
        tc.assertIsNone(await st.get_latest_checkpoint("app1", "orders", "s1"))

        cp1 = _make_cp(1)
        cp2 = _make_cp(2)
        await st.put_checkpoint_if_absent(cp1)
        await st.put_checkpoint_if_absent(cp2)
        with tc.assertRaises(BlobAlreadyExistsError):
            await st.put_checkpoint_if_absent(cp1)

        tc.assertEqual(await st.get_checkpoint("app1", "orders", "s1", 1), cp1)
        tc.assertEqual(await st.get_latest_checkpoint("app1", "orders", "s1"), cp2)

        # Corrupt checkpoint fails closed on get_checkpoint
        await self.inject_raw_checkpoint("app1", "orders", "bad-corrupt", 1, b"{not-json")
        with tc.assertRaises(StorageUnavailableError):
            await st.get_checkpoint("app1", "orders", "bad-corrupt", 1)

        # Stream-identity mismatch fails closed on get_checkpoint & get_latest_checkpoint
        wrong_stream = _make_cp(1, stream_key="other").model_dump_json().encode("utf-8")
        await self.inject_raw_checkpoint("app1", "orders", "bad-stream", 1, wrong_stream)
        with tc.assertRaises(StorageUnavailableError):
            await st.get_checkpoint("app1", "orders", "bad-stream", 1)
        with tc.assertRaises(StorageUnavailableError):
            await st.get_latest_checkpoint("app1", "orders", "bad-stream")

        # Version mismatch (v1 payload stored under v2 slot) fails closed on both reads
        wrong_version = _make_cp(1, stream_key="bad-ver").model_dump_json().encode("utf-8")
        await self.inject_raw_checkpoint("app1", "orders", "bad-ver", 2, wrong_version)
        with tc.assertRaises(StorageUnavailableError):
            await st.get_checkpoint("app1", "orders", "bad-ver", 2)
        with tc.assertRaises(StorageUnavailableError):
            await st.get_latest_checkpoint("app1", "orders", "bad-ver")

    async def test_cursors_cas_healing_and_canonical_sorting(self) -> None:
        tc: Any = self
        st = self.storage
        await st.ensure_containers()

        tc.assertEqual(await st.get_cursor("app1", "orders", "s1"), (None, None))
        cur_v1 = _make_cursor(stream_key="s1", last_version=1)
        await st.put_cursor(cur_v1, None)
        with tc.assertRaises(PreconditionFailedError):
            await st.put_cursor(cur_v1, None)
        with tc.assertRaises(PreconditionFailedError):
            await st.put_cursor(cur_v1, "stale-etag")

        got, etag = await st.get_cursor("app1", "orders", "s1")
        tc.assertEqual(got, cur_v1)
        tc.assertIsNotNone(etag)

        cur_v2 = _make_cursor(stream_key="s1", last_version=2)
        await st.put_cursor(cur_v2, etag)
        got2, _ = await st.get_cursor("app1", "orders", "s1")
        tc.assertEqual(got2, cur_v2)

        # Corrupted cursor preserves (None, etag) so caller can CAS-heal
        await self.inject_raw_cursor("app1", "orders", "corrupt", b"{bad")
        bad_cur, bad_etag = await st.get_cursor("app1", "orders", "corrupt")
        tc.assertIsNone(bad_cur)
        tc.assertIsNotNone(bad_etag)
        healed = _make_cursor(stream_key="corrupt", last_version=1)
        await st.put_cursor(healed, bad_etag)
        tc.assertEqual((await st.get_cursor("app1", "orders", "corrupt"))[0], healed)

        # Mismatched cursor identity preserves (None, etag) and is skipped in list_cursors
        spoof_cur = _make_cursor(stream_key="real-stream").model_dump_json().encode("utf-8")
        await self.inject_raw_cursor("app1", "orders", "spoof-slot", spoof_cur)
        with tc.assertLogs(self.logger_name, level="WARNING"):
            mismatched, mis_etag = await st.get_cursor("app1", "orders", "spoof-slot")
        tc.assertIsNone(mismatched)
        tc.assertIsNotNone(mis_etag)

        # Stream keys sort canonically by raw (app_id, ledger_id, stream_key)
        await st.put_cursor(_make_cursor(stream_key="z-1"), None)
        await st.put_cursor(_make_cursor(stream_key="a-1"), None)
        with tc.assertLogs(self.logger_name, level="WARNING"):
            listed = await st.list_cursors()
        tc.assertEqual(
            [c.stream_key for c in listed],
            ["a-1", "corrupt", "s1", "z-1"],
        )

    async def test_incidents_ordering_limit_and_corruption_skip(self) -> None:
        tc: Any = self
        st = self.storage
        await st.ensure_containers()

        for bad_limit in (-1, True, False):
            with tc.assertRaises(ValueError):
                await st.list_incidents(limit=bad_limit)  # type: ignore[arg-type]
        tc.assertEqual(await st.list_incidents(limit=0), [])

        inc_old = _make_incident("inc-1", detected_at="2026-01-01T00:00:00Z")
        inc_mid = _make_incident("inc-2", detected_at="2026-06-01T00:00:00Z")
        inc_new = _make_incident("inc-3", detected_at="2026-12-01T00:00:00Z")
        await st.put_incident(inc_old)
        await st.put_incident(inc_new)
        await st.put_incident(inc_mid)
        await st.put_incident(inc_new)  # idempotent
        await self.inject_raw_incident("2026-02-01T00:00:00Z", "inc-corrupt", b"{bad")

        with tc.assertLogs(self.logger_name, level="WARNING"):
            listed = await st.list_incidents(limit=10)
        tc.assertEqual([i.incident_id for i in listed], ["inc-3", "inc-2", "inc-1"])
        tc.assertEqual([i.incident_id for i in await st.list_incidents(limit=1)], ["inc-3"])
        with tc.assertLogs(self.logger_name, level="WARNING"):
            all_inc = await st.list_incidents(limit=None)
        tc.assertEqual([i.incident_id for i in all_inc], ["inc-3", "inc-2", "inc-1"])

        from dapr_ledger._internal import validate_incident_query

        q_page = await st.query_incidents(validate_incident_query(limit=2, offset=0))
        tc.assertEqual([i.incident_id for i in q_page.items], ["inc-3", "inc-2"])
        tc.assertTrue(q_page.has_more)
        q_next = await st.query_incidents(
            validate_incident_query(limit=2, cursor=q_page.next_cursor)
        )
        tc.assertEqual([i.incident_id for i in q_next.items], ["inc-1"])
        tc.assertFalse(q_next.has_more)

    async def test_incidents_hyphenated_timestamp_ordering_and_cursor_pagination(self) -> None:
        tc: Any = self
        st = self.storage
        await st.ensure_containers()
        from dapr_ledger._internal import validate_incident_query

        inc_hyphen = _make_incident("inc-hyphen", detected_at="2026-12-01T12-59-00Z")
        inc_colon = _make_incident("inc-colon", detected_at="2026-12-01T12:00:00Z")
        await st.put_incident(inc_colon)
        await st.put_incident(inc_hyphen)

        listed = await st.list_incidents(limit=10)
        tc.assertEqual(
            [(i.incident_id, i.detected_at) for i in listed],
            [
                ("inc-hyphen", "2026-12-01T12-59-00Z"),
                ("inc-colon", "2026-12-01T12:00:00Z"),
            ],
        )

        page1 = await st.query_incidents(validate_incident_query(limit=1))
        tc.assertEqual(
            [(i.incident_id, i.detected_at) for i in page1.items],
            [("inc-hyphen", "2026-12-01T12-59-00Z")],
        )
        tc.assertTrue(page1.has_more)
        page2 = await st.query_incidents(validate_incident_query(limit=1, cursor=page1.next_cursor))
        tc.assertEqual(
            [(i.incident_id, i.detected_at) for i in page2.items],
            [("inc-colon", "2026-12-01T12:00:00Z")],
        )
        tc.assertFalse(page2.has_more)

    async def test_corrupt_newest_incident_tombstoned_across_offsets(self) -> None:
        tc: Any = self
        st = self.storage
        await st.ensure_containers()
        from dapr_ledger._internal import validate_incident_query

        valid = _make_incident("inc-valid", detected_at="2026-12-01T00:00:00Z")
        await st.put_incident(valid)
        await self.inject_raw_incident("2026-12-02T00:00:00Z", "inc-corrupt-new", b"{bad")

        with tc.assertLogs(self.logger_name, level="WARNING"):
            p0 = await st.query_incidents(validate_incident_query(limit=1, offset=0))
        tc.assertEqual([i.incident_id for i in p0.items], ["inc-valid"])
        tc.assertEqual(p0.total, 1)
        tc.assertFalse(p0.has_more)

        p1 = await st.query_incidents(validate_incident_query(limit=1, offset=1))
        tc.assertEqual(p1.items, [])
        tc.assertEqual(p1.total, 1)
        tc.assertFalse(p1.has_more)

    async def test_put_incident_first_write_wins(self) -> None:
        tc: Any = self
        st = self.storage
        await st.ensure_containers()
        from dapr_ledger._internal import validate_incident_query

        first = _make_incident(
            "inc-worm",
            detected_at="2026-12-03T00:00:00Z",
            app_id="app-a",
        )
        second = _make_incident(
            "inc-worm",
            detected_at="2026-12-03T00:00:00Z",
            app_id="app-b",
        )
        await st.put_incident(first)
        await st.put_incident(second)

        page_a = await st.query_incidents(validate_incident_query(app_id="app-a"))
        page_b = await st.query_incidents(validate_incident_query(app_id="app-b"))
        tc.assertEqual([i.incident_id for i in page_a.items], ["inc-worm"])
        tc.assertEqual(page_a.items[0].app_id, "app-a")
        tc.assertEqual(page_b.items, [])

    async def test_incident_cursor_constraints_and_oversized_raw_record_skipped(self) -> None:
        tc: Any = self
        st = self.storage
        await st.ensure_containers()
        from pydantic import ValidationError

        from dapr_ledger._internal import validate_incident_query

        for bad_id, bad_dt in (
            ("x" * 400, "2026-12-02T00:00:00Z"),
            ("", "2026-12-02T00:00:00Z"),
            ("inc-empty-dt", ""),
        ):
            with tc.assertRaises(ValidationError):
                _make_incident(bad_id, detected_at=bad_dt)

        mutated = _make_incident("inc-mutated", detected_at="2026-12-02T00:00:00Z")
        mutated.incident_id = "x" * 400
        with tc.assertRaises(ValueError):
            await st.put_incident(mutated)
        tc.assertEqual(await st.list_incidents(limit=10), [])

        normal = _make_incident("inc-normal", detected_at="2026-12-01T00:00:00Z")
        await st.put_incident(normal)

        oversized_id = "x" * 400
        oversized_dt = "2026-12-02T00:00:00Z"
        oversized_raw = json.dumps(
            {
                "incident_id": oversized_id,
                "detected_at": oversized_dt,
                "reason": "legacy",
                "app_id": "app1",
                "ledger_id": "orders",
                "stream_key": "s1",
                "halted": False,
                "raw_event": {},
            }
        ).encode("utf-8")
        await self.inject_raw_incident(oversized_dt, oversized_id, oversized_raw)

        with tc.assertLogs(self.logger_name, level="WARNING"):
            listed = await st.list_incidents(limit=10)
        tc.assertEqual([i.incident_id for i in listed], ["inc-normal"])

        with tc.assertLogs(self.logger_name, level="WARNING"):
            q_page = await st.query_incidents(validate_incident_query(limit=1, offset=0))
        tc.assertEqual([i.incident_id for i in q_page.items], ["inc-normal"])
        tc.assertEqual(q_page.total, 1)
        tc.assertFalse(q_page.has_more)
        tc.assertIsNone(q_page.next_cursor)

    async def test_halts_identity_first_write_wins_and_canonical_sorting(self) -> None:
        tc: Any = self
        st = self.storage
        await st.ensure_containers()

        # Non-halting incident must not create a halt marker
        await st.put_incident(_make_incident("inc-warn", halted=False, stream_key="warn-only"))
        tc.assertIsNone(await st.get_halt("app1", "orders", "warn-only"))

        h_a = _make_incident("h-a", halted=True, stream_key="a-1")
        h_z = _make_incident("h-z", halted=True, stream_key="z-1")
        h_dup = _make_incident("h-dup", halted=True, stream_key="a-1", reason="second")
        await st.put_incident(h_z)
        await st.put_incident(h_a)
        await st.put_incident(h_dup)  # first-write-wins

        tc.assertEqual(await st.get_halt("app1", "orders", "a-1"), h_a)
        tc.assertEqual(await st.get_halt("app1", "orders", "z-1"), h_z)

        # Inject corrupted, non-halted, and mismatched halt markers
        await self.inject_raw_halt("app1", "orders", "corrupt", b"{bad")
        await self.inject_raw_halt(
            "app1",
            "orders",
            "not-halted",
            _make_incident("nh", halted=False, stream_key="not-halted").model_dump_json().encode(),
        )
        await self.inject_raw_halt(
            "app1",
            "orders",
            "wrong-stream",
            _make_incident("ws", halted=True, stream_key="other").model_dump_json().encode(),
        )

        for sk in ("corrupt", "not-halted", "wrong-stream"):
            with tc.assertRaises(StorageUnavailableError):
                await st.get_halt("app1", "orders", sk)

        with tc.assertLogs(self.logger_name, level="WARNING"):
            halts = await st.list_halts()
        tc.assertEqual([h.stream_key for h in halts], ["a-1", "z-1"])

    async def test_ledger_policy_idempotency_and_invariants(self) -> None:
        tc: Any = self
        st = self.storage
        await st.ensure_containers()

        tc.assertEqual(await st.get_ledger_policy("app1", "orders"), frozenset())
        opt = _make_policy("opt_in")
        sealed = _make_policy("sealed")
        await st.put_ledger_policy_if_absent(opt)
        await st.put_ledger_policy_if_absent(opt)  # idempotent
        await st.put_ledger_policy_if_absent(sealed)
        tc.assertEqual(
            await st.get_ledger_policy("app1", "orders"),
            frozenset({"opt_in", "sealed"}),
        )

        await self.inject_raw_policy("app1", "bad-corrupt", "opt_in", b"{bad")
        with tc.assertRaises(StorageUnavailableError):
            await st.get_ledger_policy("app1", "bad-corrupt")

        mismatched = _make_policy("sealed", ledger_id="bad-marker").model_dump_json().encode()
        await self.inject_raw_policy("app1", "bad-marker", "opt_in", mismatched)
        with tc.assertRaises(StorageUnavailableError):
            await st.get_ledger_policy("app1", "bad-marker")


class TestInMemoryCheckpointStorageContract(
    _CheckpointStorageContractMixin, unittest.IsolatedAsyncioTestCase
):
    logger_name = "dapr_ledger.testing"

    async def asyncSetUp(self) -> None:
        self.storage = InMemoryCheckpointStorage()

    async def inject_raw_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int, raw: bytes
    ) -> None:
        assert isinstance(self.storage, InMemoryCheckpointStorage)
        self.storage.checkpoints[checkpoint_blob_name(app_id, ledger_id, stream_key, version)] = (
            raw.decode("utf-8")
        )

    async def inject_raw_cursor(
        self, app_id: str, ledger_id: str, stream_key: str, raw: bytes
    ) -> None:
        assert isinstance(self.storage, InMemoryCheckpointStorage)
        self.storage.cursors[cursor_blob_name(app_id, ledger_id, stream_key)] = (
            raw.decode("utf-8"),
            '"etag-injected"',
        )

    async def inject_raw_halt(
        self, app_id: str, ledger_id: str, stream_key: str, raw: bytes
    ) -> None:
        assert isinstance(self.storage, InMemoryCheckpointStorage)
        self.storage.halts[halt_blob_name(app_id, ledger_id, stream_key)] = raw.decode("utf-8")

    async def inject_raw_incident(self, detected_at: str, incident_id: str, raw: bytes) -> None:
        assert isinstance(self.storage, InMemoryCheckpointStorage)
        self.storage.incidents[incident_blob_name(detected_at, incident_id)] = raw.decode("utf-8")

    async def inject_raw_policy(
        self, app_id: str, ledger_id: str, marker: LedgerPolicyMarker, raw: bytes
    ) -> None:
        assert isinstance(self.storage, InMemoryCheckpointStorage)
        self.storage.policies[policy_blob_name(app_id, ledger_id, marker)] = raw.decode("utf-8")


class TestFileCheckpointStorageContract(
    _CheckpointStorageContractMixin, unittest.IsolatedAsyncioTestCase
):
    logger_name = "dapr_ledger.file_storage"

    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.storage = FileCheckpointStorage(Path(self._tmp.name) / "cp")

    async def asyncTearDown(self) -> None:
        await self.storage.close()
        self._tmp.cleanup()

    def _append_raw(self, path: Path, raw: bytes) -> tuple[int, int]:
        path.parent.mkdir(parents=True, exist_ok=True)
        existing = path.read_bytes() if path.exists() else b""
        offset = len(existing)
        with path.open("ab") as fh:
            fh.write(raw + b"\n")
        return offset, len(raw)

    async def inject_raw_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int, raw: bytes
    ) -> None:
        assert isinstance(self.storage, FileCheckpointStorage)
        off, length = self._append_raw(self.storage.checkpoints_path, raw)
        self.storage._cp_log._indexed_size = self.storage.checkpoints_path.stat().st_size
        self.storage._cp_log._inode = self.storage.checkpoints_path.stat().st_ino
        self.storage._cp_offsets[(app_id, ledger_id, stream_key, version)] = (off, length)

    async def inject_raw_cursor(
        self, app_id: str, ledger_id: str, stream_key: str, raw: bytes
    ) -> None:
        assert isinstance(self.storage, FileCheckpointStorage)
        p = self.storage._cursor_path(app_id, ledger_id, stream_key)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(raw)

    async def inject_raw_halt(
        self, app_id: str, ledger_id: str, stream_key: str, raw: bytes
    ) -> None:
        assert isinstance(self.storage, FileCheckpointStorage)
        off, length = self._append_raw(self.storage.incidents_path, raw)
        st = self.storage.incidents_path.stat()
        self.storage._inc_log._indexed_size = st.st_size
        self.storage._inc_log._inode = st.st_ino
        self.storage._halt_offsets[(app_id, ledger_id, stream_key)] = (off, length)

    async def inject_raw_incident(self, detected_at: str, incident_id: str, raw: bytes) -> None:
        assert isinstance(self.storage, FileCheckpointStorage)
        off, length = self._append_raw(self.storage.incidents_path, raw)
        st = self.storage.incidents_path.stat()
        self.storage._inc_log._indexed_size = st.st_size
        self.storage._inc_log._inode = st.st_ino
        from dapr_ledger._internal import IncidentIndexEntry

        self.storage._inc_offsets[incident_id] = (
            IncidentIndexEntry(incident_id, detected_at, incident_id, has_metadata=False),
            off,
            length,
        )

    async def inject_raw_policy(
        self, app_id: str, ledger_id: str, marker: LedgerPolicyMarker, raw: bytes
    ) -> None:
        assert isinstance(self.storage, FileCheckpointStorage)
        off, length = self._append_raw(self.storage.policies_path, raw)
        st = self.storage.policies_path.stat()
        self.storage._policy_log._indexed_size = st.st_size
        self.storage._policy_log._inode = st.st_ino
        self.storage._policy_offsets[(app_id, ledger_id, marker)] = (off, length)


class TestAzureBlobCheckpointStorageContract(
    _CheckpointStorageContractMixin, unittest.IsolatedAsyncioTestCase
):
    logger_name = "dapr_ledger.azure"

    async def asyncSetUp(self) -> None:
        self._svc = FakeBlobServiceClient()
        self.storage = AzureBlobCheckpointStorage(blob_service_client=self._svc)

    async def asyncTearDown(self) -> None:
        await self.storage.close()

    async def inject_raw_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int, raw: bytes
    ) -> None:
        self._svc.containers["checkpoints"][
            checkpoint_blob_name(app_id, ledger_id, stream_key, version)
        ] = (raw, "1")

    async def inject_raw_cursor(
        self, app_id: str, ledger_id: str, stream_key: str, raw: bytes
    ) -> None:
        self._svc.containers["receiver-state"][cursor_blob_name(app_id, ledger_id, stream_key)] = (
            raw,
            "1",
        )

    async def inject_raw_halt(
        self, app_id: str, ledger_id: str, stream_key: str, raw: bytes
    ) -> None:
        self._svc.containers["incidents"][halt_blob_name(app_id, ledger_id, stream_key)] = (
            raw,
            "1",
        )

    async def inject_raw_incident(self, detected_at: str, incident_id: str, raw: bytes) -> None:
        self._svc.containers["incidents"][incident_blob_name(detected_at, incident_id)] = (
            raw,
            "1",
        )

    async def inject_raw_policy(
        self, app_id: str, ledger_id: str, marker: LedgerPolicyMarker, raw: bytes
    ) -> None:
        self._svc.containers["incidents"][policy_blob_name(app_id, ledger_id, marker)] = (
            raw,
            "1",
        )


class TestDaprStateCheckpointStorageContract(
    _CheckpointStorageContractMixin, unittest.IsolatedAsyncioTestCase
):
    logger_name = "dapr_ledger.dapr_state"

    async def asyncSetUp(self) -> None:
        self._sidecar = FakeDaprSidecar("statestore")
        self.storage = DaprStateCheckpointStorage("statestore", transport=self._sidecar.transport())

    async def asyncTearDown(self) -> None:
        await self.storage.close()

    def _decode(self, raw: bytes) -> Any:
        try:
            return json.loads(raw.decode("utf-8"))
        except ValueError:
            return raw.decode("utf-8")

    def _append_index(self, idx_key: str, item_key: str) -> None:
        existing, etag = self._sidecar.items.get(idx_key, ([], 0))
        keys = list(existing) if isinstance(existing, list) else []
        if item_key not in keys:
            keys.append(item_key)
        self._sidecar.items[idx_key] = (keys, etag + 1)

    async def inject_raw_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int, raw: bytes
    ) -> None:
        assert isinstance(self.storage, DaprStateCheckpointStorage)
        self._sidecar.items[self.storage._cp_key(app_id, ledger_id, stream_key, version)] = (
            self._decode(raw),
            1,
        )
        self._sidecar.items[self.storage._cp_anchor_key(app_id, ledger_id, stream_key)] = (
            version,
            1,
        )

    async def inject_raw_cursor(
        self, app_id: str, ledger_id: str, stream_key: str, raw: bytes
    ) -> None:
        assert isinstance(self.storage, DaprStateCheckpointStorage)
        ckey = self.storage._cursor_key(app_id, ledger_id, stream_key)
        self._sidecar.items[ckey] = (self._decode(raw), 1)
        self._append_index(self.storage._cursors_index_key(), ckey)

    async def inject_raw_halt(
        self, app_id: str, ledger_id: str, stream_key: str, raw: bytes
    ) -> None:
        assert isinstance(self.storage, DaprStateCheckpointStorage)
        hkey = self.storage._halt_key(app_id, ledger_id, stream_key)
        self._sidecar.items[hkey] = (self._decode(raw), 1)
        self._append_index(self.storage._halts_index_key(), hkey)

    async def inject_raw_incident(self, detected_at: str, incident_id: str, raw: bytes) -> None:
        assert isinstance(self.storage, DaprStateCheckpointStorage)
        ikey = self.storage._incident_key(detected_at, incident_id)
        self._sidecar.items[ikey] = (self._decode(raw), 1)
        self._append_index(self.storage._incidents_index_key(), ikey)

    async def inject_raw_policy(
        self, app_id: str, ledger_id: str, marker: LedgerPolicyMarker, raw: bytes
    ) -> None:
        assert isinstance(self.storage, DaprStateCheckpointStorage)
        pkey = self.storage._policy_key(app_id, ledger_id, marker)
        self._sidecar.items[pkey] = (self._decode(raw), 1)


class _WatermarkStoreContractMixin:
    store: WatermarkStore

    async def inject_raw_watermark(
        self, app_id: str, ledger_id: str, stream_key: str, raw: Any
    ) -> None:
        raise NotImplementedError

    async def test_crud_validation_monotonicity_and_sorting(self) -> None:
        tc: Any = self
        st = self.store
        tc.assertIsNone(await st.get_watermark("app1", "orders", "s1"))
        tc.assertEqual(await st.list_watermarks("app1", "orders"), {})

        with tc.assertRaises(ValueError):
            await st.get_watermark("bad/app", "orders", "s1")
        with tc.assertRaises(ValueError):
            await st.list_watermarks("app1", "   ")

        w1 = _make_wm(1, "h1", stream_key="a-b")
        await st.put_watermark(w1)
        await st.put_watermark(w1)  # idempotent no-op
        w2 = _make_wm(2, "h2", stream_key="a-b")
        await st.put_watermark(w2)
        tc.assertEqual(await st.get_watermark("app1", "orders", "a-b"), w2)

        # Regression, fork, and mixed-format rejection
        with tc.assertRaises(LedgerTamperedError):
            await st.put_watermark(w1)
        with tc.assertRaises(LedgerTamperedError):
            await st.put_watermark(_make_wm(2, "fork", stream_key="a-b"))
        await st.put_watermark(_make_wm(3, "h3", stream_key="cp-stream", cp_hash="cp3"))
        with tc.assertRaises(LedgerTamperedError):
            await st.put_watermark(_make_wm(4, "h4", stream_key="cp-stream", cp_hash=None))

        await st.put_watermark(_make_wm(1, "hs", stream_key="b-1"))
        await st.put_watermark(_make_wm(1, "ho", ledger_id="other", stream_key="z"))
        listed = await st.list_watermarks("app1", "orders")
        tc.assertEqual(list(listed.keys()), ["a-b", "b-1", "cp-stream"])

    async def test_corruption_and_identity_mismatch_fail_closed(self) -> None:
        tc: Any = self
        st = self.store

        await self.inject_raw_watermark("app1", "orders", "corrupt", "{bad-json")
        with tc.assertRaises(LedgerTamperedError):
            await st.get_watermark("app1", "orders", "corrupt")
        with tc.assertRaises(LedgerTamperedError):
            await st.put_watermark(_make_wm(1, "h1", stream_key="corrupt"))
        with tc.assertRaises(LedgerTamperedError):
            await st.list_watermarks("app1", "orders")

    async def test_mismatched_identity_fails_closed(self) -> None:
        tc: Any = self
        st = self.store

        wrong = _make_wm(1, "h1", stream_key="other").model_dump(mode="json")
        await self.inject_raw_watermark("app1", "orders", "slot", wrong)
        with tc.assertRaises(LedgerTamperedError):
            await st.get_watermark("app1", "orders", "slot")
        with tc.assertRaises(LedgerTamperedError):
            await st.list_watermarks("app1", "orders")

        wrong_app = _make_wm(1, "h1", app_id="other-app", stream_key="slot").model_dump(mode="json")
        await self.inject_raw_watermark("app1", "orders", "slot", wrong_app)
        with tc.assertRaises(LedgerTamperedError):
            await st.list_watermarks("app1", "orders")


class TestInMemoryWatermarkStoreContract(
    _WatermarkStoreContractMixin, unittest.IsolatedAsyncioTestCase
):
    async def asyncSetUp(self) -> None:
        self.store = InMemoryWatermarkStore()

    async def asyncTearDown(self) -> None:
        await self.store.close()

    async def inject_raw_watermark(
        self, app_id: str, ledger_id: str, stream_key: str, raw: Any
    ) -> None:
        assert isinstance(self.store, InMemoryWatermarkStore)
        self.store._items[(app_id, ledger_id, stream_key)] = raw


class TestFileWatermarkStoreContract(
    _WatermarkStoreContractMixin, unittest.IsolatedAsyncioTestCase
):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.store = FileWatermarkStore(Path(self._tmp.name) / "wm.json")

    async def asyncTearDown(self) -> None:
        await self.store.close()
        self._tmp.cleanup()

    async def inject_raw_watermark(
        self, app_id: str, ledger_id: str, stream_key: str, raw: Any
    ) -> None:
        assert isinstance(self.store, FileWatermarkStore)
        data = (
            json.loads(self.store.path.read_text(encoding="utf-8"))
            if self.store.path.exists()
            else {"format_version": 1, "watermarks": {}}
        )
        data["watermarks"][_watermark_map_key(app_id, ledger_id, stream_key)] = raw
        self.store.path.write_text(json.dumps(data), encoding="utf-8")


class TestAzureBlobWatermarkStoreContract(
    _WatermarkStoreContractMixin, unittest.IsolatedAsyncioTestCase
):
    async def asyncSetUp(self) -> None:
        self._svc = FakeBlobServiceClient()
        self.store = AzureBlobWatermarkStore(blob_service_client=self._svc)
        await self.store.ensure_container()

    async def asyncTearDown(self) -> None:
        await self.store.close()

    async def inject_raw_watermark(
        self, app_id: str, ledger_id: str, stream_key: str, raw: Any
    ) -> None:
        assert isinstance(self.store, AzureBlobWatermarkStore)
        payload = raw.encode("utf-8") if isinstance(raw, str) else json.dumps(raw).encode("utf-8")
        self._svc.containers["reconcile-state"][
            self.store._watermark_storage_key(app_id, ledger_id, stream_key)
        ] = (payload, "1")

    async def test_cas_retry_exhaustion_raises_storage_unavailable(self) -> None:
        from _fake_azure import ResourceModifiedError

        async def _always_conflict(container: str, name: str, data: bytes) -> None:
            raise ResourceModifiedError("conflict")

        self._svc.on_upload = _always_conflict
        try:
            with self.assertRaisesRegex(StorageUnavailableError, "Azure watermark write failed"):
                await self.store.put_watermark(_make_wm(1, "h1"))
        finally:
            self._svc.on_upload = None


class TestDaprStateWatermarkStoreContract(
    _WatermarkStoreContractMixin, unittest.IsolatedAsyncioTestCase
):
    async def asyncSetUp(self) -> None:
        self._sidecar = FakeDaprSidecar("statestore")
        self.store = DaprStateWatermarkStore(
            "statestore",
            dapr_http_url="http://dapr.local",
            api_token=None,
            transport=self._sidecar.transport(),
        )

    async def asyncTearDown(self) -> None:
        await self.store.close()

    async def inject_raw_watermark(
        self, app_id: str, ledger_id: str, stream_key: str, raw: Any
    ) -> None:
        assert isinstance(self.store, DaprStateWatermarkStore)
        self._sidecar.items[self.store._wm_key(app_id, ledger_id, stream_key)] = (raw, 1)
        idx_key = self.store._streams_key(app_id, ledger_id)
        existing, etag = self._sidecar.items.get(idx_key, ([], 0))
        keys = list(existing) if isinstance(existing, list) else []
        if stream_key not in keys:
            keys.append(stream_key)
        self._sidecar.items[idx_key] = (keys, etag + 1)

    async def test_context_manager_closes_owned_http_client(self) -> None:
        async with DaprStateWatermarkStore(
            "statestore",
            dapr_http_url="http://dapr.local",
            api_token=None,
            transport=self._sidecar.transport(),
        ) as owned:
            self.assertIsNone(await owned.get_watermark("app1", "orders", "s1"))
            client = owned._http._owned_client
            assert client is not None
        self.assertTrue(client.is_closed)


class TestBaseCheckpointStorageGuards(unittest.IsolatedAsyncioTestCase):
    async def test_unknown_policy_marker_raises_value_error(self) -> None:
        class _BadPolicyStorage(InMemoryCheckpointStorage):
            async def _raw_get_ledger_policy(self, app_id: str, ledger_id: str) -> dict[Any, Any]:
                return {"bogus": None}

        with self.assertRaisesRegex(ValueError, "Unknown ledger policy marker"):
            await _BadPolicyStorage().get_ledger_policy("app1", "orders")


if __name__ == "__main__":
    unittest.main()
