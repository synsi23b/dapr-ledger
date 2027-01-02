from __future__ import annotations

import base64
import binascii
import hashlib
from collections.abc import Awaitable, Callable, Collection, Mapping
from typing import Any

import httpx2

from dapr_ledger.dapr_http import (
    ENV_API_TOKEN,
    ApiTokenArg,
    DaprClientMixin,
    DaprHttpClient,
    first_write_item,
)
from dapr_ledger.dapr_state import DEFAULT_KEY_PREFIX, DaprStateLedgerStorage
from dapr_ledger.errors import PreconditionFailedError, PrivacyError, StorageUnavailableError
from dapr_ledger.privacy import SubjectRecord

_MakeRec = Callable[[], Awaitable[SubjectRecord]]
_MAX_CAS_ATTEMPTS = 5


def _enc_dapr(external_id: str, rec: SubjectRecord) -> dict[str, Any]:
    return {
        "external_id": external_id,
        "wrapped_dek": base64.b64encode(rec.wrapped_dek).decode("ascii"),
        "stream_epochs": dict(rec.stream_epochs),
    }


def _dec_dapr(subject_id: str, raw: Mapping[str, Any]) -> SubjectRecord:
    try:
        ext_id = raw["external_id"]
        if not isinstance(ext_id, str) or not ext_id:
            raise TypeError("external_id must be a non-empty string")
        raw_dek = raw["wrapped_dek"]
        if not isinstance(raw_dek, str):
            raise TypeError("wrapped_dek must be a base64 string")
        epochs_raw = raw.get("stream_epochs") or {}
        if not isinstance(epochs_raw, Mapping):
            raise TypeError("stream_epochs must be a mapping")
        return SubjectRecord(
            subject_id,
            ext_id,
            base64.b64decode(raw_dek.encode("ascii"), validate=True),
            dict(epochs_raw),
        )
    except (KeyError, TypeError, ValueError, binascii.Error) as exc:
        raise PrivacyError(f"Corrupted subject record for {subject_id!r}: {exc}") from exc


def _upsert_op(key: str, value: Any, etag: str | None = None) -> dict[str, Any]:
    return {"operation": "upsert", "request": first_write_item(key, value, etag)}


def _delete_op(key: str, etag: str | None = None) -> dict[str, Any]:
    req: dict[str, Any] = (
        {"key": key}
        if etag is None
        else {
            "key": key,
            "etag": etag,
            "options": {"concurrency": "first-write", "consistency": "strong"},
        }
    )
    return {"operation": "delete", "request": req}


def _parse_subject_index(raw: Any) -> set[str]:
    if raw is None:
        return set()
    if not isinstance(raw, list):
        raise PrivacyError("Corrupted Dapr subject index")
    return {sid for sid in raw if isinstance(sid, str) and sid}


def _parse_cache_epoch(raw: Any) -> int:
    if raw is None:
        return 0
    if isinstance(raw, Mapping):
        val = raw.get("epoch", 0)
        if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
            return val
    raise PrivacyError("Corrupted Dapr subject cache epoch")


class DaprStateSubjectStore(DaprClientMixin):
    """Transactional Dapr State Store SubjectStore partitioned under `{prefix}:subjects`."""

    def __init__(
        self,
        storage: DaprStateLedgerStorage | None = None,
        *,
        store_name: str = "statestore",
        dapr_http_url: str | None = None,
        api_token: ApiTokenArg = ENV_API_TOKEN,
        key_prefix: str = DEFAULT_KEY_PREFIX,
        timeout_seconds: float = 5.0,
        client: httpx2.AsyncClient | None = None,
        transport: httpx2.AsyncBaseTransport | None = None,
        http: DaprHttpClient | None = None,
    ) -> None:
        if storage is not None:
            if any(x is not None for x in (dapr_http_url, client, transport, http)):
                raise ValueError(
                    "Pass either storage or dapr_http_url/client/transport/http, not both"
                )
            self.store_name, self.key_prefix = storage.store_name, storage.key_prefix
            self._init_dapr_client(http=storage.http_client)
        else:
            self.store_name, self.key_prefix = store_name, key_prefix
            self._init_dapr_client(
                dapr_http_url=dapr_http_url,
                api_token=api_token,
                timeout_seconds=timeout_seconds,
                client=client,
                transport=transport,
                http=http,
            )
        self._meta = {"partitionKey": f"{self.key_prefix}:subjects"}

    def _ext_key(self, external_id: str) -> str:
        digest = hashlib.sha256(external_id.encode("utf-8")).hexdigest()
        return f"{self.key_prefix}:subject-ext:{digest}"

    def _id_key(self, subject_id: str) -> str:
        return f"{self.key_prefix}:subject-id:{subject_id}"

    def subjects_index_key(self) -> str:
        """Return the Dapr state key storing the subject_id index list."""
        return f"{self.key_prefix}:subjects:index"

    def cache_epoch_key(self) -> str:
        """Return the Dapr state key storing the monotonic subject cache epoch."""
        return f"{self.key_prefix}:subjects-meta:cache-epoch"

    async def _get(self, key: str) -> tuple[Any | None, str | None]:
        return await self._http.state_get(self.store_name, key, metadata=self._meta)

    async def _register_subject_id(self, subject_id: str) -> None:
        idx_key = self.subjects_index_key()

        def _add(raw: Any) -> list[str] | None:
            cur = _parse_subject_index(raw)
            return None if subject_id in cur else sorted({*cur, subject_id})

        try:
            await self._http.state_update_cas(
                self.store_name, idx_key, _add, metadata=self._meta, max_retries=_MAX_CAS_ATTEMPTS
            )
        except PreconditionFailedError as exc:
            raise StorageUnavailableError(f"Dapr subject index update conflict: {idx_key}") from exc

    async def _unregister_subject_id(self, subject_id: str) -> None:
        idx_key = self.subjects_index_key()

        def _rm(raw: Any) -> list[str] | None:
            cur = _parse_subject_index(raw)
            return sorted(cur - {subject_id}) if subject_id in cur else None

        try:
            await self._http.state_update_cas(
                self.store_name, idx_key, _rm, metadata=self._meta, max_retries=_MAX_CAS_ATTEMPTS
            )
        except PreconditionFailedError as exc:
            raise StorageUnavailableError(f"Dapr subject index update conflict: {idx_key}") from exc

    async def list_subject_ids(self) -> list[str]:
        """Return sorted subject_ids currently registered in the Dapr subject index."""
        raw, _ = await self._get(self.subjects_index_key())
        return sorted(_parse_subject_index(raw))

    async def get_cache_epoch(self) -> int:
        """Return the current subject cache invalidation epoch."""
        raw, _ = await self._get(self.cache_epoch_key())
        return _parse_cache_epoch(raw)

    async def bump_cache_epoch(self) -> int:
        """Atomically increment and return the subject cache invalidation epoch."""
        new_epoch = 0

        def _inc(raw: Any) -> dict[str, int]:
            nonlocal new_epoch
            new_epoch = _parse_cache_epoch(raw) + 1
            return {"epoch": new_epoch}

        try:
            await self._http.state_update_cas(
                self.store_name,
                self.cache_epoch_key(),
                _inc,
                metadata=self._meta,
                max_retries=_MAX_CAS_ATTEMPTS,
            )
        except PreconditionFailedError as exc:
            raise StorageUnavailableError(
                "Dapr subject cache epoch update exhausted retries"
            ) from exc
        return new_epoch

    async def ensure_indexes(self) -> None:
        """No-op because Dapr state stores do not require index setup."""
        return None

    async def get_or_create(self, external_id: str, make_record: _MakeRec) -> SubjectRecord:
        if (existing := await self.get_by_external_id(external_id)) is not None:
            return existing
        cand = await make_record()
        ops = [
            _upsert_op(self._ext_key(external_id), {"subject_id": cand.subject_id}),
            _upsert_op(self._id_key(cand.subject_id), _enc_dapr(external_id, cand)),
        ]
        try:
            await self._http.state_transaction(self.store_name, ops, metadata=self._meta)
        except PreconditionFailedError:
            if (winner := await self.get_by_external_id(external_id)) is None:
                raise PrivacyError(f"Failed to resolve subject {external_id!r}") from None
            return winner
        await self._register_subject_id(cand.subject_id)
        return SubjectRecord(cand.subject_id, external_id, cand.wrapped_dek, cand.stream_epochs)

    async def get_by_external_id(self, external_id: str) -> SubjectRecord | None:
        ext_val, _ = await self._get(self._ext_key(external_id))
        if ext_val is None:
            return None
        if not isinstance(ext_val, Mapping) or not isinstance(
            sid := ext_val.get("subject_id"), str
        ):
            raise PrivacyError(f"Corrupted subject index for {external_id!r}")
        return await self.get_by_subject_id(sid)

    async def get_by_subject_id(self, subject_id: str) -> SubjectRecord | None:
        id_val, _ = await self._get(self._id_key(subject_id))
        return _dec_dapr(subject_id, id_val) if id_val is not None else None

    async def get_many_by_subject_ids(
        self, subject_ids: Collection[str]
    ) -> dict[str, SubjectRecord]:
        if not subject_ids:
            return {}
        unique_ids = list(set(subject_ids))
        keys = [self._id_key(sid) for sid in unique_ids]
        fetched = await self._http.state_bulk_get(self.store_name, keys, metadata=self._meta)
        return {
            sid: _dec_dapr(sid, raw)
            for sid, key in zip(unique_ids, keys, strict=True)
            if (raw := fetched.get(key)) is not None
        }

    async def set_stream_epoch(
        self,
        subject_id: str,
        ledger_id: str,
        stream_key: str,
        *,
        expected_stream_key: str | None = None,
    ) -> SubjectRecord:
        id_key = self._id_key(subject_id)
        for attempt in range(_MAX_CAS_ATTEMPTS):
            raw, etag = await self._get(id_key)
            if raw is None:
                raise PrivacyError(f"Subject {subject_id!r} not found or erased")
            active = (raw.get("stream_epochs") or {}).get(ledger_id, subject_id)
            if expected_stream_key is not None and active != expected_stream_key:
                raise ValueError(
                    f"Cannot activate epoch {stream_key!r}: "
                    f"active stream is {active!r}, expected {expected_stream_key!r}"
                )
            updated = {
                **raw,
                "stream_epochs": {**(raw.get("stream_epochs") or {}), ledger_id: stream_key},
            }
            try:
                await self._http.state_save(
                    self.store_name, [first_write_item(id_key, updated, etag)], metadata=self._meta
                )
                return _dec_dapr(subject_id, updated)
            except PreconditionFailedError:
                if attempt == _MAX_CAS_ATTEMPTS - 1:
                    raise
        raise PrivacyError(f"Subject {subject_id!r} update exhausted retries")  # pragma: no cover

    async def rename_external_id(
        self, old_external_id: str, new_external_id: str
    ) -> SubjectRecord | None:
        if old_external_id == new_external_id:
            return await self.get_by_external_id(old_external_id)
        old_key, new_key = self._ext_key(old_external_id), self._ext_key(new_external_id)
        old_val, old_etag = await self._get(old_key)
        if old_val is None:
            return None
        if (await self._get(new_key))[0] is not None:
            raise ValueError(f"Subject external_id {new_external_id!r} already exists")
        sid = str(old_val["subject_id"])
        id_key = self._id_key(sid)
        id_val, id_etag = await self._get(id_key)
        if id_val is None:
            return None
        updated = {**id_val, "external_id": new_external_id}
        ops = [
            _delete_op(old_key, old_etag),
            _upsert_op(new_key, {"subject_id": sid}),
            _upsert_op(id_key, updated, id_etag),
        ]
        try:
            await self._http.state_transaction(self.store_name, ops, metadata=self._meta)
        except PreconditionFailedError as exc:
            if (await self._get(new_key))[0] is not None:
                raise ValueError(f"Subject external_id {new_external_id!r} already exists") from exc
            raise
        return _dec_dapr(sid, updated)

    async def delete_by_external_id(self, external_id: str) -> str | None:
        ext_key = self._ext_key(external_id)
        for attempt in range(_MAX_CAS_ATTEMPTS):
            ext_val, ext_etag = await self._get(ext_key)
            if ext_val is None:
                return None
            if not isinstance(ext_val, Mapping) or not isinstance(
                sid := ext_val.get("subject_id"), str
            ):
                raise PrivacyError(f"Corrupted subject index for {external_id!r}")
            id_key = self._id_key(sid)
            id_val, id_etag = await self._get(id_key)
            ops = [_delete_op(ext_key, ext_etag)]
            if isinstance(id_val, Mapping) and id_val.get("external_id") == external_id:
                ops.append(_delete_op(id_key, id_etag))
            try:
                await self._http.state_transaction(self.store_name, ops, metadata=self._meta)
                await self._unregister_subject_id(sid)
                return sid
            except PreconditionFailedError as exc:
                if attempt == _MAX_CAS_ATTEMPTS - 1:
                    raise StorageUnavailableError(
                        f"Subject {external_id!r} delete exhausted CAS retries"
                    ) from exc
        raise StorageUnavailableError(  # pragma: no cover
            f"Subject {external_id!r} delete exhausted CAS retries"
        )

    async def delete_by_subject_id(self, subject_id: str) -> bool:
        id_key = self._id_key(subject_id)
        for attempt in range(_MAX_CAS_ATTEMPTS):
            id_val, id_etag = await self._get(id_key)
            if id_val is None:
                return False
            if not isinstance(id_val, Mapping) or not isinstance(
                ext_id := id_val.get("external_id"), str
            ):
                raise PrivacyError(f"Corrupted subject record for {subject_id!r}")
            ext_key = self._ext_key(ext_id)
            ext_val, ext_etag = await self._get(ext_key)
            ops = [_delete_op(id_key, id_etag)]
            if isinstance(ext_val, Mapping) and ext_val.get("subject_id") == subject_id:
                ops.insert(0, _delete_op(ext_key, ext_etag))
            try:
                await self._http.state_transaction(self.store_name, ops, metadata=self._meta)
                await self._unregister_subject_id(subject_id)
                return True
            except PreconditionFailedError as exc:
                if attempt == _MAX_CAS_ATTEMPTS - 1:
                    raise StorageUnavailableError(
                        f"Subject {subject_id!r} delete exhausted CAS retries"
                    ) from exc
        raise StorageUnavailableError(  # pragma: no cover
            f"Subject {subject_id!r} delete exhausted CAS retries"
        )
