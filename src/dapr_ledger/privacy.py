from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
import re
import uuid
from collections.abc import Awaitable, Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Literal, Protocol, cast

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import InvalidUnwrap, aes_key_unwrap, aes_key_wrap

from dapr_ledger.errors import PrivacyError
from dapr_ledger.models import (
    MAX_NOTES_LENGTH,
    LedgerEntryData,
    StoredLedgerEntry,
    validate_identifier,
)
from dapr_ledger.storage import StoredEntry, normalize_stored_entry_mapping

logger = logging.getLogger(__name__)

_DEK_SIZE = 32
_NONCE_SIZE = 12
_TAG_SIZE = 16
_KW_PREFIX = b"kw:v1:"
_TEXT_TOKEN_PREFIX = "enc:v1:"  # noqa: S105
_JSON_TOKEN_PREFIX = "enc:v1j:"  # noqa: S105
_KEY_ID_RE = re.compile(r"\A[A-Za-z0-9._-]{1,64}\Z")
_EPOCH_RE = re.compile(r"\A(.+)\.e([2-9]|[1-9][0-9]+)\Z")
_SUBJECT_MODES = ("auto", "actor", "stream")
_DECRYPTION_FAILED = "privacy_decryption_failed"
_SHREDDED = object()

SubjectMode = Literal["auto", "actor", "stream"]
ResolvedSubject = Literal["actor", "stream"]
_Tok = tuple[str, str, str]
_AnyMap = Mapping[str, Any]
_Cache = dict[str, bytes]
_Aad = str | bytes | None


def normalize_external_id(external_id: str) -> str:
    """Strip surrounding whitespace from external_id, reject empty values, preserve case."""
    if not isinstance(external_id, str) or not (cleaned := external_id.strip()):
        raise ValueError("external_id must be a non-empty string")
    return cleaned


def parse_epoch_subject_id(stream_key: str) -> str:
    """Strip an optional .e<N> (N >= 2, no leading zeros) epoch suffix from stream_key."""
    return m.group(1) if (m := _EPOCH_RE.fullmatch(stream_key)) is not None else stream_key


def next_epoch_stream_key(base_subject_id: str, *existing_keys: str) -> str:
    """Return the next epoch key <base_subject_id>.e<N> strictly after all existing_keys."""
    epochs = [
        int(m.group(2))
        for k in existing_keys
        if parse_epoch_subject_id(k) == base_subject_id and (m := _EPOCH_RE.fullmatch(k))
    ]
    return f"{base_subject_id}.e{max(epochs, default=1) + 1}"


def _split_token(token: Any) -> _Tok | None:
    if not isinstance(token, str):
        return None
    for prefix in (_TEXT_TOKEN_PREFIX, _JSON_TOKEN_PREFIX):
        if token.startswith(prefix):
            parts = token[len(prefix) :].split(":")
            return (prefix, parts[0], parts[1]) if len(parts) == 2 and all(parts) else None
    return None


def parse_token_subject_id(token: Any) -> str | None:
    """Return the embedded subject_id for a valid enc:v1:/enc:v1j: token string, else None."""
    return None if (p := _split_token(token)) is None else p[1]


def is_encrypted_token(value: Any) -> bool:
    """Return True when value matches the enc:v1: or enc:v1j: ciphertext token syntax."""
    return parse_token_subject_id(value) is not None


def _normalize_encrypt_fields(fields: Sequence[str]) -> tuple[str, ...]:
    if isinstance(fields, (str, bytes, bytearray)) or not isinstance(fields, Sequence):
        raise ValueError("encrypt_fields must be a sequence of field path strings")
    result: dict[str, None] = {}
    for item in fields:
        if not isinstance(item, str) or item != item.strip() or not all(item.split(".")):
            raise ValueError(f"Invalid encrypt_fields path: {item!r}")
        result[item] = None
    ordered = sorted(result)
    for i, a in enumerate(ordered):
        prefix = a + "."
        for b in ordered[i + 1 :]:
            if b.startswith(prefix):
                raise ValueError(f"Overlapping encrypt_fields paths: {a!r} and {b!r}")
            if not b.startswith(a):
                break
    return tuple(result)


@dataclass(frozen=True, slots=True)
class SubjectRecord:
    """Mutable-zone identity mapping and wrapped DEK for one Subject."""

    subject_id: str
    external_id: str
    wrapped_dek: bytes
    stream_epochs: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))

    def __post_init__(self) -> None:
        object.__setattr__(self, "stream_epochs", MappingProxyType(dict(self.stream_epochs)))

    def active_stream_key(self, ledger_id: str) -> str:
        """Return the active stored stream key for ledger_id (base subject_id by default)."""
        return self.stream_epochs.get(ledger_id, self.subject_id)

    def epoch_stream_keys(self, ledger_id: str) -> tuple[str, ...]:
        """Return stored stream keys for ledger_id in oldest-to-newest epoch order."""
        active = self.active_stream_key(ledger_id)
        if active == self.subject_id:
            return (self.subject_id,)
        if (m := _EPOCH_RE.fullmatch(active)) is not None and m.group(1) == self.subject_id:
            return (
                self.subject_id,
                *(f"{self.subject_id}.e{i}" for i in range(2, int(m.group(2)) + 1)),
            )
        return (self.subject_id, active)


def normalize_raw_entry(raw: StoredEntry | Mapping[str, Any]) -> dict[str, Any]:
    """Normalize a StoredLedgerEntry, LedgerEntryData, or raw DB doc into canonical keys."""
    if isinstance(raw, (StoredLedgerEntry, LedgerEntryData)):
        return raw.model_dump(mode="json")
    if not isinstance(raw, Mapping):
        raise TypeError(f"Expected StoredEntry or mapping, got {type(raw).__name__}")
    doc = normalize_stored_entry_mapping(raw)
    if doc.get("corrupted_duplicate_alias"):
        raise ValueError("Raw entry contains both compact and canonical key aliases")
    return doc


_RecMap = Mapping[str, SubjectRecord]


@dataclass(frozen=True, slots=True)
class PrivacyPolicy:
    """Per-ledger pseudonymization and field/payload encryption policy."""

    pseudonymize_actor: bool = True
    pseudonymize_stream_key: bool = False
    encrypt_notes: bool = True
    notes_subject: SubjectMode = "auto"
    encrypt_fields: tuple[str, ...] = ()
    encrypt_payload: bool = False
    payload_subject: SubjectMode = "auto"
    redacted_text: str = "[REDACTED]"
    redacted_value: Any = "[REDACTED]"
    bind_aad: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.redacted_text, str) or not (
            1 <= len(self.redacted_text) <= MAX_NOTES_LENGTH
        ):
            raise ValueError(f"redacted_text must be a 1-{MAX_NOTES_LENGTH} character string")
        object.__setattr__(self, "encrypt_fields", _normalize_encrypt_fields(self.encrypt_fields))
        if self.encrypt_payload and self.encrypt_fields:
            raise ValueError("encrypt_payload and encrypt_fields are mutually exclusive")
        if not (self.pseudonymize_actor or self.encrypt_notes or self.transforms_payload):
            raise ValueError("PrivacyPolicy must enable at least one protection")
        for name, mode, res in (
            ("notes_subject", self.notes_subject, self.resolved_notes_subject),
            ("payload_subject", self.payload_subject, self.resolved_payload_subject),
        ):
            if mode not in _SUBJECT_MODES:
                raise ValueError(f"{name} must be one of {_SUBJECT_MODES}")
            if res == "stream" and not self.pseudonymize_stream_key:
                raise ValueError(f"{name}='stream' requires pseudonymize_stream_key=True")
            if res == "actor" and not self.pseudonymize_actor:
                raise ValueError(f"{name}='actor' requires pseudonymize_actor=True")

    @property
    def transforms_payload(self) -> bool:
        return self.pseudonymize_stream_key or self.encrypt_payload or bool(self.encrypt_fields)

    @property
    def resolved_notes_subject(self) -> ResolvedSubject:
        if self.notes_subject == "auto":
            return "stream" if self.pseudonymize_stream_key else "actor"
        return self.notes_subject

    @property
    def resolved_payload_subject(self) -> ResolvedSubject:
        if self.payload_subject == "auto":
            return "stream" if self.pseudonymize_stream_key else "actor"
        return self.payload_subject

    @classmethod
    def config_ledger(
        cls, *, encrypt_notes: bool = True, redacted_text: str = "[REDACTED]"
    ) -> PrivacyPolicy:
        return cls(encrypt_notes=encrypt_notes, redacted_text=redacted_text)

    @classmethod
    def user_ledger(
        cls,
        *,
        encrypt_notes: bool = True,
        encrypt_fields: Sequence[str] = (),
        encrypt_payload: bool = False,
        redacted_text: str = "[REDACTED]",
        redacted_value: Any = "[REDACTED]",
    ) -> PrivacyPolicy:
        return cls(
            pseudonymize_stream_key=True,
            encrypt_notes=encrypt_notes,
            encrypt_fields=_normalize_encrypt_fields(encrypt_fields),
            encrypt_payload=encrypt_payload,
            redacted_text=redacted_text,
            redacted_value=redacted_value,
        )


def _validate_dek(dek: bytes, label: str = "DEK") -> bytes:
    if not isinstance(dek, (bytes, bytearray)) or len(dek) != _DEK_SIZE:
        raise PrivacyError(f"{label} must be {_DEK_SIZE} bytes")
    return bytes(dek)


def _validate_kek(key_id: str, kek: bytes) -> bytes:
    if not isinstance(key_id, str) or not _KEY_ID_RE.fullmatch(key_id):
        raise ValueError(f"Invalid KEK key_id {key_id!r}")
    if not isinstance(kek, (bytes, bytearray)) or len(kek) != _DEK_SIZE:
        raise ValueError(f"KEK {key_id!r} must be {_DEK_SIZE} bytes")
    return bytes(kek)


class KeyWrapper(Protocol):
    async def wrap(self, plaintext_dek: bytes) -> bytes: ...
    async def unwrap(self, wrapped_dek: bytes) -> bytes: ...


class LocalAesKeyWrapper:
    """RFC 3394 AES-256-KW key wrapper supporting multi-key rotation."""

    def __init__(
        self,
        key: bytes | None = None,
        *,
        keys: Mapping[str, bytes] | None = None,
        active_key_id: str | None = None,
    ) -> None:
        if (key is None) == (keys is None):
            raise ValueError("Specify exactly one of key or keys")
        if key is not None:
            kid = "default" if active_key_id is None else active_key_id
            self._keys, self._active_key_id = {kid: _validate_kek(kid, key)}, kid
            return
        if not keys or active_key_id is None or active_key_id not in keys:
            raise ValueError("keys must be non-empty and contain active_key_id")
        self._keys = {kid: _validate_kek(kid, raw) for kid, raw in keys.items()}
        self._active_key_id = active_key_id

    async def wrap(self, plaintext_dek: bytes) -> bytes:
        wrapped = aes_key_wrap(self._keys[self._active_key_id], _validate_dek(plaintext_dek))
        return _KW_PREFIX + self._active_key_id.encode("ascii") + b":" + wrapped

    async def unwrap(self, wrapped_dek: bytes) -> bytes:
        try:
            if not isinstance(wrapped_dek, (bytes, bytearray)) or not wrapped_dek.startswith(
                _KW_PREFIX
            ):
                raise PrivacyError("Invalid wrapped DEK format")
            kid_b, blob = bytes(wrapped_dek[len(_KW_PREFIX) :]).split(b":", 1)
            key_id = kid_b.decode("ascii")
            if (kek := self._keys.get(key_id)) is None:
                raise PrivacyError(f"Unknown KEK key_id: {key_id!r}")
            return _validate_dek(aes_key_unwrap(kek, blob), "unwrapped DEK")
        except (InvalidUnwrap, ValueError) as exc:
            raise PrivacyError("Failed to unwrap DEK") from exc


class NoopKeyWrapper:
    """Dev/test KeyWrapper that stores plaintext DEKs unchanged and logs a warning."""

    def __init__(self) -> None:
        logger.warning("Using NoopKeyWrapper (plaintext DEKs; dev/test only)")

    async def wrap(self, plaintext_dek: bytes) -> bytes:
        return _validate_dek(plaintext_dek, "plaintext DEK")

    async def unwrap(self, wrapped_dek: bytes) -> bytes:
        return _validate_dek(wrapped_dek, "wrapped DEK")


_MakeRec = Callable[[], Awaitable[SubjectRecord]]


class SubjectStore(Protocol):
    async def ensure_indexes(self) -> None: ...
    async def get_or_create(self, external_id: str, make_record: _MakeRec) -> SubjectRecord: ...
    async def get_by_external_id(self, external_id: str) -> SubjectRecord | None: ...
    async def get_by_subject_id(self, subject_id: str) -> SubjectRecord | None: ...
    async def get_many_by_subject_ids(
        self, subject_ids: Collection[str]
    ) -> dict[str, SubjectRecord]: ...
    async def set_stream_epoch(
        self, subject_id: str, ledger_id: str, stream_key: str
    ) -> SubjectRecord: ...
    async def rename_external_id(
        self, old_external_id: str, new_external_id: str
    ) -> SubjectRecord | None: ...
    async def delete_by_external_id(self, external_id: str) -> str | None: ...
    async def delete_by_subject_id(self, subject_id: str) -> bool: ...
    async def close(self) -> None: ...


class InMemorySubjectStore:
    """Async-safe in-memory SubjectStore for tests and local development."""

    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._by_sid: dict[str, SubjectRecord] = {}
        self._by_ext: dict[str, str] = {}

    async def __aenter__(self) -> InMemorySubjectStore:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    async def ensure_indexes(self) -> None:
        return None

    async def close(self) -> None:
        return None

    async def get_or_create(self, external_id: str, make_record: _MakeRec) -> SubjectRecord:
        async with self._lock:
            if (sid := self._by_ext.get(external_id)) is not None:
                return self._by_sid[sid]
        rec = await make_record()
        async with self._lock:
            if (sid := self._by_ext.get(external_id)) is not None:
                return self._by_sid[sid]
            self._by_sid[rec.subject_id], self._by_ext[external_id] = rec, rec.subject_id
            return rec

    async def get_by_external_id(self, external_id: str) -> SubjectRecord | None:
        async with self._lock:
            return self._by_sid.get(self._by_ext.get(external_id, ""))

    async def get_by_subject_id(self, subject_id: str) -> SubjectRecord | None:
        async with self._lock:
            return self._by_sid.get(subject_id)

    async def get_many_by_subject_ids(
        self, subject_ids: Collection[str]
    ) -> dict[str, SubjectRecord]:
        async with self._lock:
            return {s: self._by_sid[s] for s in subject_ids if s in self._by_sid}

    async def set_stream_epoch(
        self, subject_id: str, ledger_id: str, stream_key: str
    ) -> SubjectRecord:
        async with self._lock:
            if (r := self._by_sid.get(subject_id)) is None:
                raise PrivacyError(f"Subject {subject_id!r} not found or erased")
            upd = SubjectRecord(
                r.subject_id,
                r.external_id,
                r.wrapped_dek,
                {**r.stream_epochs, ledger_id: stream_key},
            )
            self._by_sid[subject_id] = upd
            return upd

    async def rename_external_id(
        self, old_external_id: str, new_external_id: str
    ) -> SubjectRecord | None:
        async with self._lock:
            if (sid := self._by_ext.get(old_external_id)) is None:
                return None
            if old_external_id == new_external_id:
                return self._by_sid[sid]
            if new_external_id in self._by_ext:
                raise ValueError(f"external_id {new_external_id!r} already exists")
            r = self._by_sid[sid]
            upd = SubjectRecord(sid, new_external_id, r.wrapped_dek, r.stream_epochs)
            del self._by_ext[old_external_id]
            self._by_ext[new_external_id], self._by_sid[sid] = sid, upd
            return upd

    async def delete_by_external_id(self, external_id: str) -> str | None:
        async with self._lock:
            if (sid := self._by_ext.pop(external_id, None)) is not None:
                self._by_sid.pop(sid, None)
            return sid

    async def delete_by_subject_id(self, subject_id: str) -> bool:
        async with self._lock:
            if (rec := self._by_sid.pop(subject_id, None)) is None:
                return False
            self._by_ext.pop(rec.external_id, None)
            return True


def _aad_bytes(aad: str | bytes | None) -> bytes | None:
    return aad.encode("utf-8") if isinstance(aad, str) else aad


def _join_aad(base: str | None, suffix: str) -> bytes | None:
    return None if base is None else f"{base}{suffix}".encode()


def _enc_tok(prefix: str, sid: str, dek: bytes, raw: bytes, aad: bytes | None) -> str:
    nonce = os.urandom(_NONCE_SIZE)
    body = base64.urlsafe_b64encode(nonce + AESGCM(dek).encrypt(nonce, raw, aad)).rstrip(b"=")
    return f"{prefix}{sid}:{body.decode('ascii')}"


def _enc_json(sid: str, dek: bytes, value: Any, aad: bytes | None) -> str:
    raw = json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode(
        "utf-8"
    )
    return _enc_tok(_JSON_TOKEN_PREFIX, sid, dek, raw, aad)


def _dec_tok(parsed: _Tok, dek: bytes, aad: bytes | None, text_only: bool) -> Any:
    prefix, _, body = parsed
    if text_only and prefix != _TEXT_TOKEN_PREFIX:
        raise PrivacyError("Expected enc:v1: text token")
    try:
        raw = base64.b64decode(body + "=" * (-len(body) % 4), altchars=b"-_", validate=True)
        if len(raw) < _NONCE_SIZE + _TAG_SIZE:
            raise PrivacyError("Ciphertext token is truncated")
        text = AESGCM(dek).decrypt(raw[:_NONCE_SIZE], raw[_NONCE_SIZE:], aad).decode("utf-8")
        return text if prefix == _TEXT_TOKEN_PREFIX else json.loads(text)
    except (InvalidTag, ValueError, RecursionError) as exc:
        raise PrivacyError("Failed to decrypt privacy token") from exc


def _enc_pl(sid: str, dek: bytes, pl: _AnyMap, aad: bytes | None) -> dict[str, Any]:
    tok = _enc_json(sid, dek, {k: v for k, v in pl.items() if k != "epoch_cutover"}, aad)
    return (
        {"_enc": tok, "epoch_cutover": pl["epoch_cutover"]}
        if "epoch_cutover" in pl
        else {"_enc": tok}
    )


def _apply_env(env: dict[str, Any], val: Any, shredded: bool, redacted: Any) -> Any:
    has_cut = "epoch_cutover" in env
    if shredded:
        return {"_enc": redacted, "epoch_cutover": env["epoch_cutover"]} if has_cut else redacted
    return (
        {**val, "epoch_cutover": env["epoch_cutover"]} if has_cut and isinstance(val, dict) else val
    )


def _walk_parent(root: _AnyMap, segs: list[str], *, strict: bool, path: str = "") -> Any:
    cur: Any = root
    for idx, seg in enumerate(segs[:-1]):
        if not isinstance(cur, Mapping) or seg not in cur or cur[seg] is None:
            return None
        if strict and not isinstance(cur[seg], dict):
            raise ValueError(
                f"Path {path!r} intermediate {'.'.join(segs[: idx + 1])!r} is not a dict"
            )
        cur = cur[seg]
    return (
        cur if isinstance(cur, Mapping) and segs[-1] in cur and cur[segs[-1]] is not None else None
    )


def _set_cloned(clones: dict[tuple[str, ...], dict[str, Any]], segs: list[str], val: Any) -> None:
    par = clones[()]
    for idx, seg in enumerate(segs[:-1]):
        pref = tuple(segs[: idx + 1])
        if pref not in clones:
            par[seg] = clones[pref] = dict(par[seg])
        par = clones[pref]
    par[segs[-1]] = val


def _collect_tokens(data: _AnyMap, fields: Sequence[str]) -> list[tuple[str, _Tok]]:
    out: list[tuple[str, _Tok]] = []
    for path in fields:
        segs = path.split(".")
        par = _walk_parent(data, segs, strict=False)
        if par is not None and (tok := _split_token(par[segs[-1]])) is not None:
            out.append((path, tok))
    return out


def _enc_fields(
    sid: str, dek: bytes, data: _AnyMap, fields: Sequence[str], base: str | None
) -> dict[str, Any]:
    clones: dict[tuple[str, ...], dict[str, Any]] = {(): dict(data)}
    for path in fields:
        segs = path.split(".")
        if (par := _walk_parent(clones[()], segs, strict=True, path=path)) is not None:
            _set_cloned(clones, segs, _enc_json(sid, dek, par[segs[-1]], _join_aad(base, path)))
    return clones[()]


def _collect_sids(policy: PrivacyPolicy, docs: Sequence[_AnyMap]) -> set[str]:
    sids: set[str] = set()
    for doc in docs:
        sk, act, pl = doc.get("stream_key"), doc.get("actor"), doc.get("payload")
        if policy.pseudonymize_stream_key and isinstance(sk, str):
            sids.add(parse_epoch_subject_id(sk))
        if policy.pseudonymize_actor and isinstance(act, str):
            sids.add(act)
        if policy.encrypt_notes and (ns := parse_token_subject_id(doc.get("notes"))):
            sids.add(ns)
        if isinstance(pl, Mapping):
            if policy.encrypt_payload and (es := parse_token_subject_id(pl.get("_enc"))):
                sids.add(es)
            elif policy.encrypt_fields:
                sids.update(t[1] for _, t in _collect_tokens(pl, policy.encrypt_fields))
    return sids


@dataclass(frozen=True, slots=True)
class ProtectedEntryInputs:
    stored_actor: str
    stored_notes: str
    stored_payload: dict[str, Any]
    stored_stream_key: str
    return_stream_key: str


@dataclass(frozen=True, slots=True)
class UnprotectedEntry:
    doc: dict[str, Any]
    shredded_subject_ids: tuple[str, ...]
    privacy_error: str | None


class PrivacyManager:
    """Stateless, cache-free pseudonymization and crypto-shredding engine."""

    def __init__(self, store: SubjectStore, *, key_wrapper: KeyWrapper) -> None:
        if store is None or key_wrapper is None:
            raise ValueError("store and key_wrapper are required")
        self._store, self._key_wrapper = store, key_wrapper

    @property
    def store(self) -> SubjectStore:
        return self._store

    async def __aenter__(self) -> PrivacyManager:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    async def close(self) -> None:
        await self._store.close()

    async def ensure_indexes(self) -> None:
        await self._store.ensure_indexes()

    async def resolve_subject(self, external_id: str) -> SubjectRecord:
        ext = normalize_external_id(external_id)

        async def _make() -> SubjectRecord:
            return SubjectRecord(
                str(uuid.uuid4()), ext, await self._key_wrapper.wrap(os.urandom(_DEK_SIZE))
            )

        return await self._store.get_or_create(ext, _make)

    async def resolve_subject_id(self, external_id: str) -> str:
        return (await self.resolve_subject(external_id)).subject_id

    async def lookup_subject(self, external_id: str) -> SubjectRecord | None:
        return await self._store.get_by_external_id(normalize_external_id(external_id))

    async def lookup_subject_id(self, external_id: str) -> str | None:
        return None if (rec := await self.lookup_subject(external_id)) is None else rec.subject_id

    async def lookup_external_id(self, subject_id: str) -> str | None:
        rec = await self._store.get_by_subject_id(parse_epoch_subject_id(subject_id))
        return None if rec is None else rec.external_id

    async def set_stream_epoch(
        self, subject_id: str, ledger_id: str, stream_key: str
    ) -> SubjectRecord:
        return await self._store.set_stream_epoch(subject_id, ledger_id, stream_key)

    async def erase(self, external_id: str) -> bool:
        return (
            await self._store.delete_by_external_id(normalize_external_id(external_id))
        ) is not None

    async def erase_by_subject_id(self, subject_id: str) -> bool:
        return await self._store.delete_by_subject_id(subject_id)

    async def rename_subject(self, old_external_id: str, new_external_id: str) -> str | None:
        old_n = normalize_external_id(old_external_id)
        new_n = normalize_external_id(new_external_id)
        st = self._store
        rec = await (
            st.get_by_external_id(old_n) if old_n == new_n else st.rename_external_id(old_n, new_n)
        )
        return None if rec is None else rec.subject_id

    async def _unwrap(self, rec: SubjectRecord, cache: _Cache | None = None) -> bytes:
        if cache is not None and rec.subject_id in cache:
            return cache[rec.subject_id]
        dek = _validate_dek(await self._key_wrapper.unwrap(rec.wrapped_dek), "unwrapped DEK")
        if cache is not None:
            cache[rec.subject_id] = dek
        return dek

    async def _resolve_enc(self, subject: str, by_sid: bool) -> tuple[SubjectRecord, bytes]:
        if by_sid:
            if (rec := await self._store.get_by_subject_id(subject)) is None:
                raise PrivacyError(f"Subject {subject!r} not found or erased")
        else:
            rec = await self.resolve_subject(subject)
        return rec, await self._unwrap(rec)

    async def _dec_one(
        self, token: Any, aad: str | bytes | None, red: Any, text: bool
    ) -> tuple[bool, Any]:
        if (p := _split_token(token)) is None:
            return False, token
        rec = await self._store.get_by_subject_id(p[1])
        val, ss, _ = await self._dec_cached(
            p, {p[1]: rec} if rec else {}, {}, _aad_bytes(aad), text, False
        )
        return (True, red) if ss else (False, val)

    async def _dec_cached(
        self, tok: _Tok, recs: _RecMap, cache: _Cache, aad: bytes | None, text: bool, tol: bool
    ) -> tuple[Any, str | None, str | None]:
        if (rec := recs.get(tok[1])) is None:
            return _SHREDDED, tok[1], None
        try:
            return _dec_tok(tok, await self._unwrap(rec, cache), aad, text), None, None
        except PrivacyError:
            if not tol:
                raise
            return _SHREDDED, None, _DECRYPTION_FAILED

    async def _dec_fields(
        self,
        data: _AnyMap,
        found: Sequence[tuple[str, _Tok]],
        recs: _RecMap,
        cache: _Cache,
        base: str | None,
        red: Any,
        tol: bool,
    ) -> tuple[dict[str, Any], list[str], str | None]:
        clones: dict[tuple[str, ...], dict[str, Any]] = {(): dict(data)}
        shredded, err_out = [], None
        for path, tok in found:
            val, ss, err = await self._dec_cached(
                tok, recs, cache, _join_aad(base, path), False, tol
            )
            if err is not None:
                err_out = err
                continue
            if ss is not None:
                shredded.append(ss)
                val = red
            _set_cloned(clones, path.split("."), val)
        return clones[()], shredded, err_out

    async def encrypt_text(
        self, subject: str, plaintext: str, *, by_subject_id: bool = False, aad: _Aad = None
    ) -> str:
        if not isinstance(plaintext, str):
            raise TypeError("plaintext must be a str")
        rec, dek = await self._resolve_enc(subject, by_subject_id)
        return _enc_tok(
            _TEXT_TOKEN_PREFIX, rec.subject_id, dek, plaintext.encode(), _aad_bytes(aad)
        )

    async def decrypt_text(
        self, token: str, *, aad: _Aad = None, redacted: str = "[REDACTED]"
    ) -> str:
        return (await self._dec_one(token, aad, redacted, True))[1]

    async def encrypt_value(
        self, subject: str, value: Any, *, by_subject_id: bool = False, aad: _Aad = None
    ) -> str:
        rec, dek = await self._resolve_enc(subject, by_subject_id)
        return _enc_json(rec.subject_id, dek, value, _aad_bytes(aad))

    async def decrypt_value(
        self, token: Any, *, aad: _Aad = None, redacted: Any = "[REDACTED]"
    ) -> Any:
        return (await self._dec_one(token, aad, redacted, False))[1]

    async def encrypt_fields(
        self,
        subject: str,
        data: Mapping[str, Any],
        fields: Sequence[str],
        *,
        by_subject_id: bool = False,
        aad_prefix: str | None = None,
    ) -> dict[str, Any]:
        if not (norm := _normalize_encrypt_fields(fields)):
            return dict(data)
        rec, dek = await self._resolve_enc(subject, by_subject_id)
        return _enc_fields(
            rec.subject_id, dek, data, norm, None if aad_prefix is None else f"{aad_prefix}."
        )

    async def decrypt_fields(
        self,
        data: Mapping[str, Any],
        fields: Sequence[str],
        *,
        aad_prefix: str | None = None,
        redacted: Any = "[REDACTED]",
    ) -> dict[str, Any]:
        if not (found := _collect_tokens(data, _normalize_encrypt_fields(fields))):
            return dict(data)
        recs = await self._store.get_many_by_subject_ids({t[1] for _, t in found})
        pfx = None if aad_prefix is None else f"{aad_prefix}."
        return (await self._dec_fields(data, found, recs, {}, pfx, redacted, False))[0]

    async def encrypt_payload(
        self,
        subject: str,
        payload: Mapping[str, Any],
        *,
        by_subject_id: bool = False,
        aad: _Aad = None,
    ) -> dict[str, Any]:
        rec, dek = await self._resolve_enc(subject, by_subject_id)
        return _enc_pl(rec.subject_id, dek, payload, _aad_bytes(aad))

    async def decrypt_payload(
        self, envelope: Any, *, aad: _Aad = None, redacted: Any = "[REDACTED]"
    ) -> Any:
        if not isinstance(envelope, dict) or not is_encrypted_token(envelope.get("_enc")):
            return envelope
        shredded, val = await self._dec_one(envelope["_enc"], aad, redacted, False)
        return _apply_env(envelope, val, shredded, redacted)

    async def _resolve_write_stream(
        self,
        p: PrivacyPolicy,
        lid: str,
        sk_f: str,
        raw_sk: str,
        exp: bool,
        raw_st: str | None,
        pl: dict[str, Any],
    ) -> tuple[SubjectRecord | None, str, str]:
        if not p.pseudonymize_stream_key:
            sk = raw_st if raw_st is not None else raw_sk
            return None, sk, sk
        if raw_st is not None:
            base = parse_epoch_subject_id(raw_st)
            if (rec := await self._store.get_by_subject_id(base)) is None:
                raise PrivacyError(f"Subject {base!r} not found or erased")
            stored_sk = raw_st
        else:
            rec = await self.resolve_subject(normalize_external_id(raw_sk))
            stored_sk = rec.active_stream_key(lid)
        if sk_f in pl:
            pv = pl[sk_f]
            bad = not isinstance(pv, str) or normalize_external_id(pv) != rec.external_id
            if exp and raw_st is None and bad:
                raise ValueError(f"payload[{sk_f!r}] must match stream_key")
            pl[sk_f] = rec.subject_id
        return rec, stored_sk, rec.external_id

    async def protect_entry_inputs(
        self,
        policy: PrivacyPolicy,
        *,
        app_id: str,
        ledger_id: str,
        stream_key_field: str,
        actor: str,
        notes: str,
        payload_dict: dict[str, Any],
        raw_stream_key: str,
        explicit_stream_key: bool,
        raw_stored_stream_key: str | None = None,
    ) -> ProtectedEntryInputs:
        p, pl, cache = policy, dict(payload_dict), dict[str, bytes]()
        sr, sk, ret_sk = await self._resolve_write_stream(
            p,
            ledger_id,
            stream_key_field,
            raw_stream_key,
            explicit_stream_key,
            raw_stored_stream_key,
            pl,
        )
        ar: SubjectRecord | None = None
        s_act, s_notes = actor, notes
        if p.pseudonymize_actor:
            na = normalize_external_id(actor)
            ar = sr if sr and na == sr.external_id else await self.resolve_subject(na)
            s_act = ar.subject_id
        base = f"dapr-ledger:v1:{app_id}:{ledger_id}:{sk}:" if p.bind_aad else None
        own = {"actor": ar, "stream": sr}
        if p.encrypt_notes:
            nr = cast(SubjectRecord, own[p.resolved_notes_subject])
            nd, naad = await self._unwrap(nr, cache), _join_aad(base, "notes")
            s_notes = _enc_tok(_TEXT_TOKEN_PREFIX, nr.subject_id, nd, notes.encode(), naad)
            if len(s_notes) > MAX_NOTES_LENGTH:
                raise ValueError(f"Encrypted notes ({len(s_notes)}) exceed MAX_NOTES_LENGTH")
        if p.encrypt_payload or p.encrypt_fields:
            pr = cast(SubjectRecord, own[p.resolved_payload_subject])
            pd = await self._unwrap(pr, cache)
            if p.encrypt_payload:
                pl = _enc_pl(pr.subject_id, pd, pl, _join_aad(base, "payload"))
            else:
                pfx = None if base is None else f"{base}payload."
                pl = _enc_fields(pr.subject_id, pd, pl, p.encrypt_fields, pfx)
        return ProtectedEntryInputs(s_act, s_notes, pl, sk, ret_sk)

    async def unprotect_entries(
        self,
        policy: PrivacyPolicy,
        *,
        app_id: str,
        ledger_id: str,
        stream_key_field: str,
        docs: Sequence[Mapping[str, Any]],
        tolerant: bool = False,
        prefetched_records: _RecMap | None = None,
        require_stream_key: bool = False,
    ) -> list[UnprotectedEntry]:
        """Batch-unprotect stored entries using one bulk SubjectStore lookup."""
        if (
            require_stream_key
            and policy.bind_aad
            and any(not isinstance(d.get("stream_key"), str) or not d["stream_key"] for d in docs)
        ):
            raise ValueError("stream_key (or 'sk') is required when privacy bind_aad=True")
        p, sids = policy, _collect_sids(policy, docs)
        recs: dict[str, SubjectRecord] = (
            {s: prefetched_records[s] for s in sids if s in prefetched_records}
            if prefetched_records
            else {}
        )
        if missing := sids - recs.keys():
            recs.update(await self._store.get_many_by_subject_ids(missing))
        cache: _Cache = {}
        ap = f"dapr-ledger:v1:{app_id}:{ledger_id}:" if p.bind_aad else None
        out: list[UnprotectedEntry] = []
        for doc in docs:
            res, sh, err = dict(doc), list[str](), None
            rsk, act = doc.get("stream_key"), doc.get("actor")
            sks = rsk if isinstance(rsk, str) else ""
            bs = (
                parse_epoch_subject_id(rsk)
                if p.pseudonymize_stream_key and isinstance(rsk, str)
                else None
            )
            if bs and (sr := recs.get(bs)) and sr.active_stream_key(ledger_id) == sks:
                res["stream_key"] = sr.external_id
            if p.pseudonymize_actor and isinstance(act, str) and act in recs:
                res["actor"] = recs[act].external_id
            base = None if ap is None else f"{ap}{sks}:"
            if p.encrypt_notes and (nt := _split_token(doc.get("notes"))):
                val, ss, err = await self._dec_cached(
                    nt, recs, cache, _join_aad(base, "notes"), True, tolerant
                )
                if ss:
                    sh.append(ss)
                    res["notes"] = p.redacted_text
                elif not err:
                    res["notes"] = val
            pl, p_sh, p_err = await self._unprotect_pl(
                p, doc.get("payload"), recs, cache, base, bs, stream_key_field, tolerant
            )
            sh.extend(p_sh)
            if "payload" in doc:
                res["payload"] = pl
            out.append(UnprotectedEntry(res, tuple(dict.fromkeys(sh)), p_err or err))
        return out

    async def _unprotect_pl(
        self,
        p: PrivacyPolicy,
        pl: Any,
        recs: _RecMap,
        cache: _Cache,
        base: str | None,
        bs: str | None,
        sk_f: str,
        tol: bool,
    ) -> tuple[Any, list[str], str | None]:
        out, sh, err = pl, list[str](), None
        if p.encrypt_payload and isinstance(pl, dict) and (et := _split_token(pl.get("_enc"))):
            val, ss, err = await self._dec_cached(
                et, recs, cache, _join_aad(base, "payload"), False, tol
            )
            if not err:
                sh.extend((ss,) if ss else ())
                out = _apply_env(pl, val, ss is not None, p.redacted_value)
        elif (
            p.encrypt_fields
            and isinstance(pl, dict)
            and (found := _collect_tokens(pl, p.encrypt_fields))
        ):
            pfx = None if base is None else f"{base}payload."
            out, sh, err = await self._dec_fields(
                pl, found, recs, cache, pfx, p.redacted_value, tol
            )
        if bs is not None and bs in recs and isinstance(out, dict) and out.get(sk_f) == bs:
            out = dict(out) if out is pl else out
            out[sk_f] = recs[bs].external_id
        return out, sh, err


async def resolve_cutover_stream_key(
    ledger_id: str,
    old_stream_key: str,
    new_stream_key: str | None,
    privacy: PrivacyManager | None,
    policy: PrivacyPolicy | None,
) -> tuple[str, str | None]:
    """Resolve and validate the target stream key (and optional base subject_id) for cutover."""
    if policy is not None and policy.pseudonymize_stream_key and privacy is not None:
        bs = parse_epoch_subject_id(old_stream_key)
        if (rec := await privacy.store.get_by_subject_id(bs)) is None:
            raise PrivacyError(f"Cannot cut over erased or unknown subject {bs!r}")
        if new_stream_key is None:
            return next_epoch_stream_key(bs, old_stream_key, rec.active_stream_key(ledger_id)), bs
        clean = validate_identifier(new_stream_key, field_name="stream_key", disallow_system=True)
        if parse_epoch_subject_id(clean) != bs or clean == bs:
            raise ValueError(f"Cutover key {clean!r} must be an epoch key for {bs!r}")
        return clean, bs
    if new_stream_key is None:
        raise ValueError("new_stream_key is required for non-pseudonymized ledgers")
    return validate_identifier(new_stream_key, field_name="stream_key"), None
