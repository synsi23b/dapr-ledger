from __future__ import annotations

import base64
import json
import os
from collections.abc import Mapping, Sequence
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from dapr_ledger.errors import PrivacyError

_NONCE_SIZE = 12
_TAG_SIZE = 16
_TEXT_TOKEN_PREFIX = "enc:v1:"  # noqa: S105
_JSON_TOKEN_PREFIX = "enc:v1j:"  # noqa: S105

_Tok = tuple[str, str, str]
_AnyMap = Mapping[str, Any]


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
