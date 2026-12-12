from __future__ import annotations

import math
from typing import Any

_MAX_SAFE_INT = (1 << 53) - 1
_MAX_JCS_DEPTH = 64


def _canonical_float(value: float) -> str:
    """Format a finite IEEE-754 float per RFC 8785 Section 3.2.2.3 (ES6 Number.toString)."""
    if math.isnan(value) or math.isinf(value):
        raise ValueError("RFC 8785 does not allow NaN or Infinity floats")
    if value == 0.0:
        return "0"

    sign = "-" if value < 0 else ""
    rep = repr(abs(value))
    if "e" in rep or "E" in rep:
        mant_str, exp_str = rep.lower().split("e")
        exp = int(exp_str)
    else:
        mant_str = rep
        exp = 0

    if "." in mant_str:
        int_part, frac_part = mant_str.split(".")
        digits_raw = int_part + frac_part
        point_pos = len(int_part) + exp
    else:
        digits_raw = mant_str
        point_pos = len(mant_str) + exp

    stripped_leading = digits_raw.lstrip("0")
    removed_leading = len(digits_raw) - len(stripped_leading)
    n = point_pos - removed_leading
    sig = stripped_leading.rstrip("0")
    k = len(sig)

    if k <= n <= 21:
        body = sig + ("0" * (n - k))
    elif 0 < n <= 21:
        body = sig[:n] + "." + sig[n:]
    elif -6 < n <= 0:
        body = "0." + ("0" * (-n)) + sig
    else:
        mant = sig if k == 1 else f"{sig[0]}.{sig[1:]}"
        exp_val = n - 1
        exp_sign = "+" if exp_val >= 0 else "-"
        body = f"{mant}e{exp_sign}{abs(exp_val)}"

    return sign + body


def _canonical_str(value: str) -> str:
    """Format a JSON string per RFC 8785 Section 3.2.2.2."""
    out: list[str] = ['"']
    for ch in value:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif 0xD800 <= code <= 0xDFFF:
            raise ValueError(f"RFC 8785 does not allow lone UTF-16 surrogates (U+{code:04X})")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _encode(value: Any, *, depth: int = 0) -> str:
    if depth > _MAX_JCS_DEPTH:
        raise ValueError(f"JCS nesting depth exceeds {_MAX_JCS_DEPTH}")
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        if abs(value) > _MAX_SAFE_INT:
            raise ValueError(
                f"Integer {value} exceeds RFC 8785 safe IEEE-754 range (+-{_MAX_SAFE_INT})"
            )
        return str(value)
    if isinstance(value, float):
        return _canonical_float(value)
    if isinstance(value, str):
        return _canonical_str(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_encode(item, depth=depth + 1) for item in value) + "]"
    if isinstance(value, dict):
        items: list[tuple[str, str, Any]] = []
        for k, v in value.items():
            if not isinstance(k, str):
                raise TypeError(f"JSON object keys must be strings, got {type(k).__name__}")
            items.append((k, _canonical_str(k), v))
        items.sort(key=lambda item: item[0].encode("utf-16-be"))
        return (
            "{"
            + ",".join(f"{escaped_k}:{_encode(v, depth=depth + 1)}" for _, escaped_k, v in items)
            + "}"
        )
    raise TypeError(f"Unsupported type for JCS canonicalization: {type(value).__name__}")


def canonicalize(value: Any) -> bytes:
    """Serialize a JSON-compatible Python value to RFC 8785 canonical UTF-8 bytes."""
    return _encode(value).encode("utf-8")
