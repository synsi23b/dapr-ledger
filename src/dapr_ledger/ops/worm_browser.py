from __future__ import annotations

import asyncio
import hashlib
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from pydantic import ValidationError

from dapr_ledger._internal import validate_pos_int
from dapr_ledger.ops.audit import OpsAuditPayload, OpsAuditTrail
from dapr_ledger.ops.config import CapabilityConfig, ManagedLedgerConfig
from dapr_ledger.ops.registry import AppResources, ManagedAppRegistry
from dapr_ledger.privacy import parse_epoch_subject_id
from dapr_ledger.storage import checkpoint_blob_name, encode_storage_segment, inspect_stored_entry
from dapr_ledger.worm import parse_worm_record

_MAX_WORM_PATH_LEN = 512

__all__ = ["WormBrowserService"]


def _validate_worm_path(
    raw: str,
    *,
    allow_empty: bool,
    allow_trailing_slash: bool,
) -> str:
    if not isinstance(raw, str):
        raise ValueError("WORM path must be a string")
    if len(raw) > _MAX_WORM_PATH_LEN:
        raise ValueError(f"WORM path exceeds {_MAX_WORM_PATH_LEN} characters")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ValueError("WORM path must not contain control characters")
    if raw.startswith("/") or "\\" in raw:
        raise ValueError("WORM path must be relative and must not contain backslashes")
    if raw == "":
        if allow_empty:
            return ""
        raise ValueError("WORM path must not be empty")
    has_trailing = raw.endswith("/")
    if has_trailing and not allow_trailing_slash:
        raise ValueError("WORM blob path must not end with '/'")
    core = raw[:-1] if has_trailing else raw
    segments = core.split("/")
    for seg in segments:
        if seg in ("", ".", ".."):
            raise ValueError(f"Invalid WORM path segment {seg!r} in {raw!r}")
    normalized = "/".join(segments)
    return f"{normalized}/" if has_trailing else normalized


def _parse_blob_path_info(name: str) -> dict[str, Any] | None:
    parts = name.split("/")
    if len(parts) != 4 or not parts[3].endswith(".json"):
        return None
    stem = parts[3][:-5]
    if not (stem.isascii() and stem.isdigit()):
        return None
    version = int(stem)
    if version < 1:
        return None
    return {
        "app_id": unquote(parts[0]),
        "ledger_id": unquote(parts[1]),
        "stream_key": unquote(parts[2]),
        "version": version,
    }


def _build_breadcrumbs(relative_prefix: str) -> list[dict[str, str]]:
    crumbs = [{"label": "root", "prefix": ""}]
    stripped = relative_prefix.strip("/")
    if not stripped:
        return crumbs
    parts = stripped.split("/")
    for idx, seg in enumerate(parts):
        crumbs.append({"label": unquote(seg), "prefix": f"{'/'.join(parts[: idx + 1])}/"})
    return crumbs


def _find_ledger_config(app: AppResources, ledger_id: str) -> ManagedLedgerConfig | None:
    for lcfg in app.config.ledgers:
        if lcfg.ledger_id == ledger_id:
            return lcfg
    return None


def _group_virtual_blobs(
    entries: dict[str, bytes],
    full_prefix: str,
    limit: int,
) -> tuple[list[str], list[dict[str, Any]], bool]:
    folders: list[str] = []
    seen_folders: set[str] = set()
    blobs: list[dict[str, Any]] = []
    truncated = False
    for name in sorted(entries):
        if not name.startswith(full_prefix):
            continue
        rest = name[len(full_prefix) :]
        if "/" in rest:
            folder = f"{full_prefix}{rest.split('/', 1)[0]}/"
            if folder in seen_folders:
                continue
            if len(folders) + len(blobs) >= limit:
                truncated = True
                break
            seen_folders.add(folder)
            folders.append(folder)
        else:
            if len(folders) + len(blobs) >= limit:
                truncated = True
                break
            blobs.append(
                {
                    "name": name,
                    "size": len(entries[name]),
                    "last_modified": None,
                    "etag": None,
                }
            )
    return folders, blobs, truncated


def _load_jsonl_blobs_sync(path: Path, app_id: str) -> dict[str, bytes]:
    if not path.is_file():
        return {}
    out: dict[str, bytes] = {}
    for line in path.read_bytes().splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        try:
            rec = parse_worm_record(stripped)
        except (ValidationError, ValueError, RecursionError):
            continue
        if rec.entry.app_id != app_id:
            continue
        name = checkpoint_blob_name(
            rec.entry.app_id,
            rec.entry.ledger_id,
            rec.entry.stream_key,
            rec.entry.version,
        )
        out[name] = stripped
    return out


async def _load_reader_blobs(app: AppResources, app_id: str) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    for lcfg in app.config.ledgers:
        discovered = await app.worm_reader.discover_streams(app_id, lcfg.ledger_id)
        stream_keys = (
            discovered.stream_keys
            if discovered.stream_keys
            else tuple(await app.storage.list_stream_keys(lcfg.ledger_id))
        )
        for sk in stream_keys:
            loaded = await app.worm_reader.load_stream(app_id, lcfg.ledger_id, sk)
            for rec in loaded.records:
                name = checkpoint_blob_name(
                    rec.entry.app_id,
                    rec.entry.ledger_id,
                    rec.entry.stream_key,
                    rec.entry.version,
                )
                out[name] = rec.model_dump_json().encode("utf-8")
    return out


def _normalize_blob_path(app_id: str, blob_path: str) -> tuple[str, str]:
    app_seg = encode_storage_segment(app_id)
    app_root = f"{app_seg}/"
    cleaned = _validate_worm_path(blob_path, allow_empty=False, allow_trailing_slash=False)
    parts = cleaned.split("/")
    if len(parts) == 4:
        if parts[0] != app_seg:
            raise ValueError(f"blob_path {blob_path!r} escapes managed app prefix {app_root!r}")
        return cleaned, "/".join(parts[1:])
    return f"{app_root}{cleaned}", cleaned


class WormBrowserService:
    """App-scoped WORM object browser with DB comparison and capability-gated decrypt view."""

    def __init__(
        self,
        registry: ManagedAppRegistry,
        audit_trail: OpsAuditTrail | None = None,
        capabilities: CapabilityConfig | None = None,
    ) -> None:
        self._registry = registry
        self._audit_trail = audit_trail
        self._capabilities = capabilities

    async def browse_prefix(
        self,
        app_id: str,
        prefix: str = "",
        *,
        limit: int = 200,
    ) -> dict[str, Any]:
        """List virtual folders and WORM blobs strictly scoped under app_id's prefix."""
        validate_pos_int("limit", limit)
        app = self._registry.app(app_id)
        rel_prefix = _validate_worm_path(prefix, allow_empty=True, allow_trailing_slash=True)
        if rel_prefix and not rel_prefix.endswith("/"):
            rel_prefix = f"{rel_prefix}/"
        app_root = f"{encode_storage_segment(app_id)}/"
        full_prefix = f"{app_root}{rel_prefix}"
        source = app.config.worm_source

        if source == "azure":
            if app.worm_blobs is None:
                raise ValueError(f"app {app_id!r} has no Azure Blob client configured")
            container = app.config.checkpoints_container
            raw_folders, raw_blobs, truncated = await app.worm_blobs.walk_prefix(
                container, full_prefix, limit=limit
            )
        elif source == "jsonl":
            if app.config.worm_jsonl is None:
                raise ValueError(f"app {app_id!r} requires worm_jsonl for worm_source='jsonl'")
            container = str(app.config.worm_jsonl)
            entries = await asyncio.to_thread(_load_jsonl_blobs_sync, app.config.worm_jsonl, app_id)
            raw_folders, raw_blobs, truncated = _group_virtual_blobs(entries, full_prefix, limit)
        else:
            container = app.config.worm_statestore if source == "dapr" else "receiver"
            entries = await _load_reader_blobs(app, app_id)
            raw_folders, raw_blobs, truncated = _group_virtual_blobs(entries, full_prefix, limit)

        folders = [f[len(app_root) :] for f in raw_folders if f.startswith(app_root)]
        blobs = [
            {
                "name": item["name"],
                "relative_path": item["name"][len(app_root) :],
                "size": item["size"],
                "last_modified": item["last_modified"],
                "etag": item["etag"],
                "parsed": _parse_blob_path_info(item["name"]),
            }
            for item in raw_blobs
            if item["name"].startswith(app_root)
        ]
        return {
            "app_id": app_id,
            "source": source,
            "container": container,
            "prefix": rel_prefix,
            "breadcrumbs": _build_breadcrumbs(rel_prefix),
            "folders": folders,
            "blobs": blobs,
            "truncated": truncated,
        }

    async def _fetch_blob_bytes(
        self,
        app: AppResources,
        full_name: str,
        parsed: dict[str, Any] | None,
    ) -> bytes | None:
        source = app.config.worm_source
        if source == "azure":
            if app.worm_blobs is None:
                raise ValueError(f"app {app.config.app_id!r} has no Azure Blob client configured")
            return await app.worm_blobs.download_blob(
                app.config.checkpoints_container, full_name, label="worm blob"
            )
        if source == "jsonl":
            if app.config.worm_jsonl is None:
                raise ValueError(
                    f"app {app.config.app_id!r} requires worm_jsonl for worm_source='jsonl'"
                )
            entries = await asyncio.to_thread(
                _load_jsonl_blobs_sync, app.config.worm_jsonl, app.config.app_id
            )
            return entries.get(full_name)
        if parsed is None:
            return None
        loaded = await app.worm_reader.load_stream(
            parsed["app_id"], parsed["ledger_id"], parsed["stream_key"]
        )
        for rec in loaded.records:
            if rec.entry.version == parsed["version"]:
                return rec.model_dump_json().encode("utf-8")
        return None

    async def _compare_with_db(
        self,
        app: AppResources,
        parsed: dict[str, Any] | None,
        record: Any,
    ) -> dict[str, Any]:
        if parsed is None:
            return {"status": "not_applicable", "worm_entry_hash": None, "db_entry_hash": None}
        worm_hash = record.get("entry_hash") if isinstance(record, dict) else None
        docs = await app.storage.get_history(
            parsed["ledger_id"],
            parsed["stream_key"],
            min_version=parsed["version"],
            max_version=parsed["version"],
            limit=1,
        )
        if not docs:
            return {
                "status": "missing_in_db",
                "worm_entry_hash": worm_hash,
                "db_entry_hash": None,
            }
        db_hash = inspect_stored_entry(docs[0]).entry_hash
        status = "in_sync" if worm_hash is not None and db_hash == worm_hash else "hash_mismatch"
        return {"status": status, "worm_entry_hash": worm_hash, "db_entry_hash": db_hash}

    async def _decrypt_record_entry(
        self,
        app: AppResources,
        parsed: dict[str, Any] | None,
        record: Any,
        *,
        actor: str | None,
        roles: Sequence[str],
    ) -> dict[str, Any]:
        if not (self._capabilities and self._capabilities.enable_decrypt_view):
            raise PermissionError("WORM decrypt view capability is disabled")
        if parsed is None:
            raise ValueError("Cannot decrypt a blob path that does not match a ledger entry")
        lcfg = _find_ledger_config(app, parsed["ledger_id"])
        policy = lcfg.build_privacy_policy() if lcfg is not None else None
        if app.privacy is None or lcfg is None or policy is None:
            raise ValueError(
                f"Privacy manager and policy are required to decrypt "
                f"{parsed['app_id']}/{parsed['ledger_id']}"
            )
        entry_doc = record.get("entry") if isinstance(record, dict) else None
        if not isinstance(entry_doc, dict):
            raise ValueError("WORM record does not contain an entry object")
        unprot = (
            await app.privacy.unprotect_entries(
                policy,
                app_id=parsed["app_id"],
                ledger_id=parsed["ledger_id"],
                stream_key_field=lcfg.stream_key_field,
                docs=[entry_doc],
                tolerant=True,
            )
        )[0]
        if self._audit_trail is not None:
            target_ref = parse_epoch_subject_id(parsed["stream_key"])
            await self._audit_trail.record(
                OpsAuditPayload(
                    action="decrypt_read",
                    operator_actor=actor or "unknown",
                    operator_roles=tuple(roles),
                    target_app_id=parsed["app_id"],
                    target_ledger_id=parsed["ledger_id"],
                    target_ref=target_ref,
                    reason="WORM blob decrypt inspection",
                    outcome="succeeded",
                    summary={
                        "version": parsed["version"],
                        "shredded_count": len(unprot.shredded_subject_ids),
                    },
                )
            )
        return {
            "decrypted_entry": unprot.doc,
            "shredded_subject_ids": list(unprot.shredded_subject_ids),
            "redacted_payload_paths": list(unprot.redacted_payload_paths),
            "privacy_error": unprot.privacy_error,
        }

    async def read_blob(
        self,
        app_id: str,
        blob_path: str,
        *,
        include_db_compare: bool = True,
        decrypt: bool = False,
        actor: str | None = None,
        roles: Sequence[str] = (),
        max_wire_bytes: int = 262_144,
    ) -> dict[str, Any]:
        """Read one app-scoped WORM blob with SHA-256, optional DB compare, and decrypt view."""
        validate_pos_int("max_wire_bytes", max_wire_bytes)
        app = self._registry.app(app_id)
        full_name, rel_path = _normalize_blob_path(app_id, blob_path)
        parsed = _parse_blob_path_info(full_name)
        if decrypt and not (self._capabilities and self._capabilities.enable_decrypt_view):
            raise PermissionError("WORM decrypt view capability is disabled")
        raw = await self._fetch_blob_bytes(app, full_name, parsed)
        if raw is None:
            raise FileNotFoundError(f"WORM blob not found: {full_name}")
        digest = hashlib.sha256(raw).hexdigest()
        record = json.loads(raw.decode("utf-8"))
        db_compare = (
            await self._compare_with_db(app, parsed, record) if include_db_compare else None
        )
        decrypted = (
            await self._decrypt_record_entry(app, parsed, record, actor=actor, roles=roles)
            if decrypt
            else {
                "decrypted_entry": None,
                "shredded_subject_ids": [],
                "redacted_payload_paths": [],
                "privacy_error": None,
            }
        )
        return {
            "app_id": app_id,
            "source": app.config.worm_source,
            "blob_path": full_name,
            "relative_path": rel_path,
            "size": len(raw),
            "sha256": digest,
            "parsed": parsed,
            "record": record,
            "raw_wire": raw[:max_wire_bytes].decode("utf-8", errors="replace"),
            "raw_wire_truncated": len(raw) > max_wire_bytes,
            "db_compare": db_compare,
            **decrypted,
        }
