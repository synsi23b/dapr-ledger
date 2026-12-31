from __future__ import annotations

import argparse
import asyncio
import json
import os
import signal
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import httpx2
from dapr_ledger import LedgerRollbackError, LedgerTamperedError
from dapr_ledger.allowlist import AllowlistPolicy
from dapr_ledger.dapr_http import ENV_API_TOKEN, ApiTokenArg
from dapr_ledger.worm import DEFAULT_WORM_KEY_PREFIX

from ledger_cli import __version__
from ledger_cli.attacks import (
    attack_bad_signature,
    attack_fork,
    attack_malformed,
    attack_prev_hash_mismatch,
    attack_rollback_storage,
    attack_spoof_app,
    attack_tamper_hash,
    attack_tamper_storage,
    attack_untrusted_key,
    attack_version_gap,
)
from ledger_cli.client import (
    CliConfig,
    op_append,
    op_attest,
    op_key_info,
    op_loop,
    op_read,
    op_receiver,
    op_reconcile,
    op_retry_unpublished,
    op_verify,
    op_verify_worm,
    parse_payload,
)


def _add_global_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--version", action="version", version=f"dapr-ledger-cli {__version__}")
    parser.add_argument("--dapr-url", help="Dapr sidecar HTTP URL (default: env or localhost:3500)")
    parser.add_argument("--dapr-api-token", help="Optional Dapr sidecar API token")
    parser.add_argument("--app-id", help="Producer app_id (default: env or playground-producer)")
    parser.add_argument("--ledger-id", help="Target ledger_id (default: env or demo_ledger)")
    parser.add_argument(
        "--statestore", help="Dapr state store component name (default: statestore)"
    )
    parser.add_argument("--pubsub", help="Dapr pubsub component name (default: pubsub)")
    parser.add_argument("--topic", help="Dapr pubsub topic name (default: ledger-entries)")
    parser.add_argument("--key-path", type=Path, help="Local ES256 private PEM path")
    parser.add_argument(
        "--public-key-export",
        type=Path,
        help="Optional path to export the public PEM on key initialization",
    )
    parser.add_argument("--receiver-url", help="Checkpoint Receiver URL (default: localhost:8000)")
    parser.add_argument("--receiver-actor", help="Actor header for receiver read API")
    parser.add_argument("--receiver-bearer-token", help="Bearer token for receiver read API")
    parser.add_argument("--receiver-entra-scope", help="Entra scope for receiver read API")
    parser.add_argument("--receiver-roles", help="Roles header for receiver read API")
    parser.add_argument("--timeout", type=float, help="HTTP timeout in seconds")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON output")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dapr-ledger-cli",
        description="Dapr-attached CLI client and bad-actor simulator for dapr-ledger.",
    )
    _add_global_options(parser)
    sub = parser.add_subparsers(dest="command", required=True)

    # append
    p_append = sub.add_parser("append", help="Append one signed entry to a ledger stream.")
    p_append.add_argument("--stream", required=True, help="Target stream_key")
    p_append.add_argument("--payload", default="{}", help="JSON object (or scalar/string)")
    p_append.add_argument("--actor", default="cli-user@example.com", help="Entry actor")
    p_append.add_argument("--notes", default="cli append", help="Entry audit notes")

    # loop / timer
    p_loop = sub.add_parser(
        "loop",
        aliases=["timer", "repeat"],
        help="Repeatedly append signed entries on a timer interval.",
    )
    p_loop.add_argument("--stream", required=True, help="Target stream_key")
    p_loop.add_argument(
        "--interval", type=float, default=2.0, help="Seconds between appends (default: 2.0)"
    )
    p_loop.add_argument(
        "--count", type=int, default=0, help="Number of appends (0 = run until Ctrl+C)"
    )
    p_loop.add_argument("--payload", default="{}", help="Base JSON payload merged with seq/sent_at")
    p_loop.add_argument("--actor", default="cli-timer@example.com", help="Entry actor")
    p_loop.add_argument("--notes", default="timer append", help="Notes prefix")
    p_loop.add_argument(
        "--attest-every",
        type=int,
        default=0,
        help="Publish Head Attestation every N ticks (0 = disabled)",
    )
    p_loop.add_argument(
        "--stop-on-error",
        action="store_true",
        help="Exit immediately if any append fails instead of logging and continuing",
    )

    # read
    p_read = sub.add_parser(
        "read", help="Read latest entry or full stream history from Dapr state."
    )
    p_read.add_argument("--stream", required=True, help="Target stream_key")
    p_read.add_argument("--history", action="store_true", help="Read full stream history")
    p_read.add_argument(
        "--unverified",
        action="store_true",
        help="Use get_latest_unverified / get_history_unverified (skips signature/hash checks)",
    )

    # verify
    p_verify = sub.add_parser("verify", help="Verify hash chain and signatures for stream/ledger.")
    p_verify.add_argument("--stream", help="Optional stream_key (omit to verify all streams)")

    # attest
    sub.add_parser("attest", help="Publish a signed Head Attestation for all streams.")

    # retry-unpublished
    sub.add_parser(
        "retry-unpublished",
        help="Drain unpublished outbox entries from Dapr state to Dapr Pub/Sub.",
    )

    # key-info
    sub.add_parser("key-info", help="Show (or initialize) local ES256 key_id and public PEM.")

    # verify-worm
    p_vw = sub.add_parser(
        "verify-worm",
        help=(
            "Verify stored WORM checkpoints offline "
            "(JSONL, Azure Blob, or Dapr state store) using public keys."
        ),
    )
    vw_src = p_vw.add_mutually_exclusive_group(required=True)
    vw_src.add_argument("--jsonl", type=Path, help="Path to checkpoints.jsonl WORM log")
    vw_src.add_argument(
        "--azure-connection-string",
        help="Azure Storage connection string for WORM checkpoints container",
    )
    vw_src.add_argument(
        "--azure-account-url",
        help="Azure Storage account URL for WORM checkpoints container",
    )
    vw_src.add_argument(
        "--dapr-worm-statestore",
        help="Dapr state store component name for direct-to-WORM events",
    )
    p_vw.add_argument(
        "--checkpoints-container",
        default="checkpoints",
        help="Azure Blob container name (default: checkpoints)",
    )
    p_vw.add_argument(
        "--worm-key-prefix",
        help=(
            "Dapr state key prefix for direct-to-WORM events "
            f"(default: WORM_KEY_PREFIX or {DEFAULT_WORM_KEY_PREFIX!r})"
        ),
    )
    p_vw.add_argument(
        "--public-key",
        type=Path,
        help="Path to local ES256 public PEM file or directory of *.pem files",
    )
    p_vw.add_argument(
        "--key-vault-allowed-hosts",
        help="Comma-separated Azure Key Vault hosts when verifying Key Vault key IDs",
    )
    p_vw.add_argument(
        "--unsigned",
        action="store_true",
        help="Verify hash chain only without signatures (for NoopSigner Direct-to-WORM logs)",
    )
    p_vw.add_argument(
        "--allowed-key-id",
        action="append",
        dest="allowed_key_ids",
        help="Optional allowlisted key_id (may be repeated)",
    )
    p_vw.add_argument("--allowlist-path", type=Path, help="Optional allowlist JSON policy path")
    p_vw.add_argument("--filter-app-id", help="Filter verification to a single app_id")
    p_vw.add_argument("--filter-ledger-id", help="Filter verification to a single ledger_id")
    p_vw.add_argument(
        "--stream",
        action="append",
        dest="streams",
        help=(
            "Filter verification to stream_key "
            "(repeatable; at least one required with --dapr-worm-statestore)"
        ),
    )

    # reconcile
    p_rec = sub.add_parser(
        "reconcile",
        help="Diff producer storage against WORM checkpoints and optionally restore or cut over.",
    )
    p_rec.add_argument("--stream", required=True, help="Target stream_key")
    p_rec.add_argument(
        "--worm-jsonl",
        type=Path,
        help="Optional checkpoints.jsonl path (default: query receiver HTTP API)",
    )
    p_rec.add_argument(
        "--public-key",
        type=Path,
        help="Optional public PEM file or directory for verifying WORM checkpoints",
    )
    p_rec.add_argument(
        "--allowlist-path",
        type=Path,
        help="Optional allowlist JSON policy path enforced during reconciliation",
    )
    p_rec.add_argument(
        "--allowed-key-id",
        action="append",
        dest="allowed_key_ids",
        help="Optional allowlisted key_id (may be repeated)",
    )
    rec_act = p_rec.add_mutually_exclusive_group()
    rec_act.add_argument(
        "--restore",
        action="store_true",
        help="Restore rolled-back producer entries from verified WORM checkpoints",
    )
    rec_act.add_argument(
        "--cutover-to",
        help="Cut over a halted stream to a new epoch stream_key anchored to WORM",
    )
    p_rec.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview --restore changes without modifying producer storage",
    )
    p_rec.add_argument(
        "--actor",
        default="cli-operator@example.com",
        help="Actor recorded on --cutover-to genesis entry",
    )
    p_rec.add_argument(
        "--notes",
        default="epoch cutover",
        help="Audit notes recorded on --cutover-to genesis entry",
    )

    # receiver
    p_recv = sub.add_parser("receiver", help="Query Checkpoint Receiver read endpoints.")
    recv_sub = p_recv.add_subparsers(dest="receiver_cmd", required=True)
    recv_sub.add_parser("metrics", help="Fetch GET /metrics")
    p_inc = recv_sub.add_parser("incidents", help="Fetch GET /incidents")
    p_inc.add_argument("--filter-app-id", help="Optional app_id filter")
    p_inc.add_argument("--filter-ledger-id", help="Optional ledger_id filter")
    p_inc.add_argument("--stream", help="Optional stream_key filter")
    p_inc.add_argument("--halted", choices=("true", "false"), help="Optional halted filter")
    p_inc.add_argument("--limit", type=int, default=20, help="Max incidents (default: 20)")
    p_inc.add_argument("--offset", type=int, default=0, help="Page offset (default: 0)")
    p_inc.add_argument("--cursor", help="Opaque pagination cursor from next_cursor")
    p_cps = recv_sub.add_parser("checkpoints", help="Fetch GET /checkpoints")
    p_cps.add_argument("--filter-app-id", help="Optional app_id filter")
    p_cps.add_argument("--filter-ledger-id", help="Optional ledger_id filter")
    p_cps.add_argument(
        "--status", choices=("active", "halted"), help="Optional stream status filter"
    )
    p_cps.add_argument("--limit", type=int, default=100, help="Page size (default: 100)")
    p_cps.add_argument("--offset", type=int, default=0, help="Page offset (default: 0)")
    p_cur = recv_sub.add_parser("cursor", help="Fetch GET /checkpoints/{app}/{ledger}/{stream}")
    p_cur.add_argument("--stream", required=True, help="Target stream_key")
    p_cp = recv_sub.add_parser(
        "checkpoint", help="Fetch GET /checkpoints/{app}/{ledger}/{stream}/{version}"
    )
    p_cp.add_argument("--stream", required=True, help="Target stream_key")
    p_cp.add_argument("--version", type=int, required=True, help="Checkpoint version (>= 1)")

    # attack
    p_atk = sub.add_parser(
        "attack",
        help="Simulate bad-actor / tampering scenarios against Dapr Pub/Sub or State Store.",
    )
    atk_sub = p_atk.add_subparsers(dest="attack_cmd", required=True)

    for name, help_text in (
        ("bad-signature", "Publish an entry with corrupted ES256 signature bytes."),
        ("tamper-hash", "Sign an entry, mutate payload in transit without updating hash."),
        ("untrusted-key", "Publish an entry signed by an unlisted rogue P-256 key."),
    ):
        pa = atk_sub.add_parser(name, help=help_text)
        pa.add_argument("--stream", required=True, help="Target stream_key")
        pa.add_argument("--version", type=int, help="Override version number")
        pa.add_argument("--payload", help="Optional JSON payload")
        pa.add_argument("--actor", default="mallory@example.com", help="Claimed actor")
        pa.add_argument("--notes", default=f"attack: {name}", help="Notes")

    p_spoof = atk_sub.add_parser(
        "spoof-app", help="Sign with local key while claiming another app_id/ledger_id."
    )
    p_spoof.add_argument("--stream", required=True, help="Target stream_key")
    p_spoof.add_argument("--target-app", default="spoofed-app", help="Claimed app_id")
    p_spoof.add_argument(
        "--target-ledger", help="Claimed ledger_id (default: configured ledger_id)"
    )
    p_spoof.add_argument("--version", type=int, help="Claimed version (default: 1)")
    p_spoof.add_argument("--payload", help="Optional JSON payload")

    p_fork = atk_sub.add_parser(
        "fork", help="Publish a validly signed conflicting entry at an existing version (halts)."
    )
    p_fork.add_argument("--stream", required=True, help="Target stream_key")
    p_fork.add_argument("--version", type=int, help="Existing version to fork (default: latest)")
    p_fork.add_argument("--payload", help="Optional JSON payload")

    p_prev = atk_sub.add_parser(
        "prev-hash-mismatch",
        help="Publish a validly signed next version with a forged prev_hash (halts).",
    )
    p_prev.add_argument("--stream", required=True, help="Target stream_key")
    p_prev.add_argument("--payload", help="Optional JSON payload")

    p_gap = atk_sub.add_parser(
        "version-gap",
        help="Publish a validly signed future version skipping intermediate versions.",
    )
    p_gap.add_argument("--stream", required=True, help="Target stream_key")
    p_gap.add_argument("--skip", type=int, default=5, help="Versions to skip ahead (default: 5)")
    p_gap.add_argument("--payload", help="Optional JSON payload")

    p_ts = atk_sub.add_parser(
        "tamper-storage",
        help="Mutate an entry directly in Dapr State Store without re-signing.",
    )
    p_ts.add_argument("--stream", required=True, help="Target stream_key")
    p_ts.add_argument("--version", type=int, help="Version to mutate (default: latest)")
    p_ts.add_argument("--payload", help="Replacement JSON payload")

    p_rb = atk_sub.add_parser(
        "rollback-storage",
        help="Roll back stream head in Dapr State Store and delete newer entries.",
    )
    p_rb.add_argument("--stream", required=True, help="Target stream_key")
    p_rb.add_argument(
        "--to-version",
        type=int,
        help="Target version to roll back to (0 wipes stream; default: latest - 1)",
    )
    p_rb.add_argument(
        "--attest",
        action="store_true",
        help="Also publish a Head Attestation after rolling back storage",
    )
    p_rb.add_argument(
        "--then-append",
        action="store_true",
        help="Also append a new entry on top of the rolled-back head",
    )

    p_mal = atk_sub.add_parser(
        "malformed", help="Publish a schema-invalid (optionally oversized) JSON body to Pub/Sub."
    )
    p_mal.add_argument("--stream", required=True, help="Stream label inside junk payload")
    p_mal.add_argument(
        "--extra-bytes",
        type=int,
        default=0,
        help="Extra padding bytes to test the 4 KB incident storage cap",
    )

    return parser


def resolve_config(args: argparse.Namespace) -> CliConfig:
    overrides: dict[str, Any] = {}
    if args.dapr_url is not None:
        overrides["dapr_http_url"] = args.dapr_url.rstrip("/")
    if args.dapr_api_token is not None:
        overrides["dapr_api_token"] = args.dapr_api_token.strip() or None
    if args.app_id is not None:
        overrides["app_id"] = args.app_id
    if args.ledger_id is not None:
        overrides["ledger_id"] = args.ledger_id
    if args.statestore is not None:
        overrides["statestore"] = args.statestore
    if args.pubsub is not None:
        overrides["pubsub"] = args.pubsub
    if args.topic is not None:
        overrides["topic"] = args.topic
    if args.key_path is not None:
        overrides["key_path"] = args.key_path
    if args.public_key_export is not None:
        overrides["public_key_export_path"] = args.public_key_export
    if args.receiver_url is not None:
        overrides["receiver_url"] = args.receiver_url.rstrip("/")
    if args.receiver_actor is not None:
        overrides["receiver_actor"] = args.receiver_actor
    if args.receiver_bearer_token is not None:
        overrides["receiver_bearer_token"] = args.receiver_bearer_token
    if args.receiver_entra_scope is not None:
        overrides["receiver_entra_scope"] = args.receiver_entra_scope
    if args.receiver_roles is not None:
        overrides["receiver_roles"] = args.receiver_roles
    if args.timeout is not None:
        overrides["timeout_seconds"] = args.timeout
    return CliConfig.from_env(overrides=overrides)


def _emit(data: Any, *, as_json: bool) -> None:
    if as_json:
        print(json.dumps(data, indent=2, default=str))
        return
    if isinstance(data, dict):
        print(json.dumps(data, indent=2, default=str))
    else:
        print(data)


async def _run_loop(args: argparse.Namespace, cfg: CliConfig) -> dict[str, Any]:
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    installed_signals: list[signal.Signals] = []
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
            installed_signals.append(sig)
        except NotImplementedError:
            pass

    def _on_tick(tick_event: dict[str, Any]) -> None:
        if args.json:
            print(json.dumps(tick_event, default=str), flush=True)
        elif tick_event.get("event") == "appended":
            attest_note = (
                f" attested={tick_event['attested_chunks']}"
                if "attested_chunks" in tick_event
                else ""
            )
            print(
                f"[tick {tick_event['seq']}] stream={tick_event['stream']} "
                f"v{tick_event['version']} hash={tick_event['entry_hash'][:12]}...{attest_note}",
                flush=True,
            )
        else:
            print(
                f"[tick {tick_event['seq']}] ERROR {tick_event.get('error_type')}: "
                f"{tick_event.get('detail')}",
                file=sys.stderr,
                flush=True,
            )

    try:
        return await op_loop(
            cfg,
            stream=args.stream,
            interval=args.interval,
            count=args.count,
            actor=args.actor,
            notes=args.notes,
            payload_template=parse_payload(args.payload),
            attest_every=args.attest_every,
            stop_on_error=args.stop_on_error,
            stop_event=stop_event,
            on_tick=_on_tick,
        )
    finally:
        for sig in installed_signals:
            loop.remove_signal_handler(sig)


async def _dispatch(args: argparse.Namespace, cfg: CliConfig) -> tuple[int, Any]:
    cmd = args.command
    if cmd == "append":
        res = await op_append(
            cfg,
            stream=args.stream,
            payload=parse_payload(args.payload),
            actor=args.actor,
            notes=args.notes,
        )
        return 0, res
    if cmd in ("loop", "timer", "repeat"):
        res = await _run_loop(args, cfg)
        return (1 if res["errors"] else 0), res
    if cmd == "read":
        res = await op_read(
            cfg, stream=args.stream, history=args.history, unverified=args.unverified
        )
        return 0, res
    if cmd == "verify":
        res = await op_verify(cfg, stream=args.stream)
        return (0 if res.get("valid", True) else 2), res
    if cmd == "attest":
        return 0, await op_attest(cfg)
    if cmd == "retry-unpublished":
        res = await op_retry_unpublished(cfg)
        return (0 if res["flushed"] else 1), res
    if cmd == "key-info":
        return 0, op_key_info(cfg)
    if cmd == "reconcile":
        rec_policy = (
            AllowlistPolicy.from_source(allowlist_path=args.allowlist_path)
            if args.allowlist_path is not None
            else None
        )
        res = await op_reconcile(
            cfg,
            stream=args.stream,
            worm_jsonl=args.worm_jsonl,
            public_key=args.public_key,
            restore=args.restore,
            dry_run=args.dry_run,
            cutover_to=args.cutover_to,
            actor=args.actor,
            notes=args.notes,
            allowed_key_ids=args.allowed_key_ids,
            policy=rec_policy,
        )
        rep = res["report"]
        cls = rep["status"]
        is_halted = cls == "halted"
        remediated = (
            args.cutover_to is not None
            if is_halted
            else ((args.restore and not args.dry_run) or args.cutover_to is not None)
        )
        bad = (
            is_halted or cls in ("rollback_detected", "fork_detected", "tampered")
        ) and not remediated
        return (2 if bad else 0), res
    if cmd == "receiver":
        if args.receiver_cmd == "metrics":
            return 0, await op_receiver(cfg, action="metrics")
        if args.receiver_cmd == "incidents":
            halted = None if args.halted is None else args.halted == "true"
            return 0, await op_receiver(
                cfg,
                action="incidents",
                app_id=args.filter_app_id,
                ledger_id=args.filter_ledger_id,
                stream=args.stream,
                halted=halted,
                limit=args.limit,
                offset=args.offset,
                cursor=args.cursor,
            )
        if args.receiver_cmd == "checkpoints":
            return 0, await op_receiver(
                cfg,
                action="checkpoints",
                app_id=args.filter_app_id,
                ledger_id=args.filter_ledger_id,
                status=args.status,
                limit=args.limit,
                offset=args.offset,
            )
        if args.receiver_cmd == "cursor":
            return 0, await op_receiver(cfg, action="cursor", stream=args.stream)
        if args.receiver_cmd == "checkpoint":
            return 0, await op_receiver(
                cfg, action="checkpoint", stream=args.stream, version=args.version
            )
    if cmd == "attack":
        atk = args.attack_cmd
        payload = parse_payload(args.payload) if getattr(args, "payload", None) else None
        if atk == "bad-signature":
            result = await attack_bad_signature(
                cfg,
                stream=args.stream,
                version=args.version,
                payload=payload,
                actor=args.actor,
                notes=args.notes,
            )
        elif atk == "tamper-hash":
            result = await attack_tamper_hash(
                cfg,
                stream=args.stream,
                version=args.version,
                payload=payload,
                actor=args.actor,
                notes=args.notes,
            )
        elif atk == "untrusted-key":
            result = await attack_untrusted_key(
                cfg,
                stream=args.stream,
                version=args.version,
                payload=payload,
                actor=args.actor,
                notes=args.notes,
            )
        elif atk == "spoof-app":
            result = await attack_spoof_app(
                cfg,
                stream=args.stream,
                target_app=args.target_app,
                target_ledger=args.target_ledger,
                version=args.version,
                payload=payload,
            )
        elif atk == "fork":
            result = await attack_fork(
                cfg, stream=args.stream, version=args.version, payload=payload
            )
        elif atk == "prev-hash-mismatch":
            result = await attack_prev_hash_mismatch(cfg, stream=args.stream, payload=payload)
        elif atk == "version-gap":
            result = await attack_version_gap(
                cfg, stream=args.stream, skip=args.skip, payload=payload
            )
        elif atk == "tamper-storage":
            result = await attack_tamper_storage(
                cfg, stream=args.stream, version=args.version, payload=payload
            )
        elif atk == "rollback-storage":
            result = await attack_rollback_storage(
                cfg,
                stream=args.stream,
                to_version=args.to_version,
                attest=args.attest,
                then_append=args.then_append,
            )
        elif atk == "malformed":
            result = await attack_malformed(cfg, stream=args.stream, extra_bytes=args.extra_bytes)
        else:
            raise ValueError(f"Unknown attack subcommand: {atk!r}")
        return 0, result.to_dict()

    raise ValueError(f"Unknown command: {cmd!r}")


def _resolve_dapr_worm_options(
    args: argparse.Namespace, config: CliConfig | None
) -> dict[str, Any]:
    app_id = (
        args.filter_app_id
        if args.filter_app_id is not None
        else (
            args.app_id
            if args.app_id is not None
            else (
                config.app_id
                if config is not None
                else (
                    os.environ.get("DAPR_APP_ID", "").strip()
                    or os.environ.get("APP_ID", "").strip()
                    or None
                )
            )
        )
    )
    ledger_id = (
        args.filter_ledger_id
        if args.filter_ledger_id is not None
        else (
            args.ledger_id
            if args.ledger_id is not None
            else (
                config.ledger_id
                if config is not None
                else (os.environ.get("LEDGER_ID", "").strip() or None)
            )
        )
    )
    dapr_http_url = (
        args.dapr_url.rstrip("/")
        if args.dapr_url is not None
        else (config.dapr_http_url if config is not None else None)
    )
    dapr_api_token: ApiTokenArg = (
        (args.dapr_api_token.strip() or None)
        if args.dapr_api_token is not None
        else (config.dapr_api_token if config is not None else ENV_API_TOKEN)
    )
    timeout_seconds = (
        args.timeout
        if args.timeout is not None
        else (
            config.timeout_seconds
            if config is not None
            else float(os.environ.get("DAPR_TIMEOUT_SECONDS", "5.0").strip() or "5.0")
        )
    )
    if args.worm_key_prefix is not None:
        worm_key_prefix = args.worm_key_prefix
    elif "WORM_KEY_PREFIX" in os.environ:
        worm_key_prefix = os.environ["WORM_KEY_PREFIX"].strip()
    else:
        worm_key_prefix = DEFAULT_WORM_KEY_PREFIX
    return {
        "dapr_worm_statestore": args.dapr_worm_statestore,
        "worm_key_prefix": worm_key_prefix,
        "dapr_http_url": dapr_http_url,
        "dapr_api_token": dapr_api_token,
        "timeout_seconds": timeout_seconds,
        "app_id": app_id,
        "ledger_id": ledger_id,
    }


async def _run_parsed(
    args: argparse.Namespace, *, config: CliConfig | None = None
) -> tuple[int, Any]:
    if args.command == "verify-worm":
        extra = (
            _resolve_dapr_worm_options(args, config)
            if args.dapr_worm_statestore is not None
            else {"app_id": args.filter_app_id, "ledger_id": args.filter_ledger_id}
        )
        return await op_verify_worm(
            jsonl=args.jsonl,
            azure_connection_string=args.azure_connection_string,
            azure_account_url=args.azure_account_url,
            checkpoints_container=args.checkpoints_container,
            public_key=args.public_key,
            key_vault_allowed_hosts=args.key_vault_allowed_hosts,
            unsigned=args.unsigned,
            allowed_key_ids=args.allowed_key_ids,
            allowlist_path=args.allowlist_path,
            stream_keys=args.streams,
            **extra,
        )
    cfg = config if config is not None else resolve_config(args)
    return await _dispatch(args, cfg)


async def run_cli(
    argv: Sequence[str] | None = None, *, config: CliConfig | None = None
) -> tuple[int, Any]:
    """Parse CLI arguments and execute the command asynchronously, returning (exit_code, output)."""
    args = build_parser().parse_args(argv)
    return await _run_parsed(args, config=config)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        exit_code, output = asyncio.run(_run_parsed(args))
    except (LedgerTamperedError, LedgerRollbackError) as exc:
        err: dict[str, Any] = {
            "error": type(exc).__name__,
            "detail": str(exc),
            "reasons": exc.reasons,
        }
        print(json.dumps(err, indent=2), file=sys.stderr)
        return 2
    except httpx2.HTTPStatusError as exc:
        err = {
            "error": "HTTPStatusError",
            "status_code": exc.response.status_code,
            "url": str(exc.request.url),
            "body": exc.response.text,
        }
        print(json.dumps(err, indent=2), file=sys.stderr)
        return 1
    except Exception as exc:
        err = {"error": type(exc).__name__, "detail": str(exc)}
        print(json.dumps(err, indent=2), file=sys.stderr)
        return 1

    _emit(output, as_json=args.json)
    return exit_code
