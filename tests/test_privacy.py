from __future__ import annotations

import asyncio
import base64
import json
import os
import sys
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest.mock import patch

from pydantic import BaseModel

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from dapr_ledger import (  # noqa: E402
    MAX_NOTES_LENGTH,
    AllowlistPolicy,
    CachingSubjectStore,
    CheckpointReceiver,
    InMemorySubjectStore,
    Ledger,
    LedgerError,
    LedgerRuntime,
    LocalAesKeyWrapper,
    LocalPemKeyResolver,
    LocalSigner,
    NoopKeyWrapper,
    PrivacyError,
    PrivacyManager,
    PrivacyPolicy,
    Reconciler,
    SubjectRecord,
    SubjectShreddedError,
    verify_checkpoint_chain,
)
from dapr_ledger.models import (  # noqa: E402
    AllowlistConfig,
    AppAllowlistEntry,
    LedgerEntry,
    StreamSummary,
    VerifiedLedgerEntry,
)
from dapr_ledger.privacy import (  # noqa: E402
    _DEK_SIZE,
    is_encrypted_token,
    next_epoch_stream_key,
    normalize_external_id,
    normalize_raw_entry,
    parse_epoch_subject_id,
    parse_token_subject_id,
    resolve_cutover_stream_key,
)
from dapr_ledger.testing import (  # noqa: E402
    InMemoryCheckpointStorage,
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)


class _CountingStorage(InMemoryLedgerStorage):
    def __init__(self) -> None:
        super().__init__()
        self.read_calls = 0

    async def get_latest(self, ledger_id: str, stream_key: str) -> dict[str, Any] | None:
        self.read_calls += 1
        return await super().get_latest(ledger_id, stream_key)

    async def get_history(
        self,
        ledger_id: str,
        stream_key: str,
        *,
        min_version: int = 1,
        max_version: int | None = None,
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        self.read_calls += 1
        return await super().get_history(
            ledger_id, stream_key, min_version=min_version, max_version=max_version, limit=limit
        )


class _SpyPrivacyManager(PrivacyManager):
    def __init__(self, store: InMemorySubjectStore, *, key_wrapper: Any) -> None:
        super().__init__(store, key_wrapper=key_wrapper)
        self.closed = False
        self.ensure_indexes_calls = 0

    async def close(self) -> None:
        self.closed = True
        await super().close()

    async def ensure_indexes(self) -> None:
        self.ensure_indexes_calls += 1
        await super().ensure_indexes()


class _FailingKeyWrapper:
    def __init__(self, inner: LocalAesKeyWrapper) -> None:
        self._inner = inner
        self.fail_unwrap = False

    async def wrap(self, plaintext_dek: bytes) -> bytes:
        return await self._inner.wrap(plaintext_dek)

    async def unwrap(self, wrapped_dek: bytes) -> bytes:
        if self.fail_unwrap:
            raise PrivacyError("kms unavailable")
        return await self._inner.unwrap(wrapped_dek)


class _UserStrict(BaseModel):
    user_id: str
    email: str
    age: int


class _UserFlexible(BaseModel):
    user_id: str
    email: str
    nickname: str | None = None


class _ConfigModel(BaseModel):
    cfg_id: str
    feature_flag: bool


class _EpochSchema(BaseModel):
    user_id: str
    email: str
    epoch_cutover: dict[str, Any] | None = None


class _EpochSchemaEmptyId(BaseModel):
    user_id: str = ""
    email: str = ""
    epoch_cutover: dict[str, Any] | None = None


def _make_key(seed: int = 1) -> bytes:
    return bytes([seed]) * _DEK_SIZE


def _tamper_token_body(token: str) -> str:
    scheme, ver, sid, body = token.split(":", 3)
    raw = bytearray(base64.b64decode(body + "=" * (-len(body) % 4), altchars=b"-_"))
    raw[-1] ^= 0xFF
    corrupt = base64.urlsafe_b64encode(bytes(raw)).rstrip(b"=").decode("ascii")
    return f"{scheme}:{ver}:{sid}:{corrupt}"


def _make_privacy() -> tuple[InMemorySubjectStore, LocalAesKeyWrapper, PrivacyManager]:
    store = InMemorySubjectStore()
    wrapper = LocalAesKeyWrapper(_make_key(7))
    return store, wrapper, PrivacyManager(store, key_wrapper=wrapper)


class TestPrivacyPrimitivesAndPolicy(unittest.IsolatedAsyncioTestCase):
    async def test_helpers_and_subject_record(self) -> None:
        self.assertEqual(normalize_external_id("  Alice@Example.com  "), "Alice@Example.com")
        self.assertNotEqual(normalize_external_id("Alice"), normalize_external_id("alice"))
        for bad in ("", "   ", 123, None):
            with self.assertRaises(ValueError):
                normalize_external_id(bad)  # type: ignore[arg-type]

        sid = "11111111-1111-4111-8111-111111111111"
        self.assertEqual(parse_epoch_subject_id(sid), sid)
        self.assertEqual(parse_epoch_subject_id(f"{sid}.e2"), sid)
        self.assertEqual(parse_epoch_subject_id(f"{sid}.e12"), sid)
        # Invalid epoch suffixes remain untouched.
        for non_epoch in (f"{sid}.e1", f"{sid}.e0", f"{sid}.e02", f"{sid}.e-2", "plain"):
            self.assertEqual(parse_epoch_subject_id(non_epoch), non_epoch)

        self.assertEqual(next_epoch_stream_key(sid), f"{sid}.e2")
        self.assertEqual(next_epoch_stream_key(sid, sid, f"{sid}.e2", "other.e9"), f"{sid}.e3")
        self.assertEqual(next_epoch_stream_key(sid, f"{sid}.e5", f"{sid}.e3"), f"{sid}.e6")

        tok_v1 = f"enc:v1:{sid}:abc"
        tok_v1j = f"enc:v1j:{sid}:xyz"
        self.assertTrue(is_encrypted_token(tok_v1))
        self.assertTrue(is_encrypted_token(tok_v1j))
        self.assertEqual(parse_token_subject_id(tok_v1), sid)
        self.assertEqual(parse_token_subject_id(tok_v1j), sid)
        for not_tok in (
            123,
            None,
            "plain",
            "enc:v1:",
            f"enc:v1:{sid}",
            f"enc:v1:{sid}:",
            "enc:v1::body",
            f"enc:v1:{sid}:a:b",
            f"enc:v1j:{sid}:a:b",
        ):
            self.assertFalse(is_encrypted_token(not_tok))
            self.assertIsNone(parse_token_subject_id(not_tok))

        rec = SubjectRecord(sid, "alice", b"dek", {"users": f"{sid}.e2"})
        self.assertEqual(rec.active_stream_key("users"), f"{sid}.e2")
        self.assertEqual(rec.active_stream_key("orders"), sid)
        with self.assertRaises(TypeError):
            rec.stream_epochs["other"] = "x"  # type: ignore[index]

    async def test_local_aes_key_wrapper_rotation_and_errors(self) -> None:
        k1, k2 = _make_key(1), _make_key(2)
        w1 = LocalAesKeyWrapper(k1, active_key_id="k1")
        w2 = LocalAesKeyWrapper(keys={"k1": k1, "k2": k2}, active_key_id="k2")
        dek = os.urandom(_DEK_SIZE)

        blob1 = await w1.wrap(dek)
        blob2 = await w2.wrap(dek)
        self.assertTrue(blob1.startswith(b"kw:v1:k1:"))
        self.assertTrue(blob2.startswith(b"kw:v1:k2:"))
        self.assertEqual(await w2.unwrap(blob1), dek)
        self.assertEqual(await w2.unwrap(blob2), dek)
        with self.assertRaisesRegex(PrivacyError, "Unknown KEK"):
            await w1.unwrap(blob2)

        # Invalid constructor inputs.
        with self.assertRaises(ValueError):
            LocalAesKeyWrapper()
        with self.assertRaises(ValueError):
            LocalAesKeyWrapper(k1, keys={"k1": k1}, active_key_id="k1")
        with self.assertRaises(ValueError):
            LocalAesKeyWrapper(keys={}, active_key_id="k1")
        with self.assertRaises(ValueError):
            LocalAesKeyWrapper(keys={"k1": k1})
        with self.assertRaises(ValueError):
            LocalAesKeyWrapper(keys={"k1": k1}, active_key_id="missing")
        with self.assertRaises(ValueError):
            LocalAesKeyWrapper(k1, active_key_id="bad key!")
        with self.assertRaises(ValueError):
            LocalAesKeyWrapper(k1, active_key_id=123)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            LocalAesKeyWrapper(b"short")
        with self.assertRaises(ValueError):
            LocalAesKeyWrapper("not-bytes")  # type: ignore[arg-type]

        # Wrap/unwrap error paths.
        with self.assertRaises(PrivacyError):
            await w1.wrap(b"short")
        with self.assertRaises(PrivacyError):
            await w1.wrap("bad")  # type: ignore[arg-type]
        for bad_blob in (
            "not-bytes",
            b"badprefix:k1:1234",
            b"kw:v1:no-colon",
            b"kw:v1:\xff\xfe:1234",
            b"kw:v1:k1:corrupted-bytes",
            blob1[:-1] + bytes([blob1[-1] ^ 0xFF]),
        ):
            with self.assertRaises(PrivacyError):
                await w2.unwrap(bad_blob)  # type: ignore[arg-type]

        # Wrong key fails unwrap.
        wrong = LocalAesKeyWrapper(_make_key(99), active_key_id="k1")
        with self.assertRaises(PrivacyError):
            await wrong.unwrap(blob1)

    async def test_noop_key_wrapper_and_manager_lifecycle(self) -> None:
        with self.assertLogs("dapr_ledger.privacy", level="WARNING") as logs:
            noop = NoopKeyWrapper()
        self.assertTrue(any("NoopKeyWrapper" in m for m in logs.output))
        dek = os.urandom(_DEK_SIZE)
        self.assertEqual(await noop.wrap(dek), dek)
        self.assertEqual(await noop.unwrap(dek), dek)
        with self.assertRaises(PrivacyError):
            await noop.wrap(b"too-short")
        with self.assertRaises(PrivacyError):
            await noop.unwrap(b"too-short")

        with self.assertRaises(ValueError):
            PrivacyManager(None, key_wrapper=noop)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            PrivacyManager(InMemorySubjectStore(), key_wrapper=None)  # type: ignore[arg-type]

        store = InMemorySubjectStore()
        async with store:
            await store.ensure_indexes()
        async with PrivacyManager(store, key_wrapper=noop) as pm:
            self.assertIs(pm.store, store)
            await pm.ensure_indexes()

    async def test_privacy_policy_validation_and_presets(self) -> None:
        cfg = PrivacyPolicy.config_ledger(encrypt_notes=False, redacted_text="[PURGED]")
        self.assertTrue(cfg.pseudonymize_actor)
        self.assertFalse(cfg.pseudonymize_stream_key)
        self.assertFalse(cfg.encrypt_notes)
        self.assertEqual(cfg.redacted_text, "[PURGED]")
        self.assertEqual(cfg.resolved_notes_subject, "actor")
        self.assertEqual(cfg.resolved_payload_subject, "actor")

        usr = PrivacyPolicy.user_ledger(encrypt_fields=["email", "profile.name", "email"])
        self.assertTrue(usr.pseudonymize_stream_key)
        self.assertEqual(usr.encrypt_fields, ("email", "profile.name"))
        self.assertEqual(usr.resolved_notes_subject, "stream")
        self.assertEqual(usr.resolved_payload_subject, "stream")

        explicit = PrivacyPolicy(
            pseudonymize_actor=True,
            pseudonymize_stream_key=True,
            notes_subject="actor",
            payload_subject="actor",
        )
        self.assertEqual(explicit.resolved_notes_subject, "actor")
        self.assertEqual(explicit.resolved_payload_subject, "actor")

        with self.assertRaises(ValueError):
            PrivacyPolicy.user_ledger(encrypt_fields="email")  # type: ignore[arg-type]

        # Mutual exclusion & no-op guard.
        with self.assertRaises(ValueError):
            PrivacyPolicy(encrypt_payload=True, encrypt_fields=("email",))
        with self.assertRaises(ValueError):
            PrivacyPolicy(
                pseudonymize_actor=False,
                pseudonymize_stream_key=False,
                encrypt_notes=False,
                encrypt_fields=(),
                encrypt_payload=False,
            )

        # Invalid redacted_text.
        for bad_red in ("", "x" * (MAX_NOTES_LENGTH + 1), 123):
            with self.assertRaises(ValueError):
                PrivacyPolicy(redacted_text=bad_red)  # type: ignore[arg-type]

        # Invalid field paths.
        for bad_fields in (
            "email",
            b"email",
            bytearray(b"email"),
            {"email"},
            [""],
            [" email"],
            [".email"],
            ["email."],
            ["a..b"],
            [123],
        ):
            with self.assertRaises(ValueError):
                PrivacyPolicy(encrypt_fields=bad_fields)  # type: ignore[arg-type]

        # Symmetric actor/stream guards and invalid mode strings.
        with self.assertRaises(ValueError):
            PrivacyPolicy(notes_subject="bogus")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            PrivacyPolicy(payload_subject="bogus")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            PrivacyPolicy(pseudonymize_stream_key=False, notes_subject="stream")
        with self.assertRaises(ValueError):
            PrivacyPolicy(pseudonymize_stream_key=False, payload_subject="stream")
        with self.assertRaises(ValueError):
            PrivacyPolicy(
                pseudonymize_actor=False,
                pseudonymize_stream_key=True,
                notes_subject="actor",
            )
        with self.assertRaises(ValueError):
            PrivacyPolicy(
                pseudonymize_actor=False,
                pseudonymize_stream_key=True,
                payload_subject="actor",
            )
        with self.assertRaises(ValueError):
            PrivacyPolicy(pseudonymize_actor=False, encrypt_fields=("a",))


class TestPrivacyManagerStandalone(unittest.IsolatedAsyncioTestCase):
    async def test_text_value_fields_payload_and_erasure(self) -> None:
        store, wrapper, pm = _make_privacy()

        # Case-sensitivity and whitespace stripping.
        rec_upper = await pm.resolve_subject("  Alice  ")
        rec_lower = await pm.resolve_subject("alice")
        self.assertNotEqual(rec_upper.subject_id, rec_lower.subject_id)
        self.assertEqual(await pm.resolve_subject_id("Alice"), rec_upper.subject_id)
        self.assertEqual(await pm.lookup_subject_id("Alice"), rec_upper.subject_id)
        self.assertIsNone(await pm.lookup_subject_id("missing"))
        self.assertEqual(await pm.lookup_external_id(f"{rec_upper.subject_id}.e2"), "Alice")
        self.assertIsNone(await pm.lookup_external_id("unknown-sid"))

        # encrypt_text / decrypt_text.
        with self.assertRaises(TypeError):
            await pm.encrypt_text("Alice", 123)  # type: ignore[arg-type]
        tok = await pm.encrypt_text("Alice", "hello secret", aad="ctx")
        self.assertTrue(tok.startswith(f"enc:v1:{rec_upper.subject_id}:"))
        self.assertEqual(await pm.decrypt_text(tok, aad="ctx"), "hello secret")
        self.assertEqual(await pm.decrypt_text("plain text"), "plain text")
        with self.assertRaises(PrivacyError):
            await pm.decrypt_text(tok, aad="wrong")
        with self.assertRaises(PrivacyError):
            await pm.decrypt_text(_tamper_token_body(tok), aad="ctx")

        # Truncated and malformed base64 tokens.
        short_b64 = base64.urlsafe_b64encode(b"tiny").rstrip(b"=").decode("ascii")
        with self.assertRaisesRegex(PrivacyError, "truncated"):
            await pm.decrypt_text(f"enc:v1:{rec_upper.subject_id}:{short_b64}")
        with self.assertRaises(PrivacyError):
            await pm.decrypt_text(f"enc:v1:{rec_upper.subject_id}:!!!bad!!!")

        # encrypt_value / decrypt_value across JSON types + enc:v1: text token + invalid JSON.
        for val in (42, 3.14, True, False, None, ["a", 1], {"nested": [1, 2]}, "text"):
            vtok = await pm.encrypt_value("Alice", val, aad="v")
            self.assertTrue(vtok.startswith("enc:v1j:"))
            self.assertEqual(await pm.decrypt_value(vtok, aad="v"), val)
        self.assertEqual(await pm.decrypt_value(tok, aad="ctx"), "hello secret")
        with self.assertRaisesRegex(PrivacyError, "Expected enc:v1:"):
            await pm.decrypt_text(await pm.encrypt_value("Alice", {"a": 1}))

        # Invalid JSON encrypted under a valid DEK raises PrivacyError.
        from dapr_ledger.privacy import _enc_tok

        dek = await wrapper.unwrap(rec_upper.wrapped_dek)
        bad_json_tok = _enc_tok("enc:v1j:", rec_upper.subject_id, dek, b"{not-json", None)
        with self.assertRaises(PrivacyError):
            await pm.decrypt_value(bad_json_tok)

        # encrypt_fields / decrypt_fields (immutability, nested paths, None/missing, strict).
        empty_in = {"a": 1}
        self.assertEqual(await pm.encrypt_fields("missing", empty_in, ()), {"a": 1})
        self.assertEqual(await pm.decrypt_fields(empty_in, ("a",)), {"a": 1})
        self.assertIsNone(await pm.lookup_subject("missing"))
        with self.assertRaises(PrivacyError):
            await pm.encrypt_fields("no-such-uuid", {}, ("missing",), by_subject_id=True)

        source = {
            "email": "alice@example.com",
            "none_leaf": None,
            "profile": {"first": "Alice", "last": "Smith", "none_mid": None},
            "keep": 7,
        }
        enc = await pm.encrypt_fields(
            rec_upper.subject_id,
            source,
            (
                "email",
                "missing",
                "none_leaf",
                "profile.first",
                "profile.last",
                "profile.none_mid.x",
            ),
            by_subject_id=True,
            aad_prefix="app:usr:s1",
        )
        # Caller dicts untouched.
        self.assertEqual(source["email"], "alice@example.com")
        self.assertEqual(source["profile"]["first"], "Alice")  # type: ignore[index]
        self.assertIsNone(enc["none_leaf"])
        self.assertEqual(enc["keep"], 7)
        self.assertTrue(is_encrypted_token(enc["email"]))
        self.assertTrue(is_encrypted_token(enc["profile"]["first"]))
        self.assertTrue(is_encrypted_token(enc["profile"]["last"]))

        with self.assertRaises(ValueError):
            await pm.encrypt_fields("Alice", {"profile": "scalar"}, ("profile.name",))
        self.assertEqual(
            await pm.decrypt_fields({"profile": "scalar"}, ("profile.name",)),
            {"profile": "scalar"},
        )
        with self.assertRaises(PrivacyError):
            await pm.decrypt_fields(enc, ("email", "profile.first"), aad_prefix="wrong")
        dec = await pm.decrypt_fields(
            enc,
            ("email", "missing", "profile.first", "profile.last"),
            aad_prefix="app:usr:s1",
        )
        self.assertEqual(dec["email"], "alice@example.com")
        self.assertEqual(dec["profile"]["first"], "Alice")
        self.assertEqual(dec["profile"]["last"], "Smith")
        self.assertTrue(is_encrypted_token(enc["email"]))

        # encrypt_payload / decrypt_payload with epoch_cutover and non-envelope passthrough.
        pl_cut = {"email": "a@example.com", "epoch_cutover": {"anchored_version": 2}}
        env = await pm.encrypt_payload("Alice", pl_cut, aad="pl")
        self.assertEqual(env["epoch_cutover"], {"anchored_version": 2})
        self.assertTrue(is_encrypted_token(env["_enc"]))
        self.assertEqual(await pm.decrypt_payload(env, aad="pl"), pl_cut)
        self.assertEqual(await pm.decrypt_payload("raw"), "raw")
        self.assertEqual(await pm.decrypt_payload({"_enc": "plain"}), {"_enc": "plain"})

        # Non-dict decrypted envelope value alongside epoch_cutover returns raw value.
        scalar_tok = await pm.encrypt_value("Alice", ["list-val"], aad="pl")
        self.assertEqual(
            await pm.decrypt_payload({"_enc": scalar_tok, "epoch_cutover": {"v": 1}}, aad="pl"),
            ["list-val"],
        )

        # Cross-replica immediate erasure.
        pm_replica = PrivacyManager(store, key_wrapper=wrapper)
        self.assertTrue(await pm_replica.erase("Alice"))
        self.assertFalse(await pm_replica.erase("Alice"))
        self.assertFalse(await pm.erase_by_subject_id(rec_upper.subject_id))
        self.assertEqual(await pm.decrypt_text(tok, redacted="<GONE>"), "<GONE>")
        vtok_json = await pm.encrypt_value("alice", {"k": 1})
        self.assertTrue(await pm.erase_by_subject_id(rec_lower.subject_id))
        self.assertEqual(await pm.decrypt_text(vtok_json, redacted="<GONE>"), "<GONE>")
        self.assertIsNone((await pm.decrypt_fields(enc, ("email",), redacted=None))["email"])
        self.assertEqual(
            await pm.decrypt_payload(env, redacted="[SHRED]"),
            {"_enc": "[SHRED]", "epoch_cutover": {"anchored_version": 2}},
        )
        pl_no_cut = {"_enc": env["_enc"]}
        self.assertEqual(await pm.decrypt_payload(pl_no_cut, redacted="[SHRED]"), "[SHRED]")

        # by_subject_id raises PrivacyError after erasure.
        with self.assertRaises(PrivacyError):
            await pm.encrypt_text(rec_upper.subject_id, "x", by_subject_id=True)
        with self.assertRaises(PrivacyError):
            await pm.encrypt_value(rec_upper.subject_id, {"x": 1}, by_subject_id=True)
        with self.assertRaises(PrivacyError):
            await pm.encrypt_payload(rec_upper.subject_id, {"x": 1}, by_subject_id=True)

    async def test_bind_aad_false_and_unprotect_edge_cases(self) -> None:
        _, _, pm = _make_privacy()
        pol = PrivacyPolicy(
            pseudonymize_actor=True,
            pseudonymize_stream_key=True,
            encrypt_notes=True,
            encrypt_fields=("secret",),
            bind_aad=False,
        )
        prot = await pm.protect_entry_inputs(
            pol,
            app_id="app1",
            ledger_id="users",
            stream_key_field="user_id",
            actor="alice",
            notes="note",
            payload_dict={"user_id": "alice", "secret": "pw"},
            raw_stream_key="alice",
            explicit_stream_key=False,
        )
        # Re-using the stored doc under a different ledger_id still decrypts with bind_aad=False.
        unp = await pm.unprotect_entries(
            pol,
            app_id="other-app",
            ledger_id="other-ledger",
            stream_key_field="user_id",
            docs=[
                {
                    "stream_key": prot.stored_stream_key,
                    "actor": prot.stored_actor,
                    "notes": prot.stored_notes,
                    "payload": prot.stored_payload,
                }
            ],
        )
        self.assertEqual(unp[0].doc["notes"], "note")
        self.assertEqual(unp[0].doc["payload"]["secret"], "pw")
        self.assertEqual(unp[0].doc["stream_key"], "alice")

        # raw_stored_stream_key on non-pseudonymized stream keeps raw_st.
        cfg_pol = PrivacyPolicy.config_ledger()
        cfg_prot = await pm.protect_entry_inputs(
            cfg_pol,
            app_id="app1",
            ledger_id="cfg",
            stream_key_field="cfg_id",
            actor="admin",
            notes="n",
            payload_dict={"cfg_id": "k1"},
            raw_stream_key="k1",
            explicit_stream_key=True,
            raw_stored_stream_key="k1.e2",
        )
        self.assertEqual(cfg_prot.stored_stream_key, "k1.e2")

        # Tolerant unprotect records privacy_decryption_failed on corrupt notes & payload tokens.
        enc_pol = PrivacyPolicy(
            pseudonymize_stream_key=True, encrypt_notes=True, encrypt_payload=True
        )
        p2 = await pm.protect_entry_inputs(
            enc_pol,
            app_id="app1",
            ledger_id="users",
            stream_key_field="user_id",
            actor="admin",
            notes="hi",
            payload_dict={"user_id": "alice", "email": "a@b.c"},
            raw_stream_key="alice",
            explicit_stream_key=False,
        )
        bad_doc = {
            "stream_key": p2.stored_stream_key,
            "actor": p2.stored_actor,
            "notes": _tamper_token_body(p2.stored_notes),
            "payload": {"_enc": _tamper_token_body(p2.stored_payload["_enc"])},
        }
        res_tol = await pm.unprotect_entries(
            enc_pol,
            app_id="app1",
            ledger_id="users",
            stream_key_field="user_id",
            docs=[bad_doc],
            tolerant=True,
        )
        self.assertEqual(res_tol[0].privacy_error, "privacy_decryption_failed")
        self.assertEqual(res_tol[0].doc["notes"], bad_doc["notes"])

        # Corrupt notes only (payload valid) also reports privacy_decryption_failed.
        bad_notes_doc = {**bad_doc, "payload": p2.stored_payload}
        res_nt = await pm.unprotect_entries(
            enc_pol,
            app_id="app1",
            ledger_id="users",
            stream_key_field="user_id",
            docs=[bad_notes_doc],
            tolerant=True,
        )
        self.assertEqual(res_nt[0].privacy_error, "privacy_decryption_failed")

        # Non-encrypted payload rewrite still maps stored UUID back to external_id.
        id_only_pol = PrivacyPolicy(pseudonymize_stream_key=True, encrypt_notes=False)
        p3 = await pm.protect_entry_inputs(
            id_only_pol,
            app_id="app1",
            ledger_id="users",
            stream_key_field="user_id",
            actor="admin",
            notes="ok",
            payload_dict={"user_id": "alice"},
            raw_stream_key="alice",
            explicit_stream_key=False,
        )
        res_id = await pm.unprotect_entries(
            id_only_pol,
            app_id="app1",
            ledger_id="users",
            stream_key_field="user_id",
            docs=[
                {
                    "stream_key": p3.stored_stream_key,
                    "actor": p3.stored_actor,
                    "notes": p3.stored_notes,
                    "payload": p3.stored_payload,
                }
            ],
        )
        self.assertEqual(res_id[0].doc["payload"]["user_id"], "alice")

        # Unprotect with encrypt_fields + tolerant GCM failure leaves corrupt field untouched.
        fld_pol = PrivacyPolicy(
            pseudonymize_stream_key=True, encrypt_notes=False, encrypt_fields=("email",)
        )
        pf = await pm.protect_entry_inputs(
            fld_pol,
            app_id="app1",
            ledger_id="users",
            stream_key_field="user_id",
            actor="admin",
            notes="ok",
            payload_dict={"user_id": "alice", "email": "a@b.c"},
            raw_stream_key="alice",
            explicit_stream_key=False,
        )
        corrupt_pl = {
            "user_id": pf.stored_stream_key,
            "email": _tamper_token_body(pf.stored_payload["email"]),
        }
        res_fld = await pm.unprotect_entries(
            fld_pol,
            app_id="app1",
            ledger_id="users",
            stream_key_field="user_id",
            docs=[
                {
                    "stream_key": pf.stored_stream_key,
                    "actor": pf.stored_actor,
                    "notes": "ok",
                    "payload": corrupt_pl,
                }
            ],
            tolerant=True,
        )
        self.assertEqual(res_fld[0].privacy_error, "privacy_decryption_failed")
        self.assertEqual(res_fld[0].doc["payload"]["email"], corrupt_pl["email"])

        # Empty docs shortcut.
        self.assertEqual(
            await pm.unprotect_entries(
                enc_pol,
                app_id="app1",
                ledger_id="users",
                stream_key_field="user_id",
                docs=[],
            ),
            [],
        )

        # Missing payload, non-str actor, missing stream_key_field, and pseudonymize_actor=False.
        no_actor_pol = PrivacyPolicy(
            pseudonymize_actor=False, pseudonymize_stream_key=True, encrypt_notes=False
        )
        p_no_act = await pm.protect_entry_inputs(
            no_actor_pol,
            app_id="app1",
            ledger_id="users",
            stream_key_field="user_id",
            actor="plain-actor",
            notes="plain-note",
            payload_dict={"other": 1},
            raw_stream_key="alice",
            explicit_stream_key=True,
        )
        self.assertEqual(p_no_act.stored_actor, "plain-actor")
        self.assertEqual(p_no_act.stored_payload, {"other": 1})
        u_minimal = await pm.unprotect_entries(
            enc_pol,
            app_id="app1",
            ledger_id="users",
            stream_key_field="user_id",
            docs=[{"stream_key": p_no_act.stored_stream_key, "actor": None, "notes": "n"}],
        )
        self.assertNotIn("payload", u_minimal[0].doc)
        self.assertIsNone(u_minimal[0].doc["actor"])


class TestPrivacyLedgerEndToEnd(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.signer = LocalSigner(
            self.root / "k.pem", public_key_export_path=self.root / "k.pub.pem"
        )
        self.resolver = LocalPemKeyResolver(
            inline_pems={self.signer.key_id: self.signer.public_pem}
        )
        self.allowlist = AllowlistPolicy(
            AllowlistConfig(
                apps={
                    "app1": AppAllowlistEntry(
                        ledgers=["cfg", "users", "users2", "plain"],
                        key_ids=[self.signer.key_id],
                    )
                }
            )
        )
        self.storage = _CountingStorage()
        self.cp_storage = InMemoryCheckpointStorage()
        self.pub = InMemoryEventPublisher()
        self.store = InMemorySubjectStore()
        self.wrapper = LocalAesKeyWrapper(_make_key(42))
        self.pm = _SpyPrivacyManager(self.store, key_wrapper=self.wrapper)
        self.receiver = CheckpointReceiver(
            storage=self.cp_storage,
            key_resolver=self.resolver,
            policy=self.allowlist,
            attestation_clock_skew_seconds=0.0,
        )

    async def asyncTearDown(self) -> None:
        self._tmp.cleanup()

    def _ledger(
        self,
        ledger_id: str,
        *,
        stream_key: str = "user_id",
        schema: Any = None,
        policy: PrivacyPolicy | None = None,
        privacy: PrivacyManager | None = None,
        storage: InMemoryLedgerStorage | None = None,
    ) -> Ledger[Any]:
        return Ledger(
            app_id="app1",
            ledger_id=ledger_id,
            stream_key=stream_key,
            storage=self.storage if storage is None else storage,
            signer=self.signer,
            publisher=self.pub,
            key_resolver=self.resolver,
            schema=schema,
            privacy=self.pm if privacy is None else privacy,
            privacy_policy=policy,
        )

    async def _flush_to_receiver(self, ledger: Ledger[Any], start: int = 0) -> None:
        self.assertTrue(await ledger.flush())
        for ev in self.pub.events[start:]:
            res = await self.receiver.handle_event(ev.model_dump(mode="json"))
            self.assertEqual(res.action, "SUCCESS")

    async def test_notes_max_length_4096_and_overflow(self) -> None:
        self.assertEqual(MAX_NOTES_LENGTH, 4096)
        long_note = "n" * 1200  # > 500, <= 4096
        led = self._ledger("plain", stream_key="cfg_id", schema=_ConfigModel)
        e1 = await led.append({"cfg_id": "c1", "feature_flag": True}, actor="ops", notes=long_note)
        self.assertEqual(len(e1.notes), 1200)
        await self._flush_to_receiver(led)
        reconciler = Reconciler(
            app_id="app1",
            producer_storage=self.storage,
            worm_reader=self.cp_storage,
            key_resolver=self.resolver,
            policy=self.allowlist,
        )
        rep = (await reconciler.inspect("plain", "c1")).report
        self.assertEqual(rep.status, "in_sync")
        cps = [
            json.loads(v)
            for k, v in sorted(self.cp_storage.checkpoints.items())
            if "/plain/c1/" in k
        ]
        worm_rep = await verify_checkpoint_chain(
            cps, key_resolver=self.resolver, policy=self.allowlist
        )
        self.assertTrue(worm_rep.valid)

        with self.assertRaises(ValueError):
            await led.append(
                {"cfg_id": "c1", "feature_flag": True},
                actor="ops",
                notes="x" * (MAX_NOTES_LENGTH + 1),
            )

        # Post-encryption notes overflow raises ValueError even via best_effort_append.
        enc_led = self._ledger(
            "cfg",
            stream_key="cfg_id",
            schema=_ConfigModel,
            policy=PrivacyPolicy.config_ledger(encrypt_notes=True),
        )
        with self.assertRaisesRegex(ValueError, "MAX_NOTES_LENGTH"):
            await enc_led.best_effort_append(
                {"cfg_id": "c1", "feature_flag": True},
                actor="admin",
                notes="a" * 3500,
            )

    async def test_config_ledger_and_runtime_and_background_worker(self) -> None:
        with self.assertRaisesRegex(ValueError, "requires a PrivacyManager"):
            Ledger(
                app_id="app1",
                ledger_id="cfg",
                stream_key="cfg_id",
                storage=self.storage,
                signer=self.signer,
                publisher=self.pub,
                privacy_policy=PrivacyPolicy.config_ledger(),
            )

        cfg_pol = PrivacyPolicy.config_ledger()
        cfg = self._ledger("cfg", stream_key="cfg_id", schema=_ConfigModel, policy=cfg_pol)
        self.assertIs(cfg.privacy, self.pm)
        self.assertEqual(cfg.privacy_policy, cfg_pol)
        await cfg.ensure_indexes()
        self.assertEqual(self.pm.ensure_indexes_calls, 1)

        e1 = await cfg.append(
            {"cfg_id": "flags", "feature_flag": True}, actor="admin@example.com", notes="enable"
        )
        self.assertEqual(e1.actor, "admin@example.com")
        self.assertEqual(e1.notes, "enable")
        admin_sid = await self.pm.lookup_subject_id("admin@example.com")
        assert admin_sid is not None
        raw = self.storage.docs["cfg"][0]
        self.assertEqual(raw["actor"], admin_sid)
        self.assertNotIn("admin@example.com", json.dumps(raw))
        self.assertEqual(raw["payload"], {"cfg_id": "flags", "feature_flag": True})

        await self._flush_to_receiver(cfg)
        self.assertNotIn(
            "admin@example.com", json.dumps(self.pub.events[0].model_dump(mode="json"))
        )
        cps = [
            json.loads(v)
            for k, v in sorted(self.cp_storage.checkpoints.items())
            if "/cfg/flags/" in k
        ]
        self.assertNotIn("admin@example.com", json.dumps(cps[0]))

        # Erase admin actor: opaque UUID kept as actor, notes redacted, config payload readable.
        self.assertTrue(await self.pm.erase("admin@example.com"))
        latest = await cfg.get_latest("flags")
        assert latest is not None
        self.assertEqual(latest.actor, admin_sid)
        self.assertEqual(latest.notes, "[REDACTED]")
        self.assertTrue(latest.payload.feature_flag)

        vs = await cfg.verify_stream("flags")
        self.assertEqual(vs[0].status, "valid")
        va = await cfg.verify_all()
        self.assertEqual(va[0].status, "valid")
        self.assertEqual((await cfg.verify_all(decrypt=False))[0].status, "valid")
        self.assertEqual((await cfg.list_streams(decrypt=False))[0].stream_key, "flags")
        worm_rep = await verify_checkpoint_chain(
            cps, key_resolver=self.resolver, policy=self.allowlist
        )
        self.assertTrue(worm_rep.valid)

        # LedgerRuntime + BackgroundWorker flush pseudonymized wake keys (by_subject_id=True).
        rt_pub = InMemoryEventPublisher()
        rt_storage = InMemoryLedgerStorage()
        rt = LedgerRuntime.create(
            app_id="app1",
            storage=rt_storage,
            signer=self.signer,
            publisher=rt_pub,
            key_resolver=self.resolver,
            privacy=self.pm,
            background_worker=False,
        )
        self.assertIs(rt.privacy, self.pm)
        u_pol = PrivacyPolicy.user_ledger(encrypt_fields=["email"])
        users = rt.get_ledger("users", stream_key="user_id", privacy=u_pol)
        # Re-registering with privacy=None keeps existing policy.
        self.assertIs(rt.get_ledger("users", stream_key="user_id"), users)
        with self.assertRaisesRegex(ValueError, "privacy policy conflict"):
            rt.get_ledger("users", stream_key="user_id", privacy=PrivacyPolicy.config_ledger())
        plain_rt = rt.get_ledger("plain", stream_key="cfg_id")
        with self.assertRaisesRegex(ValueError, "privacy policy conflict"):
            rt.get_ledger("plain", stream_key="cfg_id", privacy=u_pol)
        self.assertIsNotNone(plain_rt)

        worker = rt.start_background_worker(outbox_interval=0.02, attest_interval=None)
        await users.append(
            {"user_id": "bob@example.com", "email": "bob@example.com"},
            actor="bob@example.com",
            notes="signup",
        )
        for _ in range(50):
            if rt_pub.events:
                break
            await asyncio.sleep(0.02)
        self.assertEqual(len(rt_pub.events), 1)
        self.assertTrue(await rt.flush(by_subject_id=True))
        self.assertTrue(worker.is_running)
        await rt.close()
        # Runtime.close() must NOT close caller-owned PrivacyManager.
        self.assertFalse(self.pm.closed)

    async def test_user_ledger_fields_and_full_payload_and_token_spoof(self) -> None:
        # Field-level encryption with email username and admin actor.
        fld_pol = PrivacyPolicy.user_ledger(encrypt_fields=["email"])
        users = self._ledger("users", stream_key="user_id", schema=_UserFlexible, policy=fld_pol)
        e1 = await users.append(
            {"user_id": "alice@example.com", "email": "alice@example.com", "nickname": "ali"},
            actor="admin@corp.com",
            notes="created user",
        )
        self.assertEqual(e1.stream_key, "alice@example.com")
        self.assertEqual(e1.actor, "admin@corp.com")
        self.assertEqual(e1.payload.email, "alice@example.com")
        alice_sid = await self.pm.lookup_subject_id("alice@example.com")
        assert alice_sid is not None
        raw_entry = self.storage.docs["users"][0]
        self.assertEqual(raw_entry["stream_key"], alice_sid)
        self.assertEqual(raw_entry["payload"]["user_id"], alice_sid)
        self.assertNotIn("alice@example.com", json.dumps(raw_entry))

        # Mismatch or non-str payload[stream_key] rejected when explicit stream_key is passed.
        with self.assertRaisesRegex(ValueError, "must match stream_key"):
            await users.append(
                {"user_id": "other@example.com", "email": "x@y.z"},
                actor="admin@corp.com",
                notes="mismatch",
                stream_key="alice@example.com",
            )
        untyped_users = self._ledger("users2", stream_key="user_id", policy=fld_pol)
        with self.assertRaisesRegex(ValueError, "must match stream_key"):
            await untyped_users.append(
                {"user_id": 123, "email": "x@y.z"},
                actor="admin@corp.com",
                notes="non-str",
                stream_key="alice@example.com",
            )

        # Token-spoofing DoS guard: literal enc:v1j:<uuid>:garbage in unencrypted field.
        spoof = f"enc:v1j:{alice_sid}:garbage"
        await users.append(
            {"user_id": "alice@example.com", "email": "alice@example.com", "nickname": spoof},
            actor="admin@corp.com",
            notes="spoofed nickname",
        )
        got = await users.get_latest("alice@example.com")
        assert got is not None
        self.assertEqual(got.payload.nickname, spoof)

        # Full payload encryption + verify no plaintext leaks to outbox, checkpoints, or incidents.
        full_pol = PrivacyPolicy.user_ledger(encrypt_payload=True)
        full_led = self._ledger("users2", stream_key="user_id", policy=full_pol)
        await full_led.append(
            {"user_id": "alice@example.com", "email": "alice@example.com", "bio": "secret bio"},
            actor="alice@example.com",
            notes="private note",
        )
        self.assertNotIn("alice@example.com", json.dumps(self.storage.docs["users2"][0]))
        self.assertNotIn("secret bio", json.dumps(self.storage.docs["users2"][0]))
        await self._flush_to_receiver(full_led)
        ev_dict = self.pub.events[-1].model_dump(mode="json")
        self.assertNotIn("alice@example.com", json.dumps(ev_dict))
        self.assertNotIn("secret bio", json.dumps(ev_dict))
        cps = [
            json.loads(v)
            for k, v in sorted(self.cp_storage.checkpoints.items())
            if f"/users2/{alice_sid}/" in k
        ]
        self.assertNotIn("alice@example.com", json.dumps(cps[0]))
        # Tamper signature on event to record a SecurityIncident and verify raw_event has no PII.
        tampered_ev = {**ev_dict, "signature": base64.b64encode(b"\x00" * 64).decode("ascii")}
        bad_res = await self.receiver.handle_event(tampered_ev)
        self.assertEqual(bad_res.action, "DROP")
        assert bad_res.incident is not None
        self.assertNotIn("alice@example.com", json.dumps(bad_res.incident.raw_event))
        self.assertNotIn("secret bio", json.dumps(bad_res.incident.raw_event))

        # create_snapshot stores resolved UUID and returns None for unknown/erased external ID.
        snap = await full_led.create_snapshot("alice@example.com")
        assert snap is not None
        self.assertEqual(snap.snapshot.stream_key, alice_sid)
        self.assertIsNone(await full_led.create_snapshot("ghost@example.com"))

        # flush(stream_keys=[...]) resolves external IDs, skips erased, True when all unknown.
        self.assertTrue(await full_led.flush(stream_keys=["ghost@example.com"]))
        self.assertTrue(
            await full_led.flush(stream_keys=["alice@example.com", "ghost@example.com"])
        )
        self.assertTrue(await full_led.flush(stream_keys=[alice_sid], by_subject_id=True))

    async def test_post_erasure_reads_shredded_errors_decrypt_false_and_reregister(self) -> None:
        pol = PrivacyPolicy.user_ledger(encrypt_fields=["email"])
        strict = self._ledger("users", stream_key="user_id", schema=_UserStrict, policy=pol)
        untyped = self._ledger("users", stream_key="user_id", policy=pol)
        await strict.append(
            {"user_id": "alice@example.com", "email": "alice@example.com", "age": 30},
            actor="alice@example.com",
            notes="v1",
        )
        await strict.append(
            {"user_id": "alice@example.com", "email": "alice@example.com", "age": 31},
            actor="alice@example.com",
            notes="v2",
        )
        await strict.append(
            {"user_id": "alice@example.com", "email": "alice@example.com", "age": 32},
            actor="alice@example.com",
            notes="v3",
        )
        alice_sid = await self.pm.lookup_subject_id("alice@example.com")
        assert alice_sid is not None
        self.assertTrue(await self.pm.erase("alice@example.com"))

        # External-id reads return empty/None without hitting storage!
        self.storage.read_calls = 0
        self.assertIsNone(await strict.get_latest("alice@example.com"))
        self.assertIsNone(await strict.get_latest_unverified("alice@example.com"))
        self.assertEqual(await strict.get_history("alice@example.com"), [])
        self.assertEqual(await strict.get_history_unverified("alice@example.com"), [])
        self.assertEqual([e async for e in strict.iter_history("alice@example.com")], [])
        self.assertEqual([e async for e in strict.iter_history_unverified("alice@example.com")], [])
        self.assertEqual(await strict.verify_stream("alice@example.com"), [])
        self.assertEqual(self.storage.read_calls, 0)

        # by_subject_id=True on untyped ledger returns redacted fields + opaque UUID.
        u_latest = await untyped.get_latest(alice_sid, by_subject_id=True)
        assert u_latest is not None
        self.assertEqual(u_latest.stream_key, alice_sid)
        self.assertEqual(u_latest.notes, "[REDACTED]")
        self.assertEqual(u_latest.payload["email"], "[REDACTED]")

        # by_subject_id=True on typed ledger with incompatible field raises SubjectShreddedError.
        pol_age = PrivacyPolicy.user_ledger(encrypt_fields=["age"])
        strict_age = self._ledger(
            "users2", stream_key="user_id", schema=_UserStrict, policy=pol_age
        )
        await strict_age.append(
            {"user_id": "bob@example.com", "email": "bob@example.com", "age": 25},
            actor="bob@example.com",
            notes="b1",
        )
        await strict_age.append(
            {"user_id": "bob@example.com", "email": "bob@example.com", "age": 26},
            actor="bob@example.com",
            notes="b2",
        )
        await strict_age.append(
            {"user_id": "bob@example.com", "email": "bob@example.com", "age": 27},
            actor="bob@example.com",
            notes="b3",
        )
        bob_sid = await self.pm.lookup_subject_id("bob@example.com")
        assert bob_sid is not None
        self.assertTrue(await self.pm.erase("bob@example.com"))

        # Flexible schema still validates redacted strings.
        flex = self._ledger("users", stream_key="user_id", schema=_UserFlexible, policy=pol)
        flex_latest = await flex.get_latest(alice_sid, by_subject_id=True)
        assert flex_latest is not None
        self.assertEqual(flex_latest.payload.email, "[REDACTED]")

        with self.assertRaises(SubjectShreddedError) as ctx_latest:
            await strict_age.get_latest(bob_sid, by_subject_id=True)
        self.assertEqual(ctx_latest.exception.stream_key, bob_sid)
        self.assertEqual(ctx_latest.exception.version, 1)
        self.assertIn(bob_sid, ctx_latest.exception.shredded_subject_ids)
        self.assertEqual(ctx_latest.exception.entry["payload"]["age"], "[REDACTED]")

        with self.assertRaises(SubjectShreddedError) as ctx_hist:
            await strict_age.get_history(bob_sid, by_subject_id=True)
        self.assertEqual(ctx_hist.exception.version, 1)

        with self.assertRaises(SubjectShreddedError) as ctx_iter:
            _ = [e async for e in strict_age.iter_history(bob_sid, page_size=2, by_subject_id=True)]
        self.assertEqual(ctx_iter.exception.version, 1)

        # verify_stream returns raw u.doc with valid status on shredded incompatible schema.
        vs_bob = await strict_age.verify_stream(bob_sid, by_subject_id=True)
        self.assertEqual(vs_bob[0].status, "valid")
        self.assertIsInstance(vs_bob[0].entry, dict)
        assert isinstance(vs_bob[0].entry, dict)
        self.assertEqual(vs_bob[0].entry["payload"]["age"], "[REDACTED]")

        # *_unverified falls back to raw dict on shredded schema mismatch.
        raw_latest = await strict_age.get_latest_unverified(bob_sid, by_subject_id=True)
        self.assertIsInstance(raw_latest, dict)
        raw_hist = await strict_age.get_history_unverified(bob_sid, by_subject_id=True)
        self.assertEqual(len(raw_hist), 3)
        self.assertIsInstance(raw_hist[0], dict)
        raw_iter = [
            e
            async for e in strict_age.iter_history_unverified(
                bob_sid, page_size=2, by_subject_id=True
            )
        ]
        self.assertEqual(len(raw_iter), 3)
        self.assertIsInstance(raw_iter[0], dict)

        # decrypt=False always succeeds across all read/verify methods.
        self.assertIsNotNone(
            await strict_age.get_latest(bob_sid, decrypt=False, by_subject_id=True)
        )
        self.assertIsNotNone(
            await strict_age.get_latest_unverified(bob_sid, decrypt=False, by_subject_id=True)
        )
        self.assertEqual(
            len(await strict_age.get_history(bob_sid, decrypt=False, by_subject_id=True)), 3
        )
        self.assertEqual(
            len(
                await strict_age.get_history_unverified(bob_sid, decrypt=False, by_subject_id=True)
            ),
            3,
        )
        self.assertEqual(
            len(
                [
                    e
                    async for e in strict_age.iter_history(
                        bob_sid, decrypt=False, by_subject_id=True
                    )
                ]
            ),
            3,
        )
        self.assertEqual(
            len(
                [
                    e
                    async for e in strict_age.iter_history_unverified(
                        bob_sid, decrypt=False, by_subject_id=True
                    )
                ]
            ),
            3,
        )
        self.assertEqual(
            len(await strict_age.verify_stream(bob_sid, decrypt=False, by_subject_id=True)), 3
        )

        # Re-registering alice@example.com creates a brand-new isolated UUID + DEK.
        await strict.append(
            {"user_id": "alice@example.com", "email": "new-alice@example.com", "age": 33},
            actor="alice@example.com",
            notes="re-registered",
        )
        new_alice_sid = await self.pm.lookup_subject_id("alice@example.com")
        assert new_alice_sid is not None
        self.assertNotEqual(new_alice_sid, alice_sid)
        new_entry = await strict.get_latest("alice@example.com")
        assert new_entry is not None
        self.assertEqual(new_entry.payload.email, "new-alice@example.com")

    async def test_gcm_failure_verify_and_unverified_and_best_effort_privacy_error(self) -> None:
        fail_w = _FailingKeyWrapper(self.wrapper)
        pm = PrivacyManager(self.store, key_wrapper=fail_w)
        pol = PrivacyPolicy.user_ledger(encrypt_fields=["email"])
        led = self._ledger(
            "users", stream_key="user_id", schema=_UserStrict, policy=pol, privacy=pm
        )
        # Empty ledger shortcuts for list_streams / verify_all.
        self.assertEqual(await led.list_streams(), [])
        self.assertEqual(await led.verify_all(), [])

        await led.append(
            {"user_id": "carol@example.com", "email": "carol@example.com", "age": 20},
            actor="carol@example.com",
            notes="v1",
        )
        await led.append(
            {"user_id": "carol@example.com", "email": "carol@example.com", "age": 21},
            actor="carol@example.com",
            notes="v2",
        )
        carol_sid = await pm.lookup_subject_id("carol@example.com")
        assert carol_sid is not None

        # Simulate GCM failure only on v1 while v2 remains valid.
        fail_w.fail_unwrap = True
        raw_latest = await led.get_latest_unverified("carol@example.com")
        self.assertIsInstance(raw_latest, dict)
        ls = await led.list_streams()
        self.assertEqual(ls[0].status, "tampered")
        self.assertIn("privacy_decryption_failed", ls[0].tamper_reasons)
        vs = await led.verify_stream("carol@example.com")
        self.assertEqual(vs[0].status, "tampered")
        self.assertIn("privacy_decryption_failed", vs[0].tamper_reasons)
        fail_w.fail_unwrap = False

        # Corrupt v1 notes ciphertext directly via unprotect_entries patch so signature stays valid.
        orig_unprotect = pm.unprotect_entries

        async def _fail_v1(*args: Any, **kwargs: Any) -> Any:
            res = await orig_unprotect(*args, **kwargs)
            from dapr_ledger.privacy import UnprotectedEntry

            out = []
            for r in res:
                if r.doc.get("version") == 1:
                    out.append(UnprotectedEntry(r.doc, (), "privacy_decryption_failed"))
                else:
                    out.append(r)
            return out

        with patch.object(pm, "unprotect_entries", side_effect=_fail_v1):
            va = await led.verify_all()
        self.assertEqual(va[0].status, "tampered")
        self.assertIn("v1:privacy_decryption_failed", va[0].tamper_reasons)

        # Cover _finish_verified schema_violation and invalid_entry_envelope branches.
        bad_sv_doc = {**self.storage.docs["users"][0], "payload": {"wrong": True}}
        from dapr_ledger.privacy import UnprotectedEntry

        ve_stub = VerifiedLedgerEntry(entry=bad_sv_doc, status="valid", tamper_reasons=[])
        finished_sv = led._finish_verified(
            ve_stub, bad_sv_doc, UnprotectedEntry(bad_sv_doc, (), None), carol_sid
        )
        self.assertEqual(finished_sv.status, "tampered")
        self.assertIn("schema_violation", finished_sv.tamper_reasons)

        bad_env_doc = {**self.storage.docs["users"][0], "schema_version": "bad"}
        finished_env = led._finish_verified(
            ve_stub, bad_env_doc, UnprotectedEntry(bad_env_doc, (), None), carol_sid
        )
        self.assertEqual(finished_env.status, "tampered")
        self.assertIn("invalid_entry_envelope", finished_env.tamper_reasons)

        # Cover verify_all when storage returns empty docs for a summarized stream.
        orig_gh = self.storage.get_history
        gh_calls = 0

        async def _gh_empty_on_second(*args: Any, **kwargs: Any) -> Any:
            nonlocal gh_calls
            gh_calls += 1
            return [] if gh_calls > 1 else await orig_gh(*args, **kwargs)

        with patch.object(self.storage, "get_history", side_effect=_gh_empty_on_second):
            va_empty = await led.verify_all()
        self.assertEqual(va_empty[0].status, "valid")

        # Cover iter_history multi-page flush (exact boundary) and trailing partial page.
        pages = [e async for e in led.iter_history("carol@example.com", page_size=1)]
        self.assertEqual(len(pages), 2)
        self.assertIsInstance(pages[0], LedgerEntry)
        self.assertEqual(pages[0].payload.email, "carol@example.com")
        pages_tail = [e async for e in led.iter_history("carol@example.com", page_size=5)]
        self.assertEqual(len(pages_tail), 2)

        # Cover _finish_verified when privacy_error or tag is already in tamper_reasons.
        dup_priv = VerifiedLedgerEntry(
            entry=bad_env_doc, status="tampered", tamper_reasons=["privacy_decryption_failed"]
        )
        res_dup_priv = led._finish_verified(
            dup_priv,
            bad_env_doc,
            UnprotectedEntry(bad_env_doc, (), "privacy_decryption_failed"),
            carol_sid,
        )
        self.assertEqual(res_dup_priv.tamper_reasons.count("privacy_decryption_failed"), 1)
        dup_tag = VerifiedLedgerEntry(
            entry=bad_env_doc, status="tampered", tamper_reasons=["invalid_entry_envelope"]
        )
        res_dup_tag = led._finish_verified(
            dup_tag, bad_env_doc, UnprotectedEntry(bad_env_doc, (), None), carol_sid
        )
        self.assertEqual(res_dup_tag.tamper_reasons.count("invalid_entry_envelope"), 1)

        # best_effort_append catches PrivacyError and returns None.
        fail_w.fail_unwrap = True
        errors: list[Exception] = []
        res_be = await led.best_effort_append(
            {"user_id": "carol@example.com", "email": "carol@example.com", "age": 22},
            actor="carol@example.com",
            notes="blocked",
            on_error=errors.append,
        )
        fail_w.fail_unwrap = False
        self.assertIsNone(res_be)
        self.assertIsInstance(errors[0], PrivacyError)

        # raw_stored_stream_key for erased subject raises PrivacyError.
        self.assertTrue(await pm.erase("carol@example.com"))
        with self.assertRaises(PrivacyError):
            await led.commit_epoch_cutover(
                {"user_id": carol_sid, "email": "c@example.com", "age": 22},
                raw_stream_key=f"{carol_sid}.e2",
                base_subject_id=carol_sid,
                actor="admin",
                notes="cutover erased",
            )

        # _to_summary produces StreamSummary for both valid and raw fallback docs.
        s_valid = await led.list_streams()
        self.assertIsInstance(s_valid[0], StreamSummary)

    async def test_epoch_cutover_plaintext_and_pseudonymized_and_rename(self) -> None:
        # 1) Plaintext ledger with encrypt_payload=True keeps epoch_cutover unencrypted.
        plain_pol = PrivacyPolicy(
            pseudonymize_actor=True,
            pseudonymize_stream_key=False,
            encrypt_notes=True,
            encrypt_payload=True,
        )
        plain_led = self._ledger(
            "plain", stream_key="user_id", schema=_EpochSchema, policy=plain_pol
        )
        await plain_led.append(
            {"user_id": "u1", "email": "u1@example.com"}, actor="admin", notes="v1"
        )
        await self._flush_to_receiver(plain_led)
        reconciler = Reconciler(
            app_id="app1",
            producer_storage=self.storage,
            worm_reader=self.cp_storage,
            key_resolver=self.resolver,
            policy=self.allowlist,
        )
        insp_plain = await reconciler.inspect("plain", "u1")
        with self.assertRaisesRegex(ValueError, "required for non-pseudonymized"):
            await insp_plain.cutover(ledger=plain_led, actor="admin", notes="missing key")
        cut_plain = await insp_plain.cutover(
            ledger=plain_led,
            new_stream_key="u1-v2",
            actor="admin",
            notes="epoch 2",
            extra_payload={"user_id": "u1-v2", "email": "u1@example.com"},
        )
        self.assertEqual(cut_plain.new_stream_key, "u1-v2")
        stored_cut_plain = self.storage.docs["plain"][-1]
        self.assertIn("epoch_cutover", stored_cut_plain["payload"])
        self.assertIn("_enc", stored_cut_plain["payload"])

        # 2) Pseudonymized ledger across two ledgers (healthy stream in users2 untouched).
        u_pol = PrivacyPolicy.user_ledger(encrypt_payload=True)
        u1 = self._ledger("users", stream_key="user_id", schema=_EpochSchema, policy=u_pol)
        u2 = self._ledger("users2", stream_key="user_id", schema=_EpochSchema, policy=u_pol)
        await u1.append(
            {"user_id": "dana@example.com", "email": "dana@example.com"}, actor="admin", notes="v1"
        )
        await u2.append(
            {"user_id": "dana@example.com", "email": "dana@example.com"},
            actor="admin",
            notes="other",
        )
        await self._flush_to_receiver(u1)
        dana_sid = await self.pm.lookup_subject_id("dana@example.com")
        assert dana_sid is not None

        insp_u1 = await reconciler.inspect("users", dana_sid)
        # Invalid explicit cutover keys (wrong base UUID or bare base UUID).
        with self.assertRaisesRegex(ValueError, "must be an epoch key"):
            await resolve_cutover_stream_key("users", dana_sid, dana_sid, self.pm, u_pol)
        with self.assertRaisesRegex(ValueError, "must be an epoch key"):
            await resolve_cutover_stream_key("users", dana_sid, "other-id.e2", self.pm, u_pol)

        # Auto-generated .e2 cutover.
        cut_e2 = await insp_u1.cutover(
            ledger=u1,
            actor="admin",
            notes="auto e2",
            extra_payload={"user_id": f"{dana_sid}.e2", "email": "dana@example.com"},
        )
        self.assertEqual(cut_e2.new_stream_key, f"{dana_sid}.e2")
        # Healthy stream in users2 stays on base UUID.
        rec_dana = await self.pm.lookup_subject("dana@example.com")
        assert rec_dana is not None
        self.assertEqual(rec_dana.active_stream_key("users"), f"{dana_sid}.e2")
        self.assertEqual(rec_dana.active_stream_key("users2"), dana_sid)

        # Stored .e2 genesis has epoch_cutover unencrypted alongside _enc.
        e2_raw = [d for d in self.storage.docs["users"] if d["stream_key"] == f"{dana_sid}.e2"][0]
        self.assertIn("epoch_cutover", e2_raw["payload"])
        self.assertIn("_enc", e2_raw["payload"])

        # Explicit valid .e4 cutover, then auto .e5.
        await self._flush_to_receiver(u1, start=len(self.pub.events) - 1)
        insp_e2 = await reconciler.inspect("users", f"{dana_sid}.e2")
        cut_e4 = await insp_e2.cutover(
            ledger=u1,
            new_stream_key=f"{dana_sid}.e4",
            actor="admin",
            notes="explicit e4",
            extra_payload={"user_id": f"{dana_sid}.e4", "email": "dana@example.com"},
        )
        self.assertEqual(cut_e4.new_stream_key, f"{dana_sid}.e4")
        next_auto, _ = await resolve_cutover_stream_key(
            "users", f"{dana_sid}.e2", None, self.pm, u_pol
        )
        self.assertEqual(next_auto, f"{dana_sid}.e5")

        # list_streams / verify_all show external_id for active epoch, stored key for retired.
        ls = await u1.list_streams()
        keys_ls = {s.stream_key for s in ls}
        self.assertEqual(keys_ls, {"dana@example.com", dana_sid, f"{dana_sid}.e2"})
        va = await u1.verify_all()
        self.assertEqual({s.stream_key for s in va}, keys_ls)
        self.assertTrue(all(s.status == "valid" for s in va))

        # 3) rename_subject: store-only, idempotent, missing, duplicate, preserves WORM hash chain.
        entry_count_before = len(self.storage.docs["users"])
        self.assertEqual(
            await self.pm.rename_subject("dana@example.com", "dana@example.com"), dana_sid
        )
        self.assertIsNone(await self.pm.rename_subject("nobody@example.com", "nobody@example.com"))
        self.assertIsNone(await self.pm.rename_subject("nobody@example.com", "new@example.com"))
        await self.pm.resolve_subject("taken@example.com")
        with self.assertRaises(ValueError):
            await self.pm.rename_subject("dana@example.com", "taken@example.com")

        renamed_sid = await self.pm.rename_subject("dana@example.com", "dana.new@example.com")
        self.assertEqual(renamed_sid, dana_sid)
        self.assertEqual(len(self.storage.docs["users"]), entry_count_before)
        self.assertIsNone(await self.pm.lookup_subject("dana@example.com"))
        e_after = await u1.append(
            {"user_id": "dana.new@example.com", "email": "dana.new@example.com"},
            actor="admin",
            notes="post rename",
        )
        self.assertEqual(e_after.version, 2)
        self.assertEqual(e_after.stream_key, "dana.new@example.com")
        hist_after = await u1.get_history("dana.new@example.com")
        self.assertEqual(len(hist_after), 2)
        self.assertEqual(hist_after[1].prev_hash, hist_after[0].entry_hash)

        # Cutover on erased subject raises PrivacyError; one erase shreds all epochs/ledgers.
        self.assertTrue(await self.pm.erase("dana.new@example.com"))
        with self.assertRaises(PrivacyError):
            await resolve_cutover_stream_key("users", f"{dana_sid}.e4", None, self.pm, u_pol)
        u1_raw = self._ledger("users", stream_key="user_id", policy=u_pol)
        u2_raw = self._ledger("users2", stream_key="user_id", policy=u_pol)
        for sk in (dana_sid, f"{dana_sid}.e2", f"{dana_sid}.e4"):
            with self.assertRaises(SubjectShreddedError):
                await u1.get_latest(sk, by_subject_id=True)
            got = await u1_raw.get_latest(sk, by_subject_id=True)
            assert got is not None
            self.assertEqual(got.notes, "[REDACTED]")
            self.assertEqual(got.payload["_enc"], "[REDACTED]")
        got_u2 = await u2_raw.get_latest(dana_sid, by_subject_id=True)
        assert got_u2 is not None
        self.assertEqual(got_u2.notes, "[REDACTED]")
        self.assertEqual(got_u2.payload, {"_enc": "[REDACTED]", "epoch_cutover": None})

    async def test_epoch_cutover_flush_failure_does_not_activate_epoch(self) -> None:
        u_pol = PrivacyPolicy.user_ledger(encrypt_payload=True)
        led = self._ledger("users", stream_key="user_id", schema=_EpochSchema, policy=u_pol)
        await led.append(
            {"user_id": "eve@example.com", "email": "eve@example.com"}, actor="admin", notes="v1"
        )
        await self._flush_to_receiver(led)
        eve_sid = await self.pm.lookup_subject_id("eve@example.com")
        assert eve_sid is not None

        reconciler = Reconciler(
            app_id="app1",
            producer_storage=self.storage,
            worm_reader=self.cp_storage,
            key_resolver=self.resolver,
            policy=self.allowlist,
        )
        insp = await reconciler.inspect("users", eve_sid)
        with patch.object(self.pub, "publish", side_effect=RuntimeError("broker down")):
            with self.assertRaisesRegex(LedgerError, "failed to flush"):
                await insp.cutover(
                    ledger=led,
                    actor="admin",
                    notes="cutover fail flush",
                    extra_payload={"user_id": f"{eve_sid}.e2", "email": "eve@example.com"},
                )

        rec = await self.pm.lookup_subject("eve@example.com")
        assert rec is not None
        self.assertEqual(rec.active_stream_key("users"), eve_sid)
        e2_docs = [d for d in self.storage.docs["users"] if d["stream_key"] == f"{eve_sid}.e2"]
        self.assertEqual(len(e2_docs), 1)
        self.assertEqual(e2_docs[0]["version"], 1)
        unpub = await self.storage.list_unpublished("users")
        self.assertEqual([d.stream_key for d in unpub], [f"{eve_sid}.e2"])

    async def test_epoch_cutover_resume_after_set_epoch_failure_and_divergent_rejected(
        self,
    ) -> None:
        u_pol = PrivacyPolicy.user_ledger(encrypt_payload=True)
        led = self._ledger("users", stream_key="user_id", schema=_EpochSchema, policy=u_pol)
        await led.append(
            {"user_id": "frank@example.com", "email": "frank@example.com"},
            actor="admin",
            notes="v1",
        )
        await self._flush_to_receiver(led)
        frank_sid = await self.pm.lookup_subject_id("frank@example.com")
        assert frank_sid is not None

        reconciler = Reconciler(
            app_id="app1",
            producer_storage=self.storage,
            worm_reader=self.cp_storage,
            key_resolver=self.resolver,
            policy=self.allowlist,
        )
        insp = await reconciler.inspect("users", frank_sid)
        with patch.object(
            self.pm.store, "set_stream_epoch", side_effect=RuntimeError("store glitch")
        ):
            with self.assertRaisesRegex(RuntimeError, "store glitch"):
                await insp.cutover(
                    ledger=led,
                    actor="admin",
                    notes="transient fail",
                    extra_payload={"user_id": f"{frank_sid}.e2", "email": "frank@example.com"},
                )

        e2_docs = [d for d in self.storage.docs["users"] if d["stream_key"] == f"{frank_sid}.e2"]
        self.assertEqual(len(e2_docs), 1)
        first_hash = e2_docs[0]["entry_hash"]
        rec_mid = await self.pm.lookup_subject("frank@example.com")
        assert rec_mid is not None
        self.assertEqual(rec_mid.active_stream_key("users"), frank_sid)

        res = await insp.cutover(
            ledger=led,
            actor="admin",
            notes="retry cutover",
            extra_payload={"user_id": f"{frank_sid}.e2", "email": "frank@example.com"},
        )
        self.assertEqual(res.new_stream_key, f"{frank_sid}.e2")
        self.assertEqual(res.genesis_entry_hash, first_hash)
        e2_docs_after = [
            d for d in self.storage.docs["users"] if d["stream_key"] == f"{frank_sid}.e2"
        ]
        self.assertEqual(len(e2_docs_after), 1)
        rec_after = await self.pm.lookup_subject("frank@example.com")
        assert rec_after is not None
        self.assertEqual(rec_after.active_stream_key("users"), f"{frank_sid}.e2")

        # Divergent epoch_cutover metadata on existing v1 raises ValueError.
        with self.assertRaisesRegex(ValueError, "already exists"):
            await led.commit_epoch_cutover(
                {
                    "user_id": f"{frank_sid}.e2",
                    "email": "frank@example.com",
                    "epoch_cutover": {"anchored_version": 999},
                },
                raw_stream_key=f"{frank_sid}.e2",
                base_subject_id=frank_sid,
                actor="admin",
                notes="divergent",
            )

        # Existing v2+ stream raises ValueError.
        await led.append(
            {"user_id": "frank@example.com", "email": "frank@example.com"},
            actor="admin",
            notes="v2",
        )
        with self.assertRaisesRegex(ValueError, "already exists"):
            await insp.cutover(
                ledger=led,
                new_stream_key=f"{frank_sid}.e2",
                actor="admin",
                notes="v2 exists",
                extra_payload={"user_id": f"{frank_sid}.e2", "email": "frank@example.com"},
            )

        # Plaintext ledger cutover resume exercises BaseModel epoch_cutover matching.
        plain_pol = PrivacyPolicy(pseudonymize_stream_key=False, encrypt_payload=False)
        plain_led = self._ledger(
            "plain", stream_key="user_id", schema=_EpochSchema, policy=plain_pol
        )
        await plain_led.append(
            {"user_id": "p1", "email": "p1@example.com"}, actor="admin", notes="v1"
        )
        await self._flush_to_receiver(plain_led)
        insp_p = await reconciler.inspect("plain", "p1")
        cut1 = await insp_p.cutover(
            ledger=plain_led,
            new_stream_key="p1-e2",
            actor="admin",
            notes="first",
            extra_payload={"user_id": "p1-e2", "email": "p1@example.com"},
        )
        cut2 = await insp_p.cutover(
            ledger=plain_led,
            new_stream_key="p1-e2",
            actor="admin",
            notes="resume",
            extra_payload={"user_id": "p1-e2", "email": "p1@example.com"},
        )
        self.assertEqual(cut1.genesis_entry_hash, cut2.genesis_entry_hash)

    async def test_epoch_cutover_empty_default_user_id_skips_external_id_validation(self) -> None:
        u_pol = PrivacyPolicy.user_ledger(encrypt_payload=True)
        led = self._ledger(
            "users_empty", stream_key="user_id", schema=_EpochSchemaEmptyId, policy=u_pol
        )
        await led.append(
            {"user_id": "grace@example.com", "email": "grace@example.com"},
            actor="admin",
            notes="v1",
        )
        grace_sid = await self.pm.lookup_subject_id("grace@example.com")
        assert grace_sid is not None

        genesis = await led.commit_epoch_cutover(
            {"epoch_cutover": {"anchored_version": 1}},
            raw_stream_key=f"{grace_sid}.e2",
            base_subject_id=grace_sid,
            actor="admin",
            notes="empty default id",
        )
        self.assertEqual(genesis.version, 1)
        e2_raw = [
            d for d in self.storage.docs["users_empty"] if d["stream_key"] == f"{grace_sid}.e2"
        ][0]
        unprot = await self.pm.unprotect_entries(
            PrivacyPolicy(pseudonymize_stream_key=False, encrypt_payload=True),
            app_id="app1",
            ledger_id="users_empty",
            stream_key_field="user_id",
            docs=[e2_raw],
        )
        self.assertEqual(unprot[0].doc["payload"]["user_id"], grace_sid)

    async def test_get_latest_validates_all_scanned_entries_before_advancing_verified_head(
        self,
    ) -> None:
        from dapr_ledger.errors import LedgerTamperedError

        pol = PrivacyPolicy.user_ledger(encrypt_fields=("email",))
        writer = self._ledger("u_scan", stream_key="user_id", schema=None, policy=pol)
        # v1 invalid age, v2 valid age
        await writer.append(
            {"user_id": "u1@example.com", "email": "u1@example.com", "age": "not-an-int"},
            actor="admin",
            notes="v1-bad",
        )
        await writer.append(
            {"user_id": "u1@example.com", "email": "u1@example.com", "age": 2},
            actor="admin",
            notes="v2-ok",
        )
        sid = await self.pm.lookup_subject_id("u1@example.com")
        assert sid is not None

        cold = self._ledger("u_scan", stream_key="user_id", schema=_UserStrict, policy=pol)
        for _ in range(2):
            with self.assertRaisesRegex(LedgerTamperedError, "v1:schema_violation"):
                await cold.get_latest(sid, by_subject_id=True)
        self.assertNotIn(sid, cold._verifier.verified_heads)

        # Empty stream returns None when transforms_payload=True.
        self.assertIsNone(await cold.get_latest("missing@example.com", by_subject_id=False))
        self.assertIsNone(await cold.get_latest("missing-stream-id", by_subject_id=True))

        # Incremental read: valid v1 read first, then invalid v2 + valid v3 appended.
        w_inc = self._ledger("u_inc", stream_key="user_id", schema=None, policy=pol)
        await w_inc.append(
            {"user_id": "u2@example.com", "email": "u2@example.com", "age": 1},
            actor="admin",
            notes="v1-ok",
        )
        sid2 = await self.pm.lookup_subject_id("u2@example.com")
        assert sid2 is not None
        r_inc = self._ledger("u_inc", stream_key="user_id", schema=_UserStrict, policy=pol)
        got1 = await r_inc.get_latest(sid2, by_subject_id=True)
        assert got1 is not None
        self.assertEqual(got1.version, 1)
        await w_inc.append(
            {"user_id": "u2@example.com", "email": "u2@example.com", "age": "bad"},
            actor="admin",
            notes="v2-bad",
        )
        await w_inc.append(
            {"user_id": "u2@example.com", "email": "u2@example.com", "age": 3},
            actor="admin",
            notes="v3-ok",
        )
        for _ in range(2):
            with self.assertRaisesRegex(LedgerTamperedError, "v2:schema_violation"):
                await r_inc.get_latest(sid2, by_subject_id=True)
        self.assertEqual(r_inc._verifier.verified_heads[sid2][0], 1)

        # reconcile_registration binding a schema clears _verified_heads for transforming policies.
        r_bind = self._ledger("u_inc", stream_key="user_id", schema=None, policy=pol)
        await r_bind.get_latest(sid2, by_subject_id=True)
        self.assertIn(sid2, r_bind._verifier.verified_heads)
        r_bind.reconcile_registration(schema=_UserStrict)
        self.assertEqual(dict(r_bind._verifier.verified_heads), {})

    async def test_shred_exemption_scoped_to_redacted_payload_paths(self) -> None:
        from dapr_ledger.errors import LedgerTamperedError

        # 1) Notes-only shred must NOT mask invalid unencrypted payload fields.
        notes_pol = PrivacyPolicy(
            pseudonymize_stream_key=False,
            pseudonymize_actor=True,
            encrypt_notes=True,
            notes_subject="actor",
        )
        w_notes = self._ledger("notes_only", stream_key="user_id", schema=None, policy=notes_pol)
        await w_notes.append(
            {"user_id": "n1", "email": "n1@example.com", "age": "not-an-int"},
            actor="actor-erased",
            notes="secret note",
        )
        await self.pm.erase("actor-erased")
        r_notes = self._ledger(
            "notes_only", stream_key="user_id", schema=_UserStrict, policy=notes_pol
        )
        with self.assertRaisesRegex(LedgerTamperedError, "v1:schema_violation"):
            await r_notes.get_latest("n1")
        vs_notes = await r_notes.verify_stream("n1")
        self.assertEqual(vs_notes[0].status, "tampered")
        self.assertIn("schema_violation", vs_notes[0].tamper_reasons)
        va_notes = await r_notes.verify_all(decrypt=True)
        self.assertEqual(va_notes[0].status, "tampered")
        self.assertIn("v1:schema_violation", va_notes[0].tamper_reasons)

        # 2) Field shred on email + invalid unencrypted age must still report schema_violation.
        fld_pol = PrivacyPolicy.user_ledger(encrypt_fields=("email",))
        w_fld = self._ledger("mixed_shred", stream_key="user_id", schema=None, policy=fld_pol)
        await w_fld.append(
            {"user_id": "m1@example.com", "email": "m1@example.com", "age": "bad-age"},
            actor="admin",
            notes="v1",
        )
        await self.pm.erase("m1@example.com")
        r_fld = self._ledger(
            "mixed_shred", stream_key="user_id", schema=_UserStrict, policy=fld_pol
        )
        va_fld = await r_fld.verify_all(decrypt=True)
        self.assertEqual(va_fld[0].status, "tampered")
        self.assertIn("v1:schema_violation", va_fld[0].tamper_reasons)

        # 3) Whole-payload shred with strict schema raises SubjectShreddedError / reports valid.
        full_pol = PrivacyPolicy.user_ledger(encrypt_payload=True)
        w_full = self._ledger(
            "full_shred", stream_key="user_id", schema=_UserStrict, policy=full_pol
        )
        await w_full.append(
            {"user_id": "f1@example.com", "email": "f1@example.com", "age": 42},
            actor="admin",
            notes="v1",
        )
        f1_sid = await self.pm.lookup_subject_id("f1@example.com")
        assert f1_sid is not None
        await self.pm.erase("f1@example.com")
        with self.assertRaises(SubjectShreddedError):
            await w_full.get_latest(f1_sid, by_subject_id=True)
        vs_full = await w_full.verify_stream(f1_sid, by_subject_id=True)
        self.assertEqual(vs_full[0].status, "valid")

    async def test_validation_errors_in_redacted_paths_direct(self) -> None:
        from pydantic import ValidationError

        from dapr_ledger._internal import validation_errors_in_redacted_paths

        class _Nested(BaseModel):
            email: str

        class _Outer(BaseModel):
            profile: _Nested
            age: int

        with self.assertRaises(ValidationError) as ctx_empty:
            _Outer.model_validate({"profile": {"email": 123}, "age": "bad"})
        self.assertFalse(validation_errors_in_redacted_paths(ctx_empty.exception, ()))
        self.assertTrue(validation_errors_in_redacted_paths(ctx_empty.exception, ("",)))
        self.assertFalse(
            validation_errors_in_redacted_paths(ctx_empty.exception, ("profile.email",))
        )
        with self.assertRaises(ValidationError) as ctx_only:
            _Outer.model_validate({"profile": {"email": 123}, "age": 10})
        self.assertTrue(validation_errors_in_redacted_paths(ctx_only.exception, ("profile.email",)))
        self.assertTrue(validation_errors_in_redacted_paths(ctx_only.exception, ("profile",)))

    async def test_discriminated_union_redacted_paths_e2e_and_direct(self) -> None:
        from typing import Annotated, Literal

        from pydantic import Field, ValidationError

        from dapr_ledger._internal import (
            _normalize_error_loc,
            validation_errors_in_redacted_paths,
        )

        class _BranchA(BaseModel):
            kind: Literal["a"] = "a"
            account: int

        class _BranchB(BaseModel):
            kind: Literal["b"] = "b"
            account: int

        _Branch = Annotated[_BranchA | _BranchB, Field(discriminator="kind")]

        class _UnionDoc(BaseModel):
            user_id: str
            profile: _Branch
            age: int

        # End-to-end: erase subject with encrypt_fields=("profile.account",).
        pol = PrivacyPolicy.user_ledger(encrypt_fields=("profile.account",))
        ledger = self._ledger("union_shred", stream_key="user_id", schema=_UnionDoc, policy=pol)
        await ledger.append(
            {"user_id": "u1", "profile": {"kind": "a", "account": 1001}, "age": 30},
            actor="admin",
            notes="v1",
        )
        sid = await self.pm.lookup_subject_id("u1")
        assert sid is not None
        await self.pm.erase("u1")
        with self.assertRaises(SubjectShreddedError):
            await ledger.get_latest(sid, by_subject_id=True)
        vs = await ledger.verify_stream(sid, by_subject_id=True)
        self.assertEqual(vs[0].status, "valid")

        # Direct 1: ('profile', 'a', 'account') -> True with model_cls, False without.
        with self.assertRaises(ValidationError) as ctx_union:
            _UnionDoc.model_validate(
                {"user_id": "u1", "profile": {"kind": "a", "account": "bad"}, "age": 30}
            )
        self.assertEqual(ctx_union.exception.errors()[0]["loc"], ("profile", "a", "account"))
        self.assertTrue(
            validation_errors_in_redacted_paths(
                ctx_union.exception, ("profile.account",), model_cls=_UnionDoc
            )
        )
        self.assertFalse(
            validation_errors_in_redacted_paths(ctx_union.exception, ("profile.account",))
        )

        # Direct 2: discriminated union error + unrelated ('age',) error -> False.
        with self.assertRaises(ValidationError) as ctx_mixed:
            _UnionDoc.model_validate(
                {"user_id": "u1", "profile": {"kind": "a", "account": "bad"}, "age": "bad"}
            )
        self.assertFalse(
            validation_errors_in_redacted_paths(
                ctx_mixed.exception, ("profile.account",), model_cls=_UnionDoc
            )
        )

        # Direct 3: dict[str, _Branch] keeps data key 'a' (not stripped as a union label).
        class _DictDoc(BaseModel):
            profile: dict[str, _BranchA]

        with self.assertRaises(ValidationError) as ctx_dict:
            _DictDoc.model_validate({"profile": {"a": {"kind": "a", "account": "bad"}}})
        self.assertEqual(ctx_dict.exception.errors()[0]["loc"], ("profile", "a", "account"))
        self.assertFalse(
            validation_errors_in_redacted_paths(
                ctx_dict.exception, ("profile.account",), model_cls=_DictDoc
            )
        )

        # Direct 4: list[Annotated[A | B, Field(discriminator="kind")]] drops branch label only.
        class _ListDoc(BaseModel):
            primary: _Branch
            profiles: list[_Branch]

        with self.assertRaises(ValidationError) as ctx_list:
            _ListDoc.model_validate(
                {
                    "primary": {"kind": "a", "account": 1},
                    "profiles": [{"kind": "b", "account": "bad"}],
                }
            )
        self.assertEqual(ctx_list.exception.errors()[0]["loc"], ("profiles", 0, "b", "account"))
        self.assertEqual(
            _normalize_error_loc(
                ctx_list.exception.errors()[0]["loc"], _ListDoc.__pydantic_core_schema__
            ),
            ("profiles", 0, "account"),
        )
        self.assertEqual(
            _normalize_error_loc(("unknown", "field"), _UnionDoc.__pydantic_core_schema__),
            ("unknown", "field"),
        )

    async def test_discriminated_union_redacted_discriminator_e2e_and_direct(self) -> None:
        from typing import Annotated, Literal

        from pydantic import Field, ValidationError

        from dapr_ledger._internal import (
            _normalize_error_loc,
            validation_errors_in_redacted_paths,
        )

        class _BranchA(BaseModel):
            kind: Literal["a"] = "a"
            account: int

        class _BranchB(BaseModel):
            kind: Literal["b"] = "b"
            account: int

        _Branch = Annotated[_BranchA | _BranchB, Field(discriminator="kind")]

        class _UnionDoc(BaseModel):
            user_id: str
            profile: _Branch
            age: int

        class _OptDoc(BaseModel):
            profile: _Branch | None = None

        # E2E: encrypt_fields=("profile.kind",) on discriminated union payload.
        pol = PrivacyPolicy.user_ledger(encrypt_fields=("profile.kind",))
        ledger = self._ledger(
            "union_disc_shred", stream_key="user_id", schema=_UnionDoc, policy=pol
        )
        await ledger.append(
            {"user_id": "u1", "profile": {"kind": "a", "account": 1001}, "age": 30},
            actor="admin",
            notes="v1",
        )
        sid = await self.pm.lookup_subject_id("u1")
        assert sid is not None
        await self.pm.erase("u1")
        with self.assertRaises(SubjectShreddedError):
            await ledger.get_latest(sid, by_subject_id=True)
        vs = await ledger.verify_stream(sid, by_subject_id=True)
        self.assertEqual(vs[0].status, "valid")

        # Direct: union_tag_invalid on profile.kind="[REDACTED]".
        with self.assertRaises(ValidationError) as ctx_tag:
            _UnionDoc.model_validate(
                {"user_id": "u1", "profile": {"kind": "[REDACTED]", "account": 1001}, "age": 30}
            )
        err = ctx_tag.exception.errors()[0]
        self.assertEqual(err["type"], "union_tag_invalid")
        self.assertEqual(err["loc"], ("profile",))
        self.assertTrue(
            validation_errors_in_redacted_paths(
                ctx_tag.exception, ("profile.kind",), model_cls=_UnionDoc
            )
        )
        self.assertFalse(
            validation_errors_in_redacted_paths(
                ctx_tag.exception, ("profile.account",), model_cls=_UnionDoc
            )
        )
        self.assertFalse(validation_errors_in_redacted_paths(ctx_tag.exception, ("profile.kind",)))

        # Negative: profile="not-a-dict" (not union_tag_invalid) returns False.
        with self.assertRaises(ValidationError) as ctx_non_dict:
            _UnionDoc.model_validate({"user_id": "u1", "profile": "not-a-dict", "age": 30})
        self.assertFalse(
            validation_errors_in_redacted_paths(
                ctx_non_dict.exception, ("profile.kind",), model_cls=_UnionDoc
            )
        )

        # Negative: mixed error (profile.kind="[REDACTED]" + age="bad") returns False.
        with self.assertRaises(ValidationError) as ctx_mixed:
            _UnionDoc.model_validate(
                {"user_id": "u1", "profile": {"kind": "[REDACTED]", "account": 1001}, "age": "bad"}
            )
        self.assertFalse(
            validation_errors_in_redacted_paths(
                ctx_mixed.exception, ("profile.kind",), model_cls=_UnionDoc
            )
        )

        # Nullable wrapper + non-tagged-union err_type="union_tag_invalid" branch coverage.
        self.assertEqual(
            _normalize_error_loc(
                ("profile",), _OptDoc.__pydantic_core_schema__, err_type="union_tag_invalid"
            ),
            ("profile", "kind"),
        )
        self.assertEqual(
            _normalize_error_loc(
                ("age",), _UnionDoc.__pydantic_core_schema__, err_type="union_tag_invalid"
            ),
            ("age",),
        )

    async def test_epoch_cutover_stale_retry_rejected_and_active_retry_skips_activation(
        self,
    ) -> None:
        from dapr_ledger._internal import resolve_epoch_activation

        u_pol = PrivacyPolicy.user_ledger(encrypt_payload=True)
        led = self._ledger("users", stream_key="user_id", schema=_EpochSchema, policy=u_pol)
        await led.append(
            {"user_id": "grace@example.com", "email": "grace@example.com"},
            actor="admin",
            notes="v1",
        )
        await self._flush_to_receiver(led)
        sid = await self.pm.lookup_subject_id("grace@example.com")
        assert sid is not None

        reconciler = Reconciler(
            app_id="app1",
            producer_storage=self.storage,
            worm_reader=self.cp_storage,
            key_resolver=self.resolver,
            policy=self.allowlist,
        )
        insp1 = await reconciler.inspect("users", sid)
        await insp1.cutover(
            ledger=led,
            new_stream_key=f"{sid}.e2",
            actor="admin",
            notes="cutover e2",
            extra_payload={"user_id": f"{sid}.e2", "email": "grace@example.com"},
        )
        await self._flush_to_receiver(led, start=len(self.pub.events) - 1)
        insp2 = await reconciler.inspect("users", f"{sid}.e2")
        await insp2.cutover(
            ledger=led,
            new_stream_key=f"{sid}.e3",
            actor="admin",
            notes="cutover e3",
            extra_payload={"user_id": f"{sid}.e3", "email": "grace@example.com"},
        )
        # Idempotent retry of active sid.e3 (before v2 append) leaves set_stream_epoch uncalled.
        with patch.object(self.pm, "set_stream_epoch", wraps=self.pm.set_stream_epoch) as spy:
            await insp2.cutover(
                ledger=led,
                new_stream_key=f"{sid}.e3",
                actor="admin",
                notes="cutover e3 retry",
                extra_payload={"user_id": f"{sid}.e3", "email": "grace@example.com"},
            )
            spy.assert_not_awaited()

        await led.append(
            {"user_id": "grace@example.com", "email": "grace@example.com"},
            actor="admin",
            notes="e3 v2",
        )
        # Retrying stale sid -> sid.e2 cutover must raise and not reactivate sid.e2.
        with self.assertRaisesRegex(ValueError, "Cannot activate epoch"):
            await insp1.cutover(
                ledger=led,
                new_stream_key=f"{sid}.e2",
                actor="admin",
                notes="stale retry e2",
                extra_payload={"user_id": f"{sid}.e2", "email": "grace@example.com"},
            )
        # Direct commit_epoch_cutover with stale previous_stream_key also fails activation guard.
        with self.assertRaisesRegex(ValueError, "active stream is"):
            await led.commit_epoch_cutover(
                {
                    "user_id": f"{sid}.e2",
                    "email": "grace@example.com",
                    "epoch_cutover": {"previous_stream_key": sid},
                },
                raw_stream_key=f"{sid}.e2",
                base_subject_id=sid,
                actor="admin",
                notes="stale direct commit e2",
            )
        rec = await self.pm.lookup_subject("grace@example.com")
        assert rec is not None
        self.assertEqual(rec.active_stream_key("users"), f"{sid}.e3")
        next_entry = await led.append(
            {"user_id": "grace@example.com", "email": "grace@example.com"},
            actor="admin",
            notes="e3 v3",
        )
        self.assertEqual(next_entry.version, 3)

        # Cover rec is None and non-Mapping epoch_cutover branches directly.
        self.assertEqual(
            await resolve_epoch_activation(self.pm, "users", "missing-sid", "missing-sid.e2", None),
            (True, None),
        )
        self.assertEqual(
            await resolve_epoch_activation(self.pm, "users", sid, f"{sid}.e4", "not-a-mapping"),
            (True, f"{sid}.e3"),
        )

    async def test_epoch_cutover_raw_head_and_monotonic_targets(self) -> None:
        u_pol = PrivacyPolicy.user_ledger(encrypt_payload=True)
        led = self._ledger("users", stream_key="user_id", schema=_EpochSchema, policy=u_pol)
        await led.append(
            {"user_id": "henry@example.com", "email": "henry@example.com"},
            actor="admin",
            notes="v1",
        )
        await self._flush_to_receiver(led)
        sid = await self.pm.lookup_subject_id("henry@example.com")
        assert sid is not None

        # Raw dict head (simulating undecodable stored entry) raises ValueError, not AttributeError.
        target = f"{sid}.e2"
        with patch.object(
            led,
            "get_latest_unverified",
            return_value={"stream_key": target, "version": 1},
        ):
            with self.assertRaisesRegex(
                ValueError, f"Target epoch stream {target!r} already exists"
            ):
                await led.commit_epoch_cutover(
                    {
                        "user_id": target,
                        "email": "henry@example.com",
                        "epoch_cutover": {"anchored_version": 1},
                    },
                    raw_stream_key=target,
                    base_subject_id=sid,
                    actor="admin",
                    notes="raw head",
                )

        # Forward jump base -> .e4 -> .e6 succeeds, and backward/non-advancing targets fail.
        reconciler = Reconciler(
            app_id="app1",
            producer_storage=self.storage,
            worm_reader=self.cp_storage,
            key_resolver=self.resolver,
            policy=self.allowlist,
        )
        insp_base = await reconciler.inspect("users", sid)
        await insp_base.cutover(
            ledger=led,
            new_stream_key=f"{sid}.e4",
            actor="admin",
            notes="jump e4",
            extra_payload={"user_id": f"{sid}.e4", "email": "henry@example.com"},
        )
        await self._flush_to_receiver(led, start=len(self.pub.events) - 1)
        insp_e4 = await reconciler.inspect("users", f"{sid}.e4")

        with self.assertRaisesRegex(ValueError, "Cannot activate epoch"):
            await insp_e4.cutover(
                ledger=led,
                new_stream_key=f"{sid}.e2",
                actor="admin",
                notes="backward e2",
                extra_payload={"user_id": f"{sid}.e2", "email": "henry@example.com"},
            )
        with self.assertRaisesRegex(ValueError, "Cannot activate epoch"):
            await insp_e4.cutover(
                ledger=led,
                new_stream_key=f"{sid}.e4",
                actor="admin",
                notes="same e4",
                extra_payload={"user_id": f"{sid}.e4", "email": "henry@example.com"},
            )

        # Direct commit_epoch_cutover with matching previous_stream_key still rejects backward e2.
        with self.assertRaisesRegex(ValueError, "active is"):
            await led.commit_epoch_cutover(
                {
                    "user_id": f"{sid}.e2",
                    "email": "henry@example.com",
                    "epoch_cutover": {"previous_stream_key": f"{sid}.e4"},
                },
                raw_stream_key=f"{sid}.e2",
                base_subject_id=sid,
                actor="admin",
                notes="direct backward e2",
            )

        res_e6 = await insp_e4.cutover(
            ledger=led,
            new_stream_key=f"{sid}.e6",
            actor="admin",
            notes="jump e6",
            extra_payload={"user_id": f"{sid}.e6", "email": "henry@example.com"},
        )
        self.assertEqual(res_e6.new_stream_key, f"{sid}.e6")
        rec = await self.pm.lookup_subject("henry@example.com")
        assert rec is not None
        self.assertIn(f"{sid}.e4", rec.epoch_stream_keys("users"))
        self.assertEqual(rec.active_stream_key("users"), f"{sid}.e6")

        # Stale cache + omitted previous_stream_key still uses observed active key in CAS.
        inner = InMemorySubjectStore()
        cached_store = CachingSubjectStore(inner, ttl_seconds=60.0)
        cached_pm = PrivacyManager(cached_store, key_wrapper=self.wrapper)
        cached_led = self._ledger(
            "cached_users", stream_key="user_id", schema=_EpochSchema, policy=u_pol
        )
        cached_led._privacy_cfg = (cached_pm, u_pol)
        c_rec = await cached_pm.resolve_subject("iris@example.com")
        await inner.set_stream_epoch(c_rec.subject_id, "cached_users", f"{c_rec.subject_id}.e2")
        cached_store.clear_cache()
        await cached_store.get_by_subject_id(c_rec.subject_id)  # warm cache with .e2
        await inner.set_stream_epoch(
            c_rec.subject_id, "cached_users", f"{c_rec.subject_id}.e4"
        )  # remote replica advances to .e4 while cache holds .e2
        with self.assertRaisesRegex(ValueError, "active stream is"):
            await cached_led.commit_epoch_cutover(
                {"user_id": f"{c_rec.subject_id}.e3", "email": "iris@example.com"},
                raw_stream_key=f"{c_rec.subject_id}.e3",
                base_subject_id=c_rec.subject_id,
                actor="admin",
                notes="stale cached e3",
            )
        after = await inner.get_by_subject_id(c_rec.subject_id)
        assert after is not None
        self.assertEqual(after.active_stream_key("cached_users"), f"{c_rec.subject_id}.e4")

    async def test_epoch_cutover_concurrent_race_prevents_overwrite(self) -> None:
        u_pol = PrivacyPolicy.user_ledger(encrypt_payload=True)
        led = self._ledger("users", stream_key="user_id", schema=_EpochSchema, policy=u_pol)
        await led.append(
            {"user_id": "ivan@example.com", "email": "ivan@example.com"},
            actor="admin",
            notes="v1",
        )
        await self._flush_to_receiver(led)
        sid = await self.pm.lookup_subject_id("ivan@example.com")
        assert sid is not None

        reconciler = Reconciler(
            app_id="app1",
            producer_storage=self.storage,
            worm_reader=self.cp_storage,
            key_resolver=self.resolver,
            policy=self.allowlist,
        )
        insp = await reconciler.inspect("users", sid)

        both_checked = asyncio.Event()
        release_e2 = asyncio.Event()
        orig_set = self.pm.store.set_stream_epoch
        arrived = 0

        async def _gated_set(
            subject_id: str,
            ledger_id: str,
            stream_key: str,
            *,
            expected_stream_key: str | None = None,
        ) -> Any:
            nonlocal arrived
            arrived += 1
            if arrived == 2:
                both_checked.set()
            await both_checked.wait()
            if stream_key.endswith(".e2"):
                await release_e2.wait()
            res = await orig_set(
                subject_id,
                ledger_id,
                stream_key,
                expected_stream_key=expected_stream_key,
            )
            if stream_key.endswith(".e3"):
                release_e2.set()
            return res

        with patch.object(self.pm.store, "set_stream_epoch", side_effect=_gated_set):
            t_e2 = asyncio.create_task(
                insp.cutover(
                    ledger=led,
                    new_stream_key=f"{sid}.e2",
                    actor="admin",
                    notes="cutover e2",
                    extra_payload={"user_id": f"{sid}.e2", "email": "ivan@example.com"},
                )
            )
            t_e3 = asyncio.create_task(
                insp.cutover(
                    ledger=led,
                    new_stream_key=f"{sid}.e3",
                    actor="admin",
                    notes="cutover e3",
                    extra_payload={"user_id": f"{sid}.e3", "email": "ivan@example.com"},
                )
            )
            results = await asyncio.gather(t_e2, t_e3, return_exceptions=True)

        self.assertIsInstance(results[0], ValueError)
        self.assertIn("Cannot activate epoch", str(results[0]))
        self.assertNotIsInstance(results[1], BaseException)

        rec = await self.pm.lookup_subject("ivan@example.com")
        assert rec is not None
        self.assertEqual(rec.active_stream_key("users"), f"{sid}.e3")
        next_entry = await led.append(
            {"user_id": "ivan@example.com", "email": "ivan@example.com"},
            actor="admin",
            notes="after race",
        )
        self.assertEqual(next_entry.version, 2)
        stored_e3 = await self.storage.get_latest("users", f"{sid}.e3")
        assert stored_e3 is not None
        self.assertEqual(stored_e3.version, 2)

        # Direct InMemorySubjectStore CAS branches (match, mismatch, missing).
        ok_rec = await self.pm.store.set_stream_epoch(
            sid, "users", f"{sid}.e4", expected_stream_key=f"{sid}.e3"
        )
        self.assertEqual(ok_rec.active_stream_key("users"), f"{sid}.e4")
        with self.assertRaisesRegex(ValueError, "Cannot activate epoch"):
            await self.pm.store.set_stream_epoch(
                sid, "users", f"{sid}.e5", expected_stream_key=f"{sid}.e3"
            )
        with self.assertRaises(PrivacyError):
            await self.pm.store.set_stream_epoch(
                "missing", "users", "missing.e2", expected_stream_key="missing"
            )

    async def test_epoch_cutover_resumed_genesis_returns_caller_facing_entry(self) -> None:
        class _EncNotesSchema(BaseModel):
            user_id: str
            email: str
            epoch_cutover: dict[str, Any] | None = None

        pol = PrivacyPolicy(
            pseudonymize_stream_key=True,
            encrypt_fields=("email",),
            encrypt_notes=True,
        )
        led = self._ledger("users_enc", stream_key="user_id", schema=_EncNotesSchema, policy=pol)
        await led.append(
            {"user_id": "heidi@example.com", "email": "heidi@example.com"},
            actor="admin",
            notes="v1",
        )
        sid = await self.pm.lookup_subject_id("heidi@example.com")
        assert sid is not None
        payload = {
            "user_id": f"{sid}.e2",
            "email": "heidi@example.com",
            "epoch_cutover": {
                "previous_stream_key": sid,
                "anchored_version": 1,
                "anchored_hash": "a" * 64,
            },
        }
        first = await led.commit_epoch_cutover(
            payload,
            raw_stream_key=f"{sid}.e2",
            base_subject_id=sid,
            actor="admin",
            notes="secret cutover note",
        )
        second = await led.commit_epoch_cutover(
            payload,
            raw_stream_key=f"{sid}.e2",
            base_subject_id=sid,
            actor="admin",
            notes="secret cutover note",
        )
        self.assertIsInstance(second.payload, _EncNotesSchema)
        self.assertEqual(second.payload.email, first.payload.email)
        self.assertEqual(second.notes, first.notes)
        self.assertEqual(second.entry_hash, first.entry_hash)
        self.assertEqual(second.stream_key, first.stream_key)

    async def test_get_latest_schema_heads_isolated_from_unvalidated_verified_heads(self) -> None:
        from dapr_ledger.errors import LedgerTamperedError

        class _UserStrict(BaseModel):
            user_id: str
            email: str
            age: int

        pol = PrivacyPolicy(pseudonymize_stream_key=True, encrypt_fields=("email",))
        writer = self._ledger("u_schema_head", stream_key="user_id", schema=None, policy=pol)
        await writer.append(
            {"user_id": "ivan@example.com", "email": "ivan@example.com", "age": "not-an-int"},
            actor="admin",
            notes="v1-bad",
        )
        await writer.append(
            {"user_id": "ivan@example.com", "email": "ivan@example.com", "age": 2},
            actor="admin",
            notes="v2-ok",
        )
        sid = await self.pm.lookup_subject_id("ivan@example.com")
        assert sid is not None

        # 1) decrypt=False caches chain-verified v2; decrypt=True must still catch v1 violation.
        r1 = self._ledger("u_schema_head", stream_key="user_id", schema=_UserStrict, policy=pol)
        raw_v2 = await r1.get_latest(sid, decrypt=False, by_subject_id=True)
        assert raw_v2 is not None
        self.assertEqual(raw_v2.version, 2)
        with self.assertRaisesRegex(LedgerTamperedError, "v1:schema_violation"):
            await r1.get_latest(sid, decrypt=True, by_subject_id=True)

        # 2) Failed get_history(decrypt=True) caches chain-verified v2; get_latest must still fail.
        r2 = self._ledger("u_schema_head", stream_key="user_id", schema=_UserStrict, policy=pol)
        with self.assertRaisesRegex(LedgerTamperedError, "v1:schema_violation"):
            await r2.get_history(sid, decrypt=True, by_subject_id=True)
        with self.assertRaisesRegex(LedgerTamperedError, "v1:schema_violation"):
            await r2.get_latest(sid, decrypt=True, by_subject_id=True)


class _CountingSubjectStore:
    def __init__(self, inner: InMemorySubjectStore) -> None:
        self._inner = inner
        self.lookups_ext = 0
        self.bulk_calls: list[list[str]] = []

    async def ensure_indexes(self) -> None:
        await self._inner.ensure_indexes()

    async def close(self) -> None:
        await self._inner.close()

    async def get_or_create(self, external_id: str, make_record: Any) -> SubjectRecord:
        return await self._inner.get_or_create(external_id, make_record)

    async def get_by_external_id(self, external_id: str) -> SubjectRecord | None:
        self.lookups_ext += 1
        return await self._inner.get_by_external_id(external_id)

    async def get_by_subject_id(self, subject_id: str) -> SubjectRecord | None:
        return await self._inner.get_by_subject_id(subject_id)

    async def get_many_by_subject_ids(self, subject_ids: Any) -> dict[str, SubjectRecord]:
        self.bulk_calls.append(list(subject_ids))
        return await self._inner.get_many_by_subject_ids(subject_ids)

    async def set_stream_epoch(
        self,
        subject_id: str,
        ledger_id: str,
        stream_key: str,
        *,
        expected_stream_key: str | None = None,
    ) -> SubjectRecord:
        return await self._inner.set_stream_epoch(
            subject_id, ledger_id, stream_key, expected_stream_key=expected_stream_key
        )

    async def rename_external_id(
        self, old_external_id: str, new_external_id: str
    ) -> SubjectRecord | None:
        return await self._inner.rename_external_id(old_external_id, new_external_id)

    async def delete_by_external_id(self, external_id: str) -> str | None:
        return await self._inner.delete_by_external_id(external_id)

    async def delete_by_subject_id(self, subject_id: str) -> bool:
        return await self._inner.delete_by_subject_id(subject_id)


class TestQueryHelpersAndReuse(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.storage = InMemoryLedgerStorage()
        self.pub = InMemoryEventPublisher()
        self.signer = LocalSigner.generate() if hasattr(LocalSigner, "generate") else None
        if self.signer is None:
            self._tmp = tempfile.TemporaryDirectory()
            key_path = Path(self._tmp.name) / "k.pem"
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric import ec

            priv = ec.generate_private_key(ec.SECP256R1())
            key_path.write_bytes(
                priv.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
            )
            self.signer = LocalSigner(str(key_path))
        self.resolver = LocalPemKeyResolver(
            inline_pems={self.signer.key_id: self.signer.public_pem}
        )
        self.wrapper = LocalAesKeyWrapper(keys={"v1": os.urandom(_DEK_SIZE)}, active_key_id="v1")

    async def asyncTearDown(self) -> None:
        if hasattr(self, "_tmp"):
            self._tmp.cleanup()

    def test_epoch_stream_keys_and_normalize_raw_entry(self) -> None:
        base = SubjectRecord("sid-1", "alice", b"w", {})
        self.assertEqual(base.epoch_stream_keys("u"), ("sid-1",))
        e2 = SubjectRecord("sid-1", "alice", b"w", {"u": "sid-1.e2"})
        self.assertEqual(e2.epoch_stream_keys("u"), ("sid-1", "sid-1.e2"))
        e4 = SubjectRecord("sid-1", "alice", b"w", {"u": "sid-1.e4"})
        self.assertEqual(e4.epoch_stream_keys("u"), ("sid-1", "sid-1.e2", "sid-1.e3", "sid-1.e4"))
        custom = SubjectRecord("sid-1", "alice", b"w", {"u": "legacy-custom"})
        self.assertEqual(custom.epoch_stream_keys("u"), ("sid-1", "legacy-custom"))

        ts = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
        norm = normalize_raw_entry({"_id": "mongo-id", "sk": "s1", "v": 2, "ts": ts, "extra": 9})
        self.assertEqual(norm["stream_key"], "s1")
        self.assertEqual(norm["version"], 2)
        self.assertEqual(norm["extra"], 9)
        self.assertNotIn("_id", norm)
        self.assertEqual(norm["timestamp"], "2026-01-01T12:00:00Z")
        with self.assertRaises(TypeError):
            normalize_raw_entry("not-a-mapping")  # type: ignore[arg-type]
        with self.assertRaisesRegex(ValueError, "compact and canonical"):
            normalize_raw_entry({"sk": "s1", "stream_key": "s1"})

    async def test_uncached_single_call_reuse_and_caching_store(self) -> None:
        spy = _CountingSubjectStore(InMemorySubjectStore())
        pm = PrivacyManager(spy, key_wrapper=self.wrapper)
        pol = PrivacyPolicy.user_ledger(encrypt_fields=["email"])
        ledger = Ledger(
            app_id="app",
            ledger_id="users",
            stream_key="user_id",
            storage=self.storage,
            signer=self.signer,
            key_resolver=self.resolver,
            publisher=self.pub,
            privacy=pm,
            privacy_policy=pol,
        )
        # Self-service entry (actor == stream_key): 0 bulk calls on all single-stream reads.
        await ledger.append(
            {"user_id": "alice", "email": "alice@example.com", "hours": 4},
            actor="alice",
            notes="self log",
        )
        for read_fn in (
            ledger.get_latest,
            ledger.get_latest_unverified,
            ledger.get_history,
            ledger.get_history_unverified,
            ledger.verify_stream,
        ):
            spy.lookups_ext = 0
            spy.bulk_calls.clear()
            await read_fn("alice")
            self.assertEqual(spy.lookups_ext, 1)
            self.assertEqual(spy.bulk_calls, [])

        # Different actor: bulk lookup fetches ONLY actor_sid, not stream_sid.
        await ledger.append(
            {"user_id": "alice", "email": "alice@example.com", "hours": 2},
            actor="admin",
            notes="admin edit",
        )
        admin_sid = await pm.lookup_subject_id("admin")
        spy.bulk_calls.clear()
        await ledger.get_history("alice")
        self.assertEqual(spy.bulk_calls, [[admin_sid]])

        # With CachingSubjectStore, warm get_latest makes 0 inner SubjectStore calls.
        cached = CachingSubjectStore(spy, ttl_seconds=60.0)
        c_ledger = Ledger(
            app_id="app",
            ledger_id="users",
            stream_key="user_id",
            storage=self.storage,
            signer=self.signer,
            key_resolver=self.resolver,
            publisher=self.pub,
            privacy=PrivacyManager(cached, key_wrapper=self.wrapper),
            privacy_policy=pol,
        )
        await c_ledger.get_latest("alice")
        spy.lookups_ext = 0
        spy.bulk_calls.clear()
        got = await c_ledger.get_latest("alice")
        assert got is not None
        self.assertEqual(got.payload["email"], "alice@example.com")
        self.assertEqual(spy.lookups_ext, 0)
        self.assertEqual(spy.bulk_calls, [])

    async def test_lookup_stream_keys_and_decrypt_raw_entries(self) -> None:
        spy = _CountingSubjectStore(InMemorySubjectStore())
        pm = PrivacyManager(spy, key_wrapper=self.wrapper)
        plain_ledger = Ledger(
            app_id="app",
            ledger_id="plain",
            stream_key="id",
            storage=self.storage,
            signer=self.signer,
            key_resolver=self.resolver,
            publisher=self.pub,
        )
        self.assertEqual(await plain_ledger.lookup_stream_keys("item-1"), ("item-1",))
        self.assertEqual(await plain_ledger.decrypt_raw_entries([]), [])
        plain_docs = await plain_ledger.decrypt_raw_entries(
            [{"_id": "x", "sk": "i1", "p": {"a": 1}}]
        )
        self.assertEqual(plain_docs, [{"stream_key": "i1", "payload": {"a": 1}}])

        cfg_ledger = Ledger(
            app_id="app",
            ledger_id="cfg",
            stream_key="id",
            storage=self.storage,
            signer=self.signer,
            key_resolver=self.resolver,
            publisher=self.pub,
            privacy=pm,
            privacy_policy=PrivacyPolicy.config_ledger(),
        )
        self.assertEqual(await cfg_ledger.lookup_stream_keys("cfg-1"), ("cfg-1",))

        pol = PrivacyPolicy.user_ledger(encrypt_fields=["email"])
        users = Ledger(
            app_id="app",
            ledger_id="users",
            stream_key="user_id",
            storage=self.storage,
            signer=self.signer,
            key_resolver=self.resolver,
            publisher=self.pub,
            privacy=pm,
            privacy_policy=pol,
        )
        # Unknown subject returns () without creating a record.
        self.assertEqual(await users.lookup_stream_keys("unknown"), ())
        self.assertIsNone(await pm.lookup_subject("unknown"))

        await users.append(
            {"user_id": "alice", "email": "alice@example.com", "hours": 3},
            actor="alice",
            notes="day 1",
        )
        alice_sid = await pm.lookup_subject_id("alice")
        assert alice_sid is not None
        self.assertEqual(await users.lookup_stream_keys("alice"), (alice_sid,))

        # Multi-epoch cutover.
        e2_key = f"{alice_sid}.e2"
        await users.commit_epoch_cutover(
            {"user_id": e2_key, "email": "alice@example.com", "hours": 5},
            raw_stream_key=e2_key,
            base_subject_id=alice_sid,
            actor="alice",
            notes="cutover e2",
        )
        self.assertEqual(await users.lookup_stream_keys("alice"), (alice_sid, e2_key))

        raw_v1 = self.storage.docs["users"][0]
        raw_e2 = self.storage.docs["users"][1]
        # MongoDB compact doc with _id, extra field, and corrupted hash/sig (not verified).
        compact_v1 = {
            "_id": "oid-1",
            "sk": raw_v1["stream_key"],
            "v": raw_v1["version"],
            "act": raw_v1["actor"],
            "n": raw_v1["notes"],
            "p": raw_v1["payload"],
            "eh": "corrupted-hash",
            "sig": "corrupted-sig",
            "total_hours": 3,
        }
        spy.bulk_calls.clear()
        dec = await users.decrypt_raw_entries([compact_v1, raw_e2])
        self.assertEqual(len(spy.bulk_calls), 1)
        self.assertNotIn("_id", dec[0])
        self.assertEqual(dec[0]["total_hours"], 3)
        self.assertEqual(dec[0]["notes"], "day 1")
        self.assertEqual(dec[0]["actor"], "alice")
        self.assertEqual(dec[0]["payload"]["email"], "alice@example.com")
        self.assertEqual(dec[0]["payload"]["user_id"], "alice")
        # Retired epoch keeps stored key; active epoch restores external_id.
        self.assertEqual(dec[0]["stream_key"], alice_sid)
        self.assertEqual(dec[1]["stream_key"], "alice")
        self.assertEqual(dec[1]["payload"]["email"], "alice@example.com")
        self.assertEqual(dec[1]["payload"]["user_id"], "alice")

        # Partial projection without stream_key/sk fails when bind_aad=True, works when False.
        with self.assertRaisesRegex(ValueError, "stream_key"):
            await users.decrypt_raw_entries([{"payload": raw_v1["payload"]}])
        no_aad = Ledger(
            app_id="app",
            ledger_id="noaad",
            stream_key="user_id",
            storage=self.storage,
            signer=self.signer,
            key_resolver=self.resolver,
            publisher=self.pub,
            privacy=pm,
            privacy_policy=PrivacyPolicy(
                pseudonymize_stream_key=True, encrypt_fields=("email",), bind_aad=False
            ),
        )
        await no_aad.append({"user_id": "bob", "email": "bob@example.com"}, actor="bob", notes="n")
        bob_raw = self.storage.docs["noaad"][0]
        bob_dec = await no_aad.decrypt_raw_entries([{"payload": bob_raw["payload"]}])
        self.assertEqual(bob_dec[0]["payload"]["email"], "bob@example.com")

        # Tampered AAD (wrong stream_key) raises PrivacyError when DEK exists.
        with self.assertRaises(PrivacyError):
            await users.decrypt_raw_entries([{**compact_v1, "sk": e2_key}])

        # StoredLedgerEntry works.
        from dapr_ledger.storage import deserialize_stored_entry

        stored_obj = deserialize_stored_entry(raw_e2)
        obj_dec = await users.decrypt_raw_entries([stored_obj])
        self.assertEqual(obj_dec[0]["payload"]["email"], "alice@example.com")

        # Erased subject redacts without raising; lookup_stream_keys returns ().
        self.assertTrue(await pm.erase("alice"))
        self.assertEqual(await users.lookup_stream_keys("alice"), ())
        red = await users.decrypt_raw_entries([compact_v1])
        self.assertEqual(red[0]["notes"], "[REDACTED]")
        self.assertEqual(red[0]["payload"]["email"], "[REDACTED]")


class TestCacheEpochAndKeyWrapperProps(unittest.IsolatedAsyncioTestCase):
    async def test_key_wrapper_properties_and_inmemory_epoch(self) -> None:
        w = LocalAesKeyWrapper(keys={"k1": b"1" * 32, "k2": b"2" * 32}, active_key_id="k2")
        self.assertEqual(w.active_key_id, "k2")
        self.assertEqual(w.key_ids, ("k1", "k2"))

        store = InMemorySubjectStore()
        self.assertEqual(await store.get_cache_epoch(), 0)
        self.assertEqual(await store.bump_cache_epoch(), 1)
        self.assertEqual(await store.get_cache_epoch(), 1)

    async def test_caching_store_epoch_polling_race_and_fallback(self) -> None:
        now = 10.0
        inner = InMemorySubjectStore()
        w = LocalAesKeyWrapper(b"k" * 32)
        dek = await w.wrap(b"d" * 32)
        await inner.get_or_create("alice", lambda: _mk_rec("sid-a", "alice", dek))

        # Validation: inner without get_cache_epoch requires explicit epoch_reader.
        with self.assertRaisesRegex(ValueError, "epoch_reader"):
            CachingSubjectStore(object(), epoch_poll_interval_seconds=1.0)  # type: ignore[arg-type]

        # When interval is None, get/bump delegate to inner (or raise NotImplementedError).
        plain = CachingSubjectStore(object(), ttl_seconds=60.0)  # type: ignore[arg-type]
        with self.assertRaises(NotImplementedError):
            await plain.get_cache_epoch()
        with self.assertRaises(NotImplementedError):
            await plain.bump_cache_epoch()

        no_poll = CachingSubjectStore(inner, ttl_seconds=60.0, clock=lambda: now)
        self.assertIs(no_poll.inner, inner)
        self.assertIsNone(no_poll.known_cache_epoch)
        self.assertEqual(await no_poll.get_cache_epoch(), 0)
        self.assertEqual(await no_poll.bump_cache_epoch(), 1)
        self.assertEqual(no_poll.known_cache_epoch, 1)

        # Polling syncs remote epoch, skips before interval, clears on bump, handles errors.
        cache = CachingSubjectStore(
            inner,
            ttl_seconds=60.0,
            epoch_poll_interval_seconds=5.0,
            clock=lambda: now,
        )
        r1 = await cache.get_by_external_id("alice")
        assert r1 is not None
        self.assertEqual(cache.known_cache_epoch, 1)
        self.assertIn("sid-a", cache._by_sid)

        # Remote epoch bumps while within interval -> cached hit remains.
        await inner.bump_cache_epoch()
        await inner.rename_external_id("alice", "alice2")
        now = 12.0
        self.assertEqual(await cache.get_by_subject_id("sid-a"), r1)

        # Interval elapsed -> sync sees epoch 2 > 1 and invalidates cache.
        now = 15.0
        r2 = await cache.get_by_subject_id("sid-a")
        assert r2 is not None
        self.assertEqual(r2.external_id, "alice2")
        self.assertEqual(cache.known_cache_epoch, 2)

        # Transient error during poll logs warning, updates last_epoch_check, serves cache.
        now = 25.0
        with patch.object(cache, "_epoch_reader", side_effect=RuntimeError("db down")):
            self.assertEqual(await cache.get_by_external_id("alice2"), r2)
        self.assertEqual(cache._last_epoch_check, 25.0)

        # Double-check inside _epoch_lock skips redundant read.
        now = 35.0
        polls = 0

        async def _slow_reader() -> int:
            nonlocal polls
            polls += 1
            await asyncio.sleep(0.01)
            return await inner.get_cache_epoch()

        cache._epoch_reader = _slow_reader
        await asyncio.gather(
            cache.get_by_external_id("alice2"),
            cache.get_many_by_subject_ids(["sid-a"]),
        )
        self.assertEqual(polls, 1)

        # In-flight read race: epoch sync clears cache while task A is awaiting inner read.
        cache.clear_cache()
        entered = asyncio.Event()
        release = asyncio.Event()
        orig_get = inner.get_by_subject_id

        async def _slow_get(sid: str) -> SubjectRecord | None:
            entered.set()
            await release.wait()
            return await orig_get(sid)

        with patch.object(inner, "get_by_subject_id", side_effect=_slow_get):
            t_read = asyncio.create_task(cache.get_by_subject_id("sid-a"))
            await entered.wait()
            await inner.bump_cache_epoch()
            now = 50.0
            # Trigger epoch sync from another task.
            await cache.get_many_by_subject_ids([])
            release.set()
            await t_read
        # Stale in-flight read did NOT repopulate cache.
        self.assertNotIn("sid-a", cache._by_sid)

        # Also test explicit epoch_reader passed to constructor + get_or_create hook.
        calls = 0

        async def _ext_reader() -> int:
            nonlocal calls
            calls += 1
            return 5

        c_ext = CachingSubjectStore(
            inner,
            ttl_seconds=60.0,
            epoch_poll_interval_seconds=1.0,
            epoch_reader=_ext_reader,
            clock=lambda: now,
        )
        await c_ext.get_or_create("bob", lambda: _mk_rec("sid-b", "bob", dek))
        self.assertEqual(calls, 1)
        self.assertEqual(c_ext.known_cache_epoch, 5)


async def _mk_rec(sid: str, ext: str, dek: bytes) -> SubjectRecord:
    return SubjectRecord(sid, ext, dek, {})


if __name__ == "__main__":
    unittest.main()
