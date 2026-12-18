from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from dapr_ledger.jcs import canonicalize  # noqa: E402


class TestJcs(unittest.TestCase):
    def test_rfc8785_vectors(self) -> None:
        self.assertEqual(canonicalize(0.0), b"0")
        self.assertEqual(canonicalize(-0.0), b"0")
        self.assertEqual(canonicalize(100.0), b"100")
        self.assertEqual(canonicalize(4.50), b"4.5")
        self.assertEqual(canonicalize(2e-3), b"0.002")
        self.assertEqual(canonicalize(1e-6), b"0.000001")
        self.assertEqual(canonicalize(1e-7), b"1e-7")
        self.assertEqual(canonicalize(1e20), b"100000000000000000000")
        self.assertEqual(canonicalize(1e21), b"1e+21")
        self.assertEqual(
            canonicalize({"b": True, "a": None, "c": "hello\n\x02"}),
            b'{"a":null,"b":true,"c":"hello\\n\\u0002"}',
        )

    def test_utf16be_key_order_and_float_errors(self) -> None:
        data = {"\ue000": 1, "\U00010000": 2}
        self.assertEqual(canonicalize(data), '{"\U00010000":2,"\ue000":1}'.encode("utf-8"))
        with self.assertRaises(ValueError):
            canonicalize(float("nan"))
        with self.assertRaises(ValueError):
            canonicalize(float("-inf"))

    def test_safe_int_bounds_surrogates_and_depth_limit(self) -> None:
        max_safe = (1 << 53) - 1
        self.assertEqual(canonicalize(max_safe), str(max_safe).encode("ascii"))
        self.assertEqual(canonicalize(-max_safe), str(-max_safe).encode("ascii"))
        for unsafe_int in (max_safe + 1, -(max_safe + 1), 1 << 60):
            with self.subTest(unsafe_int=unsafe_int), self.assertRaises(ValueError):
                canonicalize(unsafe_int)

        for bad_str in ("\ud800", "\udfff", "ok-\udc00"):
            with self.subTest(bad_str=repr(bad_str)):
                with self.assertRaises(ValueError):
                    canonicalize(bad_str)
                with self.assertRaises(ValueError):
                    canonicalize({bad_str: 1})

        # Depth 64 allowed; depth 65 rejected
        ok_nested: object = 1
        for _ in range(64):
            ok_nested = {"k": ok_nested}
        self.assertIn(b":1", canonicalize(ok_nested))
        too_deep: object = 1
        for _ in range(65):
            too_deep = [too_deep]
        with self.assertRaises(ValueError):
            canonicalize(too_deep)

    def test_string_escapes_and_type_errors(self) -> None:
        raw = 'q"w\\e\bb\ff\rr\tt\n'
        self.assertEqual(canonicalize(raw), b'"q\\"w\\\\e\\bb\\ff\\rr\\tt\\n"')
        with self.assertRaisesRegex(TypeError, "JSON object keys must be strings"):
            canonicalize({1: "x"})
        with self.assertRaisesRegex(TypeError, "Unsupported type for JCS canonicalization"):
            canonicalize(object())


if __name__ == "__main__":
    unittest.main()
