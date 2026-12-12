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


if __name__ == "__main__":
    unittest.main()
