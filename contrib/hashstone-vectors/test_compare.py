# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit.

import json
import unittest
from unittest.mock import call, patch

import compare as c


def row(name):
    return dict(comment=name, tx="01", flags="X", prevouts=[], index=0,
                requires=[], success={"scriptSig": "", "witness": ["aa", "bb"]})


class Compatibility(unittest.TestCase):
    def test_row_order(self):
        a = [row("one"), row("two")]
        self.assertEqual(c.compare(c.index(json.dumps(a)),
                                   c.index(json.dumps(a[::-1])))["identical"], 2)

    def test_order_inside_witness_matters(self):
        b = row("one")
        b["success"]["witness"].reverse()
        self.assertEqual(c.compare({"one": row("one")}, {"one": b})["changed_fields"],
                         {"one": ["success"]})

    def test_missing_and_extra(self):
        r = c.compare({"one": row("one")}, {"two": row("two")})
        self.assertEqual(r["missing_in_rbitcoin"], ["one"])
        self.assertEqual(r["extra_in_rbitcoin"], ["two"])

    def test_duplicate_case(self):
        with self.assertRaises(ValueError):
            c.index(json.dumps([row("one")] * 2))

    def test_duplicate_field(self):
        with self.assertRaises(ValueError):
            c.index('[{"comment":"x","comment":"y"}]')

    def test_type_change(self):
        self.assertEqual(c.compare({"one": row("one")}, {"one": dict(row("one"), index=False)})
                         ["changed_fields"], {"one": ["index"]})

    def test_extra_policy(self):
        a = [row("one")]
        with patch.object(c, "download", side_effect=lambda s: json.dumps(
                a if s == c.CORE else a + [row("two")])), patch("builtins.print"):
            for argv, expected in [(["compare", "--profile", "hashcover"], 0),
                                   (["compare", "--profile", "hashcover", "--strict"], 1)]:
                with patch("sys.argv", argv):
                    self.assertEqual(c.main(), expected)

    def test_p521_uses_the_matching_core_pin(self):
        data = json.dumps([row("one")])
        with patch.object(c, "download", return_value=data) as fetch, patch("builtins.print"), \
                patch("sys.argv", ["compare", "--strict"]):
            self.assertEqual(c.main(), 0)
        self.assertEqual(fetch.call_args_list, [call(c.P521_CORE), call(c.RUST)])
        self.assertNotEqual(c.P521_CORE[0], c.CORE[0])
        self.assertEqual(c.P521_CORE[1], c.RUST[1])


if __name__ == "__main__":
    unittest.main()
