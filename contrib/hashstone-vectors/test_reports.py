# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit.

"""Cross-check the two published reports without downloading or building projects."""
from collections import Counter
import json
from pathlib import Path
import unittest

import compare


def load(name):
    path = Path(__file__).parent / "results" / name
    return json.loads(path.read_text(), object_pairs_hook=compare.unique_fields)


class PublishedReports(unittest.TestCase):
    def setUp(self):
        self.original = load("2026-12-21.json")
        self.extended = load("p521-2026-12-21.json")

    def test_pins_unique_names_and_outcomes(self):
        for doc, source, count in ((self.original, compare.CORE, 104),
                                   (self.extended, compare.P521_CORE, 153)):
            self.assertEqual(doc["core_revision"], source[0].split("/")[2])
            self.assertEqual(doc["rbitcoin_revision"], compare.RUST[0].split("/")[2])
            rows = doc["results"]
            self.assertEqual(len(rows), count)
            self.assertEqual(len({r["case"] for r in rows}), count)
            totals = Counter(r["expected"] for r in rows)
            self.assertEqual(doc["summary"], {
                "shared": count,
                "accepted_by_both": totals["accept"],
                "rejected_by_both": totals["reject"],
                "rbitcoin_only_checked_separately": 153 - count,
            })
            for row in rows:
                for implementation in ("core", "rbitcoin"):
                    self.assertEqual(row[implementation], row["expected"])
                    self.assertEqual(bool(row.get(implementation + "_error")),
                                     row["expected"] == "reject")

    def test_original_cases_keep_verdicts_and_reasons(self):
        by_name = {r["case"]: r for r in self.extended["results"]}
        for original in self.original["results"]:
            current = by_name.pop(original["case"])
            self.assertEqual({k: current[k] for k in original}, original)
        self.assertEqual(len(by_name), 49)
        self.assertTrue(all("P521" in row["requires"] for row in by_name.values()))

    def test_p521_coverage_includes_inactive_cases(self):
        rows = [r for r in self.extended["results"] if "P521" in r["requires"]]
        self.assertEqual(Counter((r["p521_enabled"], r["core"]) for r in rows), {
            (True, "accept"): 21, (True, "reject"): 26, (False, "accept"): 2,
        })
        self.assertEqual(sum("P2MR" in r["requires"] for r in rows), 5)


if __name__ == "__main__":
    unittest.main()
