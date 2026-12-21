# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit.

"""Checks of the reporting layer. These do not compile or run either verifier."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import native


def line(name, verdict, reason=""):
    return f"{native.PREFIX}{name}\t{verdict}\t{reason}\n"


class TestReplay(unittest.TestCase):
    def setUp(self):
        self.core = {"a": {"success": {}}, "b": {"failure": {}, "error": "reason"}}
        self.rust = dict(self.core, c={"success": {}})
        self.cpp_log = line("a", "accept") + line("b", "reject", "reason")
        self.rs_log = line("b", "reject", "mapped") + line("a", "accept") + line("c", "accept")

    def test_snapshot_records_head_and_leaves_local_edits_alone(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            checkout = work / "checkout"
            subprocess.run(["git", "init", "-q", str(checkout)], check=True)
            git = ["git", "-C", str(checkout)]
            path = checkout / "fixture.json"
            path.write_text("committed")
            subprocess.run([*git, "add", "fixture.json"], check=True)
            subprocess.run([*git, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                            "commit", "--no-gpg-sign", "-qm", "fixture"], check=True)
            expected = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()
            path.write_text("local edit")
            root, revision = native.snapshot(work, checkout)
            self.assertEqual((root / path.name).read_text(), "committed")
            self.assertEqual(path.read_text(), "local edit")
            data = native.report(self.core, self.rust, self.cpp_log, self.rs_log, revision=revision)
            self.assertEqual(data["core_revision"], expected)

    def test_bad_archive_digest_stops_before_extraction(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            source = native.compare.P521_CORE
            revision = source[0].split("/")[2]
            (work / f"bitcoin-{revision}.tar.gz").write_bytes(b"wrong contents")
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                native.unpack(work, source, native.CORE_ARCHIVES[source], work)

    def test_pairs_by_name_and_preserves_native_reasons(self):
        data = native.report(self.core, self.rust, self.cpp_log, self.rs_log)
        self.assertEqual(data["summary"], {
            "shared": 2, "accepted_by_both": 1, "rejected_by_both": 1,
            "rbitcoin_only_checked_separately": 1,
        })
        self.assertEqual(data["results"][1]["core_error"], "reason")
        self.assertEqual(data["results"][1]["rbitcoin_error"], "mapped")

    def test_zero_filtered_or_incomplete_runs_do_not_pass(self):
        for log in ("test result: ok. 0 passed", line("a", "accept")):
            with self.subTest(log=log), self.assertRaisesRegex(ValueError, "missing"):
                native.observations(log, self.core, "core")

    def test_missing_rust_only_case_is_detected(self):
        subset = self.rs_log.removesuffix(line("c", "accept"))
        with self.assertRaisesRegex(ValueError, "missing"):
            native.report(self.core, self.rust, self.cpp_log, subset)

    def test_duplicate_and_unknown_names(self):
        for name in ("a", "unlisted"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "duplicate or unknown"):
                native.observations(self.cpp_log + line(name, "accept"), self.core, "core")

    def test_misreported_outcome_or_reason(self):
        for verdict, reason in [("accept", ""), ("reject", ""), ("reject", "other")]:
            log = line("a", "accept") + line("b", verdict, reason)
            with self.subTest(log=log), self.assertRaisesRegex(ValueError, "unexpected"):
                native.observations(log, self.core, "core")

    def test_different_input_records_stop_comparison(self):
        self.rust["a"] = {"success": {"witness": ["01"]}}
        with self.assertRaisesRegex(ValueError, "fixtures changed"):
            native.check_inputs(self.core, self.rust)

    def test_p521_requires_the_same_set_in_both_sources(self):
        with self.assertRaisesRegex(ValueError, "identical case sets"):
            native.check_inputs(self.core, self.rust, native.compare.P521_CORE)

    def test_reports_actual_flags_separately_from_deployment_tags(self):
        self.core["a"].update(requires=["P521"], flags="TAPROOT")
        self.core["b"].update(requires=["P2MR", "P521"], flags="P2MR,P521")
        log = self.rs_log.removesuffix(line("c", "accept"))
        result = native.report(self.core, self.core, self.cpp_log, log, native.compare.P521_CORE)
        self.assertEqual(result["core_revision"], "823292296d5f9aa67df697d483589313d7bb5458")
        self.assertEqual(result["summary"]["rbitcoin_only_checked_separately"], 0)
        first, second = result["results"]
        self.assertFalse(first["p521_enabled"])
        self.assertTrue(second["p521_enabled"])
        self.assertEqual(second["requires"], ["P2MR", "P521"])

    def test_profiles_have_distinct_source_archives(self):
        profiles = native.compare.PROFILES.values()
        self.assertEqual(set(profiles), set(native.CORE_ARCHIVES))
        self.assertEqual(len(set(native.CORE_ARCHIVES.values())), len(profiles))

    def test_failed_native_assertion_prevents_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            cmd = [sys.executable, "-c", "raise SystemExit(1)"]
            with self.assertRaisesRegex(RuntimeError, "failed"):
                native.run(cmd, tmp, Path(tmp) / "output.txt")


if __name__ == "__main__":
    unittest.main()
