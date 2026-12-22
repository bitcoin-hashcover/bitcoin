#!/usr/bin/env python3
"""Report GCC line and branch coverage for production p521/src files via gcov.

Adapted from tools/check-coverage.py in earonesty/libsecp521r1
(Copyright (c) 2026 Erik Aronesty, MIT license; see
p521/LICENSES/earonesty-libsecp521r1-MIT.txt).
"""

import argparse
import gzip
import json
from pathlib import Path
import shutil
import subprocess
import tempfile


def resolve_gcov(explicit):
    if explicit:
        return explicit
    found = shutil.which("gcov")
    if found:
        return found
    for cc in ("gcc", "cc"):
        cc_path = shutil.which(cc)
        if not cc_path:
            continue
        res = subprocess.run([cc_path, "-print-prog-name=cc1"], stdout=subprocess.PIPE, text=True)
        if res.returncode == 0 and res.stdout.strip():
            cc1 = Path(res.stdout.strip()).resolve()
            for p in cc1.parents:
                cand = p / "bin" / "gcov"
                if cand.is_file():
                    return str(cand)
    raise SystemExit("gcov not found in PATH; pass --gcov <path-to-gcov>")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("gcno", type=Path, help="Path to instrumented secp521r1.gcno after running tests")
    parser.add_argument("--gcov", default=None, help="Explicit path to gcov binary")
    parser.add_argument("--min-line-pct", type=float, default=0.0,
                        help="Fail if production line coverage is below this percentage")
    parser.add_argument("--show-uncovered", action="store_true",
                        help="Print every uncovered production line")
    args = parser.parse_args()

    gcno = args.gcno.resolve()
    if not gcno.with_suffix(".gcda").is_file():
        raise SystemExit(f"No coverage counters (.gcda) for {gcno}. Run tests first.")
    gcov_bin = resolve_gcov(args.gcov)

    src_root = Path(__file__).resolve().parents[1] / "src"
    total_lines = covered_lines = 0
    total_branches = covered_branches = 0
    uncovered = []

    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(
            [gcov_bin, "--branch-probabilities", "--json-format", str(gcno)],
            cwd=tmp, stdout=subprocess.DEVNULL, check=True,
        )
        reports = sorted(Path(tmp).glob("*.gcov.json.gz"))
        if not reports:
            raise SystemExit("gcov produced no JSON coverage reports")
        for report in reports:
            with gzip.open(report, "rt", encoding="utf-8") as fh:
                data = json.load(fh)
            cwd_base = Path(data.get("current_working_directory", ".")).resolve()
            for f in data.get("files", []):
                raw_p = Path(f["file"])
                p = raw_p.resolve() if raw_p.is_absolute() else (cwd_base / raw_p).resolve()
                if not p.is_relative_to(src_root):
                    continue
                rel = p.relative_to(src_root)
                # Exclude generated precomputed tables and test harnesses.
                if rel.parts[0] in ("testdata",) or rel.name.startswith(("test", "precompute", "ctime")):
                    continue
                for line in f.get("lines", []):
                    total_lines += 1
                    if line["count"] > 0:
                        covered_lines += 1
                    else:
                        uncovered.append(f"src/{rel}:{line['line_number']}")
                    for br in line.get("branches", []):
                        total_branches += 1
                        if br["count"] > 0:
                            covered_branches += 1

    if total_lines == 0:
        raise SystemExit("No production p521/src lines found in coverage report")

    line_pct = 100.0 * covered_lines / total_lines
    br_pct = 100.0 * covered_branches / total_branches if total_branches else 100.0
    print(
        f"p521 production coverage: {covered_lines}/{total_lines} lines ({line_pct:.1f}%), "
        f"{covered_branches}/{total_branches} branch outcomes ({br_pct:.1f}%)"
    )
    if args.show_uncovered:
        for loc in uncovered:
            print(f"  uncovered: {loc}")
    if line_pct < args.min_line_pct:
        print(f"FAIL: line coverage {line_pct:.1f}% < required {args.min_line_pct:.1f}%")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
