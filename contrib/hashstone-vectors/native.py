#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit.

"""Replay the same script cases in Core and rbitcoin and record both verdicts."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
from urllib.request import urlopen

import compare

# Each Core fixture pin is paired with its complete GitHub source archive.
CORE_ARCHIVES = {
    compare.CORE: "2c899af9c69cdd6dd59909cf1becc70452d0b75aa88c32bb67beb822a7bba799",
    compare.P521_CORE: "e57c83f29454a29c2e30118789f5fba65fb053dbf1b7c0f40a13ddaefb68d736",
}
RUST_ARCHIVE = "7914e066a9f162fd28871522eb30236d4770716eae22ff605b0e2417168d06fb"
RUST_TEST = "script::pq_script_assets::pq_script_assets_match_core"
CORE_TEST = "pq_script_assets_tests/pq_script_assets"
PREFIX = "VECTOR_RESULT\t"


def unpack(work, source, digest, archives):
    owner, repo, commit, _ = source[0].split("/", 3)
    filename = f"{repo}-{commit}.tar.gz"
    if archives:
        archive = archives / filename
    else:
        archive = work / filename
        url = f"https://codeload.github.com/{owner}/{repo}/tar.gz/{commit}"
        with urlopen(url, timeout=180) as response, archive.open("wb") as out:
            shutil.copyfileobj(response, out)
    with archive.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
            raise ValueError(f"source archive digest mismatch: {filename}")
        stream.seek(0)
        with tarfile.open(fileobj=stream) as tree:
            if tree.pax_headers.get("comment") != commit:
                raise ValueError(f"wrong source revision: {filename}")
            tree.extractall(work, filter="data")
    return work / f"{repo}-{commit}"


def snapshot(work, checkout):
    """Export committed files so the test logging never touches the working tree."""
    git = ["git", "-C", str(checkout)]
    revision = subprocess.check_output([*git, "rev-parse", "--verify", "HEAD"], text=True).strip()
    archive = work / "core.tar"
    subprocess.run([*git, "archive", "--format=tar", f"--output={archive}", revision], check=True)
    root = work / "core"
    with tarfile.open(archive) as tree:
        tree.extractall(root, filter="data")
    return root, revision


def fixtures(root, source):
    path = root / source[0].split("/", 3)[3]
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != source[1]:
        raise ValueError(f"fixture digest mismatch: {path}")
    return compare.index(data)


def insert_after(text, marker, addition):
    if text.count(marker) != 1:
        raise ValueError(f"expected one test hook: {marker}")
    return text.replace(marker, marker + addition)


def prepare_core(root):
    """Build just the upstream Boost case and its production dependencies."""
    tests = root / "src/test"
    tx = (tests / "transaction_tests.cpp").read_text()
    start = tx.index("static const std::map<std::string, script_verify_flag_name>& mapFlagNames")
    end = tx.index("// Check that all flags", start)
    # Keep Core's flag parsing function intact without linking the other transaction tests.
    prelude = """#include <iostream>
#include <util/string.h>
using util::SplitString;
"""
    case = (tests / "pq_script_assets_tests.cpp").read_text()
    marker = "const bool own{Verify(spend, mtx, prevouts, idx, test_flags, cache, err)};"
    case = insert_after(case, marker, r'''
        std::cout << "VECTOR_RESULT\t" << comment << "\t"
                  << (own ? "accept" : "reject") << "\t"
                  << (own ? "" : ScriptErrorString(err)) << "\n";''')
    (tests / "observed_vectors.cpp").write_text(prelude + case + "\n" + tx[start:end])
    (tests / "vector_main.cpp").write_text(
        "#define BOOST_TEST_MODULE SharedVectors\n#include <boost/test/included/unit_test.hpp>\n")
    with (tests / "CMakeLists.txt").open("a") as cmake:
        cmake.write("""
add_executable(native_vectors EXCLUDE_FROM_ALL
  vector_main.cpp observed_vectors.cpp util/json.cpp ../script/sigcache.cpp
  "${CMAKE_CURRENT_BINARY_DIR}/data/pq_script_assets.json.h")
target_link_libraries(native_vectors PRIVATE core_interface Boost::headers
  bitcoin_consensus bitcoin_util univalue secp256k1)
""")


def prepare_rust(root):
    """Log the result borrowed from verify_entry_input before the normal assertions."""
    path = root / "crates/rbitcoin-consensus/tests/script/pq_script_assets.rs"
    marker = "let got = verify_entry_input(&job, index);"
    path.write_text(insert_after(path.read_text(), marker, r'''
        let label = match &got {
            Ok(()) => "accept",
            Err(_) => "reject",
        };
        let reason = match &got {
            Err(ConsensusError::Script(s)) => s.split(" txid=").next().unwrap_or_default(),
            _ => "",
        };
        println!("VECTOR_RESULT\t{comment}\t{label}\t{reason}");'''))


def run(cmd, cwd, log):
    print("+", *cmd, flush=True)
    with log.open("wb") as stream:
        result = subprocess.run(cmd, cwd=cwd, stdout=stream, stderr=subprocess.STDOUT)
    if result.returncode:
        tail = log.read_text(errors="replace").splitlines()[-24:]
        raise RuntimeError(f"{cmd[0]} failed ({result.returncode})\n" + "\n".join(tail))


def core_test(work, root, jobs):
    prepare_core(root)
    build = work / "build"
    disabled = ("ENABLE_WALLET", "ENABLE_IPC", "BUILD_GUI", "BUILD_DAEMON", "BUILD_CLI",
                "BUILD_TX", "BUILD_UTIL", "BUILD_BITCOIN_BIN", "WITH_CCACHE")
    run(["cmake", "-S", str(root), "-B", str(build), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_CXX_FLAGS_RELEASE=-O0 -g0",
         "-DCMAKE_C_FLAGS_RELEASE=-O1 -g0", "-DBUILD_TESTS=ON",
         *(f"-D{key}=OFF" for key in disabled)], work, work / "config.log")
    run(["cmake", "--build", str(build), "--target", "native_vectors", "-j", str(jobs)],
        work, work / "build.log")
    log = work / "core.log"
    run([str(build / "bin/native_vectors"), "--run_test=" + CORE_TEST,
         "--color_output=no", "--log_level=nothing", "--report_level=short"], work, log)
    return log.read_text()


def rust_test(work, root, jobs):
    prepare_rust(root)
    log = work / "rbitcoin.log"
    run(["cargo", "test", "--locked", "-j", str(jobs), "-p", "rbitcoin-consensus",
         "--test", "suite", RUST_TEST, "--", "--exact", "--nocapture"], root, log)
    return log.read_text()


def observations(log, cases, implementation):
    results = {}
    for line in log.splitlines():
        if not line.startswith(PREFIX):
            continue
        name, status, reason = line[len(PREFIX):].split("\t")
        if name in results or name not in cases:
            raise ValueError(f"{implementation}: duplicate or unknown case {name!r}")
        expected = "accept" if "success" in cases[name] else "reject"
        if status != expected or bool(reason) != (status == "reject"):
            raise ValueError(f"{implementation}: unexpected outcome for {name!r}")
        if implementation == "core" and reason != cases[name].get("error", ""):
            raise ValueError(f"Core: unexpected rejection reason for {name!r}")
        results[name] = (status, reason)
    missing = cases.keys() - results.keys()
    if missing:
        raise ValueError(f"{implementation}: {len(missing)} cases missing, e.g. {min(missing)!r}")
    return results


def check_inputs(core, rust, core_source=compare.CORE):
    diff = compare.compare(core, rust)
    if diff["changed_fields"] or diff["missing_in_rbitcoin"]:
        raise ValueError("shared fixtures changed or missing")
    if core_source == compare.P521_CORE and diff["extra_in_rbitcoin"]:
        raise ValueError("P-521 fixtures must have identical case sets")


def report(core, rust, core_log, rust_log, core_source=compare.CORE, revision=None):
    check_inputs(core, rust, core_source)
    cpp = observations(core_log, core, "core")
    rs = observations(rust_log, rust, "rbitcoin")
    rows = []
    for name, case in core.items():
        row = {"case": name, "expected": "accept" if "success" in case else "reject",
               "core": cpp[name][0], "rbitcoin": rs[name][0]}
        if core_source == compare.P521_CORE:
            # Deployment metadata and the flags actually supplied can differ.
            row["requires"] = case["requires"]
            row["p521_enabled"] = "P521" in case["flags"].split(",")
        if "failure" in case:
            row.update(core_error=cpp[name][1], rbitcoin_error=rs[name][1])
        rows.append(row)
    return {
        "core_revision": revision or core_source[0].split("/")[2],
        "rbitcoin_revision": compare.RUST[0].split("/")[2],
        "summary": {
            "shared": len(rows),
            "accepted_by_both": sum(row["core"] == "accept" for row in rows),
            "rejected_by_both": sum(row["core"] == "reject" for row in rows),
            "rbitcoin_only_checked_separately": len(rs) - len(cpp),
        },
        "results": rows,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    inputs = parser.add_mutually_exclusive_group()
    compare.add_profile(inputs)
    inputs.add_argument("--checkout", type=Path, metavar="DIR",
                        help="test the committed HEAD of a local P-521 Core checkout")
    parser.add_argument("--archives", type=Path, help="use local pinned archives instead of downloading")
    parser.add_argument("--output", type=Path, default=Path("native-results.json"))
    parser.add_argument("--jobs", type=int, default=3)
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    source = compare.PROFILES[args.profile]
    with tempfile.TemporaryDirectory(prefix="vector-run-", dir=Path.cwd()) as tmp:
        work = Path(tmp)
        revision = None
        if args.checkout:
            cpp, revision = snapshot(work, args.checkout)
            core = compare.index((cpp / "src/test/data/pq_script_assets.json").read_bytes())
        else:
            cpp = unpack(work, source, CORE_ARCHIVES[source], args.archives)
            core = fixtures(cpp, source)
        rs = unpack(work, compare.RUST, RUST_ARCHIVE, args.archives)
        rust = fixtures(rs, compare.RUST)
        check_inputs(core, rust, source)
        core_log = core_test(work, cpp, args.jobs)
        rust_log = rust_test(work, rs, args.jobs)
        result = report(core, rust, core_log, rust_log, source, revision)
        args.output.write_text(json.dumps(result, indent=2) + "\n")
        print(json.dumps(result["summary"], indent=2))


if __name__ == "__main__":
    main()
