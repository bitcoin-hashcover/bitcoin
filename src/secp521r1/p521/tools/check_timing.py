#!/usr/bin/env python3
"""Collect or re-analyze fixed-versus-random Welch t-test timing traces.

Adapted from tools/check-timing.py in earonesty/libsecp521r1
(Copyright (c) 2026 Erik Aronesty, MIT license; see
p521/LICENSES/earonesty-libsecp521r1-MIT.txt).
"""

import argparse
import csv
import io
import math
from pathlib import Path
import statistics
import subprocess

THRESHOLD = 5.0
QUANTILES = (100, 99, 95, 90)
OPERATIONS = (
    "keygen",
    "ecdsa_sign",
    "ecdh",
    "keypair_tweak",
    "schnorrsig_sign",
    "musig_partial_sign",
    "ellsq_create",
    "ellsq_xdh",
    "silentpayments_scan",
)
METADATA = ("operation", "context", "seed", "clock", "ticks_per_second")


def read_trace(text):
    rows = csv.reader(io.StringIO(text))
    metadata = {}
    for name in METADATA:
        row = next(rows, ())
        if len(row) != 2 or row[0] != name or not row[1]:
            raise ValueError(f"expected {name} in timing trace")
        metadata[name] = row[1]
    rate = int(metadata["ticks_per_second"])
    if rate <= 0 or next(rows, ()) != ["class", "ticks"]:
        raise ValueError("invalid timing trace header")
    groups = ([], [])
    for row in rows:
        if len(row) != 2 or row[0] not in ("0", "1"):
            raise ValueError("invalid timing sample")
        ticks = int(row[1])
        if ticks < 0:
            raise ValueError("negative timing sample")
        groups[int(row[0])].append(ticks)
    if min(map(len, groups)) < 2:
        raise ValueError("timing trace needs at least two samples per class")
    return metadata, rate, groups


def welch_t(a, b):
    if min(len(a), len(b)) < 2:
        return None
    diff = statistics.mean(a) - statistics.mean(b)
    var = statistics.variance(a) / len(a) + statistics.variance(b) / len(b)
    if var == 0:
        return math.copysign(math.inf, diff) if diff else 0.0
    return diff / math.sqrt(var)


def summarize(text):
    metadata, rate, groups = read_trace(text)
    pooled = sorted(groups[0] + groups[1])
    print(" ".join(f"{k}={metadata[k]}" for k in METADATA[:-1]), flush=True)
    print("Pooled limit   Fixed n  Random n  Fixed mean (us)  Random mean (us)    Welch t")
    scores = []
    for q in QUANTILES:
        cutoff = pooled[((len(pooled) - 1) * q + 99) // 100]
        fixed = [x for x in groups[0] if x <= cutoff]
        rand = [x for x in groups[1] if x <= cutoff]
        t = welch_t(fixed, rand)
        if t is not None:
            scores.append(abs(t))
        means = [f"{statistics.mean(g) * 1e6 / rate:.3f}" if g else "-" for g in (fixed, rand)]
        score = "-" if t is None else f"{t:+.2f}"
        print(f"{q:>11}% {len(fixed):9d} {len(rand):9d} {means[0]:>16} {means[1]:>17} {score:>10}")
    if not scores:
        raise ValueError("timing samples have insufficient variance")
    peak = max(scores)
    print(f"Peak |t| {peak:.2f}", flush=True)
    return peak


def collect(binary, operation, context, samples, seed):
    res = subprocess.run(
        [str(binary.resolve()), operation, context, str(samples), str(seed)],
        check=True, stdout=subprocess.PIPE, text=True,
    )
    metadata, _, groups = read_trace(res.stdout)
    if metadata["operation"] != operation or metadata["context"] != context or int(metadata["seed"]) != seed:
        raise ValueError("collector metadata mismatch")
    if tuple(map(len, groups)) != ((samples + 1) // 2, samples // 2):
        raise ValueError("collector returned unbalanced trace")
    return res.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_run = sub.add_parser("run", help="calibrate, collect, and analyze on this host")
    p_run.add_argument("collector", type=Path)
    p_run.add_argument("operation", choices=OPERATIONS + ("all",))
    p_run.add_argument("--blinded", action="store_true")
    p_run.add_argument("--samples", type=int, default=4000)
    p_run.add_argument("--seed", type=int, default=521)
    p_run.add_argument("--output", type=Path, help="save raw CSV trace (single operation only)")

    p_ana = sub.add_parser("analyze", help="re-analyze a saved CSV trace")
    p_ana.add_argument("trace", type=Path)
    args = parser.parse_args()

    try:
        if args.cmd == "analyze":
            peak = summarize(args.trace.read_text(encoding="ascii"))
            return 1 if peak >= THRESHOLD else 0

        if args.samples < 64 or not (0 < args.seed <= (1 << 32) - 1):
            raise ValueError("need samples >= 64 and 1 <= seed <= 2^32-1")
        cal = collect(args.collector, "calibration", "unblinded", 1024, args.seed)
        if summarize(cal) < THRESHOLD:
            raise ValueError("positive calibration control failed to exceed threshold")

        ops = OPERATIONS if args.operation == "all" else (args.operation,)
        ctx_mode = "blinded" if args.blinded else "unblinded"
        worst = 0.0
        for op in ops:
            trace = collect(args.collector, op, ctx_mode, args.samples, args.seed)
            if args.output and len(ops) == 1:
                args.output.write_text(trace, encoding="ascii")
            peak = summarize(trace)
            if peak > worst:
                worst = peak
        if worst >= THRESHOLD:
            print(f"Screening threshold ({THRESHOLD}) reached (worst |t| = {worst:.2f}). Repeat under isolated conditions.")
            return 1
        print(f"All operations below screening threshold (worst |t| = {worst:.2f} < {THRESHOLD}).")
        return 0
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        parser.exit(2, f"Timing check error: {exc}\n")


if __name__ == "__main__":
    raise SystemExit(main())
