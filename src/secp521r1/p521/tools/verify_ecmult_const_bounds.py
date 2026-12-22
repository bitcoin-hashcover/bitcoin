#!/usr/bin/env python3
"""Analytically verify (via exact integer interval arithmetic) the
incomplete-addition prefix bounds for p521_ecmult_const.

Adapted from the interval-bound proof methodology in earonesty/libsecp521r1
(tests/native_preconditions.c, Copyright (c) 2026 Erik Aronesty, MIT license;
see p521/LICENSES/earonesty-libsecp521r1-MIT.txt), using exact Python
arbitrary-precision integers and p521/tools/reference.py.

Also parses the actual tail cutoffs from p521/src/ecmult_const_impl.h so any
drift between the C implementation and this proof fails immediately.

Proves that before every unchecked (incomplete) mixed addition in
p521_ecmult_const (521-bit unblinded Hamburg 5-bit schedule) and
p521_ecmult_const_blinded (649-bit scalar-blinded k + b*n schedule), the
accumulated scalar prefix A satisfies:
    31 < |A| < n - 31
so for any prime-order-n finite base point P and any signed odd 5-bit digit
d in {-31, -29, ..., -1, +1, ..., +29, +31}:
    A != 0 (mod n)  and  A != +-d (mod n),
guaranteeing the incomplete madd-2007-bl addition can never hit infinity or
doubling exceptions.
"""

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import reference as ref  # noqa: E402

N = ref.N
W = 5
RADIX = 1 << W  # 32
MAX_DIGIT = RADIX - 1  # 31
ODD_DIGITS = [2 * i - MAX_DIGIT for i in range(RADIX)]


def check_unblinded_hamburg(groups=105, checked_tail=1):
    """521-bit Hamburg signed-odd schedule: s = (q + 2^525 - 1)/2 mod n,
    105 groups of 5 bits (digits in {+-1, ..., +-31}), last `checked_tail`
    groups use full exception-safe addition.
    """
    # Because top digit d_{104} can be negative or positive, track [min_abs, max_abs]
    # of |A| after each window.
    min_abs = 1
    max_abs = MAX_DIGIT
    unchecked_adds = 0

    for group in range(groups - 2, -1, -1):
        # Double W times: A_before = 32 * A_after
        before_min_abs = RADIX * min_abs
        before_max_abs = RADIX * max_abs
        is_checked = (group < checked_tail)
        if not is_checked:
            assert before_min_abs > MAX_DIGIT, (
                f"unblinded group={group}: min |A|={before_min_abs} <= {MAX_DIGIT}"
            )
            assert before_max_abs < N - MAX_DIGIT, (
                f"unblinded group={group}: max |A|={before_max_abs} >= n - {MAX_DIGIT}"
            )
            unchecked_adds += 1
        # Next digit d in [-31, 31], odd:
        # |A_after| >= 32 * min_abs - 31 and <= 32 * max_abs + 31
        min_abs = before_min_abs - MAX_DIGIT
        max_abs = before_max_abs + MAX_DIGIT
        assert min_abs >= 1

    assert unchecked_adds == groups - 1 - checked_tail
    return unchecked_adds


def check_blinded_nonmod(bits=649, checked_tail=26):
    """649-bit scalar-blinded schedule: k' = k + b*n (k in [0, n-1],
    b in [2^127, 2^128 - 1]), non-modular signed odd 5-bit recoding with
    forced positive top digit (d_top in {+1, +3, ..., +31}) and even-parity
    correction at the end.
    """
    windows = (bits + W - 1) // W  # 130 windows = 650 bits >= 649
    assert windows == 130
    # Verify max possible k' + 1 fits strictly inside [1, 2^650 - 1]
    k_prime_min = (1 << 127) * N
    k_prime_max = (N - 1) + ((1 << 128) - 1) * N
    assert k_prime_min >= (1 << 647)
    assert k_prime_max + 1 < (1 << (windows * W))

    # Top window has forced high bit -> digit in {+1, +3, ..., +31}
    min_a = 1
    max_a = MAX_DIGIT
    unchecked_adds = 0

    for row in range(windows - 2, -1, -1):
        before_min = RADIX * min_a
        before_max = RADIX * max_a
        is_checked = (row < checked_tail)
        if not is_checked:
            assert before_min > MAX_DIGIT, (
                f"blinded row={row}: min A={before_min} <= {MAX_DIGIT}"
            )
            assert before_max < N - MAX_DIGIT, (
                f"blinded row={row}: max A={before_max} >= n - {MAX_DIGIT}"
            )
            unchecked_adds += 1
        min_a = before_min - MAX_DIGIT
        max_a = before_max + MAX_DIGIT
        assert min_a >= 1

    # Also verify exact reconstruction of odd integers in [1, 2^650 - 1] via
    # d_i = 2*w_i - 31 with top bit forced to 1 on spot-checked boundary values:
    for test_k in (k_prime_min, k_prime_min + 1, k_prime_max - 1, k_prime_max):
        odd_k = test_k | 1
        val = 0
        for row in range(windows - 1, -1, -1):
            bit_pos = row * W + 1
            raw = (odd_k >> bit_pos) & (RADIX - 1)
            if row == windows - 1:
                raw |= (1 << (W - 1))
            d = 2 * raw - MAX_DIGIT
            assert d in ODD_DIGITS
            val = val * RADIX + d
        if (test_k & 1) == 0:
            val -= 1
        assert val == test_k, f"reconstruction failed for {hex(test_k)}"

    assert unchecked_adds == windows - 1 - checked_tail
    return unchecked_adds


def parse_c_cutoffs():
    src_path = os.path.join(HERE, "..", "src", "ecmult_const_impl.h")
    text = open(src_path, encoding="utf-8").read()
    m_unb = re.search(r"if\s*\(\s*group\s*>=\s*(\d+)\s*\)\s*\{\s*p521_gej_add_ge_incomplete", text)
    m_bld = re.search(r"if\s*\(\s*row\s*>=\s*(\d+)\s*\)\s*\{\s*p521_gej_add_ge_incomplete", text)
    assert m_unb is not None, "could not locate unblinded group cutoff in ecmult_const_impl.h"
    assert m_bld is not None, "could not locate blinded row cutoff in ecmult_const_impl.h"
    return int(m_unb.group(1)), int(m_bld.group(1))


def main():
    unb_tail, bld_tail = parse_c_cutoffs()
    u1 = check_unblinded_hamburg(groups=105, checked_tail=unb_tail)
    u2 = check_blinded_nonmod(bits=649, checked_tail=bld_tail)
    print(
        f"verify_ecmult_const_bounds: OK "
        f"(521-bit unblinded cutoff group>={unb_tail}: {u1}/104 unchecked adds proven; "
        f"649-bit blinded cutoff row>={bld_tail}: {u2}/129 unchecked adds proven; "
        f"31 < |A| < n - 31 verified against exact P-521 order n)"
    )


if __name__ == "__main__":
    main()
