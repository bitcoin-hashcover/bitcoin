// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_SCRIPT_P521_H
#define BITCOIN_SCRIPT_P521_H

#include <cstddef>
#include <span>

class uint256;

/** Sizes of a P-521 key (packed66) and signature (packed66(R) || s) in bip-tapscript-c2. */
inline constexpr size_t P521_PUBKEY_SIZE{66};
inline constexpr size_t P521_SIGNATURE_SIZE{132};

/** Verify a P-521 Schnorr signature (132 bytes) under a 66-byte packed66
 *  public key over a 32-byte message (bip-p521-schnorr). Returns false for
 *  any other sizes, a key that is not a curve point or has a reserved bit
 *  set, or an invalid signature. Thread-safe. */
bool P521Verify(std::span<const unsigned char> sig, std::span<const unsigned char> pubkey, const uint256& msg);

#endif // BITCOIN_SCRIPT_P521_H
