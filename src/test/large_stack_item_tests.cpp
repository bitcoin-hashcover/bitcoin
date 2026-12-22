// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/sha256.h>
#include <hash.h>
#include <random.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <serialize.h>
#include <test/util/setup_common.h>
#include <uint256.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cstdint>
#include <iterator>
#include <map>
#include <span>
#include <utility>
#include <vector>

// VerifyScript runs a leaf of version 0xc2 (bip-tapscript-c2) on a stack of shared
// items, and EvalScript runs any script on a stack of vectors. These tests compare the two.

using valtype = std::vector<unsigned char>;

namespace {

constexpr script_verify_flags FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT |
                                    SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_TAPSCRIPT_C2};

/** A signature is valid if its first byte is odd. */
class MockChecker : public BaseSignatureChecker
{
    static bool Check(std::span<const unsigned char> sig, ScriptError* serror)
    {
        if (sig[0] & 1) return true;
        if (serror) *serror = SCRIPT_ERR_SCHNORR_SIG;
        return false;
    }

public:
    bool CheckSchnorrSignature(std::span<const unsigned char> sig, std::span<const unsigned char>, SigVersion, ScriptExecutionData&, ScriptError* serror) const override { return Check(sig, serror); }
    bool CheckShrincsSignature(std::span<const unsigned char> sig, std::span<const unsigned char>, SigVersion, ScriptExecutionData&, ScriptError* serror) const override { return Check(sig, serror); }
};

CScriptWitness MakeWitness(std::vector<valtype> stack, const CScript& script)
{
    stack.emplace_back(script.begin(), script.end());
    stack.push_back({TAPROOT_LEAF_TAPSCRIPT_C2 | 1});
    return CScriptWitness{std::move(stack)};
}

/** Spend a P2MR output whose only leaf is script. */
ScriptError Spend(const std::vector<valtype>& stack, const CScript& script)
{
    const valtype control{TAPROOT_LEAF_TAPSCRIPT_C2 | 1};
    const uint256 root{ComputeP2MRMerkleRoot(control, ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT_C2, script))};
    const CScript script_pubkey{CScript() << OP_2 << ToByteVector(root)};
    const CScriptWitness witness{MakeWitness(stack, script)};
    ScriptError err;
    const bool ret{VerifyScript(CScript(), script_pubkey, &witness, FLAGS, MockChecker(), &err)};
    BOOST_CHECK_EQUAL(ret, err == SCRIPT_ERR_OK);
    return err;
}

/** Run script on a stack of vectors, with the limits that Spend gives it. */
ScriptError Reference(std::vector<valtype>& stack, const CScript& script)
{
    ScriptExecutionData execdata;
    execdata.m_validation_weight_left = ::GetSerializeSize(MakeWitness(stack, script)) + VALIDATION_WEIGHT_OFFSET;
    execdata.m_validation_weight_left_init = true;
    ScriptError err;
    const bool ret{EvalScript(stack, script, FLAGS, MockChecker(), SigVersion::TAPSCRIPT_C2, execdata, &err)};
    BOOST_CHECK_EQUAL(ret, err == SCRIPT_ERR_OK);
    return err;
}

valtype Sha256(const valtype& data)
{
    valtype hash(CSHA256::OUTPUT_SIZE);
    CSHA256().Write(data.data(), data.size()).Finalize(hash.data());
    return hash;
}

/** Whether an item is true: neither empty, nor zeros, nor zeros and then 0x80 (negative zero). */
bool IsTrue(valtype item)
{
    if (!item.empty() && item.back() == 0x80) item.back() = 0;
    return std::ranges::any_of(item, [](unsigned char c) { return c != 0; });
}

/** Check that a spend ends as the reference does: the same error, or the same stack. */
ScriptError Compare(const std::vector<valtype>& stack, const CScript& script)
{
    std::vector<valtype> result{stack};
    const ScriptError expected{Reference(result, script)};
    if (expected != SCRIPT_ERR_OK) {
        BOOST_CHECK_EQUAL(Spend(stack, script), expected);
        return expected;
    }
    const ScriptError final_stack{result.size() != 1 ? SCRIPT_ERR_CLEANSTACK :
                                  IsTrue(result[0]) ? SCRIPT_ERR_OK : SCRIPT_ERR_EVAL_FALSE};
    BOOST_CHECK_EQUAL(Spend(stack, script), final_stack);

    CScript check{script};
    for (auto it = result.rbegin(); it != result.rend(); ++it) {
        check << OP_SIZE << int64_t(it->size()) << OP_EQUALVERIFY << OP_SHA256 << Sha256(*it) << OP_EQUALVERIFY;
    }
    check << OP_1;
    BOOST_CHECK_EQUAL(Spend(stack, check), SCRIPT_ERR_OK);
    return expected;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(large_stack_item_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(repeated_hashes)
{
    // Both sides of the size above which an item keeps its hashes, and the largest item.
    for (const size_t size : {size_t{1}, size_t{MAX_SCRIPT_ELEMENT_SIZE}, size_t{MAX_SCRIPT_ELEMENT_SIZE + 1}, size_t{MAX_TAPSCRIPT_C2_ELEMENT_SIZE}}) {
        const std::vector<valtype> items{valtype(size, 1), valtype(size, 2)};
        // Every order of two hashes of an item, with the other item's hashes in between.
        for (const opcodetype first : {OP_RIPEMD160, OP_SHA1, OP_SHA256, OP_HASH160, OP_HASH256}) {
            for (const opcodetype second : {OP_RIPEMD160, OP_SHA1, OP_SHA256, OP_HASH160, OP_HASH256}) {
                CScript script;
                for (const opcodetype op : {first, second, first}) {
                    script << OP_2DUP << op << OP_TOALTSTACK << op << OP_TOALTSTACK;
                }
                script << OP_2DROP;
                for (int i = 0; i < 6; ++i) script << OP_FROMALTSTACK;
                BOOST_CHECK_EQUAL(Compare(items, script), SCRIPT_ERR_OK);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(truth_values)
{
    for (const size_t size : {size_t{0}, size_t{1}, size_t{MAX_SCRIPT_ELEMENT_SIZE}, size_t{MAX_SCRIPT_ELEMENT_SIZE + 1}, size_t{MAX_TAPSCRIPT_C2_ELEMENT_SIZE}}) {
        std::vector<valtype> items{valtype(size, 0)};
        if (size > 0) {
            items.push_back(items[0]);
            items.back().back() = 0x80; // negative zero
            items.push_back(items[0]);
            items.back().back() = 1;
            items.push_back(items[0]);
            items.back().front() = 1;
        }
        for (const valtype& item : items) {
            Compare({item}, CScript());
            Compare({item}, CScript() << OP_IFDUP << OP_IFDUP << OP_DEPTH);
            Compare({item}, CScript() << OP_DUP << OP_VERIFY << OP_VERIFY << OP_1);
        }
    }
}

BOOST_AUTO_TEST_CASE(random_scripts)
{
    // Opcodes with enough items on the stack to succeed, mostly.
    static constexpr opcodetype STACK_OPS[]{
        OP_TOALTSTACK, OP_FROMALTSTACK, OP_2DROP, OP_2DUP, OP_3DUP, OP_2OVER, OP_2ROT, OP_2SWAP, OP_IFDUP,
        OP_DEPTH, OP_DROP, OP_DUP, OP_NIP, OP_OVER, OP_ROT, OP_SWAP, OP_TUCK, OP_SIZE, OP_EQUAL,
        OP_RIPEMD160, OP_SHA1, OP_SHA256, OP_HASH160, OP_HASH256};
    static constexpr opcodetype OTHER_OPS[]{
        OP_VERIFY, OP_EQUALVERIFY, OP_PICK, OP_ROLL, OP_IF, OP_NOTIF, OP_ELSE, OP_ENDIF, OP_1ADD, OP_NOT, OP_ADD,
        OP_NUMEQUALVERIFY, OP_WITHIN, OP_CODESEPARATOR, OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKSIGADD,
        OP_CHECKMULTISIG, OP_RETURN};
    static constexpr size_t SIZES[]{0, 1, 1, 2, 32, 48, 520, 521, 1000, 6000, 6001};

    const auto random_item{[&] {
        // Mostly zeros, for equal items and for truth values that depend on the last byte.
        valtype item(SIZES[m_rng.randrange(std::size(SIZES) - (m_rng.randrange(20) ? 1 : 0))]);
        if (!item.empty()) item[m_rng.randbool() ? 0 : item.size() - 1] = m_rng.randbool() ? 1 : 0x80 * m_rng.randbits(1);
        return item;
    }};

    std::map<ScriptError, int> seen;
    for (int i = 0; i < 3000; ++i) {
        std::vector<valtype> stack(m_rng.randrange(20));
        for (valtype& item : stack) item = random_item();
        CScript script;
        for (int n = m_rng.randrange(60); n > 0; --n) {
            switch (m_rng.randrange(40)) {
            case 0: script << random_item(); break;
            case 1: script << int64_t(m_rng.randrange(8)) << (m_rng.randbool() ? OP_PICK : OP_ROLL); break;
            case 2: script << OTHER_OPS[m_rng.randrange(std::size(OTHER_OPS))]; break;
            default: script << STACK_OPS[m_rng.randrange(std::size(STACK_OPS))];
            }
        }
        // The size of the initial items is checked before the script runs.
        if (std::ranges::any_of(stack, [](const valtype& item) { return item.size() > MAX_TAPSCRIPT_C2_ELEMENT_SIZE; })) {
            BOOST_CHECK_EQUAL(Spend(stack, script), SCRIPT_ERR_PUSH_SIZE);
            continue;
        }
        ++seen[Compare(stack, script)];
    }
    // The scripts reach the end, and fail, often enough for the comparison to mean something.
    BOOST_CHECK_GT(seen[SCRIPT_ERR_OK], 300);
    BOOST_CHECK_GT(seen[SCRIPT_ERR_INVALID_STACK_OPERATION], 100);
    BOOST_CHECK_GT(seen.size(), 8U);
}

BOOST_AUTO_TEST_SUITE_END()
