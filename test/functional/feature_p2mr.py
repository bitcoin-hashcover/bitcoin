#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test Pay-to-Merkle-Root outputs (BIP 360, version 0.13.0).

A P2MR output is a witness v2 program of 32 bytes, the root of a script tree.
It is spent like a Taproot script path whose control block has no internal
key. Leaves of version 0xc0 run as BIP 342 tapscript, at every depth of the
tree, including a tree of a single leaf. Leaves of version 0xc2
(bip-tapscript-c2) run as they do in Taproot; other leaf versions succeed.

Spends go in blocks: relay policy does not concern this test.
"""

import hashlib

from test_framework import p521
from test_framework.blocktools import (
    add_witness_commitment,
    create_block,
    create_coinbase,
)
from test_framework.crypto import shrincs
from test_framework.key import (
    TaggedHash,
    compute_xonly_pubkey,
    generate_privkey,
    sign_schnorr,
)
from test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    ser_string,
)
from test_framework.script import (
    ANNEX_TAG,
    CScript,
    LEAF_VERSION_TAPSCRIPT,
    LEAF_VERSION_TAPSCRIPT_C2,
    OP_1,
    OP_2,
    OP_2DUP,
    OP_CHECKSIG,
    OP_CHECKSIGADD,
    OP_CHECKSIGVERIFY,
    OP_DROP,
    OP_FALSE,
    OP_NUMEQUAL,
    TaprootSignatureHash,
    taproot_tree_helper,
)
from test_framework.script_assets import AssetDump, FLAGS_ALL, flags_without
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

AMOUNT = 100_000
FEE = 10_000

ERR_SIG = "Invalid Schnorr signature"
ERR_P521_SIG = "Invalid P-521 signature"
ERR_MISMATCH = "Witness program hash mismatch"
ERR_CONTROL_SIZE = "Invalid Taproot control block size"
ERR_CONTROL_BIT = "The lowest bit of the first byte of a P2MR control block must be set"
ERR_WEIGHT = "Too much signature validation relative to witness weight"
ERR_SHRINCS_SIG = "Invalid SHRINCS signature"
ERR_EVAL_FALSE = "Script evaluated without error but finished with a false/empty top stack element"
ERR_PUSH_SIZE = "Push value size limit exceeded"
ERR_STACK_SIZE = "Stack size limit exceeded"
ERR_CLEANSTACK = "Stack size must be exactly one after execution"
ERR_WITNESS_EMPTY = "Witness program was passed an empty witness"

# The deployments, besides P2MR, whose rules a leaf's spends use.
REQUIRES = {
    "shrincs": {"TAPSCRIPT_C2"}, "shrincs2": {"TAPSCRIPT_C2"}, "c2_drop": {"TAPSCRIPT_C2"},
    "p521": {"TAPSCRIPT_C2"}, "reuse": {"TAPSCRIPT_C2"}, "p521leaf": {"TAPSCRIPT_C2"}, "p521nofn": {"TAPSCRIPT_C2"},
}


class Tree:
    """A P2MR output of the given (name, script[, leaf version]) leaves."""

    def __init__(self, scripts):
        leaves, root = taproot_tree_helper(scripts)
        self.leaves = {name: (version, script, branch) for name, version, script, branch, _ in leaves}
        self.spk = CScript([OP_2, root])

    def control(self, name):
        version, _, branch = self.leaves[name]
        return bytes([version | 1]) + branch


class PathTree:
    """A P2MR output of one leaf under a Merkle path of the given sibling hashes."""

    def __init__(self, name, script, path):
        k = TaggedHash("TapLeaf", bytes([LEAF_VERSION_TAPSCRIPT]) + ser_string(script))
        for e in path:
            k = TaggedHash("TapBranch", min(k, e) + max(k, e))
        self.leaves = {name: (LEAF_VERSION_TAPSCRIPT, script, b"".join(path))}
        self.spk = CScript([OP_2, k])

    def control(self, name):
        version, _, branch = self.leaves[name]
        return bytes([version | 1]) + branch


class P2MRTest(BitcoinTestFramework):
    def add_options(self, parser):
        parser.add_argument("--dumpassets", dest="dump_assets", default=None,
                            help="append every spend, as script_assets_test entries, to this JSON file")

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def block_submit(self, txs, err, msg):
        """err None: the block must be accepted; else rejected with exactly the script error err."""
        node = self.nodes[0]
        tip = node.getbestblockhash()
        height = node.getblockcount() + 1
        block = create_block(int(tip, 16), create_coinbase(height), ntime=node.getblock(tip)["time"] + 1, txlist=txs)
        add_witness_commitment(block)
        block.solve()
        res = node.submitblock(block.serialize().hex())
        if err is None:
            assert_equal(res, None)
            assert_equal(node.getbestblockhash(), block.hash_hex)
        else:
            assert res is not None and f"({err})" in res, f"{msg}: expected '({err})', got {res}"
            assert_equal(node.getbestblockhash(), tip)
        self.log.info(f"  {'accepted' if err is None else 'rejected'}: {msg}")

    def fund(self, tree, count):
        """count confirmed outputs to tree's scriptPubKey."""
        node = self.nodes[0]
        utxos = []
        for _ in range(count):
            res = self.wallet.send_to(from_node=node, scriptPubKey=tree.spk, amount=AMOUNT)
            utxos.append((COutPoint(int(res["txid"], 16), res["sent_vout"]), CTxOut(AMOUNT, tree.spk)))
        self.generate(node, 1)
        return iter(utxos)

    def spend(self, utxo):
        tx = CTransaction()
        tx.vin = [CTxIn(utxo[0])]
        tx.vout = [CTxOut(utxo[1].nValue - FEE, self.wallet.get_output_script())]
        return tx, [utxo[1]]

    @staticmethod
    def sighash(tx, spent, tree, name, key_version=0, annex=None):
        version, script, _ = tree.leaves[name]
        return TaprootSignatureHash(tx, spent, 0, 0, scriptpath=True, leaf_script=script, leaf_ver=version,
                                    codeseparator_pos=0xffffffff, annex=annex, key_version=key_version)

    def attempt(self, utxos, tree, name, make_stack, err, msg, *, control=None, annex=None, requires=None):
        tx, spent = self.spend(next(utxos))
        _, script, _ = tree.leaves[name]
        stack = make_stack(tx, spent) + [bytes(script), tree.control(name) if control is None else control]
        if annex is not None:
            stack.append(annex)
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = stack
        if requires is None:
            requires = {"P2MR"} | REQUIRES.get(name, set())
        self.dump.add(tx, spent, 0, FLAGS_ALL, f"p2mr/{name}: {msg}", err, requires)
        self.block_submit([tx], err, msg)

    def run_test(self):
        self.dump = AssetDump(self.options.dump_assets)
        self.wallet = MiniWallet(self.nodes[0])
        self.generate(self.wallet, 101)

        sk = generate_privkey()
        pk = compute_xonly_pubkey(sk)[0]
        sk2 = generate_privkey()
        pk2 = compute_xonly_pubkey(sk2)[0]

        def schnorr(tree, name, annex=None):
            return lambda tx, sp: [sign_schnorr(sk, self.sighash(tx, sp, tree, name, annex=annex), bytes(32))]

        self.log.info("Script tree of depth 2: tapscript leaves run, other leaf versions succeed")
        tree = Tree([("secp", CScript([pk, OP_CHECKSIG])),
                     [("drop", CScript([OP_DROP, pk, OP_CHECKSIG])),
                      ("future", CScript([OP_FALSE]), 0xc4)]])
        utxos = self.fund(tree, 11)
        self.attempt(utxos, tree, "secp", schnorr(tree, "secp"), None, "secp256k1 key, valid signature")
        self.attempt(utxos, tree, "secp", lambda tx, sp: [b"\x01" * 64], ERR_SIG, "secp256k1 key, invalid signature")
        self.attempt(utxos, tree, "secp", lambda tx, sp: [b""], ERR_EVAL_FALSE, "secp256k1 key, empty signature leaves false")
        self.attempt(utxos, tree, "future", lambda tx, sp: [], None, "leaf version 0xc4 succeeds unexecuted")
        bad_bit = bytes([tree.control("secp")[0] & 0xfe]) + tree.control("secp")[1:]
        self.attempt(utxos, tree, "secp", schnorr(tree, "secp"), ERR_CONTROL_BIT, "lowest bit of the control byte unset",
                     control=bad_bit)
        self.attempt(utxos, tree, "secp", schnorr(tree, "secp"), ERR_CONTROL_SIZE, "control block of 1 + 32m + 1 bytes",
                     control=tree.control("secp") + b"\x00")
        self.attempt(utxos, tree, "secp", schnorr(tree, "secp"), ERR_MISMATCH, "control block with a Taproot internal key",
                     control=tree.control("secp")[:1] + pk + tree.control("secp")[1:])
        self.attempt(utxos, tree, "secp", schnorr(tree, "secp"), ERR_MISMATCH, "Merkle path of another leaf",
                     control=tree.control("future"))
        annex = bytes([ANNEX_TAG])
        self.attempt(utxos, tree, "secp", schnorr(tree, "secp"), ERR_SIG, "with an annex the signature does not cover",
                     annex=annex)
        self.attempt(utxos, tree, "secp", schnorr(tree, "secp", annex), None, "with an annex the signature covers",
                     annex=annex)
        self.attempt(utxos, tree, "future", lambda tx, sp: [], None, "leaf version 0xc4 with an annex",
                     annex=bytes([ANNEX_TAG, 1]))

        self.log.info("Script tree of depth 0: its one leaf runs too (BIP 360 0.13.0)")
        nofn = [pk2, OP_CHECKSIG, pk, OP_CHECKSIGADD, OP_2, OP_NUMEQUAL]
        single = Tree([("leaf", CScript(nofn))])
        assert_equal(single.control("leaf"), bytes([LEAF_VERSION_TAPSCRIPT | 1]))
        utxos = self.fund(single, 3)

        def both(tx, sp):
            msg = self.sighash(tx, sp, single, "leaf")
            return [sign_schnorr(sk, msg, bytes(32)), sign_schnorr(sk2, msg, bytes(32))]
        self.attempt(utxos, single, "leaf", both, None, "2-of-2 of secp256k1 keys")
        self.attempt(utxos, single, "leaf", lambda tx, sp: [b"", b""], ERR_EVAL_FALSE, "empty signatures leave 0")
        self.attempt(utxos, single, "leaf", lambda tx, sp: [b"\x01" * 64, b""], ERR_SIG, "invalid signature")

        self.shrincs_keys()
        self.p521_keys(sk, pk)

        self.log.info("Tapscript's consensus limits apply unchanged, as in a Taproot script path")
        utxos = self.fund(tree, 4)
        self.attempt(utxos, tree, "secp", lambda tx, sp: [b"\x01" * 521] + schnorr(tree, "secp")(tx, sp), ERR_PUSH_SIZE,
                     "an initial stack element of 521 bytes")
        self.attempt(utxos, tree, "secp", lambda tx, sp: [b""] * 1000 + schnorr(tree, "secp")(tx, sp), ERR_STACK_SIZE,
                     "1001 initial stack elements")
        self.attempt(utxos, tree, "future", lambda tx, sp: [b"\x01" * 521] * 1001, None,
                     "leaf version 0xc4 is not tapscript, so no limit applies")
        self.attempt(utxos, tree, "secp", lambda tx, sp: [b"\x01" * 520] * 998 + schnorr(tree, "secp")(tx, sp), ERR_CLEANSTACK,
                     "999 initial stack elements of 520 bytes run (the key push makes 1000)")
        deep_path = [bytes([i]) * 32 for i in range(128)]
        deep = PathTree("deep", CScript([pk, OP_CHECKSIG]), deep_path)
        utxos = self.fund(deep, 2)
        self.attempt(utxos, deep, "deep", schnorr(deep, "deep"), None, "a Merkle path of 128 nodes")
        self.attempt(utxos, deep, "deep", schnorr(deep, "deep"), ERR_CONTROL_SIZE, "a Merkle path of 129 nodes",
                     control=deep.control("deep") + bytes(32))

        self.log.info("Witness stacks too small for a script path, and an empty control block")
        utxos = self.fund(tree, 4)
        for stack, err, msg in (([], ERR_WITNESS_EMPTY, "no elements"),
                                ([tree.control("future")], ERR_MISMATCH, "one element"),
                                ([tree.control("future"), bytes([ANNEX_TAG])], ERR_MISMATCH, "two elements, the last an annex"),
                                ([bytes(tree.leaves["future"][1]), b""], ERR_CONTROL_SIZE, "an empty control block")):
            tx, spent = self.spend(next(utxos))
            tx.wit.vtxinwit = [CTxInWitness()]
            tx.wit.vtxinwit[0].scriptWitness.stack = stack
            self.dump.add(tx, spent, 0, FLAGS_ALL, f"p2mr/short: {msg}", err, ["P2MR"])
            self.block_submit([tx], err, msg)

        self.log.info("Relay: P2MR spends are standard only where P2MR is active")
        decoded = self.nodes[0].decodescript(tree.spk.hex())
        assert_equal(decoded["type"], "witness_v2_p2mr")
        assert "p2sh" not in decoded and "segwit" not in decoded, decoded
        utxos = self.fund(tree, 6)

        def leaf_spend(name, make_stack, annex=None):
            tx, spent = self.spend(next(utxos))
            tx.wit.vtxinwit = [CTxInWitness()]
            tx.wit.vtxinwit[0].scriptWitness.stack = (make_stack(tx, spent) + [bytes(tree.leaves[name][1]), tree.control(name)] +
                                                      ([annex] if annex is not None else []))
            return tx.serialize().hex()

        def secp_spend():
            return leaf_spend("secp", schnorr(tree, "secp"))
        res = self.nodes[0].testmempoolaccept([secp_spend()])[0]
        assert res["allowed"], res
        self.log.info("Relay: P2MR has Taproot's tapscript stack item limit of 80 bytes")
        res = self.nodes[0].testmempoolaccept([leaf_spend("drop", lambda tx, sp: schnorr(tree, "drop")(tx, sp) + [b"\x01" * 81])])[0]
        assert_equal(res["reject-reason"], "bad-witness-nonstandard")
        self.log.info("Relay: an annex, and a leaf version other than 0xc0 and 0xc2, are non-standard")
        annex = bytes([ANNEX_TAG])
        res = self.nodes[0].testmempoolaccept([leaf_spend("secp", schnorr(tree, "secp", annex), annex=annex)])[0]
        assert_equal(res["reject-reason"], "bad-witness-nonstandard")
        res = self.nodes[0].testmempoolaccept([leaf_spend("future", lambda tx, sp: [])])[0]
        assert not res["allowed"] and "Taproot version reserved for soft-fork upgrades" in res["reject-reason"], res
        self.restart_node(0, extra_args=["-testactivationheight=hashstone@100000"])
        assert_equal(self.nodes[0].getdeploymentinfo()["deployments"]["hashstone"], {"type": "buried", "active": False, "height": 100000})
        res = self.nodes[0].testmempoolaccept([secp_spend()])[0]
        assert not res["allowed"] and "Witness version reserved for soft-fork upgrades" in res["reject-reason"], res
        self.log.info("Before activation a P2MR spend is not checked: a block takes an invalid signature")
        tx, spent = self.spend(next(utxos))
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [b"\x01" * 64, bytes(tree.leaves["secp"][1]), tree.control("secp")]
        self.dump.add(tx, spent, 0, flags_without("P2MR", "TAPSCRIPT_C2"), "p2mr/inactive: invalid signature", None, ["P2MR"])
        self.block_submit([tx], None, "invalid signature before activation")
        self.dump.write()

    def shrincs_keys(self):
        """Leaves of version 0xc2 (bip-tapscript-c2), with SHRINCS keys and large elements, as in Taproot script paths."""
        sk = generate_privkey()
        pk = compute_xonly_pubkey(sk)[0]
        sh_sk, sh_pk = shrincs.shrincs_keygen(hashlib.sha384(b"p2mr").digest(), bytes([0, 4]))

        def shrincs_sig(tree, name, counter):
            return lambda tx, sp: [shrincs.shrincs_sign(self.sighash(tx, sp, tree, name, key_version=0x03), b"bitcoin/tapscript",
                                                        sh_sk, counter, None)]

        self.log.info("SHRINCS keys run in P2MR leaves")
        tree = Tree([("shrincs", CScript([sh_pk, OP_CHECKSIG]), LEAF_VERSION_TAPSCRIPT_C2),
                     [("c2_drop", CScript([OP_DROP, OP_1]), LEAF_VERSION_TAPSCRIPT_C2),
                      ("shrincs2", CScript([sh_pk, OP_CHECKSIG, pk, OP_CHECKSIGADD, OP_2, OP_NUMEQUAL]), LEAF_VERSION_TAPSCRIPT_C2)]])
        utxos = self.fund(tree, 9)
        self.attempt(utxos, tree, "shrincs", shrincs_sig(tree, "shrincs", 0), None, "SHRINCS key, stateful signature")
        self.attempt(utxos, tree, "shrincs", shrincs_sig(tree, "shrincs", None), None, "SHRINCS key, stateless signature (5777 bytes)")
        self.attempt(utxos, tree, "shrincs", lambda tx, sp: [bytes([254]) + b"\x01" * 547], ERR_SHRINCS_SIG, "SHRINCS key, invalid signature")

        def both(tx, sp):
            return [sign_schnorr(sk, self.sighash(tx, sp, tree, "shrincs2"), bytes(32))] + shrincs_sig(tree, "shrincs2", 1)(tx, sp)
        self.attempt(utxos, tree, "shrincs2", both, None, "2-of-2 of SHRINCS and secp256k1 keys")
        self.attempt(utxos, tree, "c2_drop", lambda tx, sp: [b"\x07" * 6000], None, "a 6000-byte element in leaf version 0xc2")
        self.attempt(utxos, tree, "c2_drop", lambda tx, sp: [b"\x07" * 6001], ERR_PUSH_SIZE, "a 6001-byte element in leaf version 0xc2")
        control = tree.control("shrincs")
        assert_equal(control[0], LEAF_VERSION_TAPSCRIPT_C2 | 1)
        self.attempt(utxos, tree, "shrincs", shrincs_sig(tree, "shrincs", 2), ERR_CONTROL_BIT,
                     "SHRINCS key, control byte 0xc2 (lowest bit unset)", control=bytes([control[0] & 0xfe]) + control[1:],
                     requires={"P2MR"})

        # One deployment activates P2MR and leaf version 0xc2 together, so no node has P2MR without
        # TAPSCRIPT_C2. Only the dump records that case: a 0xc2 leaf is then an unknown leaf version,
        # which succeeds unexecuted, even with an invalid signature. pq_script_assets_tests checks it.
        tx, spent = self.spend(next(utxos))
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [bytes([254]) + b"\x01" * 547, bytes(tree.leaves["shrincs"][1]), control]
        self.dump.add(tx, spent, 0, flags_without("TAPSCRIPT_C2"), "p2mr/shrincs: TAPSCRIPT_C2 inactive, invalid signature",
                      None, ["P2MR"])

        self.log.info("Relay: a stateless SHRINCS signature (5777 bytes) in a P2MR leaf")
        tx, spent = self.spend(next(utxos))
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = (shrincs_sig(tree, "shrincs", None)(tx, spent) +
                                                  [bytes(tree.leaves["shrincs"][1]), tree.control("shrincs")])
        res = self.nodes[0].testmempoolaccept([tx.serialize().hex()])[0]
        assert res["allowed"], res

    def p521_keys(self, sk, pk):
        """P-521 keys (bip-tapscript-c2) in P2MR leaves, as in Taproot script paths."""
        p521_sk = (7).to_bytes(p521.SIZE, "big")
        p521_pk = p521.pubkey_gen(p521_sk)

        def p521_sig(tree, name):
            return lambda tx, sp: [p521.sign(self.sighash(tx, sp, tree, name, key_version=0x04), p521_sk, bytes(32))]

        self.log.info("P-521 keys run in P2MR leaves")
        tree = Tree([("p521", CScript([p521_pk, OP_CHECKSIG]), LEAF_VERSION_TAPSCRIPT_C2),
                     ("reuse", CScript([p521_pk] + [OP_2DUP, OP_CHECKSIGVERIFY] * 3 + [OP_CHECKSIG]), LEAF_VERSION_TAPSCRIPT_C2)])
        utxos = self.fund(tree, 4)
        self.attempt(utxos, tree, "p521", p521_sig(tree, "p521"), None, "P-521 key, valid signature")
        self.attempt(utxos, tree, "p521", lambda tx, sp: [b"\x01" * 132], ERR_P521_SIG, "P-521 key, invalid signature")
        self.attempt(utxos, tree, "reuse", p521_sig(tree, "reuse"), ERR_WEIGHT, "four P-521 checks exhaust the budget")
        self.log.info("Relay: a P-521 signature in a P2MR leaf")
        tx, spent = self.spend(next(utxos))
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = p521_sig(tree, "p521")(tx, spent) + [bytes(tree.leaves["p521"][1]), tree.control("p521")]
        res = self.nodes[0].testmempoolaccept([tx.serialize().hex()])[0]
        assert res["allowed"], res

        nofn = [p521_pk, OP_CHECKSIG, pk, OP_CHECKSIGADD, OP_2, OP_NUMEQUAL]
        single = Tree([("p521leaf", CScript(nofn), LEAF_VERSION_TAPSCRIPT_C2)])
        utxos = self.fund(single, 1)

        def both(tx, sp):
            msg_secp = self.sighash(tx, sp, single, "p521leaf")
            msg_p521 = self.sighash(tx, sp, single, "p521leaf", key_version=0x04)
            return [sign_schnorr(sk, msg_secp, bytes(32)), p521.sign(msg_p521, p521_sk, bytes(32))]
        self.attempt(utxos, single, "p521leaf", both, None, "2-of-2 of P-521 and secp256k1 keys in a single leaf")

        # P2MR has the smallest control block, so the least budget: an n-of-n of
        # P-521 keys still fits at weight 201.
        p521_sk2 = (8).to_bytes(p521.SIZE, "big")
        p521_pk2 = p521.pubkey_gen(p521_sk2)
        twokeys = Tree([("p521nofn", CScript([p521_pk, OP_CHECKSIG, p521_pk2, OP_CHECKSIGADD, OP_2, OP_NUMEQUAL]), LEAF_VERSION_TAPSCRIPT_C2)])
        utxos = self.fund(twokeys, 1)

        def two(tx, sp):
            msg = self.sighash(tx, sp, twokeys, "p521nofn", key_version=0x04)
            return [p521.sign(msg, p521_sk2, bytes(32)), p521.sign(msg, p521_sk, bytes(32))]
        self.attempt(utxos, twokeys, "p521nofn", two, None, "2-of-2 of P-521 keys in a single leaf fits the budget")


if __name__ == '__main__':
    P2MRTest(__file__).main()
