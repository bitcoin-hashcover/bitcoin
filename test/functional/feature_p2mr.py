#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test Pay-to-Merkle-Root outputs (BIP 360, version 0.13.0).

A P2MR output is a witness v2 program of 32 bytes, the root of a script tree.
It is spent like a Taproot script path whose control block has no internal
key. Leaves of version 0xc0 run as BIP 342 tapscript, at every depth of the
tree, including a tree of a single leaf; other leaf versions succeed.

Spends go in blocks: relay policy does not concern this test.
"""

from test_framework.blocktools import (
    add_witness_commitment,
    create_block,
    create_coinbase,
)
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
    OP_2,
    OP_CHECKSIG,
    OP_CHECKSIGADD,
    OP_DROP,
    OP_FALSE,
    OP_NUMEQUAL,
    TaprootSignatureHash,
    taproot_tree_helper,
)
from test_framework.script_assets import AssetDump, FLAGS_ALL
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

AMOUNT = 100_000
FEE = 10_000

ERR_SIG = "Invalid Schnorr signature"
ERR_MISMATCH = "Witness program hash mismatch"
ERR_CONTROL_SIZE = "Invalid Taproot control block size"
ERR_CONTROL_BIT = "The lowest bit of the first byte of a P2MR control block must be set"
ERR_EVAL_FALSE = "Script evaluated without error but finished with a false/empty top stack element"
ERR_PUSH_SIZE = "Push value size limit exceeded"
ERR_STACK_SIZE = "Stack size limit exceeded"
ERR_CLEANSTACK = "Stack size must be exactly one after execution"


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
        """err None: the block must be accepted; else rejected with err in the reason."""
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
            assert res is not None and err in res, f"{msg}: expected '{err}', got {res}"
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
    def sighash(tx, spent, tree, name, annex=None):
        version, script, _ = tree.leaves[name]
        return TaprootSignatureHash(tx, spent, 0, 0, scriptpath=True, leaf_script=script, leaf_ver=version,
                                    codeseparator_pos=0xffffffff, annex=annex)

    def attempt(self, utxos, tree, name, make_stack, err, msg, *, control=None, annex=None):
        tx, spent = self.spend(next(utxos))
        _, script, _ = tree.leaves[name]
        stack = make_stack(tx, spent) + [bytes(script), tree.control(name) if control is None else control]
        if annex is not None:
            stack.append(annex)
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = stack
        requires = {"P2MR"}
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

        self.log.info("Witness stacks too small for a script path")
        utxos = self.fund(tree, 2)
        for stack, msg in (([tree.control("future")], "one element"),
                           ([tree.control("future"), bytes([ANNEX_TAG])], "two elements, the last an annex")):
            tx, spent = self.spend(next(utxos))
            tx.wit.vtxinwit = [CTxInWitness()]
            tx.wit.vtxinwit[0].scriptWitness.stack = stack
            self.dump.add(tx, spent, 0, FLAGS_ALL, f"p2mr/short: {msg}", ERR_MISMATCH, ["P2MR"])
            self.block_submit([tx], ERR_MISMATCH, msg)

        self.log.info("Relay: P2MR spends are standard only where P2MR is active")
        utxos = self.fund(tree, 4)

        def leaf_spend(name, make_stack):
            tx, spent = self.spend(next(utxos))
            tx.wit.vtxinwit = [CTxInWitness()]
            tx.wit.vtxinwit[0].scriptWitness.stack = make_stack(tx, spent) + [bytes(tree.leaves[name][1]), tree.control(name)]
            return tx.serialize().hex()

        def secp_spend():
            return leaf_spend("secp", schnorr(tree, "secp"))
        res = self.nodes[0].testmempoolaccept([secp_spend()])[0]
        assert res["allowed"], res
        self.log.info("Relay: P2MR has Taproot's tapscript stack item limit of 80 bytes")
        res = self.nodes[0].testmempoolaccept([leaf_spend("drop", lambda tx, sp: schnorr(tree, "drop")(tx, sp) + [b"\x01" * 81])])[0]
        assert_equal(res["reject-reason"], "bad-witness-nonstandard")
        self.restart_node(0, extra_args=["-testactivationheight=hashstone@100000"])
        res = self.nodes[0].testmempoolaccept([secp_spend()])[0]
        assert not res["allowed"] and "Witness version reserved for soft-fork upgrades" in res["reject-reason"], res
        self.dump.write()


if __name__ == '__main__':
    P2MRTest(__file__).main()
