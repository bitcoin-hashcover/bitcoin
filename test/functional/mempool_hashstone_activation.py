#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the mempool around the activation of hashstone (BIP 360, bip-tapscript-c2).

With -testactivationheight=hashstone@H, block H is the first that the rules
apply to, so the mempool applies them once the tip is at H - 1.

- Before that, a node with default policy refuses every spend of a P2MR
  output and of a leaf of version 0xc2 as non-standard.
- A node that accepts non-standard transactions must still refuse the spends
  that the rules will make invalid: a transaction that stays in the mempool
  across the activation would make the node's block templates invalid.
- From a tip at H - 1, valid spends relay and invalid ones are refused.
"""

from test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
)
from test_framework.script import (
    CScript,
    LEAF_VERSION_TAPSCRIPT,
    LEAF_VERSION_TAPSCRIPT_C2,
    OP_1,
    OP_2,
    OP_FALSE,
    taproot_tree_helper,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

AMOUNT = 100_000
FEE = 10_000

ERR_EVAL_FALSE = "Script evaluated without error but finished with a false/empty top stack element"
ERR_WITNESS_VERSION = "Witness version reserved for soft-fork upgrades"

# name: (leaf version, script, whether a spend is valid once hashstone is active)
LEAVES = {
    "c0_true": (LEAF_VERSION_TAPSCRIPT, CScript([OP_1]), True),
    "c0_false": (LEAF_VERSION_TAPSCRIPT, CScript([OP_FALSE]), False),
    "c2_true": (LEAF_VERSION_TAPSCRIPT_C2, CScript([OP_1]), True),
    "c2_false": (LEAF_VERSION_TAPSCRIPT_C2, CScript([OP_FALSE]), False),
}


class MempoolHashstoneActivationTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def restart(self, height, *, nonstandard):
        args = [f"-testactivationheight=hashstone@{height}"]
        if nonstandard:
            args.append("-acceptnonstdtxn=1")
        self.restart_node(0, extra_args=args)
        info = self.nodes[0].getdeploymentinfo()["deployments"]["hashstone"]
        assert_equal((info["type"], info["height"]), ("buried", height))
        return info["active"]

    def spend(self, utxo, name):
        """A spend of one of the funded outputs by the leaf name."""
        version, script, _ = LEAVES[name]
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(utxo)]
        tx.vout = [CTxOut(AMOUNT - FEE, self.wallet.get_output_script())]
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [bytes(script), bytes([version | 1]) + self.branches[name]]
        return tx

    def accept(self, utxo, name):
        return self.nodes[0].testmempoolaccept([self.spend(utxo, name).serialize().hex()])[0]

    def run_test(self):
        node = self.nodes[0]
        self.wallet = MiniWallet(node)
        self.generate(self.wallet, 101)

        leaves, root = taproot_tree_helper([(name, script, version) for name, (version, script, _) in LEAVES.items()])
        self.branches = {name: branch for name, _, _, branch, _ in leaves}
        spk = CScript([OP_2, root])
        utxos = []
        for _ in range(4):
            sent = self.wallet.send_to(from_node=node, scriptPubKey=spk, amount=AMOUNT)
            utxos.append(COutPoint(int(sent["txid"], 16), sent["sent_vout"]))
        self.generate(node, 1)

        height = node.getblockcount() + 4
        self.log.info(f"Activation at height {height}; the tip is at {node.getblockcount()}")

        self.log.info("Before activation, default policy refuses every P2MR spend")
        assert not self.restart(height, nonstandard=False)
        for name in LEAVES:
            res = self.accept(utxos[0], name)
            assert not res["allowed"] and ERR_WITNESS_VERSION in res["reject-reason"], (name, res)

        self.log.info("Before activation, a node that accepts non-standard transactions refuses what activation makes invalid")
        assert not self.restart(height, nonstandard=True)
        for name, (_, _, valid) in LEAVES.items():
            res = self.accept(utxos[0], name)
            if valid:
                assert res["allowed"], (name, res)
            else:
                assert not res["allowed"] and ERR_EVAL_FALSE in res["reject-reason"], (name, res)
        # A valid spend enters the mempool and is mined before activation.
        early = self.spend(utxos[0], "c2_true")
        node.sendrawtransaction(early.serialize().hex())
        self.generate(node, 1)
        assert_equal(node.getrawmempool(), [])
        assert_equal(node.getblockcount(), height - 3)

        self.log.info("With the tip at H - 2 nothing has changed")
        assert not self.restart(height, nonstandard=False)
        self.generate(node, 1)
        assert_equal(node.getblockcount(), height - 2)
        res = self.accept(utxos[1], "c2_true")
        assert not res["allowed"] and ERR_WITNESS_VERSION in res["reject-reason"], res

        self.log.info("With the tip at H - 1 the mempool applies the rules")
        self.generate(node, 1)
        assert_equal(node.getblockcount(), height - 1)
        assert node.getdeploymentinfo()["deployments"]["hashstone"]["active"]
        for nonstandard in [False, True]:
            self.restart(height, nonstandard=nonstandard)
            for name, (_, _, valid) in LEAVES.items():
                res = self.accept(utxos[1], name)
                if valid:
                    assert res["allowed"], (name, nonstandard, res)
                else:
                    assert not res["allowed"] and ERR_EVAL_FALSE in res["reject-reason"], (name, nonstandard, res)

        self.log.info("Block H contains valid spends of both leaf versions")
        txids = [node.sendrawtransaction(self.spend(utxos[1], "c2_true").serialize().hex()),
                 node.sendrawtransaction(self.spend(utxos[2], "c0_true").serialize().hex())]
        block = node.getblock(self.generate(node, 1)[0])
        assert_equal(block["height"], height)
        assert all(txid in block["tx"] for txid in txids)
        assert_equal(node.getrawmempool(), [])


if __name__ == '__main__':
    MempoolHashstoneActivationTest(__file__).main()
