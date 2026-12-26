#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test script leaf version 0xc2 (bip-tapscript-c2), in Taproot and P2MR outputs.

A leaf of version 0xc2 runs as BIP342 tapscript (leaf version 0xc0) with two
differences:
- OP_CHECKSIG, OP_CHECKSIGVERIFY and OP_CHECKSIGADD verify SHRINCS signatures
  against 48-byte keys, with key_version 0x03 in the BIP342 signature message
  and the context "bitcoin/tapscript". A non-empty signature costs 160
  validation weight, or 750 when its first byte is 255, the indicator of a
  stateless signature. Keys of 32 bytes are BIP340 keys, and keys of any
  other size are unknown types, both as in BIP342.
- Witness elements and pushes may be up to 6000 bytes instead of 520, and
  every opcode treats them as any other element.

Leaf version 0xc0 stays as it is. Spends go in blocks. Relay policy takes
witness items of up to 5778 bytes, the largest SHRINCS signature with its hash
type, in leaf version 0xc2, and of up to 80 bytes in 0xc0.
"""

import hashlib

from test_framework.blocktools import (
    add_witness_commitment,
    create_block,
    create_coinbase,
)
from test_framework.crypto import shrincs
from test_framework.key import (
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
    ser_string_vector,
)
from test_framework.script import (
    CScript,
    CScriptOp,
    LEAF_VERSION_TAPSCRIPT,
    LEAF_VERSION_TAPSCRIPT_C2,
    OP_0,
    OP_1,
    OP_2,
    OP_2DROP,
    OP_2DUP,
    OP_2OVER,
    OP_2ROT,
    OP_2SWAP,
    OP_3DUP,
    OP_CHECKMULTISIG,
    OP_CHECKSIG,
    OP_CHECKSIGADD,
    OP_CHECKSIGVERIFY,
    OP_CODESEPARATOR,
    OP_DROP,
    OP_DUP,
    OP_ENDIF,
    OP_EQUAL,
    OP_EQUALVERIFY,
    OP_FROMALTSTACK,
    OP_IF,
    OP_IFDUP,
    OP_NIP,
    OP_NOT,
    OP_NUMEQUAL,
    OP_OVER,
    OP_PICK,
    OP_ROLL,
    OP_ROT,
    OP_SHA256,
    OP_SIZE,
    OP_SWAP,
    OP_TOALTSTACK,
    OP_TUCK,
    SIGHASH_ALL,
    SIGHASH_SINGLE,
    TaprootSignatureHash,
    taproot_construct,
)
from test_framework.script_assets import AssetDump, FLAGS_ALL, flags_without
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

AMOUNT = 100_000
FEE = 10_000
CTX = b"bitcoin/tapscript"
KEY_VERSION = 0x03
LARGE = 600  # a witness element larger than MAX_SCRIPT_ELEMENT_SIZE (520)
MAX_ELEMENT = 6000  # MAX_TAPSCRIPT_C2_ELEMENT_SIZE

ERR_SIG_SIZE = "Invalid SHRINCS signature size"
ERR_HASHTYPE = "Invalid SHRINCS signature hash type"
ERR_SIG = "Invalid SHRINCS signature"
ERR_VERIFY = "Script failed an OP_CHECKSIGVERIFY operation"
ERR_SCHNORR_SIZE = "Invalid Schnorr signature size"
ERR_MULTISIG = "OP_CHECKMULTISIG(VERIFY) is not available in tapscript"
ERR_MINIMALIF = "OP_IF/NOTIF argument must be minimal in tapscript"
ERR_OP_SUCCESS = "OP_SUCCESSx reserved for soft-fork upgrades"
ERR_LEAF_VERSION = "Taproot version reserved for soft-fork upgrades"
ERR_STACK = "Operation not valid with the current stack size"
ERR_SCRIPTNUM = "Script number overflowed or is non-minimally encoded"
ERR_MINIMALDATA = "Data push larger than necessary"
ERR_PUSH_SIZE = "Push value size limit exceeded"
ERR_STACK_SIZE = "Stack size limit exceeded"
ERR_WEIGHT = "Too much signature validation relative to witness weight"
ERR_EVAL_FALSE = "Script evaluated without error but finished with a false/empty top stack element"
ERR_EMPTY_PUBKEY = "Empty public key in tapscript"
ERR_UPGRADABLE = "Public key version reserved for soft-fork upgrades"


class ShrincsKey:
    """A SHRINCS key with an unbalanced stateful tree, 24 leaves deep by default, and its signing state."""

    def __init__(self, seed, depth=24):
        self.seckey, self.pk = shrincs.shrincs_keygen(hashlib.sha384(seed).digest(), bytes([0, depth]))
        self.counter = 0

    def sign(self, msg, *, stateless=False, counter=None, ctx=CTX):
        if not stateless and counter is None:
            counter = self.counter
            self.counter += 1
        sig = shrincs.shrincs_sign(msg, ctx, self.seckey, None if stateless else counter, None)
        assert isinstance(sig, bytes)
        return sig


class TapscriptC2Test(BitcoinTestFramework):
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

    def fund(self, count):
        node = self.nodes[0]
        utxos = []
        for _ in range(count):
            res = self.wallet.send_to(from_node=node, scriptPubKey=self.tap.scriptPubKey, amount=AMOUNT)
            utxos.append((COutPoint(int(res["txid"], 16), res["sent_vout"]), CTxOut(AMOUNT, self.tap.scriptPubKey)))
            if len(utxos) % 20 == 0:
                self.generate(node, 1)
        self.generate(node, 1)
        return iter(utxos)

    def spend(self):
        utxo = next(self.utxos)
        tx = CTransaction()
        tx.vin = [CTxIn(utxo[0])]
        tx.vout = [CTxOut(utxo[1].nValue - FEE, self.wallet.get_output_script())]
        return tx, [utxo[1]]

    def requires(self, leaf):
        return ["TAPSCRIPT_C2"] if self.tap.leaves[leaf].version == LEAF_VERSION_TAPSCRIPT_C2 else []

    def control(self, leaf):
        info = self.tap.leaves[leaf]
        return bytes([info.version + self.tap.negflag]) + self.tap.internal_pubkey + info.merklebranch

    def sighash(self, tx, spent, leaf, hash_type=0, key_version=KEY_VERSION, codesep=0xffffffff):
        return TaprootSignatureHash(tx, spent, hash_type, 0, scriptpath=True, leaf_script=self.tap.leaves[leaf].script,
                                    leaf_ver=self.tap.leaves[leaf].version,
                                    codeseparator_pos=codesep, key_version=key_version)

    def attempt(self, leaf, make_stack, err, msg, *, relay_error=None):
        tx, spent = self.spend()
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = make_stack(tx, spent) + [bytes(self.tap.leaves[leaf].script), self.control(leaf)]
        self.dump.add(tx, spent, 0, self.flags, f"c2/{leaf}: {msg}", err, self.requires(leaf))
        if relay_error is not None:
            res = self.nodes[0].testmempoolaccept([tx.serialize().hex()])[0]
            assert not res["allowed"] and relay_error in res["reject-reason"], res
        self.block_submit([tx], err, msg)

    def attempt_unmatched_single(self, leaf, first_stack, make_stack, err, msg):
        """Spend leaf at inputs 0 and 1 of a transaction with one output, so that a
        SIGHASH_SINGLE signature at input 1 has no output to sign. Dumps input 1."""
        (u0, s0), (u1, s1) = next(self.utxos), next(self.utxos)
        tx = CTransaction()
        tx.vin = [CTxIn(u0), CTxIn(u1)]
        tx.vout = [CTxOut(s0.nValue + s1.nValue - FEE, self.wallet.get_output_script())]
        spent = [s0, s1]
        tx.wit.vtxinwit = [CTxInWitness(), CTxInWitness()]
        for i, make in enumerate([first_stack, make_stack]):
            tx.wit.vtxinwit[i].scriptWitness.stack = make(tx, spent) + [bytes(self.tap.leaves[leaf].script), self.control(leaf)]
        self.dump.add(tx, spent, 1, self.flags, f"c2/{leaf}: {msg}", err, self.requires(leaf))
        self.block_submit([tx], err, msg)

    def relay(self, leaf, make_stack, allowed, msg, reason="bad-witness-nonstandard"):
        """Relay policy: testmempoolaccept takes the spend of leaf, or rejects it for reason."""
        tx, spent = self.spend()
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = make_stack(tx, spent) + [bytes(self.tap.leaves[leaf].script), self.control(leaf)]
        res = self.nodes[0].testmempoolaccept([tx.serialize().hex()])[0]
        if allowed:
            assert res["allowed"], f"{msg}: {res}"
        else:
            assert not res["allowed"] and reason in res["reject-reason"], f"{msg}: {res}"
        self.log.info(f"  {'relayed' if allowed else 'not relayed'}: {msg}")

    def budget(self, leaf, stack):
        """50 + the serialized witness of a spend of leaf with stack."""
        return 50 + len(ser_string_vector(stack + [bytes(self.tap.leaves[leaf].script), self.control(leaf)]))

    def run_test(self):
        self.dump = AssetDump(self.options.dump_assets)
        self.flags = FLAGS_ALL
        self.wallet = MiniWallet(self.nodes[0])
        self.generate(self.wallet, 101)

        a = ShrincsKey(b"a")
        b = ShrincsKey(b"b")
        deep = ShrincsKey(b"deep", depth=255)  # the greatest depth of a stateful leaf
        sk = generate_privkey()
        xpk = compute_xonly_pubkey(sk)[0]
        unknown = bytes([0x01]) + a.pk  # 49 bytes: a key of an unknown type
        key33 = b"\x02" + bytes(32)  # a key of an unknown type, 50 weight per check
        sf_counter = 22
        sf_size = len(a.sign(bytes(32), counter=sf_counter))

        def drain(sig_size, weight):
            """A leaf that drains the budget with 50-weight checks of an unknown key, then checks one SHRINCS
            signature of sig_size bytes charged weight, and the leaf's total charge. Without padding the
            budget falls some 250 short; two dropped witness elements of up to 252 bytes pad it."""
            n = 0
            while True:
                n += 1
                script = CScript([OP_2DROP] + [OP_2DUP, OP_CHECKSIGVERIFY] * n + [OP_CHECKSIGVERIFY, a.pk, OP_CHECKSIG])
                stack = [bytes(sig_size), b"\x01", key33, b"", b"", bytes(script), bytes(33 + 32 * 6)]
                charge = 50 * (n + 1) + weight
                if charge - (50 + len(ser_string_vector(stack))) >= 250:
                    return script, charge
        mix_stateful, mix_stateful_charge = drain(sf_size, 160)
        mix_stateless, mix_stateless_charge = drain(5777, 750)
        big = bytes(range(256)) * 2 + b"\x07" * (LARGE - 512)
        biggest = b"\x09" * MAX_ELEMENT
        too_big = b"\x09" * (MAX_ELEMENT + 1)
        leaves = [
            ("single", CScript([a.pk, OP_CHECKSIG])),
            ("deep", CScript([deep.pk, OP_CHECKSIG])),
            ("verify", CScript([a.pk, OP_CHECKSIGVERIFY, OP_1])),
            ("empty_ok", CScript([a.pk, OP_CHECKSIG, OP_NOT])),
            ("add2", CScript([a.pk, OP_CHECKSIG, b.pk, OP_CHECKSIGADD, OP_2, OP_NUMEQUAL])),
            ("hybrid", CScript([xpk, OP_CHECKSIGVERIFY, a.pk, OP_CHECKSIG])),
            ("unknown", CScript([unknown, OP_CHECKSIG])),
            ("mix_stateful", mix_stateful),
            ("mix_stateless", mix_stateless),
            ("unknown_false", CScript([unknown, OP_CHECKSIG, OP_NOT])),
            # Six 80-byte items are dropped, then relay refuses the unknown key as discouraged.
            ("unknown_relay", CScript([OP_2DROP, OP_2DROP, OP_2DROP, unknown, OP_CHECKSIG])),
            ("unknownadd", CScript([OP_0, unknown, OP_CHECKSIGADD, OP_1, OP_NUMEQUAL])),
            ("xonly", CScript([xpk, OP_CHECKSIG])),
            ("empty_key", CScript([b"", OP_CHECKSIG])),
            # Moves, copies and consumption of large elements.
            ("hash", CScript([OP_SHA256, hashlib.sha256(big).digest(), OP_EQUAL])),
            ("size", CScript([OP_SIZE, LARGE, OP_EQUALVERIFY, OP_DROP, OP_1])),
            ("drop", CScript([OP_DROP, OP_1])),
            ("nip", CScript([OP_NIP])),
            ("swap", CScript([OP_SWAP, OP_DROP])),
            ("alt", CScript([OP_TOALTSTACK, OP_FROMALTSTACK, OP_DROP, OP_1])),
            ("rot", CScript([OP_ROT, OP_DROP, OP_DROP])),
            ("2swap", CScript([OP_2SWAP, OP_DROP, OP_DROP, OP_DROP])),
            ("2rot", CScript([OP_2ROT, OP_DROP, OP_2DROP, OP_2DROP])),
            ("roll", CScript([OP_1, OP_ROLL, OP_DROP])),
            ("dup", CScript([OP_DUP, OP_EQUAL])),
            ("2dup", CScript([OP_2DUP, OP_2DROP, OP_DROP])),
            ("3dup", CScript([OP_3DUP, OP_2DROP, OP_2DROP, OP_DROP])),
            ("over", CScript([OP_OVER, OP_2DROP])),
            ("2over", CScript([OP_2OVER, OP_2DROP, OP_2DROP, OP_DROP])),
            ("pick", CScript([OP_1, OP_PICK, OP_2DROP])),
            ("tuck", CScript([OP_TUCK, OP_2DROP])),
            ("ifdup", CScript([OP_IFDUP, OP_2DROP, OP_1])),
            # The final element and pushes.
            ("final", CScript([OP_0, OP_DROP])),
            ("push_max", CScript([biggest, OP_SIZE, MAX_ELEMENT, OP_EQUALVERIFY, OP_DROP, OP_1])),
            ("push_over", CScript([too_big, OP_DROP, OP_1])),
            ("push_only", CScript([big])),
            ("success_wins", CScript([CScriptOp(0xbb)])),
            # What 0xc2 keeps of tapscript, and the same opcodes, keys and sizes in leaf version 0xc0.
            ("success_d2", CScript([CScriptOp(0xd2)])),
            ("multisig", CScript([OP_0, OP_0, OP_0, OP_CHECKMULTISIG])),
            ("minimalif", CScript([OP_IF, OP_1, OP_ENDIF])),
            ("c0_single", CScript([a.pk, OP_CHECKSIG]), LEAF_VERSION_TAPSCRIPT),
            ("c0_drop", CScript([OP_DROP, OP_1]), LEAF_VERSION_TAPSCRIPT),
            ("c0_push", CScript([big, OP_DROP, OP_1]), LEAF_VERSION_TAPSCRIPT),
            ("c0_success", CScript([a.pk, CScriptOp(0xd2)]), LEAF_VERSION_TAPSCRIPT),
            ("c4", CScript([OP_0]), 0xc4),
            # OP_CODESEPARATOR, too few stack items, and the number of OP_CHECKSIGADD.
            ("codesep", CScript([OP_CODESEPARATOR, a.pk, OP_CHECKSIG])),
            ("under", CScript([OP_CHECKSIG])),
            ("under_verify", CScript([OP_CHECKSIGVERIFY, OP_1])),
            ("under_add", CScript([OP_CHECKSIGADD])),
            ("add_num", CScript([a.pk, OP_CHECKSIGADD])),
            # The largest push by OP_PUSHDATA4, which is not minimal.
            ("push4", CScript(bytes([0x4e]) + MAX_ELEMENT.to_bytes(4, "little") + biggest + bytes(CScript([OP_DROP, OP_1])))),
        ]
        # Leaves are of version 0xc2 unless they name another.
        leaves = [leaf if len(leaf) == 3 else leaf + (LEAF_VERSION_TAPSCRIPT_C2,) for leaf in leaves]
        self.tap = taproot_construct(compute_xonly_pubkey(generate_privkey())[0], leaves)
        self.utxos = self.fund(148)

        def sig(key, leaf, hash_type=0, **kwargs):
            key_version = kwargs.pop("key_version", KEY_VERSION)
            codesep = kwargs.pop("codesep", 0xffffffff)
            return lambda tx, sp: [key.sign(self.sighash(tx, sp, leaf, hash_type, key_version, codesep), **kwargs) +
                                   (bytes([hash_type]) if hash_type else b"")]

        def alter(make, fn):
            return lambda tx, sp: [fn(make(tx, sp)[0])]

        self.log.info("SHRINCS keys in OP_CHECKSIG")
        self.attempt("single", sig(a, "single"), None, "stateful signature, SIGHASH_DEFAULT")
        self.attempt("single", sig(a, "single", SIGHASH_ALL), None, "explicit SIGHASH_ALL (S + 1 bytes)")
        self.attempt("single", sig(a, "single", SIGHASH_SINGLE), None, "explicit SIGHASH_SINGLE")
        # A signature of the right size: the message fails, not the signature.
        self.attempt_unmatched_single("single", sig(a, "single", counter=sf_counter),
                                      lambda tx, sp: [a.sign(bytes(32), counter=sf_counter) + bytes([SIGHASH_SINGLE])],
                                      ERR_HASHTYPE, "SIGHASH_SINGLE without an output at its index")
        self.attempt("single", alter(sig(a, "single"), lambda s: s + b"\x00"), ERR_HASHTYPE, "explicit hash type 0x00")
        self.attempt("single", alter(sig(a, "single"), lambda s: s + b"\x04"), ERR_HASHTYPE, "explicit hash type 0x04")
        self.attempt("single", alter(sig(a, "single"), lambda s: s + b"\x01\x01"), ERR_SIG_SIZE, "S + 2 bytes")
        self.attempt("single", alter(sig(a, "single"), lambda s: s[:-1]), ERR_SIG_SIZE, "S - 1 bytes")
        self.attempt("single", sig(a, "single", counter=20), None, "stateful signature at depth 21 (3-byte leaf index)")
        # Each side of the leaf index width changes below depth 24: 1 byte to depth 8, 2 to 16.
        for counter, width in ((7, 1), (8, 2), (15, 2), (16, 3)):
            self.attempt("single", sig(a, "single", counter=counter), None,
                         f"stateful signature at depth {counter + 1} ({width}-byte leaf index)")
        # At depth 1 the leaf index must be below 2; it is the byte after the indicator and R.
        self.attempt("single", alter(sig(a, "single", counter=0), lambda s: s[:17] + b"\x02" + s[18:]), ERR_SIG,
                     "stateful signature at depth 1, leaf index 2 (out of range)")
        self.attempt("deep", sig(deep, "deep", counter=254), None, "stateful signature at depth 255 (4615 bytes)")
        self.attempt("deep", sig(deep, "deep", SIGHASH_ALL, counter=255), None, "stateful signature at depth 255, leaf index 0, explicit SIGHASH_ALL")
        self.attempt("deep", alter(sig(deep, "deep", counter=254), lambda s: s[:-1] + bytes([s[-1] ^ 1])), ERR_SIG,
                     "stateful signature at depth 255, last byte altered")
        self.attempt("single", sig(a, "single", stateless=True), None, "stateless signature (5777 bytes)")
        self.attempt("single", sig(a, "single", SIGHASH_ALL, stateless=True), None, "stateless signature, explicit SIGHASH_ALL")
        self.attempt("single", alter(sig(a, "single"), lambda s: s[:100] + bytes([s[100] ^ 1]) + s[101:]), ERR_SIG, "altered byte")
        self.attempt("single", sig(a, "single", key_version=0), ERR_SIG, "signature over key_version 0")
        self.attempt("single", sig(a, "single", ctx=b""), ERR_SIG, "signature with an empty context")
        self.attempt("single", sig(b, "single"), ERR_SIG, "signature by another key")
        self.attempt("empty_ok", lambda tx, sp: [b""], None, "empty signature: false, no weight")

        self.log.info("Relay: SHRINCS signatures, and the item limits of leaf versions 0xc2 and 0xc0")
        self.relay("single", sig(a, "single", counter=sf_counter), True, "stateful signature")
        self.relay("single", sig(a, "single", stateless=True), True, "stateless signature (5777 bytes)")
        self.relay("single", sig(a, "single", SIGHASH_ALL, stateless=True), True,
                   "stateless signature with its hash type (5778 bytes)")
        self.relay("drop", lambda tx, sp: [b"\x07" * 5778], True, "a 5778-byte item in leaf version 0xc2")
        self.relay("drop", lambda tx, sp: [b"\x07" * 5779], False, "a 5779-byte item in leaf version 0xc2")
        self.relay("c0_drop", lambda tx, sp: [b"\x07" * 80], True, "an 80-byte item in leaf version 0xc0")
        self.relay("c0_drop", lambda tx, sp: [b"\x07" * 81], False, "an 81-byte item in leaf version 0xc0")

        self.log.info("OP_CODESEPARATOR: the signature commits to the position of the last one executed")
        self.attempt("codesep", sig(a, "codesep", codesep=0, counter=sf_counter), None, "signature with codeseparator position 0")
        self.attempt("codesep", sig(a, "codesep", counter=sf_counter), ERR_SIG, "signature without the codeseparator position")

        self.log.info("Too few stack items, and the number of OP_CHECKSIGADD")
        self.attempt("under", lambda tx, sp: [b"\x01"], ERR_STACK, "OP_CHECKSIG with one stack item")
        self.attempt("under_verify", lambda tx, sp: [b"\x01"], ERR_STACK, "OP_CHECKSIGVERIFY with one stack item")
        self.attempt("under_add", lambda tx, sp: [b"\x01", b"\x01"], ERR_STACK, "OP_CHECKSIGADD with two stack items")
        self.attempt("add_num", lambda tx, sp: [b"", b"\x01" * 4], None, "OP_CHECKSIGADD, empty signature, a 4-byte number")
        self.attempt("add_num", lambda tx, sp: [b"", b"\x01" * 5], ERR_SCRIPTNUM, "OP_CHECKSIGADD with a 5-byte number")

        self.log.info("Keys of other sizes: as in BIP342")
        self.attempt("unknown", lambda tx, sp: [b"\x01" * LARGE], None, "49-byte key, an unknown type: any signature passes")
        self.attempt("unknown_relay", lambda tx, sp: [b"\x01" * 80] + [b"\x02" * 80] * 6, None,
                     "49-byte key, an unknown type: relay rejects it", relay_error=ERR_UPGRADABLE)
        self.attempt("unknown_false", lambda tx, sp: [b""], None, "49-byte key, empty signature: false")
        self.attempt("unknownadd", lambda tx, sp: [b"\x01" * LARGE], None, "49-byte key, OP_CHECKSIGADD: adds 1")
        self.attempt("empty_key", lambda tx, sp: [b""], ERR_EMPTY_PUBKEY, "empty key, empty signature: fails")
        self.attempt("empty_key", lambda tx, sp: [b"\x01" * LARGE], ERR_EMPTY_PUBKEY, "empty key, signature: fails")

        self.log.info("The key alone selects the scheme")
        self.attempt("xonly", lambda tx, sp: [sign_schnorr(sk, self.sighash(tx, sp, "xonly", key_version=0), bytes(32))], None,
                     "32-byte key, BIP340 signature")
        self.attempt("xonly", sig(a, "xonly"), ERR_SCHNORR_SIZE, "32-byte key, SHRINCS signature")
        self.attempt("single", lambda tx, sp: [sign_schnorr(sk, self.sighash(tx, sp, "single", key_version=0), bytes(32))], ERR_SIG_SIZE,
                     "48-byte key, BIP340 signature")

        self.log.info("Validation weight: 160 or 750 on 48-byte keys, by indicator")
        self.attempt("single", lambda tx, sp: [b"\x01" * 100], ERR_SIG_SIZE, "stateful indicator: charged 160, then verified")
        self.attempt("single", lambda tx, sp: [b"\xff" * 100], ERR_WEIGHT, "stateless indicator: charged 750 before verification")

        def pads(leaf, head, charge):
            """Two dropped witness elements that bring the budget of a spend of leaf to exactly charge."""
            for total in range(505):
                pad = [b"\x03" * min(total, 252), b"\x03" * (total - min(total, 252))]
                if self.budget(leaf, head + pad) == charge:
                    assert total > 0
                    short = [pad[0], pad[1][:-1]] if pad[1] else [pad[0][:-1], b""]
                    assert_equal(self.budget(leaf, head + short), charge - 1)
                    return pad, short
            raise AssertionError(f"{leaf}: no padding reaches {charge}")

        for leaf, charge, kwargs, size in [("mix_stateful", mix_stateful_charge, {"counter": sf_counter}, sf_size),
                                           ("mix_stateless", mix_stateless_charge, {"stateless": True}, 5777)]:
            exact, short = pads(leaf, [bytes(size), b"\x01", key33], charge)
            for pad, err, what in [(exact, None, f"budget of exactly {charge} suffices"), (short, ERR_WEIGHT, f"budget of {charge - 1} does not")]:
                def stack(tx, sp, leaf=leaf, kwargs=kwargs, size=size, pad=pad):
                    shrincs_sig = a.sign(self.sighash(tx, sp, leaf), **kwargs)
                    assert_equal(len(shrincs_sig), size)
                    return [shrincs_sig, b"\x01", key33] + pad
                self.attempt(leaf, stack, err, f"checks of an unknown key then one of a SHRINCS key: {what}")

        self.log.info("OP_CHECKSIGVERIFY and OP_CHECKSIGADD")
        self.attempt("verify", sig(a, "verify"), None, "OP_CHECKSIGVERIFY, valid signature")
        self.attempt("verify", lambda tx, sp: [b""], ERR_VERIFY, "OP_CHECKSIGVERIFY, empty signature")

        def add2(sig_a, sig_b):
            return lambda tx, sp: [sig_b(tx, sp)[0], sig_a(tx, sp)[0]]
        empty = lambda tx, sp: [b""]  # noqa: E731
        self.attempt("add2", add2(sig(a, "add2"), sig(b, "add2")), None, "2-of-2")
        self.attempt("add2", add2(sig(a, "add2"), empty), ERR_EVAL_FALSE, "empty signature adds 0")
        self.attempt("add2", add2(sig(a, "add2"), lambda tx, sp: [bytes([254]) + b"\x01" * 547]), ERR_SIG,
                     "invalid second signature of the right length")

        def hybrid(tx, sp):
            return [a.sign(self.sighash(tx, sp, "hybrid")), sign_schnorr(sk, self.sighash(tx, sp, "hybrid", key_version=0), bytes(32))]
        self.attempt("hybrid", hybrid, None, "secp256k1 and SHRINCS in one script")

        self.log.info("Large elements: moves, copies and consumption")
        for leaf, stack in (("hash", [big]), ("size", [big]), ("drop", [big]), ("nip", [big, b"\x01"]),
                            ("swap", [big, b"\x01"]), ("alt", [big]), ("rot", [big, b"\x01", b"\x01"]),
                            ("2swap", [big, b"\x01", b"\x01", b"\x01"]), ("2rot", [big] + [b"\x01"] * 5),
                            ("roll", [big, b"\x01"]), ("dup", [big]), ("2dup", [big, b"\x01"]),
                            ("3dup", [big, b"\x01", b"\x01"]), ("over", [big, b"\x01"]),
                            ("2over", [big, b"\x01", b"\x01", b"\x01"]), ("pick", [big, b"\x01"]),
                            ("tuck", [b"\x01", big]), ("ifdup", [big])):
            self.attempt(leaf, lambda tx, sp, stack=stack: stack, None, f"{leaf} with a {LARGE}-byte element")
        self.attempt("dup", lambda tx, sp: [biggest], None, f"dup of a {MAX_ELEMENT}-byte element")

        self.log.info("Large elements: the limit and the final element")
        self.attempt("drop", lambda tx, sp: [biggest], None, f"a {MAX_ELEMENT}-byte witness element")
        self.attempt("drop", lambda tx, sp: [too_big], ERR_PUSH_SIZE, f"a {MAX_ELEMENT + 1}-byte witness element")
        self.attempt("push_max", lambda tx, sp: [], None, f"a {MAX_ELEMENT}-byte push")
        self.attempt("push_over", lambda tx, sp: [], ERR_PUSH_SIZE, f"a {MAX_ELEMENT + 1}-byte push")
        self.relay("push4", lambda tx, sp: [], False, f"a {MAX_ELEMENT}-byte push by OP_PUSHDATA4: not minimal",
                   reason=ERR_MINIMALDATA)
        self.attempt("push4", lambda tx, sp: [], None, f"a {MAX_ELEMENT}-byte push by OP_PUSHDATA4")
        self.attempt("final", lambda tx, sp: [big], None, "large witness element left as the result")
        self.attempt("push_only", lambda tx, sp: [], None, "large push left as the result")

        self.log.info("The rest of tapscript applies in leaf version 0xc2")
        self.attempt("success_wins", lambda tx, sp: [too_big], None, "OP_SUCCESS187 precedes the element limit")
        self.attempt("success_d2", lambda tx, sp: [], None, "0xd2 is OP_SUCCESS210", relay_error=ERR_OP_SUCCESS)
        self.attempt("multisig", lambda tx, sp: [], ERR_MULTISIG, "OP_CHECKMULTISIG is disabled")
        self.attempt("minimalif", lambda tx, sp: [b"\x02"], ERR_MINIMALIF, "OP_IF takes a minimal argument")
        self.attempt("drop", lambda tx, sp: [b""] * 1001, ERR_STACK_SIZE, "1001 initial elements")

        self.log.info("Leaf version 0xc0 has none of it, and other leaf versions stay undefined")
        self.attempt("c0_single", lambda tx, sp: [b"\x01"], None, "48-byte key in leaf version 0xc0: an unknown type",
                     relay_error=ERR_UPGRADABLE)
        self.attempt("c0_drop", lambda tx, sp: [b"\x07" * 520], None, "a 520-byte witness element in leaf version 0xc0")
        self.attempt("c0_drop", lambda tx, sp: [b"\x07" * 521], ERR_PUSH_SIZE, "a 521-byte witness element in leaf version 0xc0")
        self.attempt("c0_push", lambda tx, sp: [], ERR_PUSH_SIZE, f"a {LARGE}-byte push in leaf version 0xc0")
        self.attempt("c0_success", lambda tx, sp: [b"\x01"], None, "0xd2 is OP_SUCCESS210 in leaf version 0xc0",
                     relay_error=ERR_OP_SUCCESS)
        self.attempt("c4", lambda tx, sp: [], None, "leaf version 0xc4 succeeds unexecuted", relay_error=ERR_LEAF_VERSION)

        self.log.info("Deployment inactive: leaf version 0xc2 succeeds unexecuted")
        self.restart_node(0, extra_args=["-testactivationheight=hashstone@100000"])
        self.flags = flags_without("TAPSCRIPT_C2", "P2MR")
        # Relay treats it as before the soft fork.
        self.attempt("single", lambda tx, sp: [b"\x01"], None, "inactive: an invalid signature", relay_error=ERR_LEAF_VERSION)
        self.attempt("drop", lambda tx, sp: [too_big], None, f"inactive: a {MAX_ELEMENT + 1}-byte witness element")
        self.dump.write()


if __name__ == '__main__':
    TapscriptC2Test(__file__).main()
