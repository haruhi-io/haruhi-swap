"""Adversarial tests of the BTC HTLC against a real Bitcoin Core node (regtest).

Every transaction here goes to bitcoind, which runs the real script
interpreter, mempool policy and (via generateblock with raw transactions,
which skips the mempool) consensus. Each test class starts its own throwaway
node in a temporary directory, so chain time can be moved freely.

Needs bitcoind and embit on libsecp256k1. Skipped when either is missing.
bitcoind is found via $BITCOIND, then PATH, then tools/bitcoin-core/*/bin/.

    BITCOIND=/path/to/bitcoind python -m pytest tests/test_btc_regtest_adversarial.py -v

Areas:
  * witness malleability: non-minimal OP_IF selectors, high-S signatures
  * CLTV against median time past, at MTP = L-1, L, L+1, incl. a 5-byte locktime
  * stuck claims: full RBF, CPFP, pinning before and after the locktime
  * funding: split payments, wrong locktime, short payments, dust and
    unconfirmed outputs injected at the lock address
"""

from __future__ import annotations

import glob
import hashlib
import os
import secrets
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import httpx

from haruhi_swap import btc
from haruhi_swap.protocol import (
    MIN_BTC_CONFIRMATIONS,
    SELLER_CLAIM_MARGIN_S,
    SwapCheckFailed,
    SwapTerms,
    check_buyer_btc_lock,
    select_funding,
)

ROOT = Path(__file__).resolve().parents[1]

try:
    from embit.script import Witness

    from haruhi_swap import btc_sign

    btc_sign.require_libsecp256k1()
    _SKIP_EMBIT = None
except Exception as exc:  # noqa: BLE001
    _SKIP_EMBIT = f"embit on libsecp256k1 not available: {exc}"


def _find_bitcoind() -> str | None:
    if os.getenv("BITCOIND"):
        return os.environ["BITCOIND"] if os.access(os.environ["BITCOIND"], os.X_OK) else None
    found = shutil.which("bitcoind")
    if found:
        return found
    for p in sorted(glob.glob(str(ROOT / "tools" / "bitcoin-core" / "*" / "bin" / "bitcoind"))):
        if os.access(p, os.X_OK):
            return p
    return None


BITCOIND = _find_bitcoind()
SKIP = _SKIP_EMBIT or (None if BITCOIND else "bitcoind not found (set BITCOIND)")

SEQ_FINAL = 0xFFFFFFFF  # input final: disables nLockTime and fails CLTV
SEQ_LOCKTIME = 0xFFFFFFFE  # nLockTime enforced, no BIP-125 signal
SEQ_RBF = 0xFFFFFFFD  # what btc_sign uses
SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


# ------------------------------------------------------------------ node


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class RpcError(RuntimeError):
    pass


class Rpc:
    def __init__(self, url: str) -> None:
        self.url = url

    def __call__(self, method: str, *params):
        r = httpx.post(self.url, json={"jsonrpc": "1.0", "id": "t", "method": method, "params": list(params)},
                       timeout=120)
        body = r.json()
        if body.get("error"):
            raise RpcError(f"{method}: {body['error']['message']}")
        return body["result"]


class RegtestNode:
    def __init__(self, extra_args: list[str]) -> None:
        self.dir = tempfile.mkdtemp(prefix="htlc-regtest-")
        self.port = _free_port()
        self.base = f"http://t:t@127.0.0.1:{self.port}"
        args = [
            BITCOIND, "-regtest", f"-datadir={self.dir}", f"-rpcport={self.port}", "-rpcuser=t", "-rpcpassword=t",
            "-listen=0", "-txindex=1", "-fallbackfee=0.0002", "-acceptnonstdtxn=0", "-printtoconsole=0",
            *extra_args,
        ]
        self.proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.rpc = Rpc(self.base)
        for _ in range(100):
            try:
                self.rpc("getblockchaininfo")
                return
            except (httpx.HTTPError, RpcError, ValueError):
                time.sleep(0.2)
        self.stop()
        raise RuntimeError(f"bitcoind did not start; see {self.dir}/regtest/debug.log")

    def stop(self) -> None:
        try:
            self.rpc("stop")
            self.proc.wait(timeout=30)
        except Exception:  # noqa: BLE001
            self.proc.kill()
        shutil.rmtree(self.dir, ignore_errors=True)


# ------------------------------------------------------------------ helpers


def der_high_s(sig_with_hashtype: bytes) -> bytes:
    """Same signature with s replaced by n - s (valid ECDSA, non-standard since BIP-146 LOW_S policy)."""
    der, ht = sig_with_hashtype[:-1], sig_with_hashtype[-1:]
    rlen = der[3]
    r = int.from_bytes(der[4:4 + rlen], "big")
    slen = der[5 + rlen]
    s = int.from_bytes(der[6 + rlen:6 + rlen + slen], "big")

    def enc(x: int) -> bytes:
        b = x.to_bytes((x.bit_length() + 8) // 8, "big")
        return b"\x02" + bytes([len(b)]) + b

    body = enc(r) + enc(SECP_N - s)
    return b"\x30" + bytes([len(body)]) + body + ht


def with_witness(tx, index: int, items: list[bytes]):
    """Copy of an embit tx with one input's witness replaced (the signature does not cover the witness)."""
    from embit.transaction import Transaction

    copy = Transaction.parse(tx.serialize())
    copy.vin[index].witness = Witness(items)
    return copy


def spend_p2wpkh(utxo, priv_hex: str, outputs: list[tuple[bytes, int]]):
    """One P2WPKH input to arbitrary (scriptPubKey, sats) outputs: lets tests build what wallets refuse to."""
    from embit import ec
    from embit.script import Script, p2pkh
    from embit.transaction import SIGHASH, Transaction, TransactionInput, TransactionOutput

    key = ec.PrivateKey(bytes.fromhex(priv_hex))
    tx = Transaction(version=2, vin=[TransactionInput(bytes.fromhex(utxo.txid), utxo.vout)],
                     vout=[TransactionOutput(v, Script(spk)) for spk, v in outputs], locktime=0)
    h = tx.sighash_segwit(0, p2pkh(key.get_public_key()), utxo.value, SIGHASH.ALL)
    tx.vin[0].witness = Witness([key.sign(h).serialize() + bytes([SIGHASH.ALL]), key.get_public_key().sec()])
    return tx


def spk(address: str) -> bytes:
    from embit.script import address_to_scriptpubkey

    return address_to_scriptpubkey(address).data


@unittest.skipIf(SKIP, SKIP or "")
class RegtestCase(unittest.TestCase):
    EXTRA_ARGS: list[str] = []

    @classmethod
    def setUpClass(cls) -> None:
        cls.node = RegtestNode(cls.EXTRA_ARGS)
        cls.rpc = cls.node.rpc
        cls.rpc("createwallet", "w")
        cls.w = Rpc(cls.node.base + "/wallet/w")
        cls.mine_to = cls.w("getnewaddress")
        cls.rpc("generatetoaddress", 120, cls.mine_to)
        cls.core = btc.CoreRpc(cls.node.base, "regtest")

    @classmethod
    def tearDownClass(cls) -> None:
        cls.node.stop()

    # --- chain time -------------------------------------------------------

    def mtp(self) -> int:
        return int(self.rpc("getblockchaininfo")["mediantime"])

    def tip_block_time(self) -> int:
        return int(self.rpc("getblockheader", self.rpc("getbestblockhash"))["time"])

    def mine_at(self, t: int, n: int = 1) -> None:
        self.rpc("setmocktime", t)
        self.rpc("generatetoaddress", n, self.mine_to)

    def set_mtp(self, x: int) -> None:
        """Mine 11 blocks one second apart, centred on x: the median of the last 11 is then exactly x."""
        self.assertGreater(x - 5, self.mtp(), "chain time only moves forward")
        for i in range(11):
            self.mine_at(x - 5 + i)
        self.assertEqual(self.mtp(), x)

    def step_mtp(self) -> None:
        """MTP + 1: one more block one second after the tip (blocks stay one second apart)."""
        before = self.mtp()
        self.mine_at(self.tip_block_time() + 1)
        self.assertEqual(self.mtp(), before + 1)

    # --- transactions -----------------------------------------------------

    def accept(self, tx) -> tuple[bool, str, dict]:
        res = self.rpc("testmempoolaccept", [tx.serialize().hex()])[0]
        return bool(res["allowed"]), res.get("reject-reason", "") + " " + res.get("reject-details", ""), res

    def send(self, tx) -> str:
        return self.rpc("sendrawtransaction", tx.serialize().hex())

    def mine_raw(self, *txs) -> str:
        """Mine a block holding exactly these txs: consensus rules only, no mempool policy."""
        return self.rpc("generateblock", self.mine_to, [t.serialize().hex() for t in txs])["hash"]

    def assert_consensus_rejects(self, tx, fragment: str) -> None:
        with self.assertRaises(RpcError) as cm:
            self.mine_raw(tx)
        self.assertIn(fragment, str(cm.exception))

    def in_mempool(self, txid: str) -> bool:
        return txid in self.rpc("getrawmempool")

    def confirmations(self, txid: str) -> int:
        return int(self.rpc("getrawtransaction", txid, True).get("confirmations", 0))

    # --- swap fixtures ----------------------------------------------------

    def keys(self):
        seller_priv, seller_pub = btc_sign.new_key()
        buyer_priv, buyer_pub = btc_sign.new_key()
        secret = secrets.token_bytes(32)
        return seller_priv, seller_pub, buyer_priv, buyer_pub, secret, hashlib.sha256(secret).hexdigest()

    def pay_to(self, address: str, sats: int, confirm: int = 2) -> btc_sign.Utxo:
        txid = self.w("sendtoaddress", address, sats / 1e8)
        if confirm:
            self.rpc("generatetoaddress", confirm, self.mine_to)
        vout = next(o["n"] for o in self.rpc("getrawtransaction", txid, True)["vout"]
                    if o["scriptPubKey"].get("address") == address)
        return btc_sign.Utxo(txid, vout, sats)

    def htlc(self, locktime: int, sats: int = 200_000, confirm: int = 2):
        sp, spub, bp, bpub, secret, h = self.keys()
        script = btc.htlc_script(h, spub, bpub, locktime)
        address = btc.p2wsh_address(script, "regtest")
        utxo = self.pay_to(address, sats, confirm) if sats else None
        return dict(seller_priv=sp, seller_pub=spub, buyer_priv=bp, buyer_pub=bpub, secret=secret, h=h,
                    script=script, address=address, utxo=utxo, locktime=locktime)

    def wallet_key(self) -> tuple[str, str, str]:
        priv, pub = btc_sign.new_key()
        return priv, pub, btc_sign.p2wpkh_address(pub, "regtest")


# ================================================================== 1. witness malleability


class TestWitnessMalleability(RegtestCase):
    """SegWit v0: MINIMALIF and LOW_S are mempool policy, not consensus (only tapscript makes MINIMALIF
    consensus). The signature does not cover the witness, so anyone who sees the claim can rewrite the
    selector; only a miner can get such a version into a block."""

    NON_MINIMAL_TRUE = [b"\x02", b"\x01\x00", b"\x00\x01", b"\xff", b"\x01" * 32]

    def test_nonminimal_true_selector_policy_rejects_consensus_accepts_secret_still_found(self):
        lt = self.mtp() + 6 * 3600
        mined = []
        for sel in self.NON_MINIMAL_TRUE:
            s = self.htlc(lt)
            claim = btc_sign.build_claim([s["utxo"]], s["script"], s["seller_priv"], s["secret"], self.mine_to)
            sig = claim.vin[0].witness.items[0]
            bad = with_witness(claim, 0, [sig, s["secret"], sel, s["script"]])
            self.assertEqual(bad.txid(), claim.txid(), "witness edits keep the txid")
            ok, why, _ = self.accept(bad)
            self.assertFalse(ok, f"selector {sel.hex()} accepted by mempool")
            self.assertIn("minimal", why.lower(), why)
            mined.append((bad, s))
        self.mine_raw(*(b for b, _ in mined))  # consensus: all valid in one block
        for bad, s in mined:
            txid = bad.txid().hex()
            self.assertGreaterEqual(self.confirmations(txid), 1)
            raw = self.rpc("getrawtransaction", txid, True)
            esplora_shape = {"vin": [{"witness": v.get("txinwitness", [])} for v in raw["vin"]]}
            self.assertEqual(btc.find_secret_in_tx(esplora_shape, s["h"]), s["secret"])
            self.assertEqual(self.core.revealed_secret(s["address"], s["h"]), s["secret"])

    def test_nonminimal_selector_cannot_swap_the_branch(self):
        """0x80 (negative zero) and 0x0000 are FALSE: a malleated claim lands in the refund branch and fails."""
        lt = self.mtp() + 6 * 3600
        for sel in (b"\x80", b"\x00", b"\x00\x00"):
            s = self.htlc(lt)
            claim = btc_sign.build_claim([s["utxo"]], s["script"], s["seller_priv"], s["secret"], self.mine_to)
            bad = with_witness(claim, 0, [claim.vin[0].witness.items[0], s["secret"], sel, s["script"]])
            self.assertFalse(self.accept(bad)[0])
            self.assert_consensus_rejects(bad, "")

    def test_high_s_claim_policy_rejects_consensus_accepts(self):
        s = self.htlc(self.mtp() + 6 * 3600)
        claim = btc_sign.build_claim([s["utxo"]], s["script"], s["seller_priv"], s["secret"], self.mine_to)
        items = claim.vin[0].witness.items
        bad = with_witness(claim, 0, [der_high_s(items[0]), *items[1:]])
        ok, why, _ = self.accept(bad)
        self.assertFalse(ok)
        self.assertIn("S value is unnecessarily high", why)
        self.mine_raw(bad)
        self.assertEqual(self.core.revealed_secret(s["address"], s["h"]), s["secret"])

    def test_malleated_copy_cannot_replace_honest_claim_in_mempool(self):
        """Pre-locktime pinning via witness swap: same txid, different wtxid. Core refuses it."""
        s = self.htlc(self.mtp() + 6 * 3600)
        claim = btc_sign.build_claim([s["utxo"]], s["script"], s["seller_priv"], s["secret"], self.mine_to)
        self.send(claim)
        items = claim.vin[0].witness.items
        for bad in (with_witness(claim, 0, [items[0], items[1], b"\x02", items[3]]),
                    with_witness(claim, 0, [der_high_s(items[0]), *items[1:]])):
            ok, why, _ = self.accept(bad)
            self.assertFalse(ok)
            self.assertTrue("txn-already-in-mempool" in why or "same-nonwitness" in why, why)
        # The honest witness stays; the secret is readable from the mempool.
        self.assertEqual(self.core.revealed_secret(s["address"], s["h"]), s["secret"])
        self.rpc("generatetoaddress", 1, self.mine_to)
        self.assertGreaterEqual(self.confirmations(claim.txid().hex()), 1)

    def test_nonminimal_false_selector_on_refund(self):
        lt = self.mtp() + 3600
        s = self.htlc(lt)
        self.set_mtp(lt + 1)
        refund = btc_sign.build_refund([s["utxo"]], s["script"], s["buyer_priv"], lt, self.mine_to)
        for sel in (b"\x00", b"\x80", b"\x00\x00"):
            bad = with_witness(refund, 0, [refund.vin[0].witness.items[0], sel, s["script"]])
            ok, why, _ = self.accept(bad)
            self.assertFalse(ok)
            self.assertIn("minimal", why.lower(), why)
        self.mine_raw(with_witness(refund, 0, [refund.vin[0].witness.items[0], b"\x80", s["script"]]))
        self.assertIsNone(self.core.revealed_secret(s["address"], s["h"]))


# ================================================================== 2. CLTV / MTP


class TestCltvMedianTimePast(RegtestCase):
    def _refund(self, s, *, n_locktime: int, sequence: int):
        return btc_sign._build([s["utxo"]], s["script"], s["buyer_priv"], self.mine_to, 2.0, stack=[b""],
                               locktime=n_locktime, sequence=sequence)

    def test_script_encoding_matches_core(self):
        lt = self.mtp() + 6 * 3600
        s = self.htlc(lt, sats=0)
        dec = self.rpc("decodescript", s["script"].hex())
        self.assertEqual(dec["segwit"]["address"], s["address"])
        asm = dec["asm"].split()
        self.assertEqual(asm[asm.index("OP_CHECKLOCKTIMEVERIFY") - 1], str(lt))
        self.assertEqual(asm[:4], ["OP_IF", "OP_SIZE", "32", "OP_EQUALVERIFY"])

    def test_refund_at_mtp_minus_one_exact_and_plus_one(self):
        """BIP-113: a tx is final only if nLockTime < MTP of the tip, strictly. Refund valid from MTP = L+1."""
        lt = self.mtp() + 100_000
        s = self.htlc(lt)
        signalling = btc_sign.build_refund([s["utxo"]], s["script"], s["buyer_priv"], lt, self.mine_to)
        non_rbf = self._refund(s, n_locktime=lt, sequence=SEQ_LOCKTIME)
        self.assertEqual(signalling.vin[0].sequence, SEQ_RBF)

        self.set_mtp(lt - 1)
        for tx in (signalling, non_rbf):
            ok, why, _ = self.accept(tx)
            self.assertFalse(ok)
            self.assertIn("non-final", why)
        self.assert_consensus_rejects(non_rbf, "bad-txns-nonfinal")

        self.step_mtp()  # MTP == L
        for tx in (signalling, non_rbf):
            ok, why, _ = self.accept(tx)
            self.assertFalse(ok, "refund accepted at MTP == locktime (BIP-113 is strict <)")
            self.assertIn("non-final", why)
        self.assert_consensus_rejects(non_rbf, "bad-txns-nonfinal")

        self.step_mtp()  # MTP == L + 1
        for tx in (signalling, non_rbf):
            self.assertTrue(self.accept(tx)[0])

        # Wrong locktime shapes, now that time has passed:
        ok, why, _ = self.accept(self._refund(s, n_locktime=lt - 1, sequence=SEQ_LOCKTIME))
        self.assertFalse(ok)
        self.assertIn("Locktime requirement not satisfied", why)  # CLTV: nLockTime < script value
        ok, why, _ = self.accept(self._refund(s, n_locktime=lt, sequence=SEQ_FINAL))
        self.assertFalse(ok)
        self.assertIn("Locktime requirement not satisfied", why)  # CLTV fails on a final input
        ok, why, _ = self.accept(self._refund(s, n_locktime=self.rpc("getblockcount"), sequence=SEQ_LOCKTIME))
        self.assertFalse(ok)
        self.assertIn("Locktime requirement not satisfied", why)  # height-type nLockTime vs time-type CLTV
        ok, why, _ = self.accept(self._refund(s, n_locktime=lt + 1, sequence=SEQ_LOCKTIME))
        self.assertFalse(ok)
        self.assertIn("non-final", why)  # passes CLTV, but MTP == L+1 is not > L+1

        self.mine_raw(non_rbf)  # consensus agrees at L+1
        self.assertGreaterEqual(self.confirmations(non_rbf.txid().hex()), 1)

    def test_claim_needs_no_locktime_even_after_refund_opens(self):
        lt = self.mtp() + 3600
        s = self.htlc(lt)
        self.set_mtp(lt + 10)
        claim = btc_sign.build_claim([s["utxo"]], s["script"], s["seller_priv"], s["secret"], self.mine_to)
        self.assertTrue(self.accept(claim)[0], "claim path must stay open after the locktime")


class TestCltvFiveByteLocktime(RegtestCase):
    """Locktimes >= 2^31 (year 2038) need a 5-byte CScriptNum with a 0x00 sign byte. CLTV allows 5 bytes."""

    def test_locktime_2_pow_31(self):
        lt = 2**31
        self.assertEqual(btc.script_num(lt), bytes.fromhex("0000008000"))
        s = self.htlc(lt)
        refund = btc_sign.build_refund([s["utxo"]], s["script"], s["buyer_priv"], lt, self.mine_to)
        self.set_mtp(lt)
        ok, why, _ = self.accept(refund)
        self.assertFalse(ok)
        self.assertIn("non-final", why)
        self.step_mtp()
        ok, why, _ = self.accept(refund)
        self.assertTrue(ok, why)
        self.mine_raw(refund)


# ================================================================== 3. stuck claims, RBF, CPFP, pinning


class TestStuckClaim(RegtestCase):
    # Simulate a busy mempool: blocks only take >= 5 sat/vB (package rate counts, so CPFP works).
    EXTRA_ARGS = ["-blockmintxfee=0.00005"]

    def _stuck_claim(self, s, rate: float = 1.0, sequence: int = SEQ_FINAL):
        return btc_sign._build([s["utxo"]], s["script"], s["seller_priv"], s["dest"], rate,
                               stack=[s["secret"], b"\x01"], locktime=0, sequence=sequence)

    def _swap(self, lt: int, sats: int = 200_000):
        s = self.htlc(lt, sats)
        s["dest_priv"], s["dest_pub"], s["dest"] = self.wallet_key()  # seller controls the claim's output
        return s

    def test_non_signalling_claim_is_still_replaceable(self):
        """Core >= 28 runs full RBF: nSequence 0xffffffff does NOT protect a claim from replacement."""
        s = self._swap(self.mtp() + 6 * 3600)
        low = self._stuck_claim(s, 1.0)
        txid = self.send(low)
        entry = self.rpc("getmempoolentry", txid)
        self.assertFalse(entry["bip125-replaceable"])
        self.rpc("generatetoaddress", 1, self.mine_to)
        self.assertTrue(self.in_mempool(txid), "1 sat/vB claim should be stuck below blockmintxfee")
        high = self._stuck_claim(s, 10.0)
        ok, why, _ = self.accept(high)
        self.assertTrue(ok, f"full RBF expected on Core {self.rpc('getnetworkinfo')['subversion']}: {why}")

    def test_cpfp_confirms_stuck_claim(self):
        s = self._swap(self.mtp() + 6 * 3600)
        claim = self._stuck_claim(s, 1.0)
        ctxid = self.send(claim)
        self.rpc("generatetoaddress", 2, self.mine_to)
        self.assertTrue(self.in_mempool(ctxid))
        out_value = claim.vout[0].value
        child = spend_p2wpkh(btc_sign.Utxo(ctxid, 0, out_value), s["dest_priv"],
                             [(spk(self.mine_to), out_value - 6_000)])  # 6,000-sat fee pays for both
        self.send(child)
        self.rpc("generatetoaddress", 1, self.mine_to)
        self.assertGreaterEqual(self.confirmations(ctxid), 1)
        self.assertGreaterEqual(self.confirmations(child.txid().hex()), 1)

    def test_nobody_can_pin_or_preempt_claim_before_locktime(self):
        lt = self.mtp() + 6 * 3600
        s = self._swap(lt)
        claim = self._stuck_claim(s, 1.0)
        self.send(claim)
        # Buyer learns the secret from the mempool, but cannot use the claim branch without the seller key:
        secret = self.core.revealed_secret(s["address"], s["h"])
        self.assertEqual(secret, s["secret"])
        thief = btc_sign._build([s["utxo"]], s["script"], s["buyer_priv"], self.mine_to, 50.0,
                                stack=[secret, b"\x01"], locktime=0, sequence=SEQ_RBF)
        ok, why, _ = self.accept(thief)
        self.assertFalse(ok)
        # ...and cannot refund early, however high the fee:
        early = btc_sign.build_refund([s["utxo"]], s["script"], s["buyer_priv"], lt, self.mine_to, fee_rate=100)
        ok, why, _ = self.accept(early)
        self.assertFalse(ok)
        self.assertIn("non-final", why)
        # The claim's only output belongs to the seller: no third-party descendants can be attached.
        # Seller can still bump by RBF despite 0xffffffff:
        self.assertTrue(self.accept(self._stuck_claim(s, 8.0))[0])

    def test_after_locktime_buyer_refund_replaces_stuck_claim(self):
        """Race the protocol's margin exists for: a claim still unconfirmed at the locktime can be replaced
        by the buyer's refund, and the buyer already has the secret from the mempool."""
        lt = self.mtp() + 2 * 3600
        s = self._swap(lt)
        claim = self._stuck_claim(s, 1.0)
        ctxid = self.send(claim)
        self.set_mtp(lt + 1)
        self.assertTrue(self.in_mempool(ctxid))
        self.assertEqual(self.core.revealed_secret(s["address"], s["h"]), s["secret"])
        refund = btc_sign.build_refund([s["utxo"]], s["script"], s["buyer_priv"], lt, self.mine_to, fee_rate=6)
        rtxid = self.send(refund)
        self.assertFalse(self.in_mempool(ctxid), "refund evicted the claim")
        # Seller's only answer is to outbid (seller-claim-btc bump path):
        rebump = btc_sign.build_claim([s["utxo"]], s["script"], s["seller_priv"], s["secret"], s["dest"],
                                      fee_rate=12)
        self.send(rebump)
        self.assertFalse(self.in_mempool(rtxid))
        self.rpc("generatetoaddress", 1, self.mine_to)
        self.assertGreaterEqual(self.confirmations(rebump.txid().hex()), 1)

    def test_after_locktime_buyer_pins_refund_with_large_child(self):
        """BIP-125 rule 3 style pin: a low-rate refund plus a ~95 kvB low-rate child. The seller's claim must
        then beat the absolute fee of the whole package, not just the refund's rate."""
        lt = self.mtp() + 2 * 3600
        s = self._swap(lt, sats=1_000_000)
        self.set_mtp(lt + 1)
        b_priv, b_pub, b_addr = self.wallet_key()
        refund = btc_sign.build_refund([s["utxo"]], s["script"], s["buyer_priv"], lt, b_addr, fee_rate=1.0)
        rtxid = self.send(refund)
        rval = refund.vout[0].value
        # Child: ~90 kvB of 300-sat outputs at ~1 sat/vB (no OP_RETURN, so it does not depend on datacarrier policy).
        n, each, child_fee = 2900, 300, 92_000
        outs = [(b"\x00\x14" + secrets.token_bytes(20), each) for _ in range(n)]
        outs.append((spk(b_addr), rval - n * each - child_fee))
        child = spend_p2wpkh(btc_sign.Utxo(rtxid, 0, rval), b_priv, outs)
        ok, why, res = self.accept(child)
        if not ok:
            self.skipTest(f"node refused the large child ({why}); pin not reproducible with this policy")
        self.send(child)
        self.rpc("generatetoaddress", 1, self.mine_to)
        self.assertTrue(self.in_mempool(rtxid), "pinned refund stays unmined below blockmintxfee")
        conflict_fees = round((self.rpc("getmempoolentry", rtxid)["fees"]["descendant"]) * 1e8)
        # A claim at 50 sat/vB (~7,600 sats) is a far better rate than 1 sat/vB, but less absolute fee:
        claim50 = btc_sign.build_claim([s["utxo"]], s["script"], s["seller_priv"], s["secret"], s["dest"],
                                       fee_rate=50)
        ok, why, res = self.accept(claim50)
        claim_fee = s["utxo"].value - claim50.vout[0].value
        self.assertLess(claim_fee, conflict_fees)
        self.assertFalse(ok, "replacement with less absolute fee than the pinned package was accepted")
        self.assertIn("insufficient fee", why)
        # Seller must outpay the whole package (~97k sats) to recover the claim:
        rate_needed = (conflict_fees + 1_000) / btc_sign._vsize(claim50)
        big = btc_sign.build_claim([s["utxo"]], s["script"], s["seller_priv"], s["secret"], s["dest"],
                                   fee_rate=rate_needed)
        self.assertTrue(self.accept(big)[0])


# ================================================================== 4. funding, dust, fee math


class TestFunding(RegtestCase):
    def _terms(self, s, sats: int = 100_000) -> SwapTerms:
        return SwapTerms(swap_id="t", pouw_atoms=1, btc_sats=sats, seller_pouw="a", buyer_pouw="b",
                         seller_btc_pubkey=s["seller_pub"], buyer_btc_pubkey=s["buyer_pub"], hash_hex=s["h"],
                         btc_network="regtest")

    def _seller_checks(self, terms, address, locktime, now=None):
        """What haruhi_swap/cli.py _verify_btc_lock does, against this node."""
        status = self.core.lock_status(address)
        funding = select_funding(terms, status.utxos, status.tip_height)
        check_buyer_btc_lock(
            terms, funded_sats=sum(int(u["value"]) for u in funding),
            confirmations=min(status.tip_height - int(u["status"]["block_height"]) + 1 for u in funding),
            script_matches=True, locktime=locktime, pouw_lock={"state": "open", "expiry_height": 10_000},
            current_height=1, now=now or max(time.time(), self.core.tip_time()))
        return funding

    def _lt(self) -> int:
        return int(max(time.time(), self.core.tip_time())) + 6 * 3600

    def test_single_output_passes_and_claim_is_valid(self):
        s = self.htlc(self._lt(), sats=100_000)
        funding = self._seller_checks(self._terms(s), s["address"], s["locktime"])
        utxos = [btc_sign.Utxo(u["txid"], u["vout"], u["value"]) for u in funding]
        self.assertTrue(self.accept(btc_sign.build_claim(utxos, s["script"], s["seller_priv"], s["secret"],
                                                         self.mine_to))[0])

    def test_one_confirmation_refused_two_accepted(self):
        s = self.htlc(self._lt(), sats=100_000, confirm=1)
        with self.assertRaisesRegex(SwapCheckFailed, "confirmations"):
            self._seller_checks(self._terms(s), s["address"], s["locktime"])
        self.rpc("generatetoaddress", MIN_BTC_CONFIRMATIONS - 1, self.mine_to)
        self._seller_checks(self._terms(s), s["address"], s["locktime"])

    def test_split_payment_refused(self):
        s = self.htlc(self._lt(), sats=0)
        self.pay_to(s["address"], 50_000, confirm=0)
        self.pay_to(s["address"], 50_000, confirm=2)
        with self.assertRaisesRegex(SwapCheckFailed, "must be one output"):
            self._seller_checks(self._terms(s), s["address"], s["locktime"])
        # check_buyer_btc_lock alone trusts funded_sats; the one-output rule lives in select_funding:
        check_buyer_btc_lock(self._terms(s), funded_sats=100_000, confirmations=2, script_matches=True,
                             locktime=s["locktime"], pouw_lock={"state": "open", "expiry_height": 10},
                             current_height=1)

    def test_underfunded_by_one_sat(self):
        s = self.htlc(self._lt(), sats=99_999)
        with self.assertRaisesRegex(SwapCheckFailed, "holds 99999 sats"):
            self._seller_checks(self._terms(s), s["address"], s["locktime"])

    def test_wrong_locktime_funds_a_different_address(self):
        agreed = self._lt()
        s = self.htlc(agreed, sats=0)
        wrong_script = btc.htlc_script(s["h"], s["seller_pub"], s["buyer_pub"], agreed + 1)
        wrong_addr = btc.p2wsh_address(wrong_script, "regtest")
        self.assertNotEqual(wrong_addr, s["address"])
        utxo = self.pay_to(wrong_addr, 100_000)
        with self.assertRaisesRegex(SwapCheckFailed, "holds 0 sats"):
            self._seller_checks(self._terms(s), s["address"], agreed)
        # The agreed script cannot spend it (witness program hash mismatch):
        bad = btc_sign.build_claim([utxo], s["script"], s["seller_priv"], s["secret"], self.mine_to)
        ok, why, _ = self.accept(bad)
        self.assertFalse(ok)
        self.assertIn("Witness program hash mismatch", why)

    def test_locktime_too_close_refused(self):
        now = max(time.time(), self.core.tip_time())
        lt = int(now + SELLER_CLAIM_MARGIN_S - 1)
        s = self.htlc(lt, sats=100_000)
        with self.assertRaisesRegex(SwapCheckFailed, "too close"):
            self._seller_checks(self._terms(s), s["address"], lt, now=now)

    def test_dust_and_unconfirmed_spam_ignored_by_claim(self):
        s = self.htlc(self._lt(), sats=0)
        for _ in range(3):
            self.pay_to(s["address"], 330, confirm=0)
        self.rpc("generatetoaddress", 1, self.mine_to)
        pay = self.pay_to(s["address"], 100_000, confirm=2)
        for _ in range(3):
            self.pay_to(s["address"], 330, confirm=0)  # unconfirmed, min-conf would otherwise be 0
        funding = self._seller_checks(self._terms(s), s["address"], s["locktime"])
        self.assertEqual([(u["txid"], u["vout"]) for u in funding], [(pay.txid, pay.vout)])

    def test_refund_ignores_unconfirmed_injected_output(self):
        """If buyer-refund-btc spent an unconfirmed output someone else sent to the lock address, that sender
        (e.g. the seller) could double-spend the parent and knock the refund out of the mempool, again and
        again, while the claim branch stays open for the seller. The refund must spend confirmed outputs only."""
        from haruhi_swap import cli

        lt = int(self.mtp()) + 3600
        s = self.htlc(lt, sats=100_000)
        self.set_mtp(lt + 3 * 3600)  # well past the CLI's refund gate (median time > locktime)
        a_priv, a_pub, a_addr = self.wallet_key()
        a_utxo = self.pay_to(a_addr, 50_000, confirm=1)
        inject = btc_sign.build_funding([a_utxo], a_priv, s["address"], 1_000, a_addr, fee_rate=1.0)
        self.send(inject)  # unconfirmed

        with mock.patch.dict(os.environ, {"BTC_RPC_URL": self.node.base}), \
                mock.patch.dict(cli._BACKENDS, clear=True):
            _status, utxos = cli._refund_utxos("regtest", s["address"])
        refund = btc_sign.build_refund(utxos, s["script"], s["buyer_priv"], lt, self.mine_to, fee_rate=2.0)
        injected_used = any(i.txid.hex() == inject.txid().hex() for i in refund.vin)
        rtxid = self.send(refund)

        # Attacker double-spends the injected parent back to itself (full RBF; outbids parent + refund).
        evict = btc_sign.build_funding([a_utxo], a_priv, a_addr, 40_000, a_addr, fee_rate=20.0)
        self.send(evict)
        evicted = not self.in_mempool(rtxid)
        if injected_used and evicted:
            self.fail("FINDING: buyer refund spent an unconfirmed output injected at the lock address; "
                      "the injector double-spent it and the refund left the mempool")
        self.assertFalse(injected_used)
        self.assertTrue(self.in_mempool(rtxid), "refund must survive the injector's double-spend")

    def test_sub_dust_outputs_mined_at_lock_address_are_dropped_from_refund(self):
        """A miner can confirm non-standard 1-sat outputs; the signer must not spend them at a loss."""
        lt = int(self.mtp()) + 3600
        s = self.htlc(lt, sats=100_000)
        a_priv, a_pub, a_addr = self.wallet_key()
        a_utxo = self.pay_to(a_addr, 50_000, confirm=1)
        lock_spk = spk(s["address"])
        tx = spend_p2wpkh(a_utxo, a_priv, [(lock_spk, 1), (lock_spk, 100), (spk(a_addr), 49_000)])
        ok, why, _ = self.accept(tx)
        self.assertFalse(ok)
        self.assertIn("dust", why)
        self.mine_raw(tx)
        self.set_mtp(lt + 1)
        status = self.core.lock_status(s["address"])
        self.assertEqual(len(status.utxos), 3)
        utxos = [btc_sign.Utxo(u["txid"], u["vout"], u["value"]) for u in status.utxos]
        refund = btc_sign.build_refund(utxos, s["script"], s["buyer_priv"], lt, self.mine_to)
        self.assertEqual(len(refund.vin), 1)
        self.assertTrue(self.accept(refund)[0])
        with self.assertRaisesRegex(ValueError, "nothing to spend"):
            btc_sign.build_refund([u for u in utxos if u.value < 1000], s["script"], s["buyer_priv"], lt,
                                  self.mine_to)

    def test_fee_rate_and_vsize_match_core(self):
        lt = int(self.mtp()) + 6 * 3600
        for rate in (1.0, 2.0, 25.5, 101.0):
            s = self.htlc(lt, sats=100_000)
            claim = btc_sign.build_claim([s["utxo"]], s["script"], s["seller_priv"], s["secret"], self.mine_to,
                                         fee_rate=rate)
            ok, why, res = self.accept(claim)
            self.assertTrue(ok, why)
            vsize = res["vsize"]
            fee = round(res["fees"]["base"] * 1e8)
            self.assertEqual(btc_sign._vsize(claim), vsize)
            self.assertLess(fee / vsize, rate + 1.0)
            # input_vsize (used to drop dust inputs) must not undercount one input's real share:
            est = btc_sign.input_vsize(s["script"], [s["secret"], b"\x01"])
            self.assertGreaterEqual(est, vsize - 11 - 31)  # minus tx overhead and one P2WPKH output

    def test_fee_never_undershoots_requested_rate(self):
        """The fee is sized on a draft signed with a placeholder fee; the final signature can be a byte
        longer (embit does not grind low-R), so the final tx can be 1 vB larger than the fee assumed."""
        s = self.htlc(int(self.mtp()) + 6 * 3600, sats=0)
        rate, short, n = 10.0, [], 3000  # ~0.5% hit rate: 3,000 samples miss it with p < 1e-6
        for i in range(n):
            u = btc_sign.Utxo(secrets.token_hex(32), 0, 100_000 + i)
            claim = btc_sign.build_claim([u], s["script"], s["seller_priv"], s["secret"], self.mine_to, rate)
            fee = u.value - claim.vout[0].value
            if fee < rate * btc_sign._vsize(claim):  # _vsize == Core's vsize: test_fee_rate_and_vsize_match_core
                vsize = self.rpc("decoderawtransaction", claim.serialize().hex())["vsize"]
                if fee < rate * vsize:
                    short.append((fee, vsize))
        self.assertEqual(short, [], f"FINDING: {len(short)}/{n} claims pay below {rate} sat/vB, e.g. "
                                   f"{short[:3]} (fee, vsize)")

    def test_output_exactly_at_dust_limit(self):
        lt = int(self.mtp()) + 6 * 3600
        rate = 10.0
        value, edge = btc_sign.DUST_SATS + 2_000, None
        for _ in range(6):  # the fee moves by up to 1 vB with the signature's length
            s = self.htlc(lt, sats=value)
            try:
                edge = btc_sign.build_claim([s["utxo"]], s["script"], s["seller_priv"], s["secret"],
                                            self.mine_to, fee_rate=rate)
            except ValueError:
                value += 10
                continue
            if edge.vout[0].value == btc_sign.DUST_SATS:
                break
            value -= edge.vout[0].value - btc_sign.DUST_SATS
        self.assertEqual(edge.vout[0].value, btc_sign.DUST_SATS)
        ok, why, _ = self.accept(edge)
        self.assertTrue(ok, why)
        # One vB of fee (10 sats) below that always leaves less than 546:
        fake = btc_sign.Utxo(s["utxo"].txid, s["utxo"].vout, value - 11)
        with self.assertRaisesRegex(ValueError, "dust"):
            btc_sign.build_claim([fake], s["script"], s["seller_priv"], s["secret"], self.mine_to, fee_rate=rate)


# ================================================================== 5. the swap tool's own Core backend


class TestToolAgainstCore(RegtestCase):
    """The CLI's decisions, made through CoreRpc on a real node, must match what bitcoind accepts."""

    def test_buyer_refund_gate_matches_core(self):
        """buyer-refund-btc refuses at MTP == L and builds a refund bitcoind accepts at MTP == L + 1."""
        import contextlib
        import io
        import json

        from haruhi_swap import cli

        lt = self.mtp() + 50_000
        s = self.htlc(lt)
        tmp = Path(tempfile.mkdtemp(prefix="swap-cli-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        for name, value in {"SWAPS": tmp, "KEYS": tmp / "keys", "_btc": lambda _net: self.core}.items():
            patcher = mock.patch.object(cli, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        (tmp / "keys").mkdir()
        (tmp / "keys" / f"{s['buyer_pub']}.json").write_text(
            json.dumps({"priv_hex": s["buyer_priv"], "pub_hex": s["buyer_pub"]}))
        terms = dict(swap_id="r1", pouw_atoms=10**8, btc_sats=200_000, seller_pouw="haruhi1s",
                     buyer_pouw="haruhi1b", seller_btc_pubkey=s["seller_pub"], buyer_btc_pubkey=s["buyer_pub"],
                     hash_hex=s["h"], btc_network="regtest")
        cli._save({"role": "buyer", "terms": terms, "lock_id": "L1", "locktime": lt, "btc_address": s["address"],
                   "script_hex": s["script"].hex(), "btc_start_height": self.rpc("getblockcount") - 2})
        args = mock.Mock(swap_id="r1", to=self.mine_to, fee_rate=2.0, dry_run=True)

        self.set_mtp(lt)
        self.assertEqual(self.core.median_time(), lt)
        with self.assertRaisesRegex(SystemExit, "too early"):
            cli.buyer_refund_btc(args)

        self.step_mtp()  # MTP == L + 1
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli.buyer_refund_btc(args)
        raw = json.loads(out.getvalue())["raw_hex"]
        res = self.rpc("testmempoolaccept", [raw])[0]
        self.assertTrue(res["allowed"], res)

    def test_secret_found_after_a_long_offline_gap(self):
        """The claim is buried under 300 blocks: past the old 288-block window, found from the start height."""
        start = self.rpc("getblockcount")
        s = self.htlc(self.mtp() + 6 * 3600)
        claim = btc_sign.build_claim([s["utxo"]], s["script"], s["seller_priv"], s["secret"], self.mine_to)
        self.send(claim)
        self.rpc("generatetoaddress", 301, self.mine_to)
        self.assertIsNone(self.core.revealed_secret(s["address"], s["h"]))  # the 288-block fallback misses it
        self.assertEqual(self.core.revealed_secret(s["address"], s["h"], since_height=start), s["secret"])


if __name__ == "__main__":
    unittest.main()
