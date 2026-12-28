"""The swap CLI against a malicious counterparty (fake Esplora + fake HRH chain).

Seller-side tests sign real claims, so they need embit; the buyer-side test does not.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import secrets
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from haruhi_swap import cli
from haruhi_swap import btc
from tests.test_btc_backend import FakeEsplora, dust_txs

HAVE_EMBIT = importlib.util.find_spec("embit") is not None
DEST = btc.p2wsh_address(b"\x51", "signet")
FUND = "f" * 64


class CliCase(unittest.TestCase):
    def setUp(self) -> None:
        tmp = Path(tempfile.mkdtemp())
        for name, value in {"SWAPS": tmp, "KEYS": tmp / "keys"}.items():
            patcher = mock.patch.object(cli, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.es = FakeEsplora()
        self.hrh_lock = {"state": "open", "expiry_height": 10_000}
        for name, fn in {"_btc": lambda _net: self.es, "_height": lambda _url: 100,
                         "_chain": lambda _url, _path, payload=None: self.hrh_lock}.items():
            patcher = mock.patch.object(cli, name, fn)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.now = time.time()
        self.secret = secrets.token_bytes(32)
        self.h = hashlib.sha256(self.secret).hexdigest()
        self.locktime = int(self.now + 5 * 3600)

    def terms(self, seller_pub: str, buyer_pub: str) -> dict:
        return dict(swap_id="s1", pouw_atoms=10**8, btc_sats=50_000, seller_pouw="haruhi1s", buyer_pouw="haruhi1b",
                    seller_btc_pubkey=seller_pub, buyer_btc_pubkey=buyer_pub, hash_hex=self.h,
                    btc_network="signet")

    def args(self, **kw) -> argparse.Namespace:
        base = dict(swap_id="s1", to=DEST, fee_rate=None, dry_run=False, chain="http://hrh", secret_hex="")
        return argparse.Namespace(**{**base, **kw})

    def state(self, role: str) -> dict:
        return cli._load("s1", role)  # plaintext or sealed


@unittest.skipUnless(HAVE_EMBIT, "embit not installed (pip install .)")
class SellerClaimTests(CliCase):
    def setUp(self) -> None:
        super().setUp()
        from embit.transaction import Transaction

        from haruhi_swap.btc_sign import new_key

        self.Transaction = Transaction
        priv, pub = new_key()
        _bpriv, bpub = new_key()
        terms = self.terms(pub, bpub)
        self.address, _ = btc.swap_address(argparse.Namespace(**terms), self.locktime)
        cli._save({"role": "seller", "terms": terms, "secret_hex": self.secret.hex(), "lock_id": "L1",
                   "expiry_height": 10_000, "seller_btc_priv_hex": priv, "locktime": self.locktime,
                   "btc_address": self.address})
        self.es.routes.update({
            "/blocks/tip/height": 100, "/blocks/tip/hash": "tip", "/block/tip": {"timestamp": int(self.now)},
            "/fee-estimates": {"2": 5.0},
        })

    def fund(self, *utxos: dict) -> None:
        self.es.routes[f"/address/{self.address}/utxo"] = list(utxos)

    def sent(self, i: int = -1):
        return self.Transaction.parse(bytes.fromhex(self.es.sent[i]))

    def fee_rate(self, tx) -> float:
        from haruhi_swap.btc_sign import _vsize

        return (50_000 - tx.vout[0].value) / _vsize(tx)

    def test_claim_can_be_bumped_after_the_buyer_took_the_hrh(self) -> None:
        # The buyer reads the secret from the mempool, claims the HRH and waits
        # for the locktime. The pre-reveal checks used to refuse every re-sign.
        self.fund({"txid": FUND, "vout": 0, "value": 50_000, "status": {"confirmed": True, "block_height": 98}})
        cli.seller_claim_btc(self.args())
        first = self.sent()
        self.assertEqual(first.vin[0].sequence, 0xFFFFFFFD)  # BIP-125 replaceable
        self.assertGreaterEqual(self.fee_rate(first), 5.0)  # the estimate, not a 2 sat/vB default
        self.assertTrue(self.state("seller")["revealed"])

        self.hrh_lock = {"state": "claimed", "expiry_height": 10_000}
        self.es.routes.pop(f"/address/{self.address}/utxo")  # the lock output is spent in the mempool
        self.es.routes[f"/tx/{FUND}/outspend/0"] = {"spent": True, "txid": "x", "status": {"confirmed": False}}
        with mock.patch.object(cli.time, "time", return_value=self.locktime - 1800):
            cli.seller_claim_btc(self.args())
        second = self.sent()
        self.assertEqual(second.vin[0].txid.hex(), first.vin[0].txid.hex())  # same input: a replacement
        self.assertGreater(self.fee_rate(second), self.fee_rate(first))
        self.assertEqual(len(self.state("seller")["claim"]["txids"]), 2)

        with self.assertRaisesRegex(SystemExit, "at least"):
            cli.seller_claim_btc(self.args(fee_rate=1.0))  # a "bump" that pays less
        self.es.routes[f"/tx/{FUND}/outspend/0"] = {"spent": True, "txid": "e" * 64, "status": {"confirmed": True}}
        with self.assertRaisesRegex(SystemExit, "not your claim"):
            cli.seller_claim_btc(self.args())

    def test_payment_split_into_dust_is_not_claimed(self) -> None:
        self.fund(*[{"txid": f"{i:064x}", "vout": 0, "value": 334, "status": {"confirmed": True, "block_height": 90}}
                    for i in range(152)])
        with self.assertRaisesRegex(SystemExit, "DO NOT REVEAL.*one output"):
            cli.seller_claim_btc(self.args())
        self.assertEqual(self.es.sent, [])
        self.assertNotIn("revealed", self.state("seller"))

    def test_unconfirmed_dust_does_not_block_or_join_the_claim(self) -> None:
        self.fund({"txid": FUND, "vout": 0, "value": 50_000, "status": {"confirmed": True, "block_height": 90}},
                  {"txid": "d" * 64, "vout": 3, "value": 330, "status": {"confirmed": False}})
        cli.seller_claim_btc(self.args())
        self.assertEqual([i.txid.hex() for i in self.sent().vin], [FUND])

    def test_refuses_to_reveal_two_hours_before_the_refund(self) -> None:
        self.fund({"txid": FUND, "vout": 0, "value": 50_000, "status": {"confirmed": True, "block_height": 90}})
        self.es.routes["/block/tip"] = {"timestamp": self.locktime - 5400}  # Bitcoin's tip is ahead of our clock
        with self.assertRaisesRegex(SystemExit, "DO NOT REVEAL"):
            cli.seller_claim_btc(self.args())
        self.assertEqual(self.es.sent, [])


class BuyerRefundTests(CliCase):
    def test_claim_hidden_behind_dust_is_reported_not_refunded(self) -> None:
        # The seller claimed, then sent 25 dust payments to the lock address:
        # the old tool saw outputs left, skipped the secret check and refunded dust.
        address = "tb1qlockaddress"
        cli._save({"role": "buyer", "terms": self.terms("02" + "11" * 32, "03" + "22" * 32), "lock_id": "L1",
                   "locktime": self.locktime, "btc_address": address, "script_hex": "00"})
        page1 = dust_txs(25)
        claim = {"txid": "c" * 64, "vin": [{"witness": ["30" * 71, self.secret.hex(), "01", "63"]}]}
        self.es.routes.update({
            f"/address/{address}/txs/mempool": [],
            f"/address/{address}/txs/chain": page1,
            f"/address/{address}/txs/chain/{page1[-1]['txid']}": [claim],
            f"/address/{address}/utxo": [{"txid": t["txid"], "vout": 0, "value": 330,
                                          "status": {"confirmed": True, "block_height": 99}} for t in page1],
        })
        with self.assertRaisesRegex(SystemExit, "already claimed"):
            cli.buyer_refund_btc(self.args())
        self.assertEqual(self.es.sent, [])

    def test_refund_waits_for_median_time_strictly_past_the_locktime(self) -> None:
        from haruhi_swap.btc_sign import new_key

        bpriv, bpub = new_key()
        (cli.KEYS).mkdir(parents=True, exist_ok=True)
        (cli.KEYS / f"{bpub}.json").write_text(json.dumps({"priv_hex": bpriv, "pub_hex": bpub}))
        terms = self.terms("02" + "11" * 32, bpub)
        address, script = btc.swap_address(argparse.Namespace(**terms), self.locktime)
        cli._save({"role": "buyer", "terms": terms, "lock_id": "L1", "locktime": self.locktime,
                   "btc_address": address, "script_hex": script.hex(), "btc_start_height": 90})
        self.es.routes.update({
            f"/address/{address}/txs/mempool": [], f"/address/{address}/txs/chain": [],
            f"/address/{address}/utxo": [{"txid": FUND, "vout": 0, "value": 50_000,
                                           "status": {"confirmed": True, "block_height": 95}}],
            "/blocks/tip/height": 100, "/blocks/tip/hash": "tip", "/fee-estimates": {"2": 5.0},
        })
        # Bitcoin refuses the refund while median time == locktime (BIP-113), even if the tip is later.
        self.es.routes["/block/tip"] = {"timestamp": self.locktime + 3 * 3600, "mediantime": self.locktime}
        with self.assertRaisesRegex(SystemExit, "too early"):
            cli.buyer_refund_btc(self.args())
        self.es.routes["/block/tip"] = {"timestamp": self.locktime + 3600, "mediantime": self.locktime + 1}
        cli.buyer_refund_btc(self.args())
        self.assertEqual(len(self.es.sent), 1)



class BuyerCheckTests(CliCase):
    """Round-2 review: the seller writes the terms, so the buyer's own fields must be the buyer's."""

    def setUp(self) -> None:
        super().setUp()
        from haruhi_wallet.store import WalletStore

        from haruhi_swap.protocol import seller_lock_expiry

        self.wallet = str(cli.SWAPS / "w.json")
        store = WalletStore(self.wallet)
        self.me = store.create("me").address
        self.seller = store.create("seller").address
        self.thief = store.create("thief").address
        self.my_pub = "03" + "22" * 32
        cli.KEYS.mkdir(parents=True, exist_ok=True)
        (cli.KEYS / f"{self.my_pub}.json").write_text(json.dumps({"priv_hex": "00", "pub_hex": self.my_pub}))
        self.es.routes.update({"/blocks/tip/height": 100})
        self.seller_lock_expiry = seller_lock_expiry

    def run_check(self, **over) -> None:
        t = dict(self.terms("02" + "11" * 32, self.my_pub), swap_id="0123456789abcdef",
                 seller_pouw=self.seller, buyer_pouw=self.me)
        t.update(over)
        from haruhi_swap.protocol import SwapTerms

        self.hrh_lock = {"confirmed": True, "locked_height": 90, "state": "open", "hash_hex": t["hash_hex"],
                         "to_address": t["buyer_pouw"], "from_address": t["seller_pouw"], "atoms": t["pouw_atoms"],
                         "expiry_height": self.seller_lock_expiry(SwapTerms(**t), 100)}
        path = cli.SWAPS / "terms.json"
        path.write_text(json.dumps({"send_to_buyer": {"terms": t, "lock_id": "L1"}}))
        args = argparse.Namespace(terms=str(path), lock_id="L1", chain="http://hrh", wallet=self.wallet, label="me")
        with mock.patch("builtins.print"):
            cli.buyer_check(args)

    def test_my_own_terms_pass(self) -> None:
        self.run_check()
        self.assertTrue(cli._state_path("0123456789abcdef", "buyer").exists())

    def test_someone_elses_hrh_address_is_refused(self) -> None:
        with self.assertRaisesRegex(SystemExit, "not your address"):
            self.run_check(buyer_pouw=self.thief)

    def test_a_refund_key_i_do_not_hold_is_refused(self) -> None:
        with self.assertRaisesRegex(SystemExit, "not one of yours"):
            self.run_check(buyer_btc_pubkey="03" + "33" * 32)

    def test_a_second_run_keeps_the_first_lock_address(self) -> None:
        # A re-run would pick a new locktime (a new address and script) and drop the
        # funding record, stranding BTC already sent to the first address.
        self.run_check()
        path = cli._state_path("0123456789abcdef", "buyer")
        first = json.loads(path.read_text())
        first["funding"] = [{"txid": "aa" * 32, "vout": 0}]
        path.write_text(json.dumps(first))
        with mock.patch.object(cli.time, "time", return_value=self.now + 600), \
                self.assertRaisesRegex(SystemExit, "already ran"):
            self.run_check()
        self.assertEqual(json.loads(path.read_text()), first)


class FeeTests(unittest.TestCase):
    """What a swap transaction pays comes from the chain, which refuses less."""

    def fee(self, pending: dict) -> int:
        with mock.patch.object(cli, "_chain", lambda _url, path: pending if path == "/work/pending" else None):
            return cli._fee("http://hrh")

    def test_the_fee_is_what_the_chain_asks(self) -> None:
        self.assertEqual(self.fee({"transfer_fee_atoms": 1_200_000, "min_tx_fee_atoms": 1000}), 1_200_000)

    def test_an_older_chain_without_fees_by_size(self) -> None:
        self.assertEqual(self.fee({"min_tx_fee_atoms": 1000}), 1000)
        self.assertEqual(self.fee({}), 1000)

    def test_an_amount_the_claim_fee_would_eat_is_refused(self) -> None:
        from haruhi_swap.protocol import SwapCheckFailed, SwapTerms, validate_terms

        terms = SwapTerms(swap_id="0" * 16, pouw_atoms=1_200_000, btc_sats=50_000, seller_pouw="a", buyer_pouw="b",
                          seller_btc_pubkey="02" + "11" * 32, buyer_btc_pubkey="02" + "22" * 32, hash_hex="ab" * 32,
                          btc_timeout_s=6 * 3600, btc_network="signet")
        with self.assertRaisesRegex(SwapCheckFailed, "more than 1200000"):
            validate_terms(terms, 1_200_000)


if __name__ == "__main__":
    unittest.main()
