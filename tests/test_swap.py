"""Swap protocol safety checks and the BTC HTLC script."""

from __future__ import annotations

import hashlib
import tempfile
import time
import unittest
from pathlib import Path

from haruhi_swap import btc
from haruhi_swap.protocol import (
    BUYER_CLAIM_MARGIN_BLOCKS,
    SwapCheckFailed,
    SwapTerms,
    check_buyer_btc_lock,
    check_can_claim_pouw,
    check_can_release_pouw,
    check_claim_bump,
    check_seller_lock,
    claim_fee_rate,
    new_secret,
    select_funding,
    seller_lock_expiry,
)
from haruhi_wallet.store import WalletStore

SELLER_BTC = "02" + "11" * 32
BUYER_BTC = "03" + "22" * 32


def terms(seller: str, buyer: str, h: str, **kw) -> SwapTerms:
    base = dict(swap_id="0123456789abcdef", pouw_atoms=5 * 10**8, btc_sats=50_000, seller_pouw=seller, buyer_pouw=buyer,
                seller_btc_pubkey=SELLER_BTC, buyer_btc_pubkey=BUYER_BTC, hash_hex=h)
    base.update(kw)
    return SwapTerms(**base)


class ProtocolTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        s = WalletStore(Path(self.tmp.name) / "w.json")
        self.seller, self.buyer, self.other = (s.create(x).address for x in ("seller", "buyer", "other"))
        self.secret, self.h = new_secret()
        self.t = terms(self.seller, self.buyer, self.h)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def lock(self, height=100, **kw) -> dict:
        rec = {"confirmed": True, "locked_height": height - 1, "state": "open", "hash_hex": self.h,
               "to_address": self.buyer, "from_address": self.seller, "atoms": self.t.pouw_atoms,
               "expiry_height": seller_lock_expiry(self.t, height)}
        rec.update(kw)
        return rec

    def test_terms_refuse_values_the_two_chains_could_read_differently(self) -> None:
        # Round-2 review (2026-12-13): each of these passed validate_terms before.
        bad = {
            "buyer_pouw": self.buyer.upper(),  # a second spelling: the HRH would land in another account
            "seller_pouw": self.seller.upper(),
            "pouw_atoms": 1000,  # the claim's 1,000-atom fee must leave something
            "buyer_btc_pubkey": "03" + "AB" * 32,  # uppercase hex names a key file that does not exist
            "swap_id": "../../etc/x",  # names the state file
            "btc_network": "bitcoin",  # not one swap.btc knows
        }
        for field, value in bad.items():
            with self.subTest(field=field), self.assertRaises(SwapCheckFailed):
                check_seller_lock(terms(self.seller, self.buyer, self.h, **{field: value}), self.lock(), 100)
        check_seller_lock(terms(self.seller, self.buyer, self.h, pouw_atoms=1001), {**self.lock(), "atoms": 1001}, 100)

    def test_uppercase_hash_stops_the_buyer_before_funding(self) -> None:
        # Uppercase terms and lock agree with each other and open the BTC script,
        # but the HRH chain could never accept the secret: the buyer's BTC would be lost.
        upper = terms(self.seller, self.buyer, self.h.upper())
        with self.assertRaisesRegex(SwapCheckFailed, "lowercase"):
            check_seller_lock(upper, {**self.lock(), "hash_hex": self.h.upper()}, 100)

    def test_pouw_lock_outlives_btc_lock(self) -> None:
        # 6 h BTC timeout -> >= 360 + 360 + 60 blocks; each block >= 1 minute.
        self.assertGreaterEqual(seller_lock_expiry(self.t, 100) - 100, 6 * 60 + 6 * 60 + BUYER_CLAIM_MARGIN_BLOCKS)
        check_seller_lock(self.t, self.lock(), 100)

    def test_lock_still_valid_after_confirmation_delay(self) -> None:
        """Regression: a lock sent at height h and confirmed blocks later must still pass."""
        sent_at = 100
        rec = self.lock(height=sent_at)
        for delay in (1, 10, 30):
            check_seller_lock(self.t, {**rec, "locked_height": sent_at + delay}, sent_at + delay)

    def test_buyer_refuses_bad_locks(self) -> None:
        bad = {
            "unconfirmed": self.lock(confirmed=False),
            "wrong hash": self.lock(hash_hex="00" * 32),
            "pays someone else": self.lock(to_address=self.other),
            "short amount": self.lock(atoms=self.t.pouw_atoms - 1),
            "expires too soon": self.lock(expiry_height=100 + 30),
            "already claimed": self.lock(state="claimed"),
            "other seller": self.lock(from_address=self.other),
        }
        for name, rec in bad.items():
            with self.subTest(name), self.assertRaises(SwapCheckFailed):
                check_seller_lock(self.t, rec, 100)

    def test_seller_refuses_to_reveal_when_unsafe(self) -> None:
        now = time.time()
        ok = dict(funded_sats=50_000, confirmations=3, script_matches=True, locktime=int(now + 5 * 3600),
                  pouw_lock=self.lock(), current_height=100, now=now)
        check_buyer_btc_lock(self.t, **ok)
        for name, change in {
            "underfunded": {"funded_sats": 49_999},
            "unconfirmed": {"confirmations": 0},
            "wrong script": {"script_matches": False},
            "buyer can refund soon": {"locktime": int(now + 1800)},
            "pouw lock expired": {"current_height": 10**6},
        }.items():
            with self.subTest(name), self.assertRaises(SwapCheckFailed):
                check_buyer_btc_lock(self.t, **{**ok, **change})

    def test_seller_keeps_three_hours_before_the_refund(self) -> None:
        # Median time trails the clock by ~1 h, so 3 h before the locktime leaves the
        # claim ~4 h (~24 blocks) to confirm before the refund can replace it. The
        # buyer picks the locktime, so this is the seller's only timing check.
        now = float(int(time.time()))

        def check(hours_left: float) -> None:
            check_buyer_btc_lock(self.t, funded_sats=50_000, confirmations=3, script_matches=True,
                                 locktime=int(now + hours_left * 3600), pouw_lock=self.lock(),
                                 current_height=100, now=now)

        check(3)
        for hours_left in (2.99, 2.5, 2):
            with self.subTest(hours_left), self.assertRaises(SwapCheckFailed):
                check(hours_left)

    def test_btc_timeout_is_at_least_five_hours(self) -> None:
        # Below 5 h the 3 h claim margin leaves too little time to confirm the funding and reveal.
        check_seller_lock(terms(self.seller, self.buyer, self.h, btc_timeout_s=5 * 3600),
                          self.lock(expiry_height=10**6), 100)
        with self.assertRaisesRegex(SwapCheckFailed, "at least 5 h"):
            check_seller_lock(terms(self.seller, self.buyer, self.h, btc_timeout_s=5 * 3600 - 1),
                              self.lock(expiry_height=10**6), 100)

    def test_buyer_claim_checks_secret(self) -> None:
        self.assertEqual(check_can_claim_pouw(self.t, self.lock(), self.secret, 100), [])
        with self.assertRaises(SwapCheckFailed):
            check_can_claim_pouw(self.t, self.lock(), b"\x00" * 32, 100)
        late = check_can_claim_pouw(self.t, self.lock(), self.secret, self.lock()["expiry_height"] - 5)
        self.assertTrue(late)  # warns: claim immediately

    def test_release_only_when_no_btc_is_locked(self) -> None:
        check_can_release_pouw(self.lock(), btc_funded_sats=0)
        with self.assertRaises(SwapCheckFailed):
            check_can_release_pouw(self.lock(), btc_funded_sats=50_000)  # seller could still claim it
        with self.assertRaises(SwapCheckFailed):
            check_can_release_pouw(self.lock(), btc_funded_sats=None)  # unknown: needs confirmation
        check_can_release_pouw(self.lock(), btc_funded_sats=None, confirmed_no_btc=True)
        with self.assertRaises(SwapCheckFailed):
            check_can_release_pouw(self.lock(state="claimed"), btc_funded_sats=0)

    def test_terms_sanity(self) -> None:
        for kw in ({"btc_sats": 500}, {"btc_timeout_s": 600}, {"buyer_pouw": self.seller},
                   {"buyer_btc_pubkey": SELLER_BTC}, {"seller_btc_pubkey": "04" + "00" * 64}):
            with self.subTest(kw), self.assertRaises(SwapCheckFailed):
                check_seller_lock(terms(self.seller, self.buyer, self.h, **kw), self.lock(), 100)


class SwapStateFileTests(unittest.TestCase):
    """Regression: the buyer's state overwrote the seller's secret on a shared machine."""

    def test_roles_do_not_collide_and_secret_is_protected(self) -> None:
        from haruhi_swap import cli

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            old = cli.SWAPS
            cli.SWAPS = Path(d)
            try:
                t = {"swap_id": "abc"}
                cli._save({"role": "seller", "terms": t, "secret_hex": "11" * 32})
                cli._save({"role": "buyer", "terms": t, "locktime": 1})
                self.assertEqual(cli._load("abc", "seller")["secret_hex"], "11" * 32)
                with self.assertRaises(SystemExit):
                    cli._save({"role": "seller", "terms": t})  # would drop the secret
            finally:
                cli.SWAPS = old


class BtcScriptTests(unittest.TestCase):
    def test_bip173_p2wsh_vectors(self) -> None:
        s = bytes.fromhex("210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac")
        self.assertEqual(btc.p2wsh_address(s, "testnet"),
                         "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7")
        self.assertEqual(btc.p2wsh_address(s, "mainnet"),
                         "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3")

    def test_script_num(self) -> None:
        self.assertEqual(btc.script_num(32).hex(), "20")
        self.assertEqual(btc.script_num(128).hex(), "8000")
        self.assertEqual(btc.script_num(1_700_000_000).hex(), "00f15365")

    def test_htlc_script_layout(self) -> None:
        h = "ab" * 32
        s = btc.htlc_script(h, SELLER_BTC, BUYER_BTC, 1_700_000_000)
        expected = (
            "63" "82" "0120" "88" "a8" "20" + h + "88" "21" + SELLER_BTC
            + "67" "04" "00f15365" "b1" "75" "21" + BUYER_BTC + "68" "ac"
        )
        self.assertEqual(s.hex(), expected)
        with self.assertRaises(ValueError):
            btc.htlc_script(h, SELLER_BTC, BUYER_BTC, 800_000)  # block height, not a timestamp

    def test_any_change_to_terms_changes_the_address(self) -> None:
        t = terms("x", "y", "ab" * 32)
        a, _ = btc.swap_address(t, 1_700_000_000)
        self.assertTrue(a.startswith("tb1q"))
        self.assertNotEqual(a, btc.swap_address(t, 1_700_000_001)[0])
        t2 = terms("x", "y", "ac" * 32)
        self.assertNotEqual(a, btc.swap_address(t2, 1_700_000_000)[0])

    def test_secret_extracted_from_claim_witness(self) -> None:
        secret = b"\x07" * 32
        h = hashlib.sha256(secret).hexdigest()
        tx = {"vin": [{"witness": ["3044" + "00" * 68, secret.hex(), "01", "63" + "00" * 50]}]}
        self.assertEqual(btc.find_secret_in_tx(tx, h), secret)
        self.assertIsNone(btc.find_secret_in_tx({"vin": [{"witness": ["00" * 32]}]}, h))


def utxo(value: int, height: int | None, n: int = 0) -> dict:
    return {"txid": f"{n:064x}", "vout": 0, "value": value,
            "status": {"confirmed": True, "block_height": height} if height else {"confirmed": False}}


class FundingSelectionTests(unittest.TestCase):
    """What the seller counts as the buyer's BTC payment (tip at height 100, agreed 50,000 sats)."""

    def setUp(self) -> None:
        self.t = terms("haruhi1s", "haruhi1b", "ab" * 32)

    def test_one_confirmed_output_is_the_payment(self) -> None:
        self.assertEqual(select_funding(self.t, [utxo(50_000, 98)], 100), [utxo(50_000, 98)])

    def test_unconfirmed_dust_from_anyone_neither_blocks_nor_is_spent(self) -> None:
        # Anyone can keep an unconfirmed 330-sat output at the lock address; the
        # least-confirmed count used to sit at 0 and the seller could never claim.
        got = select_funding(self.t, [utxo(50_000, 90), utxo(330, None, 1), utxo(330, 99, 2)], 100)
        self.assertEqual([u["value"] for u in got], [50_000])

    def test_payment_split_into_dust_is_refused(self) -> None:
        # 152 x 330 sats passes a sum check but costs more to claim than it pays.
        split = [utxo(330, 90, i) for i in range(152)]
        with self.assertRaisesRegex(SwapCheckFailed, "one output"):
            select_funding(self.t, split, 100)

    def test_payment_must_be_confirmed(self) -> None:
        with self.assertRaisesRegex(SwapCheckFailed, "confirmations"):
            select_funding(self.t, [utxo(50_000, 100)], 100)
        with self.assertRaisesRegex(SwapCheckFailed, "agreed"):
            select_funding(self.t, [utxo(49_999, 50)], 100)


class ClaimFeeTests(unittest.TestCase):
    def test_reveal_never_pays_less_than_the_estimate(self) -> None:
        self.assertEqual(claim_fee_rate(2.0, 35.0), 35.0)
        self.assertEqual(claim_fee_rate(None, None), 2.0)
        self.assertEqual(claim_fee_rate(50.0, 35.0), 50.0)

    def test_replacement_pays_more(self) -> None:
        self.assertEqual(check_claim_bump(10.0, None, None), 12.5)
        self.assertEqual(check_claim_bump(10.0, None, 40.0), 40.0)
        self.assertEqual(check_claim_bump(10.0, 11.0, None), 11.0)
        with self.assertRaises(SwapCheckFailed):
            check_claim_bump(10.0, 10.5, None)


if __name__ == "__main__":
    unittest.main()
