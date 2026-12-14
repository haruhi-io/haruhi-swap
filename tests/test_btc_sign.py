"""BTC claim/refund signing (needs embit; skipped without it)."""

from __future__ import annotations

import hashlib
import secrets
import unittest

import importlib.util

HAVE_EMBIT = importlib.util.find_spec("embit") is not None


@unittest.skipUnless(HAVE_EMBIT, "embit not installed (pip install .)")
class BtcSignTests(unittest.TestCase):
    def setUp(self) -> None:
        from haruhi_swap import btc, btc_sign

        self.btc, self.sign = btc, btc_sign
        self.sp, self.spub = btc_sign.new_key()
        self.bp, self.bpub = btc_sign.new_key()
        self.secret = secrets.token_bytes(32)
        self.h = hashlib.sha256(self.secret).hexdigest()
        self.locktime = 1_800_000_000
        self.script = btc.htlc_script(self.h, self.spub, self.bpub, self.locktime)
        self.utxos = [btc_sign.Utxo("ab" * 32, 1, 60_000), btc_sign.Utxo("cd" * 32, 0, 40_000)]
        self.dest = btc.p2wsh_address(b"\x51", "testnet")

    def test_two_independent_encoders_agree_on_the_address(self) -> None:
        for net in ("testnet", "mainnet", "signet"):
            self.assertEqual(self.btc.p2wsh_address(self.script, net),
                             self.sign.embit_p2wsh_address(self.script, net))

    def test_claim_is_signed_by_seller_and_publishes_the_secret(self) -> None:
        tx = self.sign.build_claim(self.utxos, self.script, self.sp, self.secret, self.dest, fee_rate=3)
        self.assertEqual(tx.locktime, 0)
        for i, u in enumerate(self.utxos):
            self.assertTrue(self.sign.verify_input_signature(tx, i, self.script, u.value))
            items = tx.vin[i].witness.items
            self.assertEqual(items[1:], [self.secret, b"\x01", self.script])
        fee = 100_000 - tx.vout[0].value
        self.assertGreaterEqual(fee, 3 * self.sign._vsize(tx) - 3)
        # The buyer's tool can read the secret back out of this exact transaction.
        esplora_like = {"vin": [{"witness": [w.hex() for w in v.witness.items]} for v in tx.vin]}
        self.assertEqual(self.btc.find_secret_in_tx(esplora_like, self.h), self.secret)

    def test_refund_uses_locktime_and_buyer_key(self) -> None:
        tx = self.sign.build_refund(self.utxos, self.script, self.bp, self.locktime, self.dest)
        self.assertEqual(tx.locktime, self.locktime)
        self.assertTrue(all(i.sequence == 0xFFFFFFFD for i in tx.vin))  # locktime counts, replaceable
        self.assertEqual(tx.vin[0].witness.items[1], b"")  # ELSE branch
        self.assertTrue(self.sign.verify_input_signature(tx, 0, self.script, 60_000))

    def test_wrong_key_does_not_verify(self) -> None:
        # Buyer's key on the claim branch: the script expects the seller's key there.
        tx = self.sign.build_claim(self.utxos, self.script, self.bp, self.secret, self.dest)
        self.assertFalse(self.sign.verify_input_signature(tx, 0, self.script, 60_000))

    def test_refuses_dust_and_bad_secret(self) -> None:
        tiny = [self.sign.Utxo("ab" * 32, 0, 700)]
        with self.assertRaises(ValueError):
            self.sign.build_claim(tiny, self.script, self.sp, self.secret, self.dest, fee_rate=5)
        with self.assertRaises(ValueError):
            self.sign.build_claim(self.utxos, self.script, self.sp, b"short", self.dest)

    def test_small_input_is_not_refused_by_the_draft_fee(self) -> None:
        # 1,400 sats at 1 sat/vB leaves ~1,250 after the fee; the old 1,000-sat draft called it dust.
        small = [self.sign.Utxo("ab" * 32, 0, 1_400)]
        tx = self.sign.build_claim(small, self.script, self.sp, self.secret, self.dest, fee_rate=1)
        self.assertGreater(tx.vout[0].value, self.sign.DUST_SATS)

    def test_non_minimal_true_selector_still_checks_the_seller_key(self) -> None:
        tx = self.sign.build_claim(self.utxos, self.script, self.sp, self.secret, self.dest)
        items = tx.vin[0].witness.items
        for sel in (b"\x02", b"\x01\x00", b"\x00\x80\x01"):
            tx.vin[0].witness.items = [items[0], items[1], sel, items[3]]
            self.assertTrue(self.sign.verify_input_signature(tx, 0, self.script, 60_000), sel)
        for sel in (b"", b"\x00", b"\x80", b"\x00\x00", b"\x00\x80"):
            self.assertFalse(self.sign._script_true(sel), sel)

    def test_claim_is_replaceable(self) -> None:
        # Not 0xFFFFFFFF: a claim stuck in the mempool after the secret is out must be fee-bumpable.
        tx = self.sign.build_claim(self.utxos, self.script, self.sp, self.secret, self.dest)
        self.assertTrue(all(i.sequence == 0xFFFFFFFD for i in tx.vin))

    def test_dust_inputs_are_left_out(self) -> None:
        # 30 x 334-sat outputs next to the real one: at 5 sat/vB each costs ~480 sats to spend.
        dust = [self.sign.Utxo(f"{i:064x}", 0, 334) for i in range(30)]
        real = self.sign.Utxo("ab" * 32, 1, 60_000)
        tx = self.sign.build_claim([real, *dust], self.script, self.sp, self.secret, self.dest, fee_rate=5)
        self.assertEqual(len(tx.vin), 1)
        self.assertGreater(tx.vout[0].value, 59_000)
        two = self.sign.build_claim(self.utxos, self.script, self.sp, self.secret, self.dest)
        one = self.sign.build_claim(self.utxos[:1], self.script, self.sp, self.secret, self.dest)
        size = self.sign.input_vsize(self.script, [self.secret, b"\x01"])
        # A real input's weight; the estimate assumes the longest signature, so it never comes in under.
        self.assertIn(size - (self.sign._vsize(two) - self.sign._vsize(one)), range(0, 3))
        with self.assertRaises(ValueError):
            self.sign.build_refund(dust, self.script, self.bp, self.locktime, self.dest, fee_rate=5)

    def test_roundtrip_serialization(self) -> None:
        from embit.transaction import Transaction

        tx = self.sign.build_claim(self.utxos, self.script, self.sp, self.secret, self.dest)
        self.assertEqual(Transaction.parse(tx.serialize()).serialize(), tx.serialize())


@unittest.skipUnless(HAVE_EMBIT, "embit not installed (pip install .)")
class LibsecpGuardTests(unittest.TestCase):
    def test_this_install_signs_through_libsecp256k1(self) -> None:
        from haruhi_swap import btc_sign

        btc_sign.require_libsecp256k1()

    def test_pure_python_fallback_is_refused(self) -> None:
        from unittest import mock

        from embit.util import py_secp256k1
        from haruhi_swap import btc, btc_sign

        sp, spub = btc_sign.new_key()
        _bp, bpub = btc_sign.new_key()
        h = hashlib.sha256(b"s" * 32).hexdigest()
        script = btc.htlc_script(h, spub, bpub, 1_800_000_000)
        utxos = [btc_sign.Utxo("ab" * 32, 1, 60_000)]
        dest = btc.p2wsh_address(b"\x51", "testnet")
        with mock.patch.object(btc_sign._secp_backend, "ecdsa_sign", py_secp256k1.ecdsa_sign):
            with self.assertRaisesRegex(RuntimeError, "not libsecp256k1"):
                btc_sign.new_key()
            with self.assertRaisesRegex(RuntimeError, "not libsecp256k1"):
                btc_sign.pubkey_of(sp)
            with self.assertRaisesRegex(RuntimeError, "not libsecp256k1"):
                btc_sign.build_claim(utxos, script, sp, b"s" * 32, dest)
            with self.assertRaisesRegex(RuntimeError, "not libsecp256k1"):
                btc_sign.build_refund(utxos, script, sp, 1_800_000_000, dest)


if __name__ == "__main__":
    unittest.main()
