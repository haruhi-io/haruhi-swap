"""Encrypted swap state and BTC key files (haruhi_swap/statefile.py)."""

from __future__ import annotations

import argparse
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from haruhi_wallet import keyfile

from haruhi_swap import cli, statefile

FAST = mock.patch.object(keyfile, "SCRYPT_N", 2**14)  # tests only: the minimum the reader accepts
PW = "correct horse battery"
STATE = {"role": "seller", "terms": {"swap_id": "s1", "btc_network": "signet"}, "secret_hex": "ab" * 32}


class StatefileCase(unittest.TestCase):
    def setUp(self) -> None:
        FAST.start()
        self.addCleanup(FAST.stop)
        self.dir = Path(tempfile.mkdtemp())
        self.pwfile = self.dir / "pass"
        self.pwfile.write_text(PW + "\n")
        env = mock.patch.dict(os.environ, {"NETWORK": "testnet"})
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop(keyfile.ENV_FILE, None)
        # No terminal: a prompt answers nothing unless a test says otherwise.
        self.prompt = mock.patch.object(keyfile, "prompt_passphrase", return_value=None)
        self.prompted = self.prompt.start()
        self.addCleanup(self.prompt.stop)
        statefile._reset()
        self.addCleanup(statefile._reset)

    def with_pass(self, path: Path | None = None):
        statefile._reset()
        return mock.patch.dict(os.environ, {keyfile.ENV_FILE: str(path or self.pwfile)})

    def raw(self, path: Path) -> dict:
        return json.loads(path.read_text())


class ReadWriteTests(StatefileCase):
    def test_no_passphrase_on_a_test_network_stays_plaintext_and_owner_only(self) -> None:
        path = self.dir / "s1.seller.json"
        statefile.write(path, STATE, btc_network="signet")
        self.assertEqual(self.raw(path), STATE)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(statefile.read(path), STATE)

    def test_with_a_passphrase_the_file_is_sealed_and_reopens(self) -> None:
        path = self.dir / "s1.seller.json"
        with self.with_pass():
            statefile.write(path, STATE, btc_network="signet")
            self.assertTrue(keyfile.is_sealed(self.raw(path)))
            self.assertNotIn(STATE["secret_hex"], path.read_text())
            statefile._reset()
            self.assertEqual(statefile.read(path), STATE)

    def test_a_plaintext_file_is_sealed_on_its_next_save(self) -> None:
        path = self.dir / "s1.seller.json"
        statefile.write(path, STATE, btc_network="signet")
        with self.with_pass():
            statefile.write(path, {**STATE, "revealed": True}, btc_network="signet")
            self.assertTrue(keyfile.is_sealed(self.raw(path)))
            self.assertTrue(statefile.read(path)["revealed"])

    def test_a_sealed_file_is_never_rewritten_in_plaintext(self) -> None:
        path = self.dir / "s1.seller.json"
        with self.with_pass():
            statefile.write(path, STATE, btc_network="signet")
        statefile._reset()
        with self.assertRaises(keyfile.KeyfileError):
            statefile.write(path, STATE, btc_network="signet")
        self.assertTrue(keyfile.is_sealed(self.raw(path)))

    def test_bitcoin_mainnet_refuses_plaintext(self) -> None:
        path = self.dir / "k.json"
        with self.assertRaisesRegex(keyfile.KeyfileError, "real money"):
            statefile.write(path, {"priv_hex": "11" * 32}, btc_network="mainnet")
        self.assertFalse(path.exists())

    def test_haruhi_mainnet_refuses_plaintext(self) -> None:
        path = self.dir / "s1.seller.json"
        with mock.patch.dict(os.environ, {"NETWORK": "mainnet"}):
            with self.assertRaises(keyfile.KeyfileError):
                statefile.write(path, STATE, btc_network="signet")
        self.assertFalse(path.exists())

    def test_bitcoin_mainnet_asks_once_per_run(self) -> None:
        self.prompted.return_value = PW
        a, b = self.dir / "a.json", self.dir / "b.json"
        statefile.write(a, {"priv_hex": "11" * 32}, btc_network="mainnet")
        statefile.write(b, {"priv_hex": "22" * 32}, btc_network="mainnet")
        self.assertEqual(self.prompted.call_count, 1)
        self.assertTrue(keyfile.is_sealed(self.raw(a)) and keyfile.is_sealed(self.raw(b)))
        self.assertEqual(statefile.read(b)["priv_hex"], "22" * 32)

    def test_sealed_file_without_passphrase_or_with_the_wrong_one(self) -> None:
        path = self.dir / "s1.seller.json"
        with self.with_pass():
            statefile.write(path, STATE, btc_network="signet")
        statefile._reset()
        with self.assertRaisesRegex(keyfile.KeyfileError, "encrypted"):
            statefile.read(path)
        wrong = self.dir / "wrong"
        wrong.write_text("not the passphrase")
        with self.with_pass(wrong):
            with self.assertRaisesRegex(keyfile.KeyfileError, "wrong passphrase"):
                statefile.read(path)


class EncryptAllTests(StatefileCase):
    def setUp(self) -> None:
        super().setUp()
        self.seller = self.dir / "s1.seller.json"
        self.buyer = self.dir / "s2.buyer.json"
        self.key = self.dir / "keys" / "02aa.json"
        self.terms = self.dir / "terms.json"
        statefile.write(self.seller, STATE, btc_network="signet")
        statefile.write(self.buyer, {"role": "buyer"}, btc_network="signet")
        statefile.write(self.key, {"priv_hex": "11" * 32}, btc_network="signet")
        self.terms.write_text('{"terms": {}}')

    def test_seals_state_and_key_files_only(self) -> None:
        with self.with_pass():
            written = statefile.encrypt_all(self.dir)
            self.assertEqual(sorted(written), sorted([self.seller, self.buyer, self.key]))
            for p in written:
                self.assertTrue(keyfile.is_sealed(self.raw(p)))
            self.assertEqual(self.raw(self.terms), {"terms": {}})
            statefile._reset()
            self.assertEqual(statefile.encrypt_all(self.dir), [])  # nothing left to seal
            self.assertEqual(statefile.read(self.key)["priv_hex"], "11" * 32)

    def test_new_passphrase_reseals_everything(self) -> None:
        with self.with_pass():
            statefile.encrypt_all(self.dir)
            statefile._reset()
            statefile.encrypt_all(self.dir, "another long passphrase")
        newfile = self.dir / "new"
        newfile.write_text("another long passphrase")
        with self.with_pass(newfile):
            self.assertEqual(statefile.read(self.seller), STATE)
        with self.with_pass():
            with self.assertRaises(keyfile.KeyfileError):
                statefile.read(self.seller)

    def test_short_passphrase_touches_nothing(self) -> None:
        with self.assertRaises(keyfile.KeyfileError):
            statefile.encrypt_all(self.dir, "short")
        self.assertEqual(self.raw(self.seller), STATE)


class CliTests(StatefileCase):
    def setUp(self) -> None:
        super().setUp()
        for name, value in {"SWAPS": self.dir, "KEYS": self.dir / "keys"}.items():
            p = mock.patch.object(cli, name, value)
            p.start()
            self.addCleanup(p.stop)

    def test_save_still_refuses_to_drop_the_secret_from_a_sealed_file(self) -> None:
        with self.with_pass():
            cli._save(dict(STATE))
            statefile._reset()
            with self.assertRaisesRegex(SystemExit, "secret_hex"):
                cli._save({**STATE, "secret_hex": "cd" * 32})
            self.assertEqual(cli._load("s1", "seller"), STATE)

    def test_btc_key_is_sealed_and_found_again(self) -> None:
        with self.with_pass(), mock.patch("sys.stdout"), mock.patch("sys.stderr"):
            cli.btc_key(argparse.Namespace(network="signet"))
            (path,) = (self.dir / "keys").glob("*.json")
            self.assertTrue(keyfile.is_sealed(self.raw(path)))
            statefile._reset()
            self.assertEqual(len(cli._key_for(path.stem)), 64)

    def test_btc_key_on_bitcoin_mainnet_without_passphrase_is_refused(self) -> None:
        with self.assertRaisesRegex(SystemExit, "real money"), mock.patch("sys.stdout"):
            cli.btc_key(argparse.Namespace(network="mainnet"))
        self.assertEqual(list((self.dir / "keys").glob("*.json")), [])


if __name__ == "__main__":
    unittest.main()
