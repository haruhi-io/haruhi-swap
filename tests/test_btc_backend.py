"""Bitcoin Core backend for the swap tool (fake RPC with Core's response shapes)."""

from __future__ import annotations

import hashlib
import os
import unittest
from unittest import mock

import httpx

from haruhi_swap import btc

ADDR = "tb1qexampleaddress"
SECRET = b"\x42" * 32
H = hashlib.sha256(SECRET).hexdigest()


class FakeCore(btc.CoreRpc):
    def __init__(self) -> None:
        super().__init__("http://fake", "signet")
        self.mempool: dict[str, dict] = {}
        self.blocks: list[dict] = []  # oldest first
        self.unspents: list[dict] = []
        self.read: list[str] = []

    def _rpc(self, method, *params):
        if method == "getblockcount":
            return 100
        if method == "scantxoutset":
            assert params[1] == [f"addr({ADDR})"]
            return {"unspents": self.unspents}
        if method == "getrawmempool":
            return list(self.mempool)
        if method == "getrawtransaction":
            return self.mempool[params[0]]
        if method == "getbestblockhash":
            return self.blocks[-1]["hash"]
        if method == "getblock":
            self.read.append(params[0])
            return next(b for b in self.blocks if b["hash"] == params[0])
        raise AssertionError(method)


class FakeEsplora(btc.Esplora):
    """Esplora with canned responses: path -> JSON. A missing path is an HTTP error."""

    def __init__(self, routes: dict | None = None) -> None:
        super().__init__("signet", base_url="http://fake")
        self.routes: dict = routes or {}
        self.sent: list[str] = []
        self.calls: list[str] = []

    def _get(self, path: str):
        self.calls.append(path)
        if path not in self.routes:
            raise httpx.HTTPError(f"404 {path}")
        return self.routes[path]

    def broadcast(self, raw_hex: str) -> str:
        self.sent.append(raw_hex)
        return f"txid{len(self.sent)}"


def claim_json(txid: str = "c" * 64) -> dict:
    return {"txid": txid, "vin": [{"witness": ["30" * 71, SECRET.hex(), "01", "63"]}]}


def dust_txs(n: int) -> list[dict]:
    return [{"txid": f"{i:064x}", "vin": [{"witness": ["30" * 71, "02" * 33]}]} for i in range(n)]


class EsploraRevealedSecretTests(unittest.TestCase):
    """A seller who claimed the BTC must not be able to hide the secret from the buyer's tool."""

    def test_claim_behind_25_dust_payments_is_still_found(self) -> None:
        # Esplora pages confirmed history 25 at a time, newest first. The seller
        # claims, then sends 25 dust payments to the lock address: the claim is
        # on page 2. Reading page 1 only reported "not claimed yet".
        page1 = dust_txs(25)
        es = FakeEsplora({
            f"/address/{ADDR}/txs/mempool": [],
            f"/address/{ADDR}/txs/chain": page1,
            f"/address/{ADDR}/txs/chain/{page1[-1]['txid']}": [claim_json()],
        })
        self.assertEqual(es.revealed_secret(ADDR, H), SECRET)

    def test_secret_found_whatever_the_hash_case(self) -> None:
        self.assertEqual(btc.find_secret_in_tx(claim_json(), H.upper()), SECRET)

    def test_known_funding_outpoint_finds_the_claim_directly(self) -> None:
        es = FakeEsplora({
            "/tx/" + "f" * 64 + "/outspend/0": {"spent": True, "txid": "c" * 64, "status": {"confirmed": True}},
            "/tx/" + "c" * 64: claim_json(),
        })
        self.assertEqual(es.revealed_secret(ADDR, H, [{"txid": "f" * 64, "vout": 0}]), SECRET)
        self.assertFalse(any("/address/" in c for c in es.calls))  # no history scan needed

    def test_unclaimed_history_ends_with_none(self) -> None:
        es = FakeEsplora({f"/address/{ADDR}/txs/mempool": dust_txs(3),
                          f"/address/{ADDR}/txs/chain": dust_txs(4)})
        self.assertIsNone(es.revealed_secret(ADDR, H, [{"txid": "f" * 64, "vout": 0}]))  # outspend 404 -> history

    def test_history_too_long_fails_loudly_instead_of_saying_unclaimed(self) -> None:
        page = dust_txs(25)
        es = FakeEsplora({f"/address/{ADDR}/txs/mempool": [], f"/address/{ADDR}/txs/chain": page,
                          f"/address/{ADDR}/txs/chain/{page[-1]['txid']}": page})
        es.MAX_HISTORY_PAGES = 3
        with self.assertRaises(RuntimeError):
            es.revealed_secret(ADDR, H)

    def test_fee_estimate_and_spend_status(self) -> None:
        es = FakeEsplora({"/fee-estimates": {"1": 30.5, "2": 21.25, "6": 8.0},
                          "/tx/" + "a" * 64 + "/outspend/1": {"spent": True, "txid": "b" * 64,
                                                              "status": {"confirmed": False}}})
        self.assertEqual(es.fee_estimate(), 21.25)
        self.assertEqual(es.spend_status("a" * 64, 1), {"spent": True, "txid": "b" * 64, "confirmed": False})
        self.assertIsNone(FakeEsplora().fee_estimate())  # no estimate -> caller falls back


class CoreRpcTests(unittest.TestCase):
    def test_lock_status_confirmed_and_mempool(self) -> None:
        core = FakeCore()
        core.unspents = [{"txid": "a" * 64, "vout": 0, "amount": 0.001, "height": 98}]
        core.mempool["b" * 64] = {"txid": "b" * 64, "vin": [],
                                  "vout": [{"n": 1, "value": 0.0005, "scriptPubKey": {"address": ADDR}}]}
        s = core.lock_status(ADDR)
        self.assertEqual(s.funded_sats, 150_000)
        self.assertEqual(s.confirmations, 0)  # least-confirmed output is still in the mempool
        core.mempool.clear()
        self.assertEqual(core.lock_status(ADDR).confirmations, 3)

    def test_secret_found_in_mempool_then_in_blocks(self) -> None:
        core = FakeCore()
        claim = {"txid": "c" * 64, "vin": [{"txinwitness": ["30" * 70, SECRET.hex(), "01", "63"]}], "vout": []}
        core.blocks = [{"hash": "h0", "tx": []}, {"hash": "h1", "previousblockhash": "h0", "tx": []}]
        self.assertIsNone(core.revealed_secret(ADDR, H))
        core.mempool["c" * 64] = claim
        self.assertEqual(core.revealed_secret(ADDR, H), SECRET)
        core.mempool.clear()
        core.blocks[0]["tx"] = [claim]  # now mined, one block back
        self.assertEqual(core.revealed_secret(ADDR, H), SECRET)

    def test_secret_found_after_more_than_scan_blocks_offline(self) -> None:
        # The buyer was offline for 3 days while the HRH chain stalled: the claim
        # is 432 blocks deep, past the old fixed 288-block window.
        core = FakeCore()
        claim = {"txid": "c" * 64, "vin": [{"txinwitness": ["30" * 70, SECRET.hex(), "01", "63"]}], "vout": []}
        core.blocks = [{"hash": f"h{i}", "height": 1000 + i, "tx": []} for i in range(440)]
        for i in range(1, 440):
            core.blocks[i]["previousblockhash"] = f"h{i - 1}"
        core.blocks[7]["tx"] = [claim]
        self.assertIsNone(core.revealed_secret(ADDR, H))  # no start height: only the last 288 blocks
        self.assertEqual(core.revealed_secret(ADDR, H, since_height=1005), SECRET)
        read = [b for b in core.blocks if b["hash"] in core.read]
        self.assertEqual(min(b["height"] for b in read), 1007)  # stopped at the claim

    def test_scan_stops_at_since_height(self) -> None:
        core = FakeCore()
        core.blocks = [{"hash": f"h{i}", "height": i, "tx": []} for i in range(20)]
        for i in range(1, 20):
            core.blocks[i]["previousblockhash"] = f"h{i - 1}"
        self.assertIsNone(core.revealed_secret(ADDR, H, since_height=15))
        self.assertEqual(sorted(core.read), sorted(f"h{i}" for i in range(14, 20)))  # 14 read, below the start


    def test_fee_estimate_and_spend_status(self) -> None:
        core = FakeCore()
        outs = {("a" * 64, 0, True): None, ("a" * 64, 0, False): {"value": 0.001}}
        def rpc(method, *params):
            if method == "estimatesmartfee":
                return {"feerate": 0.00012}  # BTC/kvB
            if method == "gettxout":
                return outs.get(params)
            raise AssertionError(method)
        core._rpc = rpc
        self.assertEqual(core.fee_estimate(), 12.0)
        self.assertEqual(core.spend_status("a" * 64, 0), {"spent": True, "confirmed": False, "txid": None})
        outs[("a" * 64, 0, False)] = None  # the spend is now in a block
        self.assertTrue(core.spend_status("a" * 64, 0)["confirmed"])


class BackendChoiceTests(unittest.TestCase):
    def test_forced_esplora(self) -> None:
        with mock.patch.dict(os.environ, {"BTC_BACKEND": "esplora"}):
            self.assertIsInstance(btc.backend("signet"), btc.Esplora)

    def test_regtest_without_node_refuses(self) -> None:
        with mock.patch.dict(os.environ, {"BTC_BACKEND": "auto", "BTC_RPC_URL": "http://u:p@127.0.0.1:1"}):
            with self.assertRaises(RuntimeError):
                btc.backend("regtest")

    def test_dead_node_falls_back_to_esplora_unless_forced(self) -> None:
        env = {"BTC_BACKEND": "auto", "BTC_RPC_URL": "http://u:p@127.0.0.1:1"}
        with mock.patch.dict(os.environ, env):
            self.assertIsInstance(btc.backend("signet"), btc.Esplora)
        with mock.patch.dict(os.environ, {**env, "BTC_BACKEND": "core"}):
            with self.assertRaises(RuntimeError):
                btc.backend("signet")


if __name__ == "__main__":
    unittest.main()
