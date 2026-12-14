"""Run the BTC side of an atomic swap against a real Bitcoin Core node (regtest).

Every transaction our code signs is handed to Bitcoin Core, which runs the
actual script interpreter and mempool policy. Scenarios:

  claim         seller claims with the secret -> accepted, mined, secret readable
  refund-early  buyer refunds before the locktime -> REJECTED by Bitcoin Core
  refund        buyer refunds after the locktime -> accepted, mined
  wrong-secret  claim with a different 32-byte secret -> REJECTED
  wrong-key     claim signed by the buyer's key -> REJECTED
  cheat-locktime refund with nLockTime below the script's -> REJECTED

Start a node first:  python scripts/bitcoin_core.py start regtest
Then:               python scripts/swap_regtest.py
"""

from __future__ import annotations

import hashlib
import os
import secrets
import sys
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from haruhi_swap import btc, btc_sign  # noqa: E402

def _default_rpc() -> str:
    """BTC_RPC, else the node started by `python scripts/bitcoin_core.py start regtest`."""
    if os.getenv("BTC_RPC"):
        return os.environ["BTC_RPC"]
    from bitcoin_core import rpc_url

    return rpc_url("regtest") or "http://swaptest:swaptest@127.0.0.1:18443"


RPC = _default_rpc()


class Node:
    def __init__(self, url: str, wallet: str | None = None) -> None:
        self.url = url.rstrip("/") + (f"/wallet/{wallet}" if wallet else "")

    def __call__(self, method: str, *params):
        r = httpx.post(self.url, json={"jsonrpc": "1.0", "id": "t", "method": method, "params": list(params)},
                       timeout=60)
        body = r.json()
        if body.get("error"):
            raise RuntimeError(f"{method}: {body['error']}")
        return body["result"]


node = Node(RPC)
results: list[tuple[str, bool, str]] = []


def record(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))
    print(f"  {'PASS' if ok else 'FAIL'}  {name:<15} {detail}")


def setup_wallet() -> tuple[Node, str]:
    if "swap" not in node("listwallets"):
        try:
            node("loadwallet", "swap")
        except RuntimeError:
            node("createwallet", "swap")
    w = Node(RPC, "swap")
    mine_to = w("getnewaddress")
    if w("getbalance") < 5:
        node("generatetoaddress", 101, mine_to)
    return w, mine_to


def lock(w: Node, mine_to: str, secret_hash: str, seller_pub: str, buyer_pub: str, locktime: int, sats: int):
    """Buyer funds the HTLC from a normal wallet, as any BTC wallet could."""
    script = btc.htlc_script(secret_hash, seller_pub, buyer_pub, locktime)
    address = btc.p2wsh_address(script, "regtest")
    assert address == btc_sign.embit_p2wsh_address(script, "regtest")
    txid = w("sendtoaddress", address, sats / 1e8)
    node("generatetoaddress", 2, mine_to)
    raw = node("getrawtransaction", txid, True)
    vout = next(o["n"] for o in raw["vout"] if o["scriptPubKey"].get("address") == address)
    return script, address, [btc_sign.Utxo(txid, vout, sats)]


def accepts(tx) -> tuple[bool, str]:
    res = node("testmempoolaccept", [tx.serialize().hex()])[0]
    return bool(res["allowed"]), res.get("reject-reason", "")


def main() -> int:
    info = node("getblockchaininfo")
    if info["chain"] != "regtest":
        raise SystemExit("refusing to run against a non-regtest node")
    print(f"Bitcoin Core {node('getnetworkinfo')['subversion']} on {info['chain']}")
    w, mine_to = setup_wallet()

    seller_priv, seller_pub = btc_sign.new_key()
    buyer_priv, buyer_pub = btc_sign.new_key()
    secret = secrets.token_bytes(32)
    h = hashlib.sha256(secret).hexdigest()
    mtp = node("getblockchaininfo")["mediantime"]
    seller_dest = w("getnewaddress")
    buyer_dest = w("getnewaddress")

    # --- claim path ---------------------------------------------------------
    script, address, utxos = lock(w, mine_to, h, seller_pub, buyer_pub, mtp + 6 * 3600, 500_000)

    bad = btc_sign.build_claim(utxos, script, seller_priv, secrets.token_bytes(32), seller_dest)
    ok, why = accepts(bad)
    record("wrong-secret", not ok, why)

    bad = btc_sign.build_claim(utxos, script, buyer_priv, secret, seller_dest)
    ok, why = accepts(bad)
    record("wrong-key", not ok, why)

    claim = btc_sign.build_claim(utxos, script, seller_priv, secret, seller_dest, fee_rate=2)
    ok, why = accepts(claim)
    if ok:
        txid = node("sendrawtransaction", claim.serialize().hex())
        node("generatetoaddress", 1, mine_to)
        conf = node("getrawtransaction", txid, True)
        witnesses = {"vin": [{"witness": v.get("txinwitness", [])} for v in conf["vin"]]}
        got = btc.find_secret_in_tx(witnesses, h)
        paid = next(o["value"] for o in conf["vout"] if o["scriptPubKey"].get("address") == seller_dest)
        record("claim", got == secret and conf.get("confirmations", 0) >= 1,
               f"mined {txid[:16]}..., seller got {paid:.8f} BTC, secret read back from chain")
    else:
        record("claim", False, why)

    # --- refund path --------------------------------------------------------
    mtp = node("getblockchaininfo")["mediantime"]
    locktime = mtp + 1200
    script, address, utxos = lock(w, mine_to, h, seller_pub, buyer_pub, locktime, 300_000)

    early = btc_sign.build_refund(utxos, script, buyer_priv, locktime, buyer_dest)
    ok, why = accepts(early)
    record("refund-early", not ok, why)

    # Advance chain time past the locktime: mock the clock, mine 11 blocks so the median moves.
    node("setmocktime", locktime + 600)
    node("generatetoaddress", 11, mine_to)

    cheat = btc_sign._build(utxos, script, buyer_priv, buyer_dest, 2.0, stack=[b""],
                            locktime=locktime - 100, sequence=0xFFFFFFFE)
    ok, why = accepts(cheat)
    record("cheat-locktime", not ok, why)

    refund = btc_sign.build_refund(utxos, script, buyer_priv, locktime, buyer_dest)
    ok, why = accepts(refund)
    if ok:
        txid = node("sendrawtransaction", refund.serialize().hex())
        node("generatetoaddress", 1, mine_to)
        conf = node("getrawtransaction", txid, True)
        record("refund", conf.get("confirmations", 0) >= 1, f"mined {txid[:16]}...")
    else:
        record("refund", False, why)
    node("setmocktime", 0)

    # --- funding from a one-time single-key wallet (how the CLI's btc-fund pays) ---
    fund_priv, fund_pub = btc_sign.new_key()
    fund_addr = btc_sign.p2wpkh_address(fund_pub, "regtest")
    ftxid = w("sendtoaddress", fund_addr, 0.002)
    node("generatetoaddress", 1, mine_to)
    raw = node("getrawtransaction", ftxid, True)
    fvout = next(o["n"] for o in raw["vout"] if o["scriptPubKey"].get("address") == fund_addr)
    htlc_addr = btc.p2wsh_address(script, "regtest")
    funding = btc_sign.build_funding([btc_sign.Utxo(ftxid, fvout, 200_000)], fund_priv, htlc_addr, 150_000, fund_addr)
    ok, why = accepts(funding)
    if ok:
        txid = node("sendrawtransaction", funding.serialize().hex())
        node("generatetoaddress", 1, mine_to)
        outs = node("getrawtransaction", txid, True)["vout"]
        record("fund-p2wpkh", any(o["scriptPubKey"].get("address") == htlc_addr and round(o["value"] * 1e8) == 150_000
                                  for o in outs), f"mined {txid[:16]}..., 150000 sats into the HTLC + change")
    else:
        record("fund-p2wpkh", False, why)

    failed = [n for n, ok, _ in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} passed" + (f"; FAILED: {failed}" if failed else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
