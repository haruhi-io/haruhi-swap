"""A complete cross-chain swap: HRH on the local testnet <-> BTC on Bitcoin Core regtest.

Uses the same protocol checks and signing code as `haruhi-swap`; only the
BTC data source differs (Bitcoin Core RPC instead of an Esplora API).

Needs: the HRH testnet running from a haruhi-coin-frontier checkout
(`python scripts/testnet.py up` there; set HARUHI_FRONTIER if it isn't at
../haruhi-coin-frontier) and a regtest bitcoind (see scripts/swap_regtest.py). Seller = testnet wallet label "miner",
buyer = label "swapbuyer" (created on first run).
"""

from __future__ import annotations

import subprocess
import sys
import os
import secrets
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from haruhi_swap import btc, btc_sign  # noqa: E402
from haruhi_swap.protocol import (  # noqa: E402
    SwapTerms,
    check_buyer_btc_lock,
    check_can_claim_pouw,
    check_seller_lock,
    new_secret,
    seller_lock_expiry,
)
from swap_regtest import Node, RPC, setup_wallet  # noqa: E402
from haruhi_swap.htlc import build_claim, build_lock  # noqa: E402
from haruhi_wallet.store import WalletStore  # noqa: E402

CHAIN = "http://127.0.0.1:8332"
FRONTIER = Path(os.environ.get("HARUHI_FRONTIER", ROOT.parent / "haruhi-coin-frontier")).resolve()
WALLET = FRONTIER / "data" / "testnet" / "wallet.json"


def chain(path: str, payload: dict | None = None) -> dict:
    r = httpx.post(f"{CHAIN}{path}", json=payload, timeout=15) if payload else httpx.get(f"{CHAIN}{path}", timeout=15)
    r.raise_for_status()
    return r.json()


def height() -> int:
    return chain("/health")["height"]


def mine_pouw_block() -> int:
    """HRH blocks need useful work: run one paid AI request through the testnet."""
    h0 = height()
    run = subprocess.run([sys.executable, str(FRONTIER / "scripts" / "testnet.py"), "check"], cwd=FRONTIER,
                         capture_output=True, text=True, timeout=300)
    if run.returncode:
        print("    !! testnet check failed, so no HRH block:", (run.stdout + run.stderr).strip().splitlines()[-1:])
    deadline = time.time() + 90
    while height() == h0 and time.time() < deadline:
        time.sleep(1)
    return height()


def step(n: int, who: str, text: str) -> None:
    print(f"[{n}] {who:<6} {text}")


def main() -> int:
    node = Node(RPC)
    if node("getblockchaininfo")["chain"] != "regtest":
        raise SystemExit("refusing: not a regtest node")
    w, mine_to = setup_wallet()
    store = WalletStore(WALLET)
    if "swapbuyer" not in {a.label for a in store.accounts}:
        store.create("swapbuyer")
    seller, buyer = store.get(label="miner").address, store.get(label="swapbuyer").address
    seller_btc_priv, seller_btc_pub = btc_sign.new_key()
    buyer_btc_priv, buyer_btc_pub = btc_sign.new_key()
    pouw_atoms, btc_sats = 3 * 10**8, 150_000

    # The two sides agree the terms between themselves (no board): amounts,
    # each other's HRH addresses and BTC public keys.
    swap_id = secrets.token_hex(8)
    step(0, "agree", f"swap {swap_id}: {pouw_atoms / 1e8:g} HRH for {btc_sats} sats")

    # 1. Seller: secret + HRH lock.
    secret, h = new_secret()
    terms = SwapTerms(swap_id=swap_id, pouw_atoms=pouw_atoms, btc_sats=btc_sats, seller_pouw=seller,
                      buyer_pouw=buyer, seller_btc_pubkey=seller_btc_pub, buyer_btc_pubkey=buyer_btc_pub,
                      hash_hex=h, btc_network="regtest")
    expiry = seller_lock_expiry(terms, height())
    nonce = chain(f"/wallet/nonce/{seller}")["next_nonce"]
    lock_tx = build_lock(keypair=store.keypair("miner"), from_address=seller, to_address=buyer, atoms=pouw_atoms,
                         hash_hex=h, expiry_height=expiry, nonce=nonce, fee_atoms=1000)
    chain("/htlc/lock", lock_tx.model_dump())
    step(1, "seller", f"locked {pouw_atoms / 1e8:g} HRH to buyer until height {expiry}; mining a HRH block...")
    step(1, "chain", f"HRH height now {mine_pouw_block()}")

    # 2. Buyer: verify the HRH lock, then fund BTC.
    check_seller_lock(terms, chain(f"/htlc/{lock_tx.txid}"), height())
    locktime = node("getblockchaininfo")["mediantime"] + terms.btc_timeout_s
    script = btc.htlc_script(h, seller_btc_pub, buyer_btc_pub, locktime)
    address = btc.p2wsh_address(script, "regtest")
    fund_txid = w("sendtoaddress", address, btc_sats / 1e8)
    node("generatetoaddress", 3, mine_to)
    step(2, "buyer", f"HRH lock checks out; funded {btc_sats} sats to {address[:22]}... (3 confirmations)")

    # 3. Seller: verify the BTC lock, then claim it (reveals the secret).
    raw = node("getrawtransaction", fund_txid, True)
    out = next(o for o in raw["vout"] if o["scriptPubKey"].get("address") == address)
    check_buyer_btc_lock(terms, funded_sats=round(out["value"] * 1e8), confirmations=raw["confirmations"],
                         script_matches=True, locktime=locktime, pouw_lock=chain(f"/htlc/{lock_tx.txid}"),
                         current_height=height(), now=node("getblockchaininfo")["mediantime"])
    claim_btc = btc_sign.build_claim([btc_sign.Utxo(fund_txid, out["n"], btc_sats)], script, seller_btc_priv,
                                     secret, w("getnewaddress"), fee_rate=2)
    claim_txid = node("sendrawtransaction", claim_btc.serialize().hex())
    node("generatetoaddress", 1, mine_to)
    step(3, "seller", f"BTC lock checks out; claimed it in {claim_txid[:16]}... (secret now public on Bitcoin)")

    # 4. Buyer: read the secret from Bitcoin, claim the HRH.
    seen = node("getrawtransaction", claim_txid, True)
    found = btc.find_secret_in_tx({"vin": [{"witness": v.get("txinwitness", [])} for v in seen["vin"]]}, h)
    assert found == secret, "secret not recoverable from the Bitcoin claim"
    lock = chain(f"/htlc/{lock_tx.txid}")
    check_can_claim_pouw(terms, lock, found, height())
    before = chain(f"/wallet/balance/{buyer}")["atoms"]
    claim = build_claim(keypair=store.keypair("swapbuyer"), lock_id=lock_tx.txid, preimage=found, fee_atoms=1000)
    chain("/htlc/claim", claim.model_dump())
    step(4, "buyer", "read the secret from the Bitcoin claim; submitted HRH claim; mining a HRH block...")
    mine_pouw_block()
    lock = chain(f"/htlc/{lock_tx.txid}")
    after = chain(f"/wallet/balance/{buyer}")["atoms"]

    ok = lock["state"] == "claimed" and after - before == pouw_atoms - 1000
    print(f"\nPOUW lock: {lock['state']} | buyer +{(after - before) / 1e8:.8f} HRH | "
          f"seller got BTC in {claim_txid[:16]}...")
    print("FULL SWAP PASSED" if ok else "FULL SWAP FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
