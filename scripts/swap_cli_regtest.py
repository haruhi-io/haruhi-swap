"""End-to-end swap using the real `haruhi-swap` commands, with your own
Bitcoin Core node (regtest) as the BTC backend, the way a user would run it.

Needs: the Haruhi testnet running from a haruhi-coin-frontier checkout
(`python scripts/testnet.py up` there; set HARUHI_FRONTIER if it isn't at
../haruhi-coin-frontier) and `python scripts/bitcoin_core.py start regtest` here.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from bitcoin_core import rpc  # noqa: E402

FRONTIER = Path(os.environ.get("HARUHI_FRONTIER", ROOT.parent / "haruhi-coin-frontier")).resolve()
W = str(FRONTIER / "data" / "testnet" / "wallet.json")
CHAIN = "http://127.0.0.1:8332"


def swap(*args: str, label: str | None = None) -> str:
    cmd = [sys.executable, "-m", "haruhi_swap", "--wallet", W] + (["--label", label] if label else []) + list(args)
    p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, env={"PYTHONPATH": str(ROOT), **_env()})
    if p.returncode != 0:
        raise SystemExit(f"FAILED: {' '.join(args[:1])}\n{p.stdout}\n{p.stderr}")
    for line in p.stderr.splitlines():
        if line.startswith("[btc]"):
            print("       ", line)
    return p.stdout


def _env() -> dict:
    import os

    return {k: v for k, v in os.environ.items() if k not in ("BTC_BACKEND", "BTC_RPC_URL")}


def mine_btc(n: int) -> None:
    rpc("regtest", "generatetoaddress", n, rpc("regtest", "getnewaddress"))


def mine_pouw() -> None:
    h0 = httpx.get(f"{CHAIN}/health").json()["height"]
    run = subprocess.run([sys.executable, "scripts/testnet.py", "check"], cwd=FRONTIER,
                         capture_output=True, text=True, timeout=300)
    if run.returncode:
        print("    !! testnet check failed, so no HRH block:", (run.stdout + run.stderr).strip().splitlines()[-1:])
    t = time.time()
    while httpx.get(f"{CHAIN}/health").json()["height"] == h0 and time.time() - t < 90:
        time.sleep(1)


def main() -> int:
    # A funded regtest wallet stands in for "the buyer's normal BTC wallet / a faucet".
    if "swap" not in rpc("regtest", "listwallets"):
        try:
            rpc("regtest", "loadwallet", "swap")
        except RuntimeError:
            rpc("regtest", "createwallet", "swap")
    from bitcoin_core import rpc_url

    def wallet(method, *p):
        r = httpx.post(rpc_url("regtest") + "/wallet/swap",
                       json={"jsonrpc": "1.0", "id": "w", "method": method, "params": list(p)}, timeout=60).json()
        if r.get("error"):
            raise RuntimeError(r["error"])
        return r["result"]

    if wallet("getbalance") < 1:
        rpc("regtest", "generatetoaddress", 101, wallet("getnewaddress"))

    from haruhi_wallet.store import WalletStore

    store = WalletStore(W)
    if "swapbuyer" not in {a.label for a in store.accounts}:
        store.create("swapbuyer")  # first run on a fresh testnet
    buyer_pouw = store.get(label="swapbuyer").address
    key = json.loads(swap("btc-key", "--network", "regtest"))
    print(f"[0] buyer  one-time BTC key; funding address {key['funding_address'][:24]}...")
    wallet("sendtoaddress", key["funding_address"], 0.01)
    mine_btc(1)

    out = json.loads(swap("seller-start", "--buyer-pouw", buyer_pouw, "--buyer-btc-pubkey", key["pubkey"],
                          "--pouw-coins", "1.5", "--btc-sats", "75000", "--btc-network", "regtest", label="miner"))
    sent = out["send_to_buyer"]
    terms_file = ROOT / "data" / "cli-regtest-terms.json"
    terms_file.write_text(json.dumps(out))
    sid, lock_id = sent["terms"]["swap_id"], sent["lock_id"]
    print(f"[1] seller locked 1.5 HRH (swap {sid}); mining a HRH block")
    mine_pouw()

    check = json.loads(swap("buyer-check", "--terms", str(terms_file), "--lock-id", lock_id, label="swapbuyer"))
    locktime = check["send_to_seller"]["locktime"]
    print(f"[2] buyer  lock verified; BTC lock address {check['fund_btc_address'][:24]}...")
    funded = json.loads(swap("btc-fund", "--swap-id", sid))
    print(f"    buyer  funded the lock: {funded['broadcast'][:16]}...")
    try:
        swap("seller-check-btc", "--swap-id", sid, "--locktime", str(locktime), label="miner")
        print("    !! seller check passed with 0 confirmations (should have refused)")
        return 1
    except SystemExit as exc:
        print("    seller refuses at 0 confirmations:", str(exc).splitlines()[-1][:70] if str(exc) else "ok")
    mine_btc(2)

    swap("seller-check-btc", "--swap-id", sid, "--locktime", str(locktime), label="miner")
    claim = json.loads(swap("seller-claim-btc", "--swap-id", sid, "--to", wallet("getnewaddress"), label="miner"))
    print(f"[3] seller BTC lock verified at 2 confs; claimed {claim['broadcast'][:16]}... (secret public)")

    b0 = httpx.get(f"{CHAIN}/wallet/balance/{buyer_pouw}").json()["atoms"]
    swap("buyer-claim", "--swap-id", sid, label="swapbuyer")  # secret read from the node's mempool
    print("[4] buyer  found the secret via own node; claimed HRH; mining a HRH block")
    mine_pouw()
    lock = httpx.get(f"{CHAIN}/htlc/{lock_id}").json()
    got = httpx.get(f"{CHAIN}/wallet/balance/{buyer_pouw}").json()["atoms"] - b0
    ok = lock["state"] == "claimed" and got == 150_000_000 - 1000
    print(f"\nPOUW lock {lock['state']}, buyer +{got / 1e8:.8f} HRH -> {'CLI SWAP PASSED' if ok else 'CLI SWAP FAILED'}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
