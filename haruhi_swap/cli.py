"""Atomic swap CLI. Every step runs its safety check first.

  SELLER (has HRH, wants BTC)            BUYER (has BTC, wants HRH)
                                          0 btc-key       -> one-time BTC key; send pubkey
  1 seller-start  -> lock HRH, send terms
                                          2 buyer-check   -> verify lock, get BTC address
                                            (fund it from any BTC wallet)
  3 seller-check-btc  -> verify BTC lock
    seller-claim-btc  -> claim BTC (reveals the secret)
                                          4 buyer-claim   -> read secret, claim HRH
  timeouts: seller-refund (HRH, from expiry height) / buyer-refund-btc (after locktime)
  abandoned before any BTC was locked: buyer-release (seller gets HRH back now)
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx

from haruhi_swap import btc, statefile
from haruhi_swap.protocol import (
    SwapCheckFailed,
    SwapTerms,
    buyer_btc_locktime,
    check_buyer_btc_lock,
    check_can_claim_pouw,
    check_can_release_pouw,
    check_can_refund_pouw,
    check_claim_bump,
    check_seller_lock,
    claim_fee_rate,
    new_secret,
    select_funding,
    seller_lock_expiry,
    validate_terms,
    SWAP_FEE_ATOMS,
)
from haruhi_swap.htlc import build_claim, build_lock, build_refund, build_release
from haruhi_wallet.cli import DEFAULT_WALLET_PATH
from haruhi_wallet.store import WalletStore

SWAPS = Path("data/swaps")


def _chain(url: str, path: str, payload: dict | None = None) -> dict:
    with httpx.Client(timeout=15.0) as c:
        r = c.post(f"{url}{path}", json=payload) if payload is not None else c.get(f"{url}{path}")
        if r.status_code >= 400:
            raise SystemExit(f"chain refused ({r.status_code}): {r.text}")
        return r.json()


def _fee(url: str) -> int:
    """What a lock, claim, refund or release has to pay, asked of the chain."""
    pending = _chain(url, "/work/pending")
    return int(pending.get("transfer_fee_atoms") or pending.get("min_tx_fee_atoms") or SWAP_FEE_ATOMS)


def _height(url: str) -> int:
    return int(_chain(url, "/health")["height"])


def _state_path(swap_id: str, role: str) -> Path:
    return SWAPS / f"{swap_id}.{role}.json"


def _load(swap_id: str, role: str) -> dict:
    path = _state_path(swap_id, role)
    if not path.exists():
        raise SystemExit(f"no {role} state for swap {swap_id} at {path}")
    return _read(path)


def _read(path: Path) -> dict:
    try:
        return statefile.read(path)
    except statefile.KeyfileError as exc:
        raise SystemExit(str(exc)) from exc


def _write(path: Path, content: dict, btc_network: str | None) -> None:
    try:
        statefile.write(path, content, btc_network=btc_network)
    except statefile.KeyfileError as exc:
        raise SystemExit(str(exc)) from exc


def _save(state: dict) -> None:
    """One file per role. A file holding the secret is never replaced by one without it."""
    SWAPS.mkdir(parents=True, exist_ok=True)
    path = _state_path(state["terms"]["swap_id"], state["role"])
    if path.exists():
        old = _read(path)
        for secret_field in ("secret_hex", "seller_btc_priv_hex"):
            if old.get(secret_field) and state.get(secret_field) != old[secret_field]:
                raise SystemExit(f"refusing to overwrite {secret_field} in {path}")
    _write(path, state, state["terms"].get("btc_network"))


KEYS = SWAPS / "keys"
_BACKENDS: dict = {}


def _btc(network: str):
    """Your own Bitcoin Core node if configured, else mempool.space (says which, once)."""
    if network not in _BACKENDS:
        b = btc.backend(network)
        where = "your Bitcoin Core node" if isinstance(b, btc.CoreRpc) else f"{b.base} (third party sees watched addresses)"
        print(f"[btc] {network} data from {where}", file=sys.stderr)
        _BACKENDS[network] = b
    return _BACKENDS[network]


def btc_key(a: argparse.Namespace) -> None:
    """Make a one-time BTC key for one swap. Give the pubkey to the other side.
    The buyer can send BTC (e.g. from a faucet) to the printed address and fund the lock with btc-fund."""
    from haruhi_swap.btc_sign import new_key, p2wpkh_address

    priv, pub = new_key()
    KEYS.mkdir(parents=True, exist_ok=True)
    path = KEYS / f"{pub}.json"
    _write(path, {"priv_hex": priv, "pub_hex": pub}, a.network)
    print(json.dumps({"pubkey": pub, "funding_address": p2wpkh_address(pub, a.network)}, indent=2))
    print(f"private key saved to {path}; keep it until the swap is finished", file=sys.stderr)


def btc_fund(a: argparse.Namespace) -> None:
    """BUYER: pay the agreed sats from the one-time key's address into the swap lock.
    Only after buyer-check passed (it saves the lock address)."""
    from haruhi_swap.btc_sign import Utxo, build_funding, p2wpkh_address, txid

    st = _load(a.swap_id, "buyer")
    terms = SwapTerms(**st["terms"])
    priv = _key_for(terms.buyer_btc_pubkey)
    src = p2wpkh_address(terms.buyer_btc_pubkey, terms.btc_network)
    es = _btc(terms.btc_network)
    status = es.lock_status(src)
    utxos = [Utxo(u["txid"], int(u["vout"]), int(u["value"])) for u in status.utxos if u["status"].get("confirmed")]
    if any(int(u["value"]) >= terms.btc_sats for u in _btc(terms.btc_network).lock_status(st["btc_address"]).utxos):
        raise SystemExit("the swap lock is already funded")
    tx = build_funding(utxos, priv, st["btc_address"], terms.btc_sats, src,
                       fee_rate=a.fee_rate or es.fee_estimate(6) or 2.0)
    raw = tx.serialize().hex()
    if a.dry_run:
        print(json.dumps({"txid": txid(tx), "raw_hex": raw}, indent=2))
        return
    sent = es.broadcast(raw)
    st["funding"] = [{"txid": txid(tx), "vout": 0}]  # build_funding puts the lock output first
    _save(st)
    print(json.dumps({"broadcast": sent, "lock_address": st["btc_address"],
                      "send_to_seller": {"swap_id": terms.swap_id, "locktime": st["locktime"]}}, indent=2))


def _key_for(pub: str) -> str:
    path = KEYS / f"{pub}.json"
    if not path.exists():
        raise SystemExit(f"no private key for BTC pubkey {pub} in {KEYS}")
    return _read(path)["priv_hex"]


def _refund_utxos(network: str, address: str):
    """Confirmed outputs at the lock address only. Anyone can send an unconfirmed output there; a refund
    that spent it would leave the mempool as soon as the sender double-spends that parent."""
    from haruhi_swap.btc_sign import Utxo

    status = _btc(network).lock_status(address)
    return status, [Utxo(u["txid"], int(u["vout"]), int(u["value"])) for u in status.utxos
                    if u["status"].get("confirmed")]


def _verify_btc_lock(terms: SwapTerms, address: str, locktime: int, lock_id: str, chain: str) -> list[dict]:
    """Every pre-reveal check. Returns the funding outputs the claim may spend."""
    es = _btc(terms.btc_network)
    status = es.lock_status(address)
    lock = _chain(chain, f"/htlc/{lock_id}")
    try:
        funding = select_funding(terms, status.utxos, status.tip_height)
        check_buyer_btc_lock(
            terms, funded_sats=sum(int(u["value"]) for u in funding),
            confirmations=min(int(status.tip_height) - int(u["status"]["block_height"]) + 1 for u in funding),
            script_matches=True,  # we derived the address from the agreed terms ourselves
            locktime=locktime, pouw_lock=lock, current_height=_height(chain),
            now=max(time.time(), es.tip_time()),  # whichever is later: local clock or Bitcoin's tip
        )
    except SwapCheckFailed as exc:
        raise SystemExit(f"DO NOT REVEAL THE SECRET: {exc}") from exc
    return funding


def seller_start(a: argparse.Namespace) -> None:
    store = WalletStore(a.wallet)
    seller = store.get(label=a.label)
    secret, h = new_secret()
    import secrets as _s

    seller_btc_priv = None
    if not a.seller_btc_pubkey:  # one-time key, kept in the seller's state file
        from haruhi_swap.btc_sign import new_key

        seller_btc_priv, a.seller_btc_pubkey = new_key()
    terms = SwapTerms(
        swap_id=_s.token_hex(8),
        pouw_atoms=int(a.pouw_coins * 1e8),
        btc_sats=a.btc_sats,
        seller_pouw=seller.address,
        buyer_pouw=a.buyer_pouw,
        seller_btc_pubkey=a.seller_btc_pubkey,
        buyer_btc_pubkey=a.buyer_btc_pubkey,
        hash_hex=h,
        btc_timeout_s=a.btc_timeout_h * 3600,
        btc_network=a.btc_network,
    )
    fee = _fee(a.chain)
    validate_terms(terms, fee)
    height = _height(a.chain)
    expiry = seller_lock_expiry(terms, height)
    nonce = _chain(a.chain, f"/wallet/nonce/{seller.address}")["next_nonce"]
    lock = build_lock(
        keypair=store.keypair(a.label), from_address=seller.address, to_address=terms.buyer_pouw,
        atoms=terms.pouw_atoms, hash_hex=h, expiry_height=expiry, nonce=nonce, fee_atoms=fee,
    )
    _chain(a.chain, "/htlc/lock", lock.model_dump())
    _save({"role": "seller", "terms": terms.to_dict(), "secret_hex": secret.hex(), "lock_id": lock.txid,
           "expiry_height": expiry, "seller_btc_priv_hex": seller_btc_priv})
    print(json.dumps({"send_to_buyer": {"terms": terms.to_dict(), "lock_id": lock.txid}}, indent=2))
    print(f"\nPOUW locked until height {expiry}. Secret saved in {_state_path(terms.swap_id, 'seller')} "
          "(keep it private until you claim the BTC).", file=sys.stderr)


def _check_terms_are_mine(terms: SwapTerms, wallet: str, label: str) -> None:
    """BUYER: the seller wrote the terms, so the buyer's own fields must be checked against the buyer's
    own wallet and keys. A seller who put its own address there would claim the HRH too; its own BTC
    key would take the buyer's refund."""
    try:
        mine = WalletStore(wallet).get(label=label).address
    except Exception as exc:  # noqa: BLE001 - missing file or label
        raise SwapCheckFailed(f"cannot read your wallet {wallet} (label {label!r}): {exc}") from exc
    if terms.buyer_pouw != mine:
        raise SwapCheckFailed(f"the terms pay the HRH to {terms.buyer_pouw}, not your address {mine} "
                              f"(wallet {wallet}, label {label!r})")
    if not (KEYS / f"{terms.buyer_btc_pubkey}.json").exists():
        raise SwapCheckFailed(f"the BTC refund key {terms.buyer_btc_pubkey} is not one of yours "
                              f"(not in {KEYS}); make one with btc-key and send the seller that pubkey")


def buyer_check(a: argparse.Namespace) -> None:
    sent = json.loads(Path(a.terms).read_text())
    sent = sent.get("send_to_buyer", sent)
    terms = SwapTerms(**sent["terms"])
    path = _state_path(terms.swap_id, "buyer")
    if path.exists():
        old = _read(path)
        if old.get("btc_address"):
            # A new run picks a new locktime, so a new lock address and script, and drops the
            # funding record: BTC already sent to the old address could then be neither refunded
            # nor traced to the seller's claim by this tool.
            raise SystemExit(f"buyer-check already ran for swap {terms.swap_id}: fund (or keep using) "
                             f"{old['btc_address']} with locktime {old['locktime']}. "
                             f"Its state is in {path}; do not delete it once BTC is sent.")
    lock = _chain(a.chain, f"/htlc/{a.lock_id}")
    height, fee = _height(a.chain), _fee(a.chain)
    try:
        check_seller_lock(terms, lock, height, fee)
        _check_terms_are_mine(terms, a.wallet, a.label)
    except SwapCheckFailed as exc:
        raise SystemExit(f"DO NOT FUND BTC: {exc}") from exc
    locktime = buyer_btc_locktime(terms)
    address, script = btc.swap_address(terms, locktime)
    # Nothing can spend the lock address before it exists, so the secret search
    # never needs to read blocks older than this tip, however long the buyer is offline.
    btc_start_height = _btc(terms.btc_network).tip_height()
    _save({"role": "buyer", "terms": terms.to_dict(), "lock_id": a.lock_id, "locktime": locktime,
           "btc_address": address, "script_hex": script.hex(), "btc_start_height": btc_start_height})
    print(json.dumps({
        "ok": "seller's HRH lock checks out",
        "fund_btc_address": address, "amount_sats": terms.btc_sats, "network": terms.btc_network,
        "send_to_seller": {"swap_id": terms.swap_id, "locktime": locktime},
    }, indent=2))


def seller_check_btc(a: argparse.Namespace) -> None:
    st = _load(a.swap_id, "seller")
    terms = SwapTerms(**st["terms"])
    if st.get("revealed"):
        raise SystemExit("the secret is already public; use seller-claim-btc to re-sign the claim at a higher fee")
    address, _script = btc.swap_address(terms, a.locktime)
    funding = _verify_btc_lock(terms, address, a.locktime, st["lock_id"], a.chain)
    st.update(locktime=a.locktime, btc_address=address)
    _save(st)
    sats = sum(int(u["value"]) for u in funding)
    print(f"BTC lock verified: {sats} sats in {len(funding)} output(s) at {address}.")
    print(f"Next: claim the BTC (reveals the secret). {btc.SIGNING_NOTE}")


def seller_claim_btc(a: argparse.Namespace) -> None:
    """Claim the BTC.

    The first claim publishes the secret, so every check runs again first.
    Once it is out, running this again re-signs the same inputs at a higher
    fee rate (BIP-125 replacement) and skips those checks: they guard the
    reveal, and refusing a bump then would only let the buyer refund.
    """
    from haruhi_swap.btc_sign import Utxo, build_claim, txid

    st = _load(a.swap_id, "seller")
    if "locktime" not in st:
        raise SystemExit("run seller-check-btc first")
    terms = SwapTerms(**st["terms"])
    priv = st.get("seller_btc_priv_hex") or _key_for(terms.seller_btc_pubkey)
    address, script = btc.swap_address(terms, st["locktime"])
    es = _btc(terms.btc_network)
    secret = bytes.fromhex(st["secret_hex"])

    if st.get("revealed"):
        claim = st["claim"]
        for op in claim["inputs"]:
            spend = es.spend_status(op["txid"], op["vout"])
            if spend["confirmed"]:
                if spend["txid"] and spend["txid"] not in claim["txids"]:
                    raise SystemExit(f"{op['txid']}:{op['vout']} was spent by {spend['txid']}, not your claim "
                                     "(the buyer's refund?)")
                raise SystemExit(f"already settled: {op['txid']}:{op['vout']} is spent in a block")
        try:
            rate = check_claim_bump(claim["fee_rate"], a.fee_rate, es.fee_estimate())
        except SwapCheckFailed as exc:
            raise SystemExit(str(exc)) from exc
        utxos = [Utxo(op["txid"], op["vout"], op["value"]) for op in claim["inputs"]]
        tx = build_claim(utxos, script, priv, secret, a.to, fee_rate=rate)
    else:
        funding = _verify_btc_lock(terms, address, st["locktime"], st["lock_id"], a.chain)
        rate = claim_fee_rate(a.fee_rate, es.fee_estimate())
        utxos = [Utxo(u["txid"], int(u["vout"]), int(u["value"])) for u in funding]
        tx = build_claim(utxos, script, priv, secret, a.to, fee_rate=rate)
    raw = tx.serialize().hex()
    if a.dry_run:
        print(json.dumps({"txid": txid(tx), "raw_hex": raw, "fee_rate": rate}, indent=2))
        return
    # Record the reveal before sending: once the backend has seen the tx the secret may be out.
    claim = st.get("claim") or {"txids": [], "inputs": [{"txid": u.txid, "vout": u.vout, "value": u.value}
                                                         for u in utxos]}
    claim["txids"].append(txid(tx))
    claim["fee_rate"] = rate
    st.update(revealed=True, claim=claim)
    _save(st)
    print(json.dumps({"broadcast": es.broadcast(raw), "to": a.to, "fee_rate": rate}, indent=2))
    refund_from = datetime.fromtimestamp(st["locktime"] + 3600, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    print("Secret is now public on Bitcoin; the buyer can claim the HRH. Stay until this claim has a "
          f"confirmation. The buyer can refund the BTC once Bitcoin's median time passes the locktime "
          f"{st['locktime']} (about {refund_from}), and that refund can replace an unconfirmed claim. "
          "Until then, if the claim is still unconfirmed, run seller-claim-btc again to bump its fee.",
          file=sys.stderr)


def buyer_refund_btc(a: argparse.Namespace) -> None:
    """Take the BTC back after the locktime if the seller never claimed it."""
    st = _load(a.swap_id, "buyer")
    terms = SwapTerms(**st["terms"])
    es = _btc(terms.btc_network)
    # Look for the claim first, whatever the address still holds: outputs
    # sent there after the claim must not make it look unclaimed.
    try:
        secret = es.revealed_secret(st["btc_address"], terms.hash_hex, st.get("funding"),
                                    since_height=st.get("btc_start_height"))
    except RuntimeError as exc:
        print(f"warning: {exc}", file=sys.stderr)
        secret = None
    if secret:
        raise SystemExit(f"the seller already claimed the BTC; claim your HRH now: buyer-claim --swap-id {a.swap_id} "
                         f"(secret {secret.hex()})")
    status, utxos = _refund_utxos(terms.btc_network, st["btc_address"])
    if not utxos:
        raise SystemExit("nothing confirmed to refund at the lock address" if status.utxos
                         else "nothing to refund at the lock address")
    # Bitcoin checks CLTV against the median time of the last 11 blocks, not the tip's time,
    # and a refund confirms only in a block whose median time is strictly past the locktime.
    if es.median_time() <= st["locktime"]:
        raise SystemExit(f"too early: refund is valid once Bitcoin's median time passes {st['locktime']}")
    from haruhi_swap.btc_sign import build_refund, txid

    tx = build_refund(utxos, bytes.fromhex(st["script_hex"]), _key_for(terms.buyer_btc_pubkey),
                      st["locktime"], a.to, fee_rate=a.fee_rate or es.fee_estimate() or 2.0)
    raw = tx.serialize().hex()
    if a.dry_run:
        print(json.dumps({"txid": txid(tx), "raw_hex": raw}, indent=2))
        return
    print(json.dumps({"broadcast": es.broadcast(raw), "to": a.to}, indent=2))


def buyer_claim(a: argparse.Namespace) -> None:
    st = _load(a.swap_id, "buyer")
    terms = SwapTerms(**st["terms"])
    secret = bytes.fromhex(a.secret_hex) if a.secret_hex else _btc(terms.btc_network).revealed_secret(
        st["btc_address"], terms.hash_hex, st.get("funding"), since_height=st.get("btc_start_height")
    )
    if secret is None:
        raise SystemExit("the seller has not claimed the BTC yet (no secret on the Bitcoin chain)")
    lock = _chain(a.chain, f"/htlc/{st['lock_id']}")
    try:
        for w in check_can_claim_pouw(terms, lock, secret, _height(a.chain)):
            print("warning:", w, file=sys.stderr)
    except SwapCheckFailed as exc:
        raise SystemExit(str(exc)) from exc
    store = WalletStore(a.wallet)
    claim = build_claim(keypair=store.keypair(a.label), lock_id=st["lock_id"], preimage=secret, fee_atoms=_fee(a.chain))
    print(json.dumps(_chain(a.chain, "/htlc/claim", claim.model_dump()), indent=2))


def buyer_release(a: argparse.Namespace) -> None:
    """BUYER: give up the claim so the seller gets the HRH back now (abandoned swap)."""
    lock_id, funded = a.lock_id, None
    path = _state_path(a.swap_id, "buyer") if a.swap_id else None
    if path and path.exists():
        st = _load(a.swap_id, "buyer")
        lock_id = lock_id or st["lock_id"]
        if st.get("btc_address"):
            funded = _btc(st["terms"]["btc_network"]).lock_status(st["btc_address"]).funded_sats
    if not lock_id:
        raise SystemExit("need --lock-id (or --swap-id with saved buyer state)")
    lock = _chain(a.chain, f"/htlc/{lock_id}")
    try:
        check_can_release_pouw(lock, funded, confirmed_no_btc=a.confirm_no_btc_locked)
    except SwapCheckFailed as exc:
        raise SystemExit(f"NOT RELEASING: {exc}") from exc
    store = WalletStore(a.wallet)
    rel = build_release(keypair=store.keypair(a.label), lock_id=lock_id, fee_atoms=_fee(a.chain))
    print(json.dumps(_chain(a.chain, "/htlc/release", rel.model_dump()), indent=2))
    print(f"{lock['atoms'] / 1e8:g} HRH return to the seller in the next block.", file=sys.stderr)


def seller_refund(a: argparse.Namespace) -> None:
    st = _load(a.swap_id, "seller")
    lock = _chain(a.chain, f"/htlc/{st['lock_id']}")
    try:
        check_can_refund_pouw(lock, _height(a.chain))
    except SwapCheckFailed as exc:
        raise SystemExit(str(exc)) from exc
    store = WalletStore(a.wallet)
    refund = build_refund(keypair=store.keypair(a.label), lock_id=st["lock_id"], fee_atoms=_fee(a.chain))
    print(json.dumps(_chain(a.chain, "/htlc/refund", refund.model_dump()), indent=2))


def encrypt(a: argparse.Namespace) -> None:
    """Encrypt every swap state and BTC key file, or change their passphrase."""
    new = None
    if a.new_passphrase_file:
        new = Path(a.new_passphrase_file).read_text(encoding="utf-8").rstrip("\r\n")
    try:
        written = statefile.encrypt_all(SWAPS, new)
    except statefile.KeyfileError as exc:
        raise SystemExit(str(exc)) from exc
    for path in written:
        print(f"encrypted {path}")
    print(f"{len(written)} file(s) written. Keep the passphrase offline: without it these swaps can't be "
          "claimed or refunded.", file=sys.stderr)


def main() -> None:
    p = argparse.ArgumentParser(prog="haruhi-swap", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--chain", default="http://127.0.0.1:8332")
    p.add_argument("--wallet", default=str(DEFAULT_WALLET_PATH),
                   help=f"haruhi-wallet file (default {DEFAULT_WALLET_PATH})")
    p.add_argument("--label", default="default")
    sub = p.add_subparsers(dest="cmd", required=True)

    k = sub.add_parser("btc-key", help="one-time BTC key for a swap")
    k.add_argument("--network", default="signet", choices=sorted(btc.ESPLORA) + ["regtest"])
    k.set_defaults(fn=btc_key)

    f = sub.add_parser("btc-fund", help="buyer: fund the swap lock from the one-time key's address")
    f.add_argument("--swap-id", required=True)
    f.add_argument("--fee-rate", type=float, default=None, help="sat/vB (default: the network's estimate)")
    f.add_argument("--dry-run", action="store_true")
    f.set_defaults(fn=btc_fund)

    s = sub.add_parser("seller-start")
    s.add_argument("--buyer-pouw", required=True)
    s.add_argument("--buyer-btc-pubkey", required=True)
    s.add_argument("--seller-btc-pubkey", default="", help="omit to generate a one-time key")
    s.add_argument("--pouw-coins", type=float, required=True)
    s.add_argument("--btc-sats", type=int, required=True)
    s.add_argument("--btc-timeout-h", type=int, default=6)
    s.add_argument("--btc-network", default="signet")
    s.set_defaults(fn=seller_start)

    b = sub.add_parser("buyer-check")
    b.add_argument("--terms", required=True, help="JSON file the seller sent")
    b.add_argument("--lock-id", required=True)
    b.set_defaults(fn=buyer_check)

    c = sub.add_parser("seller-check-btc")
    c.add_argument("--swap-id", required=True)
    c.add_argument("--locktime", type=int, required=True)
    c.set_defaults(fn=seller_check_btc)

    for name, fn in (("seller-claim-btc", seller_claim_btc), ("buyer-refund-btc", buyer_refund_btc)):
        x = sub.add_parser(name)
        x.add_argument("--swap-id", required=True)
        x.add_argument("--to", required=True, help="your BTC address to receive the coins")
        x.add_argument("--fee-rate", type=float, default=None,
                       help="sat/vB (default: the network's fast estimate; a re-run bumps the last claim)")
        x.add_argument("--dry-run", action="store_true", help="print the signed tx instead of broadcasting")
        x.set_defaults(fn=fn)

    d = sub.add_parser("buyer-claim")
    d.add_argument("--swap-id", required=True)
    d.add_argument("--secret-hex", default="")
    d.set_defaults(fn=buyer_claim)

    rl = sub.add_parser("buyer-release", help="buyer: give up the claim; seller gets HRH back now")
    rl.add_argument("--swap-id", default="")
    rl.add_argument("--lock-id", default="")
    rl.add_argument("--confirm-no-btc-locked", action="store_true",
                    help="only if there is no saved swap state and you never funded a BTC lock")
    rl.set_defaults(fn=buyer_release)

    r = sub.add_parser("seller-refund")
    r.add_argument("--swap-id", required=True)
    r.set_defaults(fn=seller_refund)

    e = sub.add_parser("encrypt", help=f"encrypt the files in {SWAPS} (secrets, one-time BTC keys)")
    e.add_argument("--new-passphrase-file", default="", help="re-encrypt every file with the passphrase in this file")
    e.set_defaults(fn=encrypt)

    a = p.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
