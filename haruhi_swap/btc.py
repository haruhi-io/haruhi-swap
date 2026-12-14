"""Bitcoin side of the swap: the HTLC script, its P2WSH address, and checks
against a public Esplora API (mempool.space / blockstream compatible).

Script (the buyer locks BTC to it):

    OP_IF
        OP_SIZE 32 OP_EQUALVERIFY OP_SHA256 <H> OP_EQUALVERIFY <seller_pubkey>
    OP_ELSE
        <locktime> OP_CHECKLOCKTIMEVERIFY OP_DROP <buyer_pubkey>
    OP_ENDIF
    OP_CHECKSIG

Claim witness:  <seller_sig> <secret> 0x01 <script>
Refund witness: <buyer_sig> <empty> <script>   (nLockTime >= locktime)

Funding the lock needs nothing special: any Bitcoin wallet can send to the
P2WSH address. Claim/refund signing is in `btc_sign.py` (needs `embit`).

Privacy: Esplora calls reveal which addresses you are watching to that
service. Point ESPLORA_URL at your own instance to avoid that.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from pathlib import Path

import httpx

SIGNING_NOTE = "Claim with: haruhi-swap seller-claim-btc --swap-id <id> --to <your btc address>"

ESPLORA = {
    "mainnet": "https://mempool.space/api",
    "testnet": "https://mempool.space/testnet/api",
    "testnet4": "https://mempool.space/testnet4/api",
    "signet": "https://mempool.space/signet/api",
}
HRP = {"mainnet": "bc", "testnet": "tb", "testnet4": "tb", "signet": "tb", "regtest": "bcrt"}

OP_IF, OP_ELSE, OP_ENDIF = 0x63, 0x67, 0x68
OP_SIZE, OP_EQUALVERIFY, OP_SHA256 = 0x82, 0x88, 0xA8
OP_CHECKSIG, OP_CLTV, OP_DROP = 0xAC, 0xB1, 0x75


# ------------------------------------------------------------------ bech32
# Reference algorithm from BIP-173 (Pieter Wuille), segwit v0 only.

_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _polymod(values: list[int]) -> int:
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def _hrp_expand(hrp: str) -> list[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convertbits(data: bytes, frombits: int, tobits: int) -> list[int]:
    acc = bits = 0
    ret: list[int] = []
    maxv = (1 << tobits) - 1
    for value in data:
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if bits:
        ret.append((acc << (tobits - bits)) & maxv)
    return ret


def segwit_v0_address(hrp: str, program: bytes) -> str:
    data = [0] + _convertbits(program, 8, 5)
    values = _hrp_expand(hrp) + data
    polymod = _polymod(values + [0] * 6) ^ 1
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_CHARSET[d] for d in data + checksum)


# ------------------------------------------------------------------ script


def _push(data: bytes) -> bytes:
    if len(data) > 75:
        raise ValueError("push too long for this script")
    return bytes([len(data)]) + data


def script_num(n: int) -> bytes:
    """Minimal CScriptNum encoding (as CHECKLOCKTIMEVERIFY expects)."""
    if n == 0:
        return b""
    out = bytearray()
    neg, a = n < 0, abs(n)
    while a:
        out.append(a & 0xFF)
        a >>= 8
    if out[-1] & 0x80:
        out.append(0x80 if neg else 0x00)
    elif neg:
        out[-1] |= 0x80
    return bytes(out)


def htlc_script(hash_hex: str, seller_pubkey_hex: str, buyer_pubkey_hex: str, locktime: int) -> bytes:
    h = bytes.fromhex(hash_hex)
    seller = bytes.fromhex(seller_pubkey_hex)
    buyer = bytes.fromhex(buyer_pubkey_hex)
    if len(h) != 32 or len(seller) != 33 or len(buyer) != 33:
        raise ValueError("need a 32-byte hash and two 33-byte compressed public keys")
    if not 500_000_000 <= locktime < 2**32:
        raise ValueError("locktime must be a unix timestamp")
    return (
        bytes([OP_IF, OP_SIZE]) + _push(script_num(32)) + bytes([OP_EQUALVERIFY, OP_SHA256])
        + _push(h) + bytes([OP_EQUALVERIFY]) + _push(seller)
        + bytes([OP_ELSE]) + _push(script_num(locktime)) + bytes([OP_CLTV, OP_DROP]) + _push(buyer)
        + bytes([OP_ENDIF, OP_CHECKSIG])
    )


def p2wsh_address(script: bytes, network: str) -> str:
    return segwit_v0_address(HRP[network], hashlib.sha256(script).digest())


def swap_address(terms, locktime: int) -> tuple[str, bytes]:
    script = htlc_script(terms.hash_hex, terms.seller_btc_pubkey, terms.buyer_btc_pubkey, locktime)
    return p2wsh_address(script, terms.btc_network), script


# ------------------------------------------------------------------ esplora


@dataclass
class BtcLockStatus:
    address: str
    funded_sats: int
    confirmations: int  # of the least-confirmed funding output
    utxos: list[dict]
    tip_height: int = 0


def _fast_rate(sat_per_vb: float | None) -> float | None:
    return round(float(sat_per_vb), 2) if sat_per_vb and sat_per_vb > 0 else None


class Esplora:
    HISTORY_PAGE = 25  # confirmed txs per /txs/chain page
    MAX_HISTORY_PAGES = 400  # 10,000 txs; past that, fail loudly rather than miss the claim

    def __init__(self, network: str, base_url: str | None = None) -> None:
        self.base = (base_url or os.getenv("ESPLORA_URL") or ESPLORA[network]).rstrip("/")

    def _get(self, path: str):
        with httpx.Client(timeout=20.0) as c:
            r = c.get(f"{self.base}{path}")
            r.raise_for_status()
            return r.json() if "json" in r.headers.get("content-type", "") else r.text

    def tip_height(self) -> int:
        return int(self._get("/blocks/tip/height"))

    def lock_status(self, address: str) -> BtcLockStatus:
        utxos = self._get(f"/address/{address}/utxo")
        tip = self.tip_height()
        confs = [
            (tip - u["status"]["block_height"] + 1) if u["status"].get("confirmed") else 0 for u in utxos
        ]
        return BtcLockStatus(
            address=address,
            funded_sats=sum(int(u["value"]) for u in utxos),
            confirmations=min(confs) if confs else 0,
            utxos=utxos,
            tip_height=tip,
        )

    def fee_estimate(self, target_blocks: int = 2) -> float | None:
        """sat/vB to confirm within `target_blocks`, or None if the service has no estimate."""
        try:
            est = self._get("/fee-estimates")
            return _fast_rate(est.get(str(target_blocks))) if isinstance(est, dict) else None
        except (httpx.HTTPError, ValueError):
            return None

    def spend_status(self, txid: str, vout: int) -> dict:
        """{"spent": bool, "confirmed": bool, "txid": spender or None} for one output."""
        out = self._get(f"/tx/{txid}/outspend/{vout}")
        return {"spent": bool(out.get("spent")), "txid": out.get("txid"),
                "confirmed": bool((out.get("status") or {}).get("confirmed"))}

    def tip_time(self) -> int:
        """Timestamp of the latest block (CLTV refunds compare against chain time)."""
        tip_hash = self._get("/blocks/tip/hash")
        return int(self._get(f"/block/{tip_hash}")["timestamp"])

    def median_time(self) -> int:
        """Median time past of the tip: what CHECKLOCKTIMEVERIFY compares a refund's locktime to."""
        tip_hash = self._get("/blocks/tip/hash")
        return int(self._get(f"/block/{tip_hash}")["mediantime"])

    def broadcast(self, raw_hex: str) -> str:
        with httpx.Client(timeout=20.0) as c:
            r = c.post(f"{self.base}/tx", content=raw_hex)
            if r.status_code >= 400:
                raise RuntimeError(f"broadcast refused: {r.text}")
            return r.text.strip()

    def revealed_secret(self, address: str, hash_hex: str, outpoints: list[dict] | None = None,
                        since_height: int | None = None) -> bytes | None:
        """Find the seller's claim spending from `address` and return the secret.

        First asks what spent the known funding outputs (exact, and nothing
        sent to the address can hide it), then reads the address's whole
        history: the mempool, then every confirmed page. Reading only the
        first page would let the seller hide its claim behind 25 dust payments
        to the lock address until the HRH lock expires.
        """
        for op in outpoints or []:
            try:
                spend = self.spend_status(op["txid"], int(op["vout"]))
                if spend["spent"] and spend["txid"]:
                    secret = find_secret_in_tx(self._get(f"/tx/{spend['txid']}"), hash_hex)
                    if secret is not None:
                        return secret
            except httpx.HTTPError:
                continue  # fall back to the address history
        for tx in self._get(f"/address/{address}/txs/mempool"):
            secret = find_secret_in_tx(tx, hash_hex)
            if secret is not None:
                return secret
        path = f"/address/{address}/txs/chain"
        for _ in range(self.MAX_HISTORY_PAGES):
            page = self._get(path)
            for tx in page:
                secret = find_secret_in_tx(tx, hash_hex)
                if secret is not None:
                    return secret
            if len(page) < self.HISTORY_PAGE:
                return None
            path = f"/address/{address}/txs/chain/{page[-1]['txid']}"
        raise RuntimeError(
            f"{address} has more than {self.MAX_HISTORY_PAGES * self.HISTORY_PAGE} transactions; "
            "could not rule out a claim. Look the secret up yourself and pass --secret-hex."
        )


class CoreRpc:
    """Same interface as Esplora, backed by your own Bitcoin Core node.

    Works on a pruned node with no wallet and no address index:
    * confirmed coins at an address: `scantxoutset`
    * unconfirmed: scan the mempool
    * the revealed secret: scan the mempool, then blocks back to `since_height`
      (the BTC tip when buyer-check printed the lock address, so nothing
      earlier can spend it), or the last SCAN_BLOCKS blocks when unknown
    """

    SCAN_BLOCKS = 288  # fallback only: ~2 days of blocks

    def __init__(self, url: str, network: str) -> None:
        self.url, self.network = url, network

    def _rpc(self, method: str, *params):
        r = httpx.post(self.url, json={"jsonrpc": "1.0", "id": "swap", "method": method, "params": list(params)},
                       timeout=120)
        body = r.json()
        if body.get("error"):
            raise RuntimeError(f"{method}: {body['error']}")
        return body["result"]

    def tip_height(self) -> int:
        return int(self._rpc("getblockcount"))

    def tip_time(self) -> int:
        return int(self._rpc("getblockheader", self._rpc("getbestblockhash"))["time"])

    def median_time(self) -> int:
        """Median time past of the tip: what CHECKLOCKTIMEVERIFY compares a refund's locktime to."""
        return int(self._rpc("getblockchaininfo")["mediantime"])

    def broadcast(self, raw_hex: str) -> str:
        return self._rpc("sendrawtransaction", raw_hex)

    def _mempool_txs(self) -> list[dict]:
        out = []
        for txid in self._rpc("getrawmempool"):
            try:
                out.append(self._rpc("getrawtransaction", txid, True))
            except RuntimeError:
                continue  # left the mempool meanwhile
        return out

    def lock_status(self, address: str) -> BtcLockStatus:
        tip = self.tip_height()
        scan = self._rpc("scantxoutset", "start", [f"addr({address})"])
        utxos = [
            {"txid": u["txid"], "vout": u["vout"], "value": round(u["amount"] * 1e8),
             "status": {"confirmed": True, "block_height": u["height"]}}
            for u in scan.get("unspents", [])
        ]
        for tx in self._mempool_txs():
            for o in tx["vout"]:
                if o["scriptPubKey"].get("address") == address:
                    utxos.append({"txid": tx["txid"], "vout": o["n"], "value": round(o["value"] * 1e8),
                                  "status": {"confirmed": False}})
        confs = [(tip - u["status"]["block_height"] + 1) if u["status"]["confirmed"] else 0 for u in utxos]
        return BtcLockStatus(address=address, funded_sats=sum(u["value"] for u in utxos),
                             confirmations=min(confs) if confs else 0, utxos=utxos, tip_height=tip)

    def fee_estimate(self, target_blocks: int = 2) -> float | None:
        try:
            est = self._rpc("estimatesmartfee", target_blocks)
        except (RuntimeError, httpx.HTTPError):
            return None
        rate = est.get("feerate")  # BTC/kvB
        return _fast_rate(rate * 1e5) if rate else None

    def spend_status(self, txid: str, vout: int) -> dict:
        """Without a tx index Core cannot name the spender, only whether there is one."""
        if self._rpc("gettxout", txid, vout, True) is not None:
            return {"spent": False, "confirmed": False, "txid": None}
        in_chain = self._rpc("gettxout", txid, vout, False) is None
        return {"spent": True, "confirmed": in_chain, "txid": None}

    def revealed_secret(self, address: str, hash_hex: str, outpoints: list[dict] | None = None,
                        since_height: int | None = None) -> bytes | None:
        """Scans transactions, not the address history, so nothing sent to the address can hide the claim.

        With `since_height` every block from the tip back to that height is read,
        however long the buyer was offline; without it, the last SCAN_BLOCKS.
        """
        def scan(txs):
            for tx in txs:
                found = find_secret_in_tx({"vin": [{"witness": v.get("txinwitness", [])} for v in tx["vin"]]},
                                          hash_hex)
                if found is not None:
                    return found
            return None

        found = scan(self._mempool_txs())
        if found is not None:
            return found
        h = self._rpc("getbestblockhash")
        read = 0
        while since_height is not None or read < self.SCAN_BLOCKS:
            block = self._rpc("getblock", h, 2)
            if since_height is not None and int(block["height"]) < since_height:
                return None
            found = scan(block["tx"])
            read += 1
            if found is not None or "previousblockhash" not in block:
                return found
            h = block["previousblockhash"]
        return None


def backend(network: str):
    """Your own Bitcoin Core node if one is configured for this network, else Esplora.

    BTC_BACKEND=esplora|core forces a choice; BTC_RPC_URL overrides the node URL.
    Regtest has no public explorer, so it always needs a node.
    """
    choice = os.getenv("BTC_BACKEND", "auto")
    url = os.getenv("BTC_RPC_URL")
    if not url and choice != "esplora":
        # Written by `python scripts/bitcoin_core.py start <network>`: in the
        # folder you run from, or in the clone when running from one.
        cfg_path = next((d / "data" / "bitcoin" / network / "rpc.json"
                         for d in (Path.cwd(), Path(__file__).resolve().parents[1])
                         if (d / "data" / "bitcoin" / network / "rpc.json").exists()), None)
        if cfg_path is not None:
            import json

            cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
            url = f"http://{cfg['user']}:{cfg['password']}@127.0.0.1:{cfg['port']}"
    if url and choice != "esplora":
        core = CoreRpc(url, network)
        try:
            core.tip_height()
            return core
        except Exception as exc:  # noqa: BLE001
            if choice == "core" or network == "regtest":
                raise RuntimeError(f"Bitcoin Core node for {network} is not answering: {exc}") from exc
    if choice == "core" or network == "regtest":
        raise RuntimeError(f"no Bitcoin Core node for {network}: python scripts/bitcoin_core.py start {network}")
    return Esplora(network)


def find_secret_in_tx(tx: dict, hash_hex: str) -> bytes | None:
    """Esplora tx JSON -> the 32-byte witness item whose sha256 is the swap hash."""
    hash_hex = hash_hex.lower()
    for vin in tx.get("vin", []):
        for item in vin.get("witness") or []:
            try:
                b = bytes.fromhex(item)
            except ValueError:
                continue
            if len(b) == 32 and hashlib.sha256(b).hexdigest() == hash_hex:
                return b
    return None
