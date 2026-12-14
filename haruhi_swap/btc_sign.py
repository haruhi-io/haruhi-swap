"""Sign the BTC side of a swap: the seller's claim and the buyer's refund.

Uses `embit` (a dependency of this package) for secp256k1, BIP-143 sighash and
transaction serialization. The HTLC script itself comes from btc.py.
Private keys are used only through embit's libsecp256k1 bindings: embit falls
back to pure Python without a warning when that library fails to load, and
this module refuses to sign or make keys on that fallback.

Claim  (seller):  witness = <sig> <secret> 0x01 <script>, any time before a refund.
Refund (buyer):   witness = <sig> <empty> <script>, nLockTime = the agreed
                  locktime. Bitcoin accepts it only once median chain time
                  passes locktime.

Both set input sequence 0xfffffffd: below 0xffffffff so nLockTime counts, and
below 0xfffffffe so the transaction opts in to BIP-125 replacement. A claim
that sits unconfirmed after the secret is public must be fee-bumpable, or the
buyer can wait out the locktime and refund (seller-claim-btc re-signs at a
higher fee rate).

An input worth less than the fee it adds is left out: otherwise anyone could
send 330-sat outputs to the lock address and make the claim or refund cost
more than it collects.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from embit import ec
from embit.util import secp256k1 as _secp_backend
from embit.networks import NETWORKS
from embit.script import Script, Witness, address_to_scriptpubkey
from embit.transaction import SIGHASH, Transaction, TransactionInput, TransactionOutput

DUST_SATS = 546
_NET = {"mainnet": "main", "testnet": "test", "testnet4": "test", "signet": "signet", "regtest": "regtest"}
LIBSECP_BACKEND = "embit.util.ctypes_secp256k1"
SEQUENCE_RBF = 0xFFFFFFFD  # nLockTime enforced, BIP-125 replaceable
_MAX_SIG = 73  # DER signature (at most 72) + sighash byte


def require_libsecp256k1() -> None:
    """Refuse to touch a private key unless embit signs through libsecp256k1."""
    backend = _secp_backend.ecdsa_sign.__module__
    if backend != LIBSECP_BACKEND:
        raise RuntimeError(
            f"embit is using {backend}, not libsecp256k1: refusing to sign. "
            "Reinstall embit (a dependency of this package) on a platform its wheel ships a library for, "
            "or install libsecp256k1."
        )


@dataclass
class Utxo:
    txid: str  # display (big-endian) hex, as explorers show it
    vout: int
    value: int  # sats


def new_key() -> tuple[str, str]:
    """(private key hex, compressed public key hex): a one-time key for one swap."""
    require_libsecp256k1()
    pk = ec.PrivateKey(__import__("secrets").token_bytes(32))
    return pk.secret.hex(), pk.get_public_key().sec().hex()


def pubkey_of(priv_hex: str) -> str:
    require_libsecp256k1()
    return ec.PrivateKey(bytes.fromhex(priv_hex)).get_public_key().sec().hex()


def _vsize(tx: Transaction, sig_pad: int = 0) -> int:
    full = len(tx.serialize()) + sig_pad
    stripped = Transaction(tx.version, [TransactionInput(i.txid, i.vout, sequence=i.sequence) for i in tx.vin],
                           tx.vout, tx.locktime)
    base = len(stripped.serialize())
    return -(-(3 * base + full) // 4)


def _fee_vsize(tx: Transaction) -> int:
    """vsize with each input's signature (witness item 0) counted at its longest.

    The fee is sized on a draft signed with a placeholder fee; re-signing with
    the real fee can give a signature a byte longer (no low-R grinding), which
    would leave the final tx paying just under the requested rate.
    """
    return _vsize(tx, sig_pad=sum(_MAX_SIG - len(i.witness.items[0]) for i in tx.vin))


def input_vsize(witness_script: bytes, stack: list[bytes]) -> int:
    """Virtual size one HTLC input adds: 41 base bytes plus its witness."""
    def item(b_len: int) -> int:
        return (1 if b_len < 0xFD else 3) + b_len
    witness = 1 + item(_MAX_SIG) + sum(item(len(x)) for x in stack) + item(len(witness_script))
    return -(-(4 * 41 + witness) // 4)


def _build(
    utxos: list[Utxo],
    witness_script: bytes,
    priv_hex: str,
    to_address: str,
    fee_rate: float,
    stack: list[bytes],
    locktime: int,
    sequence: int,
) -> Transaction:
    require_libsecp256k1()
    per_input = input_vsize(witness_script, stack) * fee_rate
    utxos = [u for u in utxos if u.value > per_input]  # dust costs more to spend than it holds
    if not utxos:
        raise ValueError("nothing to spend: the lock address holds no output worth its fee")
    key = ec.PrivateKey(bytes.fromhex(priv_hex))
    script = Script(witness_script)
    out_spk = address_to_scriptpubkey(to_address)
    total = sum(u.value for u in utxos)

    def assemble(fee: int) -> Transaction:
        if total - fee < DUST_SATS:
            raise ValueError(f"after a {fee}-sat fee only {total - fee} sats remain (dust)")
        tx = Transaction(
            version=2,
            vin=[TransactionInput(bytes.fromhex(u.txid), u.vout, sequence=sequence) for u in utxos],
            vout=[TransactionOutput(total - fee, out_spk)],
            locktime=locktime,
        )
        for i, u in enumerate(utxos):
            h = tx.sighash_segwit(i, script, u.value, SIGHASH.ALL)
            sig = key.sign(h).serialize() + bytes([SIGHASH.ALL])
            tx.vin[i].witness = Witness([sig, *stack, witness_script])
        return tx

    draft = assemble(0)  # same size as the final; a guessed fee could wrongly hit the dust check
    fee = max(int(_fee_vsize(draft) * fee_rate + 0.999), 110)
    return assemble(fee)


def build_claim(
    utxos: list[Utxo], witness_script: bytes, seller_priv_hex: str, secret: bytes, to_address: str,
    fee_rate: float = 2.0,
) -> Transaction:
    if len(secret) != 32:
        raise ValueError("secret must be 32 bytes")
    return _build(utxos, witness_script, seller_priv_hex, to_address, fee_rate,
                  stack=[secret, b"\x01"], locktime=0, sequence=SEQUENCE_RBF)


def build_refund(
    utxos: list[Utxo], witness_script: bytes, buyer_priv_hex: str, locktime: int, to_address: str,
    fee_rate: float = 2.0,
) -> Transaction:
    return _build(utxos, witness_script, buyer_priv_hex, to_address, fee_rate,
                  stack=[b""], locktime=locktime, sequence=SEQUENCE_RBF)


def p2wpkh_address(pub_hex: str, network: str) -> str:
    """Plain single-key address for a one-time funding wallet (e.g. faucet coins)."""
    from embit.script import p2wpkh

    return p2wpkh(ec.PublicKey.parse(bytes.fromhex(pub_hex))).address(NETWORKS[_NET[network]])


def build_funding(
    utxos: list[Utxo], priv_hex: str, htlc_address: str, amount_sats: int, change_address: str,
    fee_rate: float = 2.0,
) -> Transaction:
    """Spend P2WPKH coins (from p2wpkh_address) into the swap's HTLC address, change back."""
    from embit.script import p2pkh

    key = ec.PrivateKey(bytes.fromhex(priv_hex))
    pub = key.get_public_key()
    script_code = p2pkh(pub)  # BIP-143 scriptCode for P2WPKH
    total = sum(u.value for u in utxos)

    def assemble(fee: int) -> Transaction:
        change = total - amount_sats - fee
        if change < 0:
            raise ValueError(f"funding wallet holds {total} sats; need {amount_sats} + {fee} fee")
        outs = [TransactionOutput(amount_sats, address_to_scriptpubkey(htlc_address))]
        if change >= DUST_SATS:
            outs.append(TransactionOutput(change, address_to_scriptpubkey(change_address)))
        tx = Transaction(version=2, vin=[TransactionInput(bytes.fromhex(u.txid), u.vout) for u in utxos],
                         vout=outs, locktime=0)
        for i, u in enumerate(utxos):
            h = tx.sighash_segwit(i, script_code, u.value, SIGHASH.ALL)
            tx.vin[i].witness = Witness([key.sign(h).serialize() + bytes([SIGHASH.ALL]), pub.sec()])
        return tx

    draft = assemble(0)  # may carry a change output the final drops: a slightly high fee, never low
    return assemble(max(int(_fee_vsize(draft) * fee_rate + 0.999), 110))


def embit_p2wsh_address(witness_script: bytes, network: str) -> str:
    """Independent cross-check of swap.btc.p2wsh_address using embit's encoder."""
    from embit.script import p2wsh

    return p2wsh(Script(witness_script)).address(NETWORKS[_NET[network]])


def _script_true(item: bytes) -> bool:
    """Bitcoin Script truthiness: any non-zero byte, except a lone sign bit (negative zero) at the end."""
    return any(item[:-1]) or (len(item) > 0 and item[-1] not in (0x00, 0x80))


def verify_input_signature(tx: Transaction, index: int, witness_script: bytes, value: int) -> bool:
    """Check the input's signature against the BIP-143 sighash and the script's key for that branch."""
    items = tx.vin[index].witness.items
    sig_der, branch = items[0][:-1], items[-2]
    script = witness_script
    # Fixed layout from btc.htlc_script: IF SIZE <32> EQUALVERIFY SHA256 <H> EQUALVERIFY <seller>
    seller_pub = script[41:74]
    buyer_pub = script[-35:-2]  # ... <buyer> ENDIF CHECKSIG
    pub = seller_pub if _script_true(branch) else buyer_pub  # OP_IF's rule; MINIMALIF is only policy in v0
    h = tx.sighash_segwit(index, Script(witness_script), value, SIGHASH.ALL)
    return ec.PublicKey.parse(pub).verify(ec.Signature.parse(sig_der), h)


def txid(tx: Transaction) -> str:
    return tx.txid().hex()


def secret_hash_ok(secret: bytes, hash_hex: str) -> bool:
    return hashlib.sha256(secret).hexdigest() == hash_hex
