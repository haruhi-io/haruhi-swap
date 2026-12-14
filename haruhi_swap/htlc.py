"""Hash time-locked contracts (HTLC): the on-chain half of an atomic swap.

LOCK    sender locks `atoms` for `recipient`, behind sha256(secret) = `hash_hex`,
        until block `expiry_height`.
CLAIM   the recipient (and only the recipient: it must be signed by them)
        reveals the secret and receives the coins, at any time while the
        lock is still open.
REFUND  the sender (signed by them) takes the coins back, but only in a
        block at height >= expiry_height, and only if nobody claimed.
RELEASE the recipient (signed by them) gives up the claim at any time; the
        coins go back to the sender immediately. Used to unwind an abandoned
        swap without waiting for expiry.

The hash is SHA-256, the same as Bitcoin's OP_SHA256, so one secret can lock
coins on both chains. Fees are burned. Claim and refund fees come out of the
locked amount, so a recipient with an empty wallet can still claim.

This is the client's copy of haruhi-coin-frontier's wallet/htlc.py, which the
chain uses to check these transactions. Signing payloads and txids must stay
byte-for-byte the same as there: change both together, never one.
"""

from __future__ import annotations

import hashlib
import json
import time

from typing import Literal

from pydantic import BaseModel, Field

from haruhi_wallet.address import AddressError, address_payload, is_valid_address, pubkey_hash
from haruhi_wallet.keys import Keypair, sign_message, verify_message
from haruhi_wallet.tx import TxValidationResult


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def is_lower_hex32(value: str) -> bool:
    """64 lowercase hex digits: the only spelling of a sha256 that hexdigest() can equal."""
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def _canon(body: dict) -> bytes:
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def _key_matches(public_key_hex: str, address: str) -> bool:
    try:
        return pubkey_hash(bytes.fromhex(public_key_hex)) == address_payload(address)
    except (AddressError, ValueError):
        return False


class HtlcLockTx(BaseModel):
    kind: Literal["htlc_lock"] = "htlc_lock"
    txid: str = ""  # also the lock id
    from_address: str
    to_address: str
    atoms: int
    fee_atoms: int
    nonce: int
    hash_hex: str  # sha256(secret), 32 bytes hex
    expiry_height: int
    public_key_hex: str
    signature_hex: str = ""
    created_at: float = Field(default_factory=time.time)

    def signing_payload(self) -> bytes:
        return _canon(
            {
                "kind": self.kind,
                "from_address": self.from_address,
                "to_address": self.to_address,
                "atoms": self.atoms,
                "fee_atoms": self.fee_atoms,
                "nonce": self.nonce,
                "hash_hex": self.hash_hex,
                "expiry_height": self.expiry_height,
                "public_key_hex": self.public_key_hex,
                "created_at": self.created_at,
            }
        )

    def compute_txid(self) -> str:
        return sha256_hex(self.signing_payload() + bytes.fromhex(self.signature_hex or "00"))


class HtlcClaimTx(BaseModel):
    kind: Literal["htlc_claim"] = "htlc_claim"
    txid: str = ""
    lock_id: str
    preimage_hex: str
    fee_atoms: int
    public_key_hex: str  # must belong to the lock's recipient
    signature_hex: str = ""
    created_at: float = Field(default_factory=time.time)

    def signing_payload(self) -> bytes:
        return _canon(
            {
                "kind": self.kind,
                "lock_id": self.lock_id,
                "preimage_hex": self.preimage_hex,
                "fee_atoms": self.fee_atoms,
                "public_key_hex": self.public_key_hex,
                "created_at": self.created_at,
            }
        )

    def compute_txid(self) -> str:
        return sha256_hex(self.signing_payload() + bytes.fromhex(self.signature_hex or "00"))


class HtlcRefundTx(BaseModel):
    kind: Literal["htlc_refund"] = "htlc_refund"
    txid: str = ""
    lock_id: str
    fee_atoms: int
    public_key_hex: str  # must belong to the lock's sender
    signature_hex: str = ""
    created_at: float = Field(default_factory=time.time)

    def signing_payload(self) -> bytes:
        return _canon(
            {
                "kind": self.kind,
                "lock_id": self.lock_id,
                "fee_atoms": self.fee_atoms,
                "public_key_hex": self.public_key_hex,
                "created_at": self.created_at,
            }
        )

    def compute_txid(self) -> str:
        return sha256_hex(self.signing_payload() + bytes.fromhex(self.signature_hex or "00"))


class HtlcReleaseTx(BaseModel):
    """The RECIPIENT gives up their claim; the coins go back to the sender now,
    without waiting for expiry. For abandoned swaps where no BTC was locked."""

    kind: Literal["htlc_release"] = "htlc_release"
    txid: str = ""
    lock_id: str
    fee_atoms: int
    public_key_hex: str  # must belong to the lock's recipient
    signature_hex: str = ""
    created_at: float = Field(default_factory=time.time)

    def signing_payload(self) -> bytes:
        return _canon(
            {
                "kind": self.kind,
                "lock_id": self.lock_id,
                "fee_atoms": self.fee_atoms,
                "public_key_hex": self.public_key_hex,
                "created_at": self.created_at,
            }
        )

    def compute_txid(self) -> str:
        return sha256_hex(self.signing_payload() + bytes.fromhex(self.signature_hex or "00"))


def build_release(*, keypair: Keypair, lock_id: str, fee_atoms: int) -> HtlcReleaseTx:
    tx = HtlcReleaseTx(lock_id=lock_id, fee_atoms=fee_atoms, public_key_hex=keypair.public_key_hex)
    return _sign(tx, keypair)


def verify_release(tx: HtlcReleaseTx, lock: dict) -> TxValidationResult:
    if not _key_matches(tx.public_key_hex, lock["to_address"]):
        return TxValidationResult(False, "only the recipient can release a lock")
    return _sig_ok(tx)


def _sign(tx, keypair: Keypair):
    tx.signature_hex = sign_message(keypair, tx.signing_payload()).hex()
    tx.txid = tx.compute_txid()
    return tx


def build_lock(
    *,
    keypair: Keypair,
    from_address: str,
    to_address: str,
    atoms: int,
    hash_hex: str,
    expiry_height: int,
    nonce: int,
    fee_atoms: int,
) -> HtlcLockTx:
    tx = HtlcLockTx(
        from_address=from_address,
        to_address=to_address,
        atoms=atoms,
        fee_atoms=fee_atoms,
        nonce=nonce,
        hash_hex=hash_hex,
        expiry_height=expiry_height,
        public_key_hex=keypair.public_key_hex,
    )
    return _sign(tx, keypair)


def build_claim(*, keypair: Keypair, lock_id: str, preimage: bytes, fee_atoms: int) -> HtlcClaimTx:
    tx = HtlcClaimTx(
        lock_id=lock_id, preimage_hex=preimage.hex(), fee_atoms=fee_atoms, public_key_hex=keypair.public_key_hex
    )
    return _sign(tx, keypair)


def build_refund(*, keypair: Keypair, lock_id: str, fee_atoms: int) -> HtlcRefundTx:
    tx = HtlcRefundTx(lock_id=lock_id, fee_atoms=fee_atoms, public_key_hex=keypair.public_key_hex)
    return _sign(tx, keypair)


def _sig_ok(tx) -> TxValidationResult:
    if not tx.signature_hex:
        return TxValidationResult(False, "missing signature")
    try:
        ok = verify_message(tx.public_key_hex, tx.signing_payload(), bytes.fromhex(tx.signature_hex))
    except ValueError:
        ok = False
    if not ok:
        return TxValidationResult(False, "bad signature")
    if tx.txid != tx.compute_txid():
        return TxValidationResult(False, "txid mismatch")
    return TxValidationResult(True)


def verify_lock(tx: HtlcLockTx) -> TxValidationResult:
    """Stateless checks. Balance, nonce and expiry window are checked by the chain."""
    if not is_valid_address(tx.from_address) or not is_valid_address(tx.to_address):
        return TxValidationResult(False, "invalid address")
    if tx.from_address == tx.to_address:
        return TxValidationResult(False, "cannot lock to yourself")
    if tx.atoms <= 0 or tx.fee_atoms < 0:
        return TxValidationResult(False, "bad amount")
    if not is_lower_hex32(tx.hash_hex):
        # Lowercase only: claims compare sha256(secret).hexdigest() to this string,
        # so an uppercase hash would make the lock unclaimable with the right secret.
        return TxValidationResult(False, "hash must be 32-byte sha256 in lowercase hex")
    if not _key_matches(tx.public_key_hex, tx.from_address):
        return TxValidationResult(False, "public key does not match from_address")
    return _sig_ok(tx)


def verify_claim(tx: HtlcClaimTx, lock: dict) -> TxValidationResult:
    """`lock` is the chain's record of the open lock."""
    try:
        preimage = bytes.fromhex(tx.preimage_hex)
    except ValueError:
        return TxValidationResult(False, "preimage is not hex")
    if len(preimage) != 32:
        return TxValidationResult(False, "preimage must be 32 bytes")
    if sha256_hex(preimage) != lock["hash_hex"]:
        return TxValidationResult(False, "wrong secret")
    if not _key_matches(tx.public_key_hex, lock["to_address"]):
        return TxValidationResult(False, "only the recipient can claim")
    return _sig_ok(tx)


def verify_refund(tx: HtlcRefundTx, lock: dict) -> TxValidationResult:
    if not _key_matches(tx.public_key_hex, lock["from_address"]):
        return TxValidationResult(False, "only the sender can refund")
    return _sig_ok(tx)
