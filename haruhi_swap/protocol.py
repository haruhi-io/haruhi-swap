"""HRH <-> BTC atomic swap protocol: terms + the safety checks at every step.

Roles
-----
SELLER  sells HRH coins for BTC. Creates the secret. Locks HRH first.
BUYER   pays BTC for HRH. Locks BTC second, with a SHORTER deadline.

Why the coin seller always goes first
-------------------------------------
This chain only makes blocks when there is useful work, so it can stall.
A HRH lock's deadline is a block height; a stall freezes both the refund
and the claim, which is harmless for the leg that lasts LONGER. Blocks are
>= 60 s apart, so "N blocks from now" lasts at least N minutes: the buyer can
check deterministically that the HRH lock outlives the BTC lock by a margin.
The reverse order (HRH leg shorter) is unsafe and is refused.

Steps (each guarded by a check below)
-------------------------------------
1. seller: secret s, H = sha256(s). Lock HRH to buyer, expiry E blocks ahead.
2. buyer:  check_seller_lock() -> fund BTC HTLC(H, seller_pub, buyer_refund_pub, T).
3. seller: check_buyer_btc_lock() -> claim BTC with s (s becomes public).
4. buyer:  check_can_claim_pouw() -> claim HRH with s, before E.
Timeouts: buyer refunds BTC after T; seller refunds HRH from height E.
"""

from __future__ import annotations

import hashlib
import math
import secrets
import time
from dataclasses import asdict, dataclass

import re

from haruhi_swap.btc import HRP as BTC_NETWORKS
from haruhi_wallet.address import is_valid_address
from haruhi_swap.htlc import is_lower_hex32

SWAP_FEE_ATOMS = 1000  # for each HRH lock, claim, refund or release, on a chain that doesn't state a fee
_SWAP_ID = re.compile(r"[0-9a-f]{16}")  # seller-start makes token_hex(8)

# Margins. A block lasts >= 1 minute, so block counts are lower bounds on time.
# Buyer's BTC lock lasts at least 5 h: the 3 h claim margin plus time for the
# funding to confirm and for the seller to check it and reveal.
BTC_TIMEOUT_MIN_S = 5 * 3600
SAFETY_MARGIN_MIN = 6 * 60  # HRH lock must outlive the BTC lock by >= 6 h
# Seller reveals no later than 3 h before T. Bitcoin's median time trails the
# clock by about 1 h, so a claim sent at the deadline has ~4 h (~24 blocks)
# to confirm, with fee bumps (see check_claim_bump), before the buyer can refund.
# Once the refund is valid it can replace an unconfirmed claim (full RBF), and
# the buyer already has the secret, so this margin is the seller's protection
# while they are not watching. It is also the only timing check on the reveal:
# the buyer picks T, and nothing ties T to the agreed btc_timeout_s.
SELLER_CLAIM_MARGIN_S = 3 * 3600
BUYER_CLAIM_MARGIN_BLOCKS = 60  # buyer claims HRH no later than 60 blocks before E
MIN_BTC_CONFIRMATIONS = 2
MIN_POUW_CONFIRMATIONS = 1
MIN_CLAIM_FEE_RATE = 2.0  # sat/vB, used when no fee estimate is available
MIN_FEE_BUMP = 1.0  # sat/vB: BIP-125 replacement pays at least the incremental relay fee more


class SwapCheckFailed(ValueError):
    """A step is unsafe. The message says why; do not proceed."""


@dataclass
class SwapTerms:
    swap_id: str
    pouw_atoms: int
    btc_sats: int
    seller_pouw: str  # seller's haruhi1 (locks HRH, refund goes here)
    buyer_pouw: str  # buyer's haruhi1 (receives HRH)
    seller_btc_pubkey: str  # 33-byte compressed hex: receives BTC
    buyer_btc_pubkey: str  # 33-byte compressed hex: BTC refund
    hash_hex: str  # sha256(secret)
    btc_timeout_s: int = 6 * 3600
    btc_network: str = "testnet"

    def to_dict(self) -> dict:
        return asdict(self)

    def min_pouw_blocks(self) -> int:
        """HRH lock must last at least the BTC timeout + safety margin, in blocks."""
        return math.ceil(self.btc_timeout_s / 60) + SAFETY_MARGIN_MIN


def new_secret() -> tuple[bytes, str]:
    s = secrets.token_bytes(32)
    return s, hashlib.sha256(s).hexdigest()


def validate_terms(t: SwapTerms, fee_atoms: int = SWAP_FEE_ATOMS) -> None:
    if not isinstance(t.swap_id, str) or not _SWAP_ID.fullmatch(t.swap_id):
        # It names the state file: anything but 16 hex digits could point outside the swaps folder.
        raise SwapCheckFailed("swap_id must be 16 lowercase hex digits")
    if t.btc_network not in BTC_NETWORKS:
        raise SwapCheckFailed(f"unknown BTC network {t.btc_network!r}")
    if t.pouw_atoms <= fee_atoms or t.btc_sats <= 0:
        # The buyer's claim pays a fee out of the lock and must leave something.
        raise SwapCheckFailed(f"HRH amount must be more than {fee_atoms} atoms and BTC amount positive")
    if t.btc_sats < 10_000:
        raise SwapCheckFailed("BTC amount below 10,000 sats is uneconomic after Bitcoin fees")
    if t.btc_timeout_s < BTC_TIMEOUT_MIN_S:
        raise SwapCheckFailed(f"BTC timeout must be at least {BTC_TIMEOUT_MIN_S // 3600} h")
    for name in ("seller_pouw", "buyer_pouw"):
        if not is_valid_address(getattr(t, name)):
            # Lowercase only: an uppercase spelling would be a separate account on the chain.
            raise SwapCheckFailed(f"{name} is not a valid lowercase haruhi address")
    if t.seller_pouw == t.buyer_pouw:
        raise SwapCheckFailed("seller and buyer are the same address")
    if not is_lower_hex32(t.hash_hex):
        # An uppercase hash passes every string comparison between terms and lock,
        # opens the BTC script, and can never be claimed on the HRH chain.
        raise SwapCheckFailed("hash must be sha256 in lowercase hex")
    for name in ("seller_btc_pubkey", "buyer_btc_pubkey"):
        k = getattr(t, name)
        if len(k) != 66 or k[:2] not in ("02", "03") or any(c not in "0123456789abcdef" for c in k):
            raise SwapCheckFailed(f"{name} must be a 33-byte compressed public key in lowercase hex")
    if t.seller_btc_pubkey == t.buyer_btc_pubkey:
        raise SwapCheckFailed("seller and buyer BTC keys are the same")


CONFIRMATION_SLACK_BLOCKS = 30  # the lock confirms some blocks after it is sent


def seller_lock_expiry(t: SwapTerms, current_height: int) -> int:
    """Expiry height the seller should use for the HRH lock. Includes slack so
    the buyer's check still passes after the lock waits a few blocks to confirm."""
    return current_height + t.min_pouw_blocks() + BUYER_CLAIM_MARGIN_BLOCKS + CONFIRMATION_SLACK_BLOCKS


# ---------------------------------------------------------------- step 2


def check_seller_lock(t: SwapTerms, lock: dict, current_height: int, fee_atoms: int = SWAP_FEE_ATOMS) -> None:
    """BUYER, before funding BTC. `lock` = GET /htlc/{lock_id} from the chain."""
    validate_terms(t, fee_atoms)
    if not lock.get("confirmed"):
        raise SwapCheckFailed("seller's HRH lock is not in a block yet; wait")
    if current_height - int(lock["locked_height"]) + 1 < MIN_POUW_CONFIRMATIONS:
        raise SwapCheckFailed("not enough HRH confirmations yet")
    if lock["state"] != "open":
        raise SwapCheckFailed(f"HRH lock is {lock['state']}, not open")
    if lock["hash_hex"] != t.hash_hex:
        raise SwapCheckFailed("HRH lock uses a different secret hash than agreed")
    if lock["to_address"] != t.buyer_pouw:
        raise SwapCheckFailed("HRH lock pays someone other than you")
    if lock["from_address"] != t.seller_pouw:
        raise SwapCheckFailed("HRH lock comes from a different seller address")
    if int(lock["atoms"]) < t.pouw_atoms:
        raise SwapCheckFailed(f"HRH lock holds {lock['atoms']} atoms; agreed {t.pouw_atoms}")
    remaining = int(lock["expiry_height"]) - current_height
    needed = t.min_pouw_blocks() + BUYER_CLAIM_MARGIN_BLOCKS
    if remaining < needed:
        raise SwapCheckFailed(
            f"HRH lock expires in {remaining} blocks; needs >= {needed} so it outlives "
            f"your BTC lock (blocks are >= 1 minute)"
        )


def buyer_btc_locktime(t: SwapTerms, now: float | None = None) -> int:
    """Absolute unix time for the buyer's BTC refund (CLTV)."""
    return int((now or time.time()) + t.btc_timeout_s)


# ---------------------------------------------------------------- step 3


def _confirmations(utxo: dict, tip_height: int) -> int:
    st = utxo.get("status") or {}
    return tip_height - int(st["block_height"]) + 1 if st.get("confirmed") else 0


def select_funding(t: SwapTerms, utxos: list[dict], tip_height: int) -> list[dict]:
    """SELLER: the outputs at the BTC lock address that count as the buyer's payment.

    Only a single output worth at least the agreed sats, with enough
    confirmations, counts. Everything else at the address is ignored:
    anyone can send outputs there, so small or unconfirmed ones must neither
    block the claim (by holding the least-confirmed count at 0) nor be
    spent by it (a payment split into dust costs more in fees than it pays).
    Returns the qualifying outputs (esplora shape); raises if none.
    """
    big = [u for u in utxos if int(u["value"]) >= t.btc_sats]
    ok = [u for u in big if _confirmations(u, tip_height) >= MIN_BTC_CONFIRMATIONS]
    if ok:
        return ok
    if big:
        best = max(_confirmations(u, tip_height) for u in big)
        raise SwapCheckFailed(f"BTC lock has {best} confirmations; wait for {MIN_BTC_CONFIRMATIONS}")
    total = sum(int(u["value"]) for u in utxos)
    if total >= t.btc_sats:
        raise SwapCheckFailed(
            f"BTC lock holds {total} sats split over {len(utxos)} outputs, none worth the agreed "
            f"{t.btc_sats}: the payment must be one output. Do not reveal; the buyer can refund after the locktime."
        )
    raise SwapCheckFailed(f"BTC lock holds {total} sats; agreed {t.btc_sats}")


def claim_fee_rate(requested: float | None, estimate: float | None) -> float:
    """Fee rate for the claim that reveals the secret: never below the network's fast estimate."""
    return max(requested or 0.0, estimate or 0.0, MIN_CLAIM_FEE_RATE)


def check_claim_bump(previous: float, requested: float | None, estimate: float | None) -> float:
    """SELLER, after the secret is public: fee rate for a replacement claim.

    No pre-reveal check applies any more (the buyer may already have taken
    the HRH); the only rule is that a replacement must pay more.
    """
    floor = previous + MIN_FEE_BUMP
    if requested is not None:
        if requested < floor:
            raise SwapCheckFailed(f"a replacement must pay at least {floor:g} sat/vB (last claim paid {previous:g})")
        return requested
    return max(floor, previous * 1.25, estimate or 0.0)


def check_buyer_btc_lock(
    t: SwapTerms,
    *,
    funded_sats: int,
    confirmations: int,
    script_matches: bool,
    locktime: int,
    pouw_lock: dict,
    current_height: int,
    now: float | None = None,
) -> None:
    """SELLER, before claiming BTC (which reveals the secret)."""
    now = now or time.time()
    if not script_matches:
        raise SwapCheckFailed("BTC lock script does not match the agreed hash/keys/locktime")
    if funded_sats < t.btc_sats:
        raise SwapCheckFailed(f"BTC lock holds {funded_sats} sats; agreed {t.btc_sats}")
    if confirmations < MIN_BTC_CONFIRMATIONS:
        raise SwapCheckFailed(f"BTC lock has {confirmations} confirmations; wait for {MIN_BTC_CONFIRMATIONS}")
    if now > locktime - SELLER_CLAIM_MARGIN_S:
        raise SwapCheckFailed("too close to the BTC refund time; the buyer could refund first. Do not reveal.")
    if pouw_lock.get("state") != "open":
        raise SwapCheckFailed(f"your HRH lock is {pouw_lock.get('state')}; do not reveal")
    if current_height >= int(pouw_lock["expiry_height"]):
        raise SwapCheckFailed("your HRH lock already expired; refund it instead of revealing")


# ---------------------------------------------------------------- step 4


def check_can_claim_pouw(t: SwapTerms, lock: dict, preimage: bytes, current_height: int) -> list[str]:
    """BUYER, after the seller revealed the secret. Returns warnings; raises if pointless."""
    if hashlib.sha256(preimage).hexdigest() != t.hash_hex:
        raise SwapCheckFailed("that secret does not match the swap hash")
    if lock["state"] != "open":
        raise SwapCheckFailed(f"HRH lock is already {lock['state']}")
    warnings = []
    left = int(lock["expiry_height"]) - current_height
    if left < BUYER_CLAIM_MARGIN_BLOCKS:
        warnings.append(f"only {left} blocks before the seller may refund; claim immediately")
    return warnings


def check_can_release_pouw(lock: dict, btc_funded_sats: int | None, confirmed_no_btc: bool = False) -> None:
    """BUYER, before giving up the claim so the seller gets the HRH back now.

    Releasing is only safe if the buyer has no BTC sitting in the swap's lock:
    the seller still knows the secret and could claim that BTC after you have
    released the HRH. `btc_funded_sats` is what the BTC lock address holds
    (None if unknown, which then needs an explicit confirmation).
    """
    if lock.get("state") != "open":
        raise SwapCheckFailed(f"HRH lock is {lock.get('state')}, nothing to release")
    if btc_funded_sats is None:
        if not confirmed_no_btc:
            raise SwapCheckFailed(
                "cannot see a BTC lock for this swap; if you are sure you never funded one, "
                "pass --confirm-no-btc-locked"
            )
        return
    if btc_funded_sats > 0:
        raise SwapCheckFailed(
            f"your BTC lock still holds {btc_funded_sats} sats; the seller could claim it with the secret. "
            "Refund it after the locktime (buyer-refund-btc) before releasing."
        )


def check_can_refund_pouw(lock: dict, current_height: int) -> None:
    """SELLER, if the buyer never funded BTC or the swap was abandoned."""
    if lock["state"] != "open":
        raise SwapCheckFailed(f"HRH lock is {lock['state']}")
    if current_height + 1 < int(lock["expiry_height"]):
        raise SwapCheckFailed(f"refund allowed from height {lock['expiry_height']}")
