# Review brief, round 2: do both chains read the swap terms the same way?

> Until 2026-12-14 this code lived in Haruhi's node repository (haruhi-coin-frontier, not public yet). The commits named here are from there, and the paths are the old ones: `swap/` is now `haruhi_swap/` (`swap/__main__.py` is `haruhi_swap/cli.py`), and `wallet/htlc.py` is the chain's copy of `haruhi_swap/htlc.py`. The offer board (`swap/offers.py`) was dropped.

**Commit:** `760c9ae` (pinned; please review exactly this commit, and quote line numbers from it).

> Kept as sent. The haruhi-coin-frontier history was later rewritten: `760c9ae` no longer exists (the review record's zip SHA-256 identifies the code), and round 1's fixes, `ccf2737` below, are now `5b09cd0`.

## The question

Find any value in the swap terms that the BTC script, the swap tool and the HRH chain could interpret differently. A mismatch like that lets one party pass every check and still take both sides.

The first review found one case of this: a hash written in uppercase. Both sides accepted it, but the Bitcoin script opened with the secret while the HRH chain refused it, so the seller kept the BTC and refunded the HRH. It is fixed in `ccf2737`, and `docs/reviews/2026-12-12-btc-swap.md` has the details. We are looking for any others.

Values to check, end to end:
- the hash
- the amounts (atoms against sats)
- the buyer and seller addresses and BTC keys
- the expiry height against the BTC locktime
- the BTC network
- `swap_id` and `lock_id`

## Code in scope

| File | What to read |
|---|---|
| `swap/protocol.py` | `SwapTerms`, `validate_terms`, `check_seller_lock`, `seller_lock_expiry`, `buyer_btc_locktime`, `check_can_claim_pouw`, `check_can_release_pouw`, `check_can_refund_pouw` |
| `wallet/htlc.py` | the lock, claim, refund and release transactions: their signed fields (`_canon`) and `verify_*` |
| `chain/node.py` | `_admit_tx_locked`, `_admit_settle_locked`, `_apply_lock_locked`, `_apply_claim_locked`, and `htlc_lock`, `htlc_claim`, `htlc_refund`, `htlc_release`, `htlc_get` |
| `swap/__main__.py` | where terms move from one party to the other: `seller_start`, `buyer_check`, `seller_claim_btc`, `buyer_claim` |

## Already covered (no need to re-check)

- The Bitcoin script, the claim and refund witnesses, RBF and fees, and the fixes in `ccf2737`, from round 1.
- 28 tests against a real Bitcoin Core node (regtest), in `tests/test_btc_regtest_adversarial.py`:
  - witness malleability
  - CLTV against median time past at L-1, L and L+1, and a 5-byte locktime
  - stuck claims: RBF, CPFP and pinning
  - funding attacks
  - the swap tool's own refund timing and secret search against Core
- Run them with `BITCOIND=/path/to/bitcoind python -m unittest tests/test_btc_regtest_adversarial.py`.

## What to send back

A list of findings, each with:
- the commit line it refers to
- the value involved
- the attack in one or two sentences
- a severity

Please also say "nothing found" for each value you checked, so we know it was covered.
