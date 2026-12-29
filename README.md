# Haruhi Swap (HRH ↔ BTC)

Trade HRH for BTC with no exchange and no middleman. Either both sides get paid or both get refunded. Nobody else ever holds the coins.

The two sides find each other and agree the terms (amounts, addresses, BTC public keys) between themselves. Nobody runs a board or market for this: the tool is open-source software each side runs on their own machine.

> **Experimental.** Haruhi is pre-launch and has no mainnet. Swaps have run
> on Bitcoin signet and regtest only. Before any real BTC, do one swap with a
> small amount and keep the default timeouts. Apache-2.0: no warranty.

## Install

```
git clone https://github.com/haruhi-io/haruhi-swap && cd haruhi-swap
pip install .            # Python 3.10+; pulls haruhi-wallet 0.7.0 and embit 0.8.0
haruhi-swap --help
```

Your HRH keys come from [haruhi-wallet](https://github.com/haruhi-io/haruhi-wallet)
(`--wallet`, default `~/.haruhi/wallet.json`; `--label` picks the account).
An encrypted wallet (`haruhi-wallet encrypt`) works too: you're asked for its
passphrase, or it's read from the file named in `HARUHI_PASSPHRASE_FILE`.
Swap state, including your secret and one-time BTC keys, is saved under
`data/swaps/` in the folder you run from: back it up until the swap settles.
With a passphrase (the same `HARUHI_PASSPHRASE_FILE` or prompt as the wallet),
these files are written encrypted; on Bitcoin mainnet or Haruhi mainnet they
must be. `haruhi-swap encrypt` encrypts the ones already there
(`--new-passphrase-file F` changes the passphrase). Keep the passphrase with
the backup: without it a swap can't be claimed or refunded.
The on-chain half (locks, claims, refunds, releases) is part of Haruhi's
consensus rules, in Haruhi's node software
([haruhi-node](https://github.com/haruhi-io/haruhi-node): `wallet/htlc.py`, `chain/node.py`). `haruhi_swap/htlc.py` is the client's copy
of the transaction builders and must stay byte-for-byte compatible with it.

## How it works

One secret `s` and its hash `H = sha256(s)` lock coins on both chains.

```
SELLER (has HRH)                                  BUYER (has BTC)
1. haruhi-swap seller-start ...
   locks HRH to buyer behind H, long deadline  ─► terms + lock_id
                                                   2. haruhi-swap buyer-check ...
                                                      checks the lock, prints a BTC address
                                                      funds it from any BTC wallet (shorter deadline)
3. haruhi-swap seller-check-btc ...
   checks the BTC lock, then claims the BTC,
   which publishes s on Bitcoin
                                                   4. haruhi-swap buyer-claim ...
                                                      reads s from Bitcoin, claims HRH
Timeouts: seller-refund (HRH, from the expiry height) · buyer refunds BTC after the locktime
Abandoned before any BTC was locked: buyer-release (the seller gets the HRH back now)
```

**Release (early unwind).** The buyer is the only one who can ever claim the HRH lock, so the buyer can also give that claim up: `haruhi-swap buyer-release --swap-id <id>` returns the coins to the seller in the next block instead of after ~13 h. The tool refuses if the buyer's BTC lock holds funds, because the seller could still claim that BTC with the secret. With no saved swap state it requires `--confirm-no-btc-locked`. In a block, claims are applied before releases and releases before refunds.

**The coin seller always goes first and locks for longer.** This chain only makes blocks when there is useful work, so it can stall. A HRH lock's deadline is a block height, so a stall freezes the refund *and* the claim. That is harmless for the longer leg and dangerous for the shorter one. Blocks are at least 60 s apart, so "N blocks from now" lasts at least N minutes. The buyer's tool uses that to check the HRH lock outlives the BTC lock.

## What stops cheating

| Attack | Defence | Where |
|---|---|---|
| Steal the coins after the secret goes public | A claim must be **signed by the recipient**, so seeing the secret is useless to anyone else | consensus (haruhi-coin-frontier `wallet/htlc.py`, `chain/node.py`) |
| Refund early, or refund someone else's lock | Refund only from `expiry_height`, signed by the sender | consensus |
| Claim and refund the same lock / claim twice | A lock settles once; in one block: claims, then releases, then refunds | consensus |
| Someone else unwinds the lock (release) | Release must be signed by the recipient; the buyer's tool refuses while its BTC lock holds funds | consensus + `haruhi_swap/protocol.py` |
| Lock coins for years, or spam locks | Expiry must be 10 to 20,160 blocks ahead, and every lock pays a fee | consensus |
| Forge a claim in a stored or synced block | Block hash covers every transaction; replay re-checks every lock, claim and refund | consensus |
| Seller locks the wrong hash, amount or recipient, or too short a deadline | `buyer-check` refuses to fund BTC: "DO NOT FUND BTC: …" | `haruhi_swap/protocol.py` |
| Buyer underfunds BTC, uses a different script, or leaves too little time | `seller-check-btc` refuses to reveal the secret | `haruhi_swap/protocol.py` |
| Losing the secret on a shared machine | Seller and buyer state are kept in separate files; a file holding the secret is never overwritten | `haruhi_swap/cli.py` |

**What can't be fully prevented:** a buyer can agree a swap, let the seller lock, then never fund the BTC. The seller loses no coins, but they're tied up until the lock expires (about 13 h with the defaults). That's the "free option" every atomic swap has. Sellers limit it by swap size, or by asking a buyer they don't know to fund first in a small swap.

## Fees

| Fee | Amount | Goes to | Why |
|---|---|---|---|
| Transaction fee: every transfer, lock, claim and refund | ≥ 1,000 atoms (0.00001 coin), `MIN_TX_FEE_ATOMS` | **burned** | Anti-spam. Each lock occupies chain state |
| Trading fee | **none** | — | See below |
| Bitcoin network fee | set by the BTC wallet | Bitcoin miners | Outside this chain |

**No trading fee, deliberately.** A percentage cut on trades only makes sense for someone who provides something: custody, matching, liquidity. The swap needs none of that, so a protocol cut would just be a toll. People would trade off-platform to avoid it, and charging it would make whoever collects it look like an exchange operator. The flat burned transaction fee is enough to stop spam. If a third party ever runs a venue and charges for matching, that's their choice, not a protocol rule.

## Status

| Piece | State |
|---|---|
| On-chain locks, claims and refunds, with consensus checks | **done**, 10 attack tests |
| Swap protocol checks at every step | **done** |
| Bitcoin lock script and address (verified against BIP-173 vectors and cross-checked with embit), Esplora lock check, reading the secret from a claim | **done** |
| Coin side of a swap, live on the testnet | **done** (lock → buyer check → claim) |
| Signing the BTC claim (`seller-claim-btc`) and refund (`buyer-refund-btc`) with embit; `--dry-run` prints the signed tx | **done**. Signatures verified against the BIP-143 sighash in tests |
| Real Bitcoin Core (31.2, release signatures verified) on regtest: claim, refund, funding accepted and mined; wrong secret, wrong key, early refund, backdated locktime rejected | **done 2026-11-14**, `scripts/swap_regtest.py` (7/7) |
| Full cross-chain swap: Haruhi testnet ↔ Bitcoin Core regtest, lock → check → fund → claim BTC → read secret → claim HRH | **done 2026-11-14**, `scripts/swap_full_regtest.py` |
| **A swap on the public signet** (real network, via mempool.space) | **done 2026-11-14**: 2 HRH ↔ 100,000 signet sats. Funding `f644f3a2e5e8a89e867240d8ff87754dd5d8686bb5378ad0b6027bf06c1d8929`, seller's claim `c7f0c113cc2871eab553c31e36131269ec2ad3dbe9e634c614d5ad0ebf113540` (seller got 99,720 sats), buyer got 1.99999 HRH at testnet height 12 |

Before real BTC (mainnet): run the same flow once with a small amount and keep timeouts at the defaults.

**Fees.** `--fee-rate` defaults to the Bitcoin backend's estimate (2 sat/vB only if it has none), and the claim that reveals the secret never pays less than the fast estimate. Claims and refunds are BIP-125 replaceable: if your claim is still unconfirmed, run `seller-claim-btc` again and it re-signs the same input at a higher fee rate. It does this even after the buyer has taken the HRH, since that is exactly when the claim must confirm before the buyer can refund.

**What counts as the payment.** The seller only counts, and only claims, a single confirmed output at the lock address worth at least the agreed sats. Pay the lock in one output (`btc-fund` does). Anything else sent there is ignored, so outputs from strangers can neither stall nor shrink the claim. A payment split across outputs is refused; the buyer refunds it after the locktime.

Esplora calls reveal which addresses you watch to the service (mempool.space by default). Set `ESPLORA_URL` to your own instance to avoid that.

## Bitcoin Core (your own node)

`scripts/bitcoin_core.py` manages Bitcoin Core for this tool:

```
python scripts/bitcoin_core.py install          # download + verify + extract to tools/bitcoin-core/ (gitignored)
python scripts/bitcoin_core.py start regtest    # private network, instant blocks (testing)
python scripts/bitcoin_core.py start signet     # public signet, pruned to ~1 GB; first sync takes a while
python scripts/bitcoin_core.py status signet
python scripts/bitcoin_core.py stop signet
```

- **Install verifies before extracting:** the archive's SHA-256 must match the release `SHA256SUMS`, and `SHA256SUMS` needs at least 3 good signatures from Bitcoin Core's builder keys (bitcoin-core/guix.sigs) and no bad ones. Installed: 31.2, 8 good / 0 bad. Details in `tools/bitcoin-core/INSTALLED.json`.
- **Nodes:** RPC on 127.0.0.1 only, with a random password in `data/bitcoin/<network>/rpc.json`. No wallet is needed on the node.
- **The swap tool uses your node automatically** when one is running for the swap's network; otherwise it falls back to mempool.space. It prints which one (`[btc] … data from …`). `BTC_BACKEND=core|esplora` forces a choice. With your own node, nobody else learns which addresses you watch.
- Works on a pruned node: `scantxoutset` for lock funds, mempool + the last 288 blocks for the revealed secret.

Test scripts (all need `bitcoin_core.py start regtest`; the two full swaps also need the HRH testnet from a haruhi-coin-frontier checkout, found at `../haruhi-coin-frontier` or `HARUHI_FRONTIER`):

| Script | What it proves | Last result |
|---|---|---|
| `scripts/swap_regtest.py` | Bitcoin Core accepts our claim, refund and funding; rejects wrong secret, wrong key, early refund, backdated locktime | 7/7, 2026-11-14 |
| `scripts/swap_full_regtest.py` | Full Haruhi ↔ BTC swap with protocol checks | passed 2026-12-14 against a fresh local testnet |
| `scripts/swap_cli_regtest.py` | The same swap through the real `haruhi-swap` commands, BTC data from your own node | passed 2026-12-14 against a fresh local testnet |


## Tests

```
pip install .
python -m unittest discover -s tests -t . -v
```

The adversarial tests in `tests/test_btc_regtest_adversarial.py` run against
a real `bitcoind` and skip without one: install it with
`python scripts/bitcoin_core.py install` or set `BITCOIND`.

## Reviews

[docs/reviews/2026-12-12-btc-swap.md](docs/reviews/2026-12-12-btc-swap.md): an
outside read of the Bitcoin side and of how both chains read the swap terms,
with the fixes.
