# WAX Merkle-Proof Airdrop Contract

An educational WAX / Antelope C++17 smart contract demonstrating RAM-efficient Merkle-proof token distribution using `eosio::sha256` sorted-pair verification and 64-bit claim bitmaps.

- **Status**: Educational example — **not deployed on WAX mainnet and not audited**.

Three leaves: the proof of the last one starts with that leaf. Bit 63 of a claim mask is `2^63`, past a positive int64. [ODD-LEAF.md](ODD-LEAF.md).

## Why Merkle Airdrops Matter on WAX

On Antelope / WAX, storing a 10,000-account whitelist directly in a multi-index table consumes roughly **1.3–1.8 MB of RAM** upfront (paid by the deployer).
With a Merkle airdrop:

- **On-chain upfront RAM**: **1 campaign row** (just the 32-byte `merkle_root`).
- **On-chain claim RAM**: **1 bitmap row per 64 claimants** (~157 rows for 10,000 users, paid by the first claimant in each 64-leaf chunk).

## What This Teaches

1. **Domain-Separated 40-Byte Leaf Encoding**:
   ```
   leaf = sha256(campaign_id_le8 || leaf_index_le8 || claimant_le8 || amount_le8 || symbol_raw_le8)
   ```
   Including `campaign_id`, `leaf_index`, `claimant`, `amount`, and `symbol_raw` prevents cross-campaign replay, amount tampering, and symbol confusion.
2. **Sorted-Pair Internal Nodes**: `sha256(min(a, b) || max(a, b))` eliminates left/right direction bits from the proof array.
3. **64-Bit Bitmap Anti-Double-Claim**: `chunk_index = leaf_index >> 6`, `bit_mask = 1ULL << (leaf_index & 63ULL)`. Every `claim` flips one bit and refuses if already set.
4. **Expiry & Clawback**: After `expires_sec`, `closecamp(campaign_id)` returns unclaimed tokens to `admin`.

## Worked 4-Leaf Example

Given 4 recipients (`alice.wax`, `bob.wax`, `carol.wax`, `dave.wax`) in Campaign #1:
- Off-chain builder computes 4 leaves `L0..L3`, hashes `H01 = hash_pair(L0, L1)` and `H23 = hash_pair(L2, L3)`, and commits `root = hash_pair(H01, H23)` via `createcamp`.
- `alice.wax` submits `claim(1, 0, "alice.wax", "100.00000000 PXJ", [L1, H23])`.
- Contract sets bit `0` in chunk `0`, recomputes `root`, verifies equality, and transfers `100.00000000 PXJ`.

## Running Tests & Compilation

```bash
npm test
```

CI compiles `contracts/src/wax_merkle_airdrop.cpp` deterministically with `waxteam/cdt:v5.0.3wax02-v4.1.0` via `pixel-journey/pixel-journey-standards`.

## Common Misconceptions

- **"A Merkle proof hides who is eligible."** False. The Merkle tree data is usually published so users can build proofs; Merkle trees save **RAM**, not privacy.
- **"Hashing `claimant + amount` without `campaign_id` is enough."** False. If the same root or leaf format is reused across campaigns, a valid proof from Campaign 1 can replay against Campaign 2.
- **"Bitmaps are automatically freed when the campaign closes."** In Antelope, erasing a scoped table requires iterating and erasing rows in batches (e.g. a paginated `cleanup(campaign_id, max_rows)` action).

## Security & Risks

- **Second-preimage / leaf-vs-node confusion**: Leaf preimages here are **40 bytes** while internal node preimages are **64 bytes**, preventing an attacker from submitting an internal node as a leaf.
- **Funding before claims**: `createcamp` does not check balance; fund the campaign with `transfer(..., "fund:<campaign_id>")` before opening claims.

## Read More

- [WAX Developer Docs — Smart Contracts](https://docs.wax.io/build/dapp-development/smart-contract-quickstart/)
- [Antelope Crypto Intrinsics (`eosio::sha256`)](https://docs.antelope.io/)

MIT — Pixel Journey
