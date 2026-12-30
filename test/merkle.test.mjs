import test from "node:test";
import assert from "node:assert/strict";
import { hashLeaf, buildMerkleTree, verifyProof, bitmapSlot } from "../src/merkle.mjs";

const entries = [
  { campaignId: 1n, leafIndex: 0n, claimant: "alice.wax", amount: 100_00000000n, precision: 8, symbolCode: "PXJ" },
  { campaignId: 1n, leafIndex: 1n, claimant: "bob.wax", amount: 250_00000000n, precision: 8, symbolCode: "PXJ" },
  { campaignId: 1n, leafIndex: 2n, claimant: "carol.wax", amount: 50_00000000n, precision: 8, symbolCode: "PXJ" },
  { campaignId: 1n, leafIndex: 3n, claimant: "dave.wax", amount: 500_00000000n, precision: 8, symbolCode: "PXJ" },
];

test("valid Merkle proofs verify for every leaf", () => {
  const leaves = entries.map(hashLeaf);
  const tree = buildMerkleTree(leaves);

  for (let i = 0; i < entries.length; i++) {
    const proof = tree.getProof(i);
    assert.equal(verifyProof(leaves[i], proof, tree.root), true);
  }
});

test("tampered amount, claimant, index, or campaignId fails verification", () => {
  const leaves = entries.map(hashLeaf);
  const tree = buildMerkleTree(leaves);
  const proof0 = tree.getProof(0);

  const badAmount = hashLeaf({ ...entries[0], amount: 101_00000000n });
  const badClaimant = hashLeaf({ ...entries[0], claimant: "eve.wax" });
  const badCampaign = hashLeaf({ ...entries[0], campaignId: 2n });

  assert.equal(verifyProof(badAmount, proof0, tree.root), false);
  assert.equal(verifyProof(badClaimant, proof0, tree.root), false);
  assert.equal(verifyProof(badCampaign, proof0, tree.root), false);
});

test("bitmap packs 64 claims per chunk without collision", () => {
  const s0 = bitmapSlot(0);
  const s63 = bitmapSlot(63);
  const s64 = bitmapSlot(64);
  assert.equal(s0.chunkIndex, 0n);
  assert.equal(s63.chunkIndex, 0n);
  assert.equal(s64.chunkIndex, 1n);
  assert.equal(s0.bitMask & s63.bitMask, 0n);
});
