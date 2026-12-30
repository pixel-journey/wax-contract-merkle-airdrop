import test from "node:test";
import assert from "node:assert/strict";
import { bitmapSlot, buildMerkleTree, hashLeaf } from "../src/merkle.mjs";

const three = [0, 1, 2].map((i) =>
  hashLeaf({
    campaignId: 1n,
    leafIndex: BigInt(i),
    claimant: ["alice", "bob", "carol"][i],
    amount: 10n,
    precision: 8,
    symbolCode: "PXJ",
  }),
);

test("the last leaf of an odd tree is its own sibling", () => {
  const tree = buildMerkleTree(three);
  const proof = tree.getProof(2);
  assert.equal(Buffer.compare(proof[0], three[2]), 0);
  assert.equal(proof.length, 2);
});

test("bit 63 is 2^63, past the positive int64 max", () => {
  const slot = bitmapSlot(63);
  assert.equal(slot.chunkIndex, 0n);
  assert.equal(slot.bitMask, 1n << 63n);
  assert.equal(slot.bitMask, 9223372036854775808n);
  assert.ok(slot.bitMask > 9223372036854775807n);
});
