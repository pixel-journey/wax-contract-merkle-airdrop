import { createHash } from "node:crypto";

const CHARMAP = ".12345abcdefghijklmnopqrstuvwxyz";

export function nameToUint64(nameStr) {
  if (!/^[a-z1-5.]{1,12}$/.test(nameStr)) throw new Error("invalid Antelope name");
  let value = 0n;
  for (let i = 0; i < Math.min(nameStr.length, 12); i++) {
    const idx = BigInt(CHARMAP.indexOf(nameStr[i]));
    if (i < 12) {
      value |= (idx & 0x1fn) << BigInt(64 - 5 * (i + 1));
    }
  }
  return value;
}

export function symbolToRaw(precision, code) {
  if (!Number.isInteger(precision) || precision < 0 || precision > 18) throw new Error("invalid precision");
  if (!/^[A-Z]{1,7}$/.test(code)) throw new Error("invalid symbol code");
  let raw = BigInt(precision);
  for (let i = 0; i < code.length; i++) {
    raw |= BigInt(code.charCodeAt(i)) << BigInt(8 * (i + 1));
  }
  return raw;
}

export function hashLeaf({ campaignId, leafIndex, claimant, amount, precision, symbolCode }) {
  const buf = Buffer.alloc(40);
  buf.writeBigUInt64LE(BigInt(campaignId), 0);
  buf.writeBigUInt64LE(BigInt(leafIndex), 8);
  buf.writeBigUInt64LE(nameToUint64(claimant), 16);
  buf.writeBigUInt64LE(BigInt(amount), 24);
  buf.writeBigUInt64LE(symbolToRaw(precision, symbolCode), 32);
  return createHash("sha256").update(buf).digest();
}

export function hashPairSorted(a, b) {
  const pair = Buffer.compare(a, b) <= 0 ? Buffer.concat([a, b]) : Buffer.concat([b, a]);
  return createHash("sha256").update(pair).digest();
}

export function buildMerkleTree(leaves) {
  if (!leaves.length) throw new Error("at least one leaf required");
  const layers = [leaves.map(l => Buffer.from(l))];
  while (layers[layers.length - 1].length > 1) {
    const prev = layers[layers.length - 1];
    const next = [];
    for (let i = 0; i < prev.length; i += 2) {
      const left = prev[i];
      const right = i + 1 < prev.length ? prev[i + 1] : prev[i];
      next.push(hashPairSorted(left, right));
    }
    layers.push(next);
  }
  return {
    root: layers[layers.length - 1][0],
    layers,
    getProof(index) {
      const proof = [];
      let idx = index;
      for (let level = 0; level < layers.length - 1; level++) {
        const layer = layers[level];
        const pairIdx = idx ^ 1;
        proof.push(pairIdx < layer.length ? layer[pairIdx] : layer[idx]);
        idx >>= 1;
      }
      return proof;
    },
  };
}

export function verifyProof(leaf, proof, root) {
  let cur = Buffer.from(leaf);
  for (const sib of proof) {
    cur = hashPairSorted(cur, sib);
  }
  return Buffer.compare(cur, root) === 0;
}

export function bitmapSlot(leafIndex) {
  const idx = BigInt(leafIndex);
  return {
    chunkIndex: idx >> 6n,
    bitMask: 1n << (idx & 63n),
  };
}
