const { ethers } = require("ethers");
const { keccak_256 } = require("@noble/hashes/sha3");
const { LEAF_TYPES } = require("./normalize");

/**
 * Merkle tree with the OpenZeppelin StandardMerkleTree "standard-v1" format.
 *
 * Leaf:  leaf = keccak256(keccak256(abi.encode(types, values)))
 * Node:  parent = keccak256(min(a,b) || max(a,b))
 * Layout: leaves sorted by leaf hash ascending, placed in a binary heap
 *         exactly like @openzeppelin/merkle-tree's StandardMerkleTree.
 *
 * This module is byte-compatible with @openzeppelin/merkle-tree and with
 * OpenZeppelin's Solidity MerkleProof library (proven in test/merkle.test.js
 * and test/leafInterop.test.js). It uses @noble/hashes keccak and a direct
 * ABI encoder for the fixed leaf schema so million-leaf trees stay practical.
 */

const abiCoder = ethers.AbiCoder.defaultAbiCoder();

function keccak(buf) {
  return Buffer.from(keccak_256(buf));
}

function toBuffer(value, name = "hash") {
  if (Buffer.isBuffer(value)) {
    if (value.length !== 32) throw new Error(`${name} must be 32 bytes`);
    return value;
  }
  if (typeof value === "string" && ethers.isHexString(value, 32)) {
    return Buffer.from(ethers.getBytes(value));
  }
  throw new Error(`${name} must be a 32-byte hex string or Buffer`);
}

function toHex(buf) {
  return "0x" + buf.toString("hex");
}

function encodeUint(value, name, max) {
  let n;
  if (typeof value === "bigint") n = value;
  else if (typeof value === "number" && Number.isInteger(value)) n = BigInt(value);
  else if (typeof value === "string" && /^[0-9]+$/.test(value)) n = BigInt(value);
  else throw new Error(`${name} must be an integer`);
  if (n < 0n || n > max) throw new Error(`${name} is out of range`);
  const out = Buffer.alloc(32);
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return out;
}

function isLeafTypes(types) {
  return (
    Array.isArray(types) &&
    types.length === LEAF_TYPES.length &&
    types.every((t, i) => t === LEAF_TYPES[i])
  );
}

/**
 * Direct ABI encoder for the V3 leaf schema:
 * (bytes32, bytes32, string, string, string, uint256, string, uint256, uint32)
 * Equivalent to AbiCoder.encode(LEAF_TYPES, values).
 */
function encodeLeafValues(values) {
  if (!Array.isArray(values) || values.length !== LEAF_TYPES.length) {
    throw new Error("leaf values must match leaf types length");
  }
  const MAX_UINT256 = (1n << 256n) - 1n;
  const MAX_UINT32 = 0xffffffffn;

  const domain = toBuffer(values[0], "leafDomain");
  const salt = toBuffer(values[1], "salt");
  const strings = [values[2], values[3], values[4], values[6]];
  for (const s of strings) if (typeof s !== "string") throw new Error("string leaf fields must be strings");

  const head = new Array(9);
  head[0] = domain;
  head[1] = salt;
  head[5] = encodeUint(values[5], "assetQuantity", MAX_UINT256);
  head[7] = encodeUint(values[7], "debtAmountRial", MAX_UINT256);
  head[8] = encodeUint(values[8], "businessDate", MAX_UINT32);

  const dynamicIndexes = [2, 3, 4, 6];
  const dynamicParts = [];
  let offset = 9 * 32;
  for (let k = 0; k < 4; k++) {
    const bytes = Buffer.from(strings[k], "utf8");
    const padded = Math.ceil(bytes.length / 32) * 32;
    head[dynamicIndexes[k]] = encodeUint(BigInt(offset), "offset", MAX_UINT256);

    const part = Buffer.alloc(32 + padded);
    Buffer.from(encodeUint(BigInt(bytes.length), "length", MAX_UINT256)).copy(part, 0);
    bytes.copy(part, 32);
    dynamicParts.push(part);
    offset += 32 + padded;
  }

  return Buffer.concat([...head, ...dynamicParts]);
}

/** OpenZeppelin standard-v1 leaf hash, returned as a 32-byte Buffer. */
function computeLeafHash(values, types = LEAF_TYPES) {
  if (!Array.isArray(values) || values.length !== types.length) {
    throw new Error("leaf values must match leaf types length");
  }
  let encoded;
  if (isLeafTypes(types)) {
    encoded = encodeLeafValues(values);
  } else {
    encoded = Buffer.from(ethers.getBytes(abiCoder.encode(types, values)));
  }
  const inner = keccak(encoded);
  return keccak(inner);
}

/** Commutative node hash: keccak256(sorted pair). */
function hashPair(a, b) {
  const left = toBuffer(a, "left");
  const right = toBuffer(b, "right");
  const first = Buffer.compare(left, right) <= 0 ? left : right;
  const second = first === left ? right : left;
  return keccak(Buffer.concat([first, second]));
}

/**
 * Builds a StandardMerkleTree-compatible tree from leaf hashes.
 * Returns { root, leafCount, nodes, sortedLeaves } with Buffer nodes.
 */
function buildTree(leafHashes) {
  if (!Array.isArray(leafHashes)) throw new Error("leafHashes must be an array");
  const n = leafHashes.length;
  if (n === 0) throw new Error("cannot build a tree with zero leaves");

  const leaves = new Array(n);
  for (let i = 0; i < n; i++) leaves[i] = toBuffer(leafHashes[i], `leaf[${i}]`);

  const sorted = leaves.slice().sort(Buffer.compare);
  for (let i = 1; i < n; i++) {
    if (Buffer.compare(sorted[i - 1], sorted[i]) === 0) {
      throw new Error("duplicate leaf hash in tree");
    }
  }

  // Same heap layout as OpenZeppelin StandardMerkleTree:
  // tree[2n-2-i] = sorted[i], internal nodes at indices n-2 .. 0.
  const nodes = new Array(2 * n - 1);
  for (let i = 0; i < n; i++) nodes[2 * n - 2 - i] = sorted[i];
  for (let i = n - 2; i >= 0; i--) nodes[i] = hashPair(nodes[2 * i + 1], nodes[2 * i + 2]);

  return { root: toHex(nodes[0]), leafCount: n, nodes, sortedLeaves: sorted };
}

/** Finds the sorted leaf index by binary search; returns -1 if absent. */
function findLeafIndex(sortedLeaves, leafHash) {
  const target = toBuffer(leafHash, "leafHash");
  let low = 0;
  let high = sortedLeaves.length - 1;
  while (low <= high) {
    const mid = (low + high) >> 1;
    const cmp = Buffer.compare(sortedLeaves[mid], target);
    if (cmp === 0) return mid;
    if (cmp < 0) low = mid + 1;
    else high = mid - 1;
  }
  return -1;
}

/** Returns the Merkle proof (sibling hashes, hex) for a leaf in the tree. */
function getProof(tree, leafHash) {
  const leafIndex = findLeafIndex(tree.sortedLeaves, leafHash);
  if (leafIndex === -1) throw new Error("leaf is not in the tree");

  const n = tree.leafCount;
  let index = 2 * n - 2 - leafIndex;
  const proof = [];
  while (index > 0) {
    const sibling = index % 2 === 1 ? index + 1 : index - 1;
    if (sibling >= tree.nodes.length) throw new Error("invalid tree layout");
    proof.push(toHex(tree.nodes[sibling]));
    index = (index - 1) >> 1;
  }
  return proof;
}

/** Recomputes the root from a leaf hash and proof. */
function processProof(leafHash, proof) {
  if (!Array.isArray(proof)) throw new Error("proof must be an array");
  let computed = toBuffer(leafHash, "leafHash");
  for (let i = 0; i < proof.length; i++) {
    computed = hashPair(computed, proof[i]);
  }
  return toHex(computed);
}

/** Verifies a leaf hash against a root and proof. */
function verifyProof(root, leafHash, proof) {
  const rootBuf = toBuffer(root, "root");
  const computed = processProof(leafHash, proof);
  return Buffer.compare(rootBuf, toBuffer(computed, "computed")) === 0;
}

module.exports = {
  encodeLeafValues,
  computeLeafHash,
  hashPair,
  buildTree,
  findLeafIndex,
  getProof,
  processProof,
  verifyProof,
  toHex
};
