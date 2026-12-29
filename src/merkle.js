/**
 * Ordered SHA-256 Merkle tree — mirrors the authoritative .NET implementation
 * (warehouse-management-server, Reporting.App):
 *   Services/SnapshotHasher.cs
 *   Services/SnapshotMerkleTree.cs
 *
 * Protocol (exact):
 *   leaf   = SHA256(0x00 || salt[32] || canonicalRecord)
 *   parent = SHA256(0x01 || left[32] || right[32])   — ORDERED, non-commutative
 *   Odd levels duplicate the final node as its own right sibling.
 *   Root: empty leaf set -> 32 zero bytes; single leaf -> the leaf itself;
 *         otherwise top-of-levels[0].
 *   Proof: bottom-up steps { hash: siblingHex (lowercase), isLeft } where
 *          isLeft = true means the computed node is the LEFT child:
 *            isLeft=true  -> current = parentHash(current, sibling)
 *            isLeft=false -> current = parentHash(sibling, current)
 *
 * Keccak is NOT used anywhere. Sibling hashes are NEVER sorted. Hashes are raw
 * 32-byte buffers internally; lowercase hex only at boundaries.
 */

const { createHash } = require("crypto");

const HASH_SIZE_IN_BYTES = 32;
const SALT_SIZE_IN_BYTES = 32;
const LEAF_DOMAIN_SEPARATOR = 0x00;
const PARENT_DOMAIN_SEPARATOR = 0x01;
const EMPTY_ROOT = Buffer.alloc(HASH_SIZE_IN_BYTES); // 32 zero bytes

function sha256(...buffers) {
  const hash = createHash("sha256");
  for (const buffer of buffers) hash.update(buffer);
  return hash.digest();
}

/** Lowercase hex, no 0x prefix (mirrors SnapshotHasher.ToHex). */
function toHex(buffer) {
  if (!Buffer.isBuffer(buffer)) throw new Error("toHex requires a Buffer");
  return buffer.toString("hex");
}

/** Accepts optional 0x prefix and either hex case; validates length/charset. */
function fromHex(hex, name = "hex") {
  if (typeof hex !== "string") throw new Error(`${name} must be a hex string`);
  const plain = hex.startsWith("0x") || hex.startsWith("0X") ? hex.slice(2) : hex;
  if (plain.length === 0 || plain.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(plain)) {
    throw new Error(`${name} is not valid hex`);
  }
  return Buffer.from(plain, "hex");
}

function assertHash(buffer, name) {
  if (!Buffer.isBuffer(buffer) || buffer.length !== HASH_SIZE_IN_BYTES) {
    throw new Error(`${name} must be a ${HASH_SIZE_IN_BYTES}-byte buffer`);
  }
}

function leafHash(salt, canonical) {
  if (!Buffer.isBuffer(salt) || salt.length !== SALT_SIZE_IN_BYTES) {
    throw new Error(`salt must be ${SALT_SIZE_IN_BYTES} bytes`);
  }
  if (!Buffer.isBuffer(canonical)) throw new Error("canonical record must be a Buffer");
  return sha256(Buffer.from([LEAF_DOMAIN_SEPARATOR]), salt, canonical);
}

function parentHash(left, right) {
  assertHash(left, "left hash");
  assertHash(right, "right hash");
  return sha256(Buffer.from([PARENT_DOMAIN_SEPARATOR]), left, right);
}

/**
 * Builds tree levels bottom-up. When a level has an odd number of nodes the
 * final node is duplicated as its own right sibling (never skipped).
 */
function buildLevels(leafHashes) {
  if (!Array.isArray(leafHashes)) throw new Error("leafHashes must be an array");
  for (const leaf of leafHashes) assertHash(leaf, "leaf hash");
  const levels = [leafHashes.slice()];
  while (levels[levels.length - 1].length > 1) {
    const current = levels[levels.length - 1];
    const next = [];
    for (let i = 0; i < current.length; i += 2) {
      const left = current[i];
      const right = i + 1 < current.length ? current[i + 1] : current[i];
      next.push(parentHash(left, right));
    }
    levels.push(next);
  }
  return levels;
}

function buildRoot(leafHashes) {
  if (!Array.isArray(leafHashes)) throw new Error("leafHashes must be an array");
  if (leafHashes.length === 0) return Buffer.from(EMPTY_ROOT);
  if (leafHashes.length === 1) return leafHashes[0];
  const levels = buildLevels(leafHashes);
  return levels[levels.length - 1][0];
}

/**
 * Generates the proof for leafIndex: bottom-up steps
 * { hash: siblingHex (lowercase), isLeft }. For the duplicated odd-tail node
 * the sibling is the node itself and isLeft is true.
 */
function generateProof(levels, leafIndex) {
  if (!Array.isArray(levels) || levels.length === 0) throw new Error("levels must be a non-empty array");
  if (!Number.isInteger(leafIndex) || leafIndex < 0 || leafIndex >= levels[0].length) {
    throw new RangeError(`leafIndex ${leafIndex} is out of range`);
  }
  const steps = [];
  let index = leafIndex;
  for (let level = 0; level < levels.length - 1; level++) {
    const current = levels[level];
    const isLeft = index % 2 === 0;
    const siblingIndex = isLeft ? index + 1 : index - 1;
    const sibling = siblingIndex < current.length ? current[siblingIndex] : current[index];
    steps.push({ hash: toHex(sibling), isLeft });
    index = Math.floor(index / 2);
  }
  return steps;
}

/**
 * Verifies a proof against an expected root by recomputing upward.
 * Steps are processed in the exact bottom-up order; siblings are never sorted.
 */
function verifyProof(leafHashBuffer, steps, expectedRoot) {
  if (!Buffer.isBuffer(leafHashBuffer)) throw new Error("leafHash must be a Buffer");
  if (!Array.isArray(steps)) throw new Error("steps must be an array");
  assertHash(expectedRoot, "expected root");
  let current = leafHashBuffer;
  for (const step of steps) {
    if (!step || typeof step.hash !== "string" || typeof step.isLeft !== "boolean") {
      throw new Error("each proof step must be { hash: hex, isLeft: boolean }");
    }
    const sibling = fromHex(step.hash, "proof sibling");
    assertHash(sibling, "proof sibling");
    current = step.isLeft ? parentHash(current, sibling) : parentHash(sibling, current);
  }
  return current.equals(expectedRoot);
}

/** Builds the tree from leaf hashes (empty trees are allowed, mirroring .NET). */
function buildTree(leafHashes) {
  const root = buildRoot(leafHashes);
  return {
    root: toHex(root),
    rootBuffer: root,
    leafCount: Array.isArray(leafHashes) ? leafHashes.length : 0,
    levels: leafHashes.length === 0 ? null : buildLevels(leafHashes)
  };
}

module.exports = {
  HASH_SIZE_IN_BYTES,
  SALT_SIZE_IN_BYTES,
  LEAF_DOMAIN_SEPARATOR,
  PARENT_DOMAIN_SEPARATOR,
  EMPTY_ROOT,
  sha256,
  toHex,
  fromHex,
  leafHash,
  parentHash,
  buildLevels,
  buildRoot,
  generateProof,
  verifyProof,
  buildTree
};
