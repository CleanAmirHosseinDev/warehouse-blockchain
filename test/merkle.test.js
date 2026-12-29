/**
 * Unit tests for the ordered SHA-256 Merkle tree mirroring the authoritative
 * .NET SnapshotHasher / SnapshotMerkleTree. Keccak and sorted pairs must never
 * appear anywhere in this protocol.
 */
const { expect } = require("chai");
const { createHash } = require("crypto");
const {
  leafHash,
  parentHash,
  buildLevels,
  buildRoot,
  generateProof,
  verifyProof,
  buildTree,
  toHex,
  fromHex,
  sha256,
  EMPTY_ROOT,
  HASH_SIZE_IN_BYTES,
  SALT_SIZE_IN_BYTES
} = require("../src/index");

const fixedLeaf = (seed) => sha256(Buffer.from([seed]));

function buildLeaves(n) {
  const leaves = [];
  for (let i = 0; i < n; i++) leaves.push(fixedLeaf(i + 1));
  return leaves;
}

describe("ordered SHA-256 Merkle tree (.NET mirror)", function () {
  describe("domain separation and hashing", function () {
    it("computes leaf = sha256(0x00 || salt || canonical)", function () {
      const salt = Buffer.alloc(32, 0xab);
      const canonical = Buffer.from("canonical-record-bytes", "utf8");
      const expected = createHash("sha256")
        .update(Buffer.from([0x00]))
        .update(salt)
        .update(canonical)
        .digest();
      expect(leafHash(salt, canonical).equals(expected)).to.equal(true);
    });

    it("computes parent = sha256(0x01 || left || right)", function () {
      const left = fixedLeaf(1);
      const right = fixedLeaf(2);
      const expected = createHash("sha256")
        .update(Buffer.from([0x01]))
        .update(left)
        .update(right)
        .digest();
      expect(parentHash(left, right).equals(expected)).to.equal(true);
    });

    it("parent hash is ordered (non-commutative)", function () {
      const left = fixedLeaf(1);
      const right = fixedLeaf(2);
      expect(parentHash(left, right).equals(parentHash(right, left))).to.equal(false);
    });

    it("uses distinct domain separators for leaf and parent contexts", function () {
      const salt = Buffer.alloc(32, 0xab);
      const canonical = Buffer.from("x");
      // The same 65-byte layout under separator 0x01 must NOT equal the leaf hash.
      const underLeafDomain = sha256(Buffer.from([0x00]), salt, canonical);
      const underParentDomain = sha256(Buffer.from([0x01]), salt, canonical);
      expect(underLeafDomain.equals(underParentDomain)).to.equal(false);
      expect(leafHash(salt, canonical).equals(underLeafDomain)).to.equal(true);
    });

    it("rejects salts of the wrong length", function () {
      expect(() => leafHash(Buffer.alloc(31), Buffer.from("x"))).to.throw(/32 bytes/);
      expect(() => leafHash(Buffer.alloc(33), Buffer.from("x"))).to.throw(/32 bytes/);
    });

    it("rejects non-Buffer canonical input", function () {
      expect(() => leafHash(Buffer.alloc(32), "x")).to.throw(/Buffer/);
    });

    it("rejects wrong-length hashes in parentHash", function () {
      expect(() => parentHash(Buffer.alloc(31), fixedLeaf(1))).to.throw(/32-byte/);
      expect(() => parentHash(fixedLeaf(1), Buffer.alloc(33))).to.throw(/32-byte/);
    });

    it("exposes the .NET sizes and empty root", function () {
      expect(HASH_SIZE_IN_BYTES).to.equal(32);
      expect(SALT_SIZE_IN_BYTES).to.equal(32);
      expect(EMPTY_ROOT.length).to.equal(32);
      expect(EMPTY_ROOT.every((b) => b === 0)).to.equal(true);
    });
  });

  describe("hex helpers", function () {
    it("toHex emits lowercase hex without prefix", function () {
      expect(toHex(Buffer.from([0xab, 0xcd, 0xef, 0x01]))).to.equal("abcdef01");
    });

    it("fromHex accepts both cases and an optional 0x prefix", function () {
      expect(fromHex("ABCDEF01").equals(Buffer.from([0xab, 0xcd, 0xef, 0x01]))).to.equal(true);
      expect(fromHex("0xabcdef01").equals(Buffer.from([0xab, 0xcd, 0xef, 0x01]))).to.equal(true);
    });

    it("fromHex rejects invalid, odd-length and empty hex", function () {
      expect(() => fromHex("")).to.throw();
      expect(() => fromHex("abc")).to.throw();
      expect(() => fromHex("zz")).to.throw();
      expect(() => fromHex(null)).to.throw();
    });
  });

  describe("roots", function () {
    it("empty leaf set produces the 32-zero-byte empty root", function () {
      const root = buildRoot([]);
      expect(root.length).to.equal(32);
      expect(root.equals(EMPTY_ROOT)).to.equal(true);
      expect(toHex(root)).to.equal("00".repeat(32));
    });

    it("single leaf produces root == leaf", function () {
      const leaf = fixedLeaf(7);
      expect(buildRoot([leaf]).equals(leaf)).to.equal(true);
    });

    it("is reproducible for the same leaves", function () {
      const leaves = buildLeaves(9);
      expect(toHex(buildRoot(leaves))).to.equal(toHex(buildRoot(leaves.slice())));
    });
  });

  describe("odd-node duplication", function () {
    it("3 leaves: root == P(P(l0,l1), P(l2,l2))", function () {
      const [l0, l1, l2] = buildLeaves(3);
      const p01 = parentHash(l0, l1);
      const p22 = parentHash(l2, l2);
      expect(toHex(parentHash(p01, p22))).to.equal(toHex(buildRoot([l0, l1, l2])));
    });

    it("5 leaves build levels [5,3,2,1]", function () {
      const levels = buildLevels(buildLeaves(5));
      expect(levels.map((l) => l.length)).to.deep.equal([5, 3, 2, 1]);
    });

    it("4 leaves build levels [4,2,1] without duplication", function () {
      const levels = buildLevels(buildLeaves(4));
      expect(levels.map((l) => l.length)).to.deep.equal([4, 2, 1]);
    });

    it("odd-tail proof uses the node itself as sibling with isLeft=true", function () {
      const leaves = buildLeaves(3);
      const levels = buildLevels(leaves);
      const steps = generateProof(levels, 2);
      expect(steps).to.have.lengthOf(2);
      expect(steps[0].hash).to.equal(toHex(leaves[2]));
      expect(steps[0].isLeft).to.equal(true);
      expect(steps[1].isLeft).to.equal(false);
      expect(verifyProof(leaves[2], steps, buildRoot(leaves))).to.equal(true);
    });
  });

  describe("proofs and verification", function () {
    it("verifies proofs for every leaf count 1..9", function () {
      for (let n = 1; n <= 9; n++) {
        const leaves = buildLeaves(n);
        const root = buildRoot(leaves);
        const levels = buildLevels(leaves);
        for (let i = 0; i < n; i++) {
          const steps = generateProof(levels, i);
          expect(verifyProof(leaves[i], steps, root), `n=${n} leaf=${i}`).to.equal(true);
        }
      }
    });

    it("step count equals levels minus one (tree depth)", function () {
      const leaves = buildLeaves(5);
      const levels = buildLevels(leaves);
      expect(generateProof(levels, 0)).to.have.lengthOf(levels.length - 1);
      expect(generateProof(buildLevels([fixedLeaf(1)]), 0)).to.have.lengthOf(0);
    });

    it("a flipped sibling hash fails verification", function () {
      const leaves = buildLeaves(3);
      const root = buildRoot(leaves);
      const steps = generateProof(buildLevels(leaves), 0).map((s) => ({ ...s }));
      const flipped = Buffer.from(fromHex(steps[0].hash));
      flipped[0] ^= 0xff;
      steps[0].hash = toHex(flipped);
      expect(verifyProof(leaves[0], steps, root)).to.equal(false);
    });

    it("a flipped isLeft fails verification on non-duplicated steps", function () {
      const leaves = buildLeaves(3);
      const root = buildRoot(leaves);
      const steps = generateProof(buildLevels(leaves), 0).map((s) => ({ ...s, isLeft: !s.isLeft }));
      expect(verifyProof(leaves[0], steps, root)).to.equal(false);
    });

    it("a wrong leaf fails verification", function () {
      const leaves = buildLeaves(3);
      const root = buildRoot(leaves);
      const steps = generateProof(buildLevels(leaves), 0);
      expect(verifyProof(leaves[1], steps, root)).to.equal(false);
    });

    it("a wrong root fails verification", function () {
      const leaves = buildLeaves(3);
      const steps = generateProof(buildLevels(leaves), 0);
      expect(verifyProof(leaves[0], steps, buildRoot(buildLeaves(4)))).to.equal(false);
    });

    it("reversed step order fails verification", function () {
      const leaves = buildLeaves(3);
      const root = buildRoot(leaves);
      const steps = generateProof(buildLevels(leaves), 0).reverse();
      expect(verifyProof(leaves[0], steps, root)).to.equal(false);
    });

    it("rejects out-of-range leaf indices", function () {
      const levels = buildLevels(buildLeaves(3));
      expect(() => generateProof(levels, 3)).to.throw(RangeError);
      expect(() => generateProof(levels, -1)).to.throw(RangeError);
    });

    it("rejects malformed steps", function () {
      const leaves = buildLeaves(2);
      const root = buildRoot(leaves);
      expect(() => verifyProof(leaves[0], [{ hash: "zz", isLeft: true }], root)).to.throw();
      expect(() => verifyProof(leaves[0], [{ hash: toHex(fixedLeaf(1)), isLeft: "yes" }], root)).to.throw();
    });
  });

  describe("buildTree", function () {
    it("allows empty trees (mirrors .NET EmptyRoot behavior)", function () {
      const tree = buildTree([]);
      expect(tree.leafCount).to.equal(0);
      expect(tree.root).to.equal("00".repeat(32));
      expect(tree.levels).to.equal(null);
    });

    it("returns root hex, root buffer, leaf count and levels", function () {
      const leaves = buildLeaves(4);
      const tree = buildTree(leaves);
      expect(tree.leafCount).to.equal(4);
      expect(tree.root).to.equal(toHex(buildRoot(leaves)));
      expect(tree.levels.map((l) => l.length)).to.deep.equal([4, 2, 1]);
    });

    it("rejects wrong-length leaf hashes", function () {
      expect(() => buildTree([Buffer.alloc(31)])).to.throw(/32-byte/);
    });
  });
});
