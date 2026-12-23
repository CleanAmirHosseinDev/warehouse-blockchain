const { expect } = require("chai");
const crypto = require("crypto");
const { StandardMerkleTree } = require("@openzeppelin/merkle-tree");
const { ethers } = require("ethers");
const { LEAF_DOMAIN, LEAF_TYPES } = require("../src/normalize");
const { computeLeafHash, buildTree, getProof, processProof, verifyProof, findLeafIndex, hashPair } = require("../src/merkle");

function randomLeaf() {
  const salt = "0x" + crypto.randomBytes(32).toString("hex");
  return {
    salt,
    values: [
      LEAF_DOMAIN,
      salt,
      "0000000001",
      "SEC-1",
      "WH-1",
      1500n,
      "GRAM",
      300000000n,
      20261201
    ]
  };
}

function ozValues(values) {
  // OZ library rejects JS numbers in leaf values; use BigInt for uint32.
  return [...values.slice(0, 8), BigInt(values[8])];
}

describe("merkle (OpenZeppelin StandardMerkleTree standard-v1 compatible)", function () {
  it("matches @openzeppelin/merkle-tree roots and proofs for several sizes", function () {
    for (const n of [1, 2, 3, 4, 5, 7, 10, 33, 100]) {
      const items = Array.from({ length: n }, () => randomLeaf());
      const hashes = items.map((it) => computeLeafHash(it.values, LEAF_TYPES));
      const tree = buildTree(hashes);

      const ozTree = StandardMerkleTree.of(items.map((it) => ozValues(it.values)), LEAF_TYPES);
      const root = ozTree.root;
      expect(tree.root, `root n=${n}`).to.equal(root);

      for (let i = 0; i < n; i++) {
        const proof = getProof(tree, hashes[i]);
        const ozProof = ozTree.getProof(ozValues(items[i].values));
        expect(proof, `proof n=${n} i=${i}`).to.deep.equal(ozProof);
        expect(verifyProof(root, hashes[i], proof), `verify n=${n} i=${i}`).to.equal(true);
        expect(StandardMerkleTree.verify(root, LEAF_TYPES, ozValues(items[i].values), proof)).to.equal(true);
      }
    }
  });

  it("builds order-independent roots", function () {
    const items = Array.from({ length: 9 }, () => randomLeaf());
    const hashes = items.map((it) => computeLeafHash(it.values, LEAF_TYPES));
    const forward = buildTree(hashes).root;
    const reversed = buildTree(hashes.slice().reverse()).root;
    expect(reversed).to.equal(forward);
  });

  it("single leaf tree has root = leaf hash", function () {
    const { values } = randomLeaf();
    const leaf = computeLeafHash(values, LEAF_TYPES);
    const tree = buildTree([leaf]);
    expect(tree.root).to.equal("0x" + leaf.toString("hex"));
    expect(getProof(tree, leaf)).to.deep.equal([]);
    expect(verifyProof(tree.root, leaf, [])).to.equal(true);
  });

  it("node hash is commutative", function () {
    const a = "0x" + "aa".repeat(32);
    const b = "0x" + "bb".repeat(32);
    expect(hashPair(a, b)).to.deep.equal(hashPair(b, a));
  });

  it("rejects invalid proof inputs and detects tampering", function () {
    const items = Array.from({ length: 5 }, () => randomLeaf());
    const hashes = items.map((it) => computeLeafHash(it.values, LEAF_TYPES));
    const tree = buildTree(hashes);
    const proof = getProof(tree, hashes[2]);

    expect(verifyProof(tree.root, hashes[2], proof)).to.equal(true);
    expect(verifyProof(tree.root, hashes[1], proof)).to.equal(false);
    const badRoot = "0x" + "00".repeat(32);
    expect(verifyProof(badRoot, hashes[2], proof)).to.equal(false);
    const badProof = proof.slice();
    badProof[0] = "0x" + "ff".repeat(32);
    expect(verifyProof(tree.root, hashes[2], badProof)).to.equal(false);
    expect(processProof(hashes[2], proof)).to.equal(tree.root);
    expect(findLeafIndex(tree.sortedLeaves, hashes[2])).to.be.gte(0);
    expect(findLeafIndex(tree.sortedLeaves, "0x" + "12".repeat(32))).to.equal(-1);
  });

  it("rejects malformed inputs", function () {
    const { values } = randomLeaf();
    const leaf = computeLeafHash(values, LEAF_TYPES);
    expect(() => buildTree([])).to.throw(/zero leaves/);
    expect(() => buildTree("not-an-array")).to.throw(/must be an array/);
    expect(() => buildTree(["0x1234"])).to.throw(/32-byte/);
    expect(() => buildTree([leaf, leaf])).to.throw(/duplicate leaf hash/);
    expect(() => getProof(buildTree([leaf]), "0x" + "12".repeat(32))).to.throw(/not in the tree/);
    expect(() => computeLeafHash(values.slice(1), LEAF_TYPES)).to.throw(/length/);
    expect(() => verifyProof("0x12", leaf, [])).to.throw(/32-byte/);
    expect(() => verifyProof(buildTree([leaf]).root, leaf, "nope")).to.throw(/proof must be an array/);
    expect(() => verifyProof(buildTree([leaf]).root, leaf, ["0x12"])).to.throw(/32-byte/);
  });

  it("leaf hash equals keccak256(bytes.concat(keccak256(abi.encode(...))))", function () {
    const { values } = randomLeaf();
    const coder = ethers.AbiCoder.defaultAbiCoder();
    const expected = ethers.keccak256(
      ethers.concat([ethers.keccak256(coder.encode(LEAF_TYPES, values))])
    );
    expect("0x" + computeLeafHash(values, LEAF_TYPES).toString("hex")).to.equal(expected);
  });
});
