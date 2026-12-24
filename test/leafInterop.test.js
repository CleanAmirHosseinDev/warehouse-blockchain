const { expect } = require("chai");
const { ethers } = require("hardhat");
const {
  LEAF_DOMAIN,
  LEAF_TYPES,
  computeLeafHash,
  leafValues,
  normalizeRecord,
  buildSnapshot,
  createManifest,
  manifestHash,
  createProof,
  verifyBundle,
  verifyOnChain
} = require("../src/index");

const DATE = 20261201;

function makeRecords(qty = "1500") {
  return [
    { customerId: "0000000001", securitiesCode: "SEC-A", warehouseCode: "WH-1", assetQuantity: qty, assetUnit: "GRAM", debtAmountRial: "300000000" },
    { customerId: "0000000002", securitiesCode: "زعفران-درجه۱", warehouseCode: "WH-2", assetQuantity: "12", assetUnit: "KILOGRAM", debtAmountRial: "0" },
    { customerId: "0000000003", securitiesCode: "SEC-C", warehouseCode: "WH-3", assetQuantity: "45", assetUnit: "PIECE", debtAmountRial: "12500000" }
  ];
}

describe("JavaScript <-> Solidity leaf and proof interop", function () {
  async function fixture() {
    const [deployer, admin, uploader, stranger] = await ethers.getSigners();
    const registry = await ethers.deployContract("DailyRootRegistry", [admin.address, uploader.address, 3600]);
    await registry.waitForDeployment();
    const hasher = await ethers.deployContract("LeafHasher");
    await hasher.waitForDeployment();
    return { registry, hasher, deployer, admin, uploader, stranger };
  }

  it("has the same leaf domain and types", async function () {
    const { hasher } = await fixture();
    expect(await hasher.LEAF_DOMAIN()).to.equal(LEAF_DOMAIN);
    expect(LEAF_TYPES.length).to.equal(9);
  });

  it("produces identical leaf hashes in JavaScript and Solidity", async function () {
    const { hasher } = await fixture();
    const cases = [
      { customerId: "0000000001", securitiesCode: "SEC-A", warehouseCode: "WH-1", assetQuantity: "1500", assetUnit: "GRAM", debtAmountRial: "300000000" },
      { customerId: "0000000002", securitiesCode: "زعفران-درجه۱", warehouseCode: "انبار-۱", assetQuantity: "0", assetUnit: "PIECE", debtAmountRial: "0" },
      { customerId: "0000000003", securitiesCode: "SEC-C", warehouseCode: "WH-3", assetQuantity: "115792089237316195423570985008687907853269984665640564039457584007913129639935", assetUnit: "GRAM", debtAmountRial: "115792089237316195423570985008687907853269984665640564039457584007913129639935" }
    ];
    for (const raw of cases) {
      const salt = "0x" + "ab".repeat(32);
      const rec = normalizeRecord(raw, DATE);
      const jsLeaf = "0x" + computeLeafHash(leafValues(rec, salt), LEAF_TYPES).toString("hex");
      const solLeaf = await hasher.hashLeaf(
        salt,
        rec.customerId,
        rec.securitiesCode,
        rec.warehouseCode,
        rec.assetQuantity,
        rec.assetUnit,
        rec.debtAmountRial,
        rec.businessDate
      );
      expect(solLeaf).to.equal(jsLeaf, raw.securitiesCode);
    }
  });

  it("end-to-end: publish v1/v2, verify proofs on-chain, old version stays valid", async function () {
    const { registry, hasher, uploader, stranger } = await fixture();

    const v1 = buildSnapshot({ businessDate: DATE, version: 1, records: makeRecords("1500") });
    const v2 = buildSnapshot({ businessDate: DATE, version: 2, records: makeRecords("1600") });
    const m1 = createManifest(v1.data, "0x" + "11".repeat(32));
    const m2 = createManifest(v2.data, "0x" + "22".repeat(32));
    const mh1 = manifestHash(m1);
    const mh2 = manifestHash(m2);

    await registry.connect(uploader).publishRoot(DATE, 1, v1.root, mh1, v1.data.recordCount);
    const proof1 = createProof(v1.data, { customerId: "0000000002", securitiesCode: "زعفران-درجه۱", warehouseCode: "WH-2" });

    expect(await registry.getRoot(DATE, 1)).to.deep.equal([v1.root, mh1, 3n, (await registry.getRoot(DATE, 1))[3], uploader.address]);
    expect(await registry.verifyProof(DATE, 1, proof1.leafHash, proof1.proof)).to.equal(true);

    // Solidity reference hash + MerkleProof verification
    const rec = normalizeRecord(v1.data.records[1], DATE);
    const solLeaf = await hasher.hashLeaf(
      v1.data.records[1].salt,
      rec.customerId,
      rec.securitiesCode,
      rec.warehouseCode,
      rec.assetQuantity,
      rec.assetUnit,
      rec.debtAmountRial,
      rec.businessDate
    );
    expect(solLeaf).to.equal(proof1.leafHash);
    expect(await hasher.verifyProof(v1.root, solLeaf, proof1.proof)).to.equal(true);
    expect(await hasher.verifyProof(v1.root, ethers.keccak256("0x1234"), proof1.proof)).to.equal(false);

    const local = verifyBundle(proof1, { expectedRoot: v1.root, manifest: m1, expectedManifestHash: mh1 });
    expect(local.valid).to.equal(true);
    const onchain1 = await verifyOnChain(proof1, registry, { manifest: m1, expectedManifestHash: mh1 });
    expect(onchain1.valid).to.equal(true);
    expect(onchain1.onChainRoot).to.equal(v1.root);
    expect(onchain1.onChainManifestHash).to.equal(mh1);
    expect(onchain1.onChainRecordCount).to.equal("3");
    expect(onchain1.onChainPublisher.toLowerCase()).to.equal(uploader.address.toLowerCase());

    // Tampered proof on chain
    const bad = JSON.parse(JSON.stringify(proof1));
    bad.leaf.assetQuantity = "13";
    bad.leafHash = "0x" + computeLeafHash(leafValues(normalizeRecord(bad.leaf, DATE), bad.leaf.salt), LEAF_TYPES).toString("hex");
    expect(await registry.verifyProof(DATE, 1, bad.leafHash, bad.proof)).to.equal(false);
    const badOnChain = await verifyOnChain(bad, registry, { manifest: m1, expectedManifestHash: mh1 });
    expect(badOnChain.valid).to.equal(false);

    // Correction: v2 published, v1 still readable and verifiable
    await registry.connect(uploader).publishRoot(DATE, 2, v2.root, mh2, v2.data.recordCount);
    expect(await registry.latestVersion(DATE)).to.equal(2n);
    expect(await registry.totalRoots()).to.equal(2n);
    expect((await registry.getRoot(DATE, 1))[0]).to.equal(v1.root);
    expect((await registry.getLatestRoot(DATE))[0]).to.equal(v2.root);
    expect((await registry.getLatestRoot(DATE))[1]).to.equal(mh2);

    const oldProofStillValid = await verifyOnChain(proof1, registry, { manifest: m1, expectedManifestHash: mh1 });
    expect(oldProofStillValid.valid).to.equal(true);
    expect(oldProofStillValid.version).to.equal(1);

    const proof2 = createProof(v2.data, { customerId: "0000000001", securitiesCode: "SEC-A", warehouseCode: "WH-1" });
    const onchain2 = await verifyOnChain(proof2, registry, { manifest: m2, expectedManifestHash: mh2 });
    expect(onchain2.valid).to.equal(true);
    expect(onchain2.version).to.equal(2);

    // v1 proof must not verify against the v2 root
    expect(verifyBundle(proof1, { manifest: m1, expectedRoot: v2.root }).valid).to.equal(false);

    // Wrong manifest hash against chain
    const wrongHash = await verifyOnChain(proof2, registry, { manifest: m2, expectedManifestHash: mh1 });
    expect(wrongHash.valid).to.equal(false);
    expect(wrongHash.manifestHashMatches).to.equal(false);

    // Record count mismatch against chain
    const wrongCount = await verifyOnChain(proof2, registry, {
      manifest: { ...m2, recordCount: 99 },
      expectedManifestHash: mh2
    });
    expect(wrongCount.valid).to.equal(false);

    // Unknown version reverts
    await expect(registry.verifyProof(DATE, 9, proof2.leafHash, proof2.proof)).to.be.revertedWithCustomError(registry, "RootNotFound");
    await expect(verifyOnChain({ ...proof2, version: 9 }, registry.connect(stranger))).to.be.revertedWithCustomError(
      registry,
      "RootNotFound"
    );
  });
});
