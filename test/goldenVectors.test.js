const { expect } = require("chai");
const fs = require("fs");
const path = require("path");
const { ethers } = require("ethers");
const {
  sealSnapshot,
  createProof,
  canonicalJson,
  manifestHash,
  decryptBackup,
  computeLeafHash,
  leafValues,
  normalizeRecord,
  rebuildFromData,
  LEAF_TYPES
} = require("../src/index");

const vectorsPath = path.join(__dirname, "..", "vectors", "golden-vectors.json");
const vectors = JSON.parse(fs.readFileSync(vectorsPath, "utf8"));

function saltFor(rec) {
  return ethers.keccak256(ethers.toUtf8Bytes(`vector-salt|${rec.customerId}|${rec.securitiesCode}|${rec.warehouseCode}`));
}

describe("golden vectors (Node.js side; shared with .NET verifier)", function () {
  it("reproduces the leaf hash vector", function () {
    const v = vectors.leaf;
    const rec = normalizeRecord(
      {
        customerId: v.values[2],
        securitiesCode: v.values[3],
        warehouseCode: v.values[4],
        assetQuantity: v.uintValues.assetQuantity,
        assetUnit: v.values[6],
        debtAmountRial: v.uintValues.debtAmountRial
      },
      Number(v.uintValues.businessDate)
    );
    const leafHash = "0x" + computeLeafHash(leafValues(rec, v.values[1]), LEAF_TYPES).toString("hex");
    expect(leafHash).to.equal(v.leafHash);
  });

  it("reproduces snapshot, backup envelope, manifest and hashes", function () {
    const input = vectors.backup.snapshotInput;
    const sealed = sealSnapshot({
      businessDate: input.businessDate,
      version: input.version,
      records: input.records,
      createdAt: input.createdAt,
      saltFn: saltFor,
      keyHex: vectors.backup.key,
      iv: vectors.backup.iv
    });
    expect(sealed.envelope).to.deep.equal(vectors.backup.envelope);
    expect(sealed.envelopeBytes.toString("utf8")).to.equal(vectors.backup.envelopeCanonicalJson);
    expect(sealed.encryptedBackupHash).to.equal(vectors.backup.encryptedBackupHash);
    expect(sealed.manifest).to.deep.equal(vectors.manifest.manifest);
    expect(canonicalJson(sealed.manifest)).to.equal(vectors.manifest.canonicalJson);
    expect(sealed.manifestHash).to.equal(vectors.manifest.manifestHash);
    expect(manifestHash(vectors.manifest.manifest)).to.equal(vectors.manifest.manifestHash);
    expect(sealed.snapshotId).to.equal(vectors.manifest.manifest.snapshotId);
    expect(sealed.root).to.equal(vectors.manifest.manifest.merkleRoot);
    expect(rebuildFromData(decryptBackup(vectors.backup.envelope, vectors.backup.key)).tree.root).to.equal(vectors.manifest.manifest.merkleRoot);
  });

  it("reproduces the proof bundle vector", function () {
    const input = vectors.backup.snapshotInput;
    const sealed = sealSnapshot({
      businessDate: input.businessDate,
      version: input.version,
      records: input.records,
      createdAt: input.createdAt,
      saltFn: saltFor,
      keyHex: vectors.backup.key,
      iv: vectors.backup.iv
    });
    const proof = createProof(sealed.data, {
      customerId: "0000000002",
      securitiesCode: "SEC-B",
      warehouseCode: "WH-2"
    });
    expect(proof).to.deep.equal(vectors.proof.bundle);
  });
});
