const { expect } = require("chai");
const { buildSnapshot, createProof, verifyBundle, PROOF_SCHEMA } = require("../src/index");

const DATE = 20261201;

function records(overrides = {}) {
  return [
    { customerId: "0000000001", securitiesCode: "SEC-A", warehouseCode: "WH-1", assetQuantity: overrides.qty ?? "1500", assetUnit: "GRAM", debtAmountRial: "300000000" },
    { customerId: "0000000002", securitiesCode: "SEC-B", warehouseCode: "WH-2", assetQuantity: "12", assetUnit: "KILOGRAM", debtAmountRial: "0" },
    { customerId: "0000000003", securitiesCode: "زعفران-درجه۱", warehouseCode: "WH-3", assetQuantity: "45", assetUnit: "PIECE", debtAmountRial: "12500000" },
    { customerId: "0000000004", securitiesCode: "SEC-A", warehouseCode: "WH-4", assetQuantity: "0", assetUnit: "GRAM", debtAmountRial: "4500000" }
  ];
}

function clone(x) {
  return JSON.parse(JSON.stringify(x));
}

describe("proof (create, local verify, disclosure)", function () {
  let v1;
  let v2;
  let proof;
  const target = { customerId: "0000000002", securitiesCode: "SEC-B", warehouseCode: "WH-2" };

  before(function () {
    v1 = buildSnapshot({ businessDate: DATE, version: 1, records: records(), createdAt: "t1" });
    v2 = buildSnapshot({ businessDate: DATE, version: 2, records: records({ qty: "1600" }), createdAt: "t2" });
    proof = createProof(v1.manifest, target);
  });

  it("creates a single-leaf proof bundle with no other records", function () {
    expect(proof.schema).to.equal(PROOF_SCHEMA);
    expect(proof.businessDate).to.equal(DATE);
    expect(proof.version).to.equal(1);
    expect(proof.root).to.equal(v1.root);
    expect(proof.recordCount).to.equal(4);
    expect(proof.leaf).to.deep.equal({
      customerId: "0000000002",
      securitiesCode: "SEC-B",
      warehouseCode: "WH-2",
      assetQuantity: "12",
      assetUnit: "KILOGRAM",
      debtAmountRial: "0",
      businessDate: DATE,
      salt: proof.leaf.salt
    });
    expect(proof.leafHash).to.match(/^0x[0-9a-f]{64}$/);
    expect(proof.proof).to.be.an("array").with.length(2);
    for (const node of proof.proof) expect(node).to.match(/^0x[0-9a-f]{64}$/);
    expect(proof.manifest).to.equal(undefined);
    expect(proof.records).to.equal(undefined);

    const text = JSON.stringify(proof);
    for (const other of ["0000000001", "0000000003", "0000000004", "SEC-A", "WH-1", "WH-3", "WH-4", "زعفران-درجه۱"]) {
      expect(text, `bundle must not contain ${other}`).to.not.include(other);
    }
  });

  it("finds a record with surrounding whitespace in lookup codes", function () {
    const p = createProof(v1.manifest, {
      customerId: "0000000001",
      securitiesCode: "  SEC-A  ",
      warehouseCode: " WH-1 "
    });
    expect(verifyBundle(p, { expectedRoot: v1.root }).valid).to.equal(true);
  });

  it("verifies against root, manifest and manifest hash", function () {
    const r = verifyBundle(proof, {
      expectedRoot: v1.root,
      manifest: v1.manifest,
      expectedManifestHash: v1.manifestHash
    });
    expect(r.valid).to.equal(true);
    expect(r.checks).to.deep.equal({
      leafHashMatches: true,
      proofValid: true,
      expectedRootMatches: true,
      manifestMatches: true,
      manifestHashMatches: true
    });
    expect(r.computedLeafHash).to.equal(proof.leafHash);
  });

  it("passes self-consistency without an expected root, but fails with the wrong root", function () {
    expect(verifyBundle(proof).valid).to.equal(true);
    expect(verifyBundle(proof, { expectedRoot: v2.root }).valid).to.equal(false);
    expect(() => verifyBundle(proof, { expectedRoot: "0x12" })).to.throw(/expectedRoot/);
  });

  it("rejects tampered leaf fields", function () {
    const tamperFields = [
      ["assetQuantity", "13"],
      ["debtAmountRial", "1"],
      ["assetUnit", "GRAM"],
      ["securitiesCode", "SEC-C"],
      ["warehouseCode", "WH-9"],
      ["customerId", "0000000009"],
      ["salt", "0x" + "ab".repeat(32)]
    ];
    for (const [field, value] of tamperFields) {
      const bad = clone(proof);
      bad.leaf[field] = value;
      const r = verifyBundle(bad, { expectedRoot: v1.root });
      expect(r.valid, `tampered ${field}`).to.equal(false);
      expect(r.checks.leafHashMatches, `tampered ${field}`).to.equal(false);
    }
  });

  it("rejects tampered proof, root, leaf hash and date mismatch", function () {
    const badProof = clone(proof);
    badProof.proof[0] = "0x" + "ff".repeat(32);
    expect(verifyBundle(badProof, { expectedRoot: v1.root }).valid).to.equal(false);

    const badRoot = clone(proof);
    badRoot.root = v2.root;
    expect(verifyBundle(badRoot).valid).to.equal(false);

    const badLeafHash = clone(proof);
    badLeafHash.leafHash = "0x" + "00".repeat(32);
    const r = verifyBundle(badLeafHash, { expectedRoot: v1.root });
    expect(r.valid).to.equal(false);
    expect(r.checks.leafHashMatches).to.equal(false);

    const badDate = clone(proof);
    badDate.businessDate = 20261202;
    expect(() => verifyBundle(badDate)).to.throw(/does not match/);

    const badLeafDate = clone(proof);
    badLeafDate.leaf.businessDate = 20261202;
    expect(() => verifyBundle(badLeafDate)).to.throw(/does not match/);
  });

  it("rejects wrong manifest, wrong manifest hash and missing manifest", function () {
    const wrongManifest = verifyBundle(proof, { manifest: v2.manifest });
    expect(wrongManifest.valid).to.equal(false);
    expect(wrongManifest.checks.manifestMatches).to.equal(false);

    const wrongHash = verifyBundle(proof, {
      manifest: v1.manifest,
      expectedManifestHash: "0x" + "11".repeat(32)
    });
    expect(wrongHash.valid).to.equal(false);
    expect(wrongHash.checks.manifestHashMatches).to.equal(false);

    expect(() => verifyBundle(proof, { expectedManifestHash: v1.manifestHash })).to.throw(/requires the plaintext manifest/);
    expect(() => verifyBundle(proof, { manifest: null })).to.throw(/manifest must be an object/);
  });

  it("rejects malformed bundles and unknown records", function () {
    expect(() => verifyBundle(null)).to.throw(/bundle must be an object/);
    expect(() => verifyBundle([])).to.throw(/bundle must be an object/);
    expect(() => verifyBundle({ ...clone(proof), schema: "x" })).to.throw(/unsupported proof schema/);
    expect(() => verifyBundle({ ...clone(proof), proof: "x" })).to.throw(/proof must be an array/);
    expect(() => verifyBundle({ ...clone(proof), proof: ["0x12"] })).to.throw(/32-byte/);
    expect(() => verifyBundle({ ...clone(proof), root: "0x12" })).to.throw(/root/);
    expect(() => verifyBundle({ ...clone(proof), recordCount: 0 })).to.throw(/recordCount/);
    expect(() => verifyBundle({ ...clone(proof), leaf: null })).to.throw(/leaf must be an object/);
    expect(() => verifyBundle({ ...clone(proof), leaf: { ...clone(proof).leaf, salt: "0x12" } })).to.throw(/32-byte/);
    expect(() => createProof(v1.manifest, { customerId: "0000000009", securitiesCode: "SEC-A", warehouseCode: "WH-1" })).to.throw(/not in this snapshot/);
    expect(() => createProof(v1.manifest, { customerId: "bad", securitiesCode: "SEC-A", warehouseCode: "WH-1" })).to.throw(/10 ASCII digits/);
    expect(() => createProof(v1.manifest, null)).to.throw(/needs customerId/);
  });

  it("does not treat a v1 proof as a v2 proof", function () {
    const badVersion = clone(proof);
    badVersion.version = 2;
    expect(verifyBundle(badVersion, { manifest: v2.manifest }).valid).to.equal(false);
    const r = verifyBundle(proof, { manifest: v1.manifest, expectedRoot: v1.root });
    expect(r.valid).to.equal(true);
    expect(r.version).to.equal(1);
  });
});
