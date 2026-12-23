const { expect } = require("chai");
const { ethers } = require("ethers");
const {
  buildSnapshot,
  rebuildFromManifest,
  MANIFEST_SCHEMA,
  generateSalt,
  canonicalJson,
  manifestHash,
  encryptManifest,
  decryptManifest,
  newManifestKey,
  LEAF_DOMAIN,
  LEAF_TYPES
} = require("../src/index");

const DATE = 20261201;

function makeRecords() {
  return [
    { customerId: "0000000002", securitiesCode: "SEC-B", warehouseCode: "WH-2", assetQuantity: "12", assetUnit: "KILOGRAM", debtAmountRial: "0" },
    { customerId: "0000000001", securitiesCode: "SEC-A", warehouseCode: "WH-1", assetQuantity: "1500", assetUnit: "GRAM", debtAmountRial: "300000000" },
    { customerId: "0000000003", securitiesCode: "زعفران-درجه۱", warehouseCode: "WH-3", assetQuantity: "45", assetUnit: "PIECE", debtAmountRial: "12500000" }
  ];
}

function counterSaltFn() {
  let i = 0;
  return () => "0x" + (++i).toString(16).padStart(64, "0");
}

function keySaltFn(rec) {
  // Salt depends on the leaf key, so input order does not matter.
  return ethers.keccak256(ethers.toUtf8Bytes(`${rec.customerId}|${rec.securitiesCode}|${rec.warehouseCode}|${rec.businessDate}`));
}

describe("snapshot builder and manifest", function () {
  it("builds a valid manifest with fresh salts and sorted records", function () {
    const built = buildSnapshot({ businessDate: DATE, version: 1, records: makeRecords(), createdAt: "2026-12-01T21:00:00.000Z" });
    const m = built.manifest;
    expect(m.schema).to.equal(MANIFEST_SCHEMA);
    expect(m.leafDomain).to.equal(LEAF_DOMAIN);
    expect(m.leafTypes).to.deep.equal(LEAF_TYPES);
    expect(m.businessDate).to.equal(DATE);
    expect(m.version).to.equal(1);
    expect(m.recordCount).to.equal(3);
    expect(m.createdAt).to.equal("2026-12-01T21:00:00.000Z");
    expect(built.root).to.match(/^0x[0-9a-f]{64}$/);
    expect(built.manifestHash).to.equal(manifestHash(m));
    expect(built.manifestHash).to.equal(ethers.keccak256(ethers.toUtf8Bytes(canonicalJson(m))));

    // Sorted by leaf key (customerId first).
    expect(m.records.map((r) => r.customerId)).to.deep.equal(["0000000001", "0000000002", "0000000003"]);
    const salts = new Set(m.records.map((r) => r.salt));
    expect(salts.size).to.equal(3);
    for (const r of m.records) expect(ethers.isHexString(r.salt, 32)).to.equal(true);
    expect(m.records[0].assetQuantity).to.equal("1500");
    expect(m.records[0].debtAmountRial).to.equal("300000000");

    const rebuilt = rebuildFromManifest(m);
    expect(rebuilt.tree.root).to.equal(built.root);
    expect(rebuilt.normalized.length).to.equal(3);
  });

  it("is deterministic with the same salts regardless of input order", function () {
    const records = makeRecords();
    const a = buildSnapshot({ businessDate: DATE, version: 1, records, createdAt: "t", saltFn: keySaltFn });
    const b = buildSnapshot({ businessDate: DATE, version: 1, records: records.slice().reverse(), createdAt: "t", saltFn: keySaltFn });
    expect(a.root).to.equal(b.root);
    expect(a.manifestHash).to.equal(b.manifestHash);
  });

  it("changes root and manifest hash when salts change", function () {
    const a = buildSnapshot({ businessDate: DATE, version: 1, records: makeRecords(), createdAt: "t", saltFn: counterSaltFn() });
    const b = buildSnapshot({ businessDate: DATE, version: 1, records: makeRecords(), createdAt: "t" });
    expect(a.root).to.not.equal(b.root);
    expect(a.manifestHash).to.not.equal(b.manifestHash);
  });

  it("generates unique 32-byte salts", function () {
    const salts = new Set();
    for (let i = 0; i < 200; i++) salts.add(generateSalt());
    expect(salts.size).to.equal(200);
    for (const s of salts) expect(ethers.isHexString(s, 32)).to.equal(true);
  });

  it("rejects duplicate leaf keys", function () {
    const records = makeRecords();
    records.push({ ...records[0] });
    expect(() => buildSnapshot({ businessDate: DATE, version: 1, records })).to.throw(/duplicate leaf key/);
  });

  it("allows the same customer with different asset, warehouse or another date", function () {
    const records = [
      { customerId: "0000000001", securitiesCode: "SEC-A", warehouseCode: "WH-1", assetQuantity: "1", assetUnit: "GRAM", debtAmountRial: "0" },
      { customerId: "0000000001", securitiesCode: "SEC-B", warehouseCode: "WH-1", assetQuantity: "2", assetUnit: "GRAM", debtAmountRial: "0" },
      { customerId: "0000000001", securitiesCode: "SEC-A", warehouseCode: "WH-2", assetQuantity: "3", assetUnit: "GRAM", debtAmountRial: "0" }
    ];
    const day1 = buildSnapshot({ businessDate: DATE, version: 1, records });
    const day2 = buildSnapshot({ businessDate: 20261202, version: 1, records });
    expect(day1.manifest.recordCount).to.equal(3);
    expect(day1.root).to.not.equal(day2.root);
  });

  it("rejects invalid snapshot inputs", function () {
    expect(() => buildSnapshot({ businessDate: 20261301, version: 1, records: makeRecords() })).to.throw(/businessDate/);
    expect(() => buildSnapshot({ businessDate: DATE, version: 0, records: makeRecords() })).to.throw(/version/);
    expect(() => buildSnapshot({ businessDate: DATE, version: 1, records: [] })).to.throw(/non-empty array/);
    expect(() => buildSnapshot({ businessDate: DATE, version: 1, records: "nope" })).to.throw(/non-empty array/);
    const bad = makeRecords();
    bad[0].assetUnit = "SACK";
    expect(() => buildSnapshot({ businessDate: DATE, version: 1, records: bad })).to.throw(/assetUnit/);
  });

  it("manifest hash is independent of object key order", function () {
    const m = buildSnapshot({ businessDate: DATE, version: 1, records: makeRecords(), createdAt: "t" }).manifest;
    const reordered = { records: m.records, createdAt: m.createdAt, root: m.root, version: m.version, recordCount: m.recordCount, businessDate: m.businessDate, leafTypes: m.leafTypes, leafDomain: m.leafDomain, schema: m.schema };
    expect(manifestHash(reordered)).to.equal(manifestHash(m));
    expect(() => canonicalJson({ x: NaN })).to.throw(/non-finite/);
    expect(() => canonicalJson({ x: () => 1 })).to.throw(/unsupported/);
    expect(canonicalJson(null)).to.equal("null");
  });

  it("detects tampering and malformed manifests on rebuild", function () {
    const built = buildSnapshot({ businessDate: DATE, version: 1, records: makeRecords(), createdAt: "t" });
    const clone = () => JSON.parse(JSON.stringify(built.manifest));

    const tamperedAmount = clone();
    tamperedAmount.records[0].debtAmountRial = "300000001";
    expect(() => rebuildFromManifest(tamperedAmount)).to.throw(/root mismatch/);

    const tamperedSalt = clone();
    tamperedSalt.records[0].salt = "0x" + "99".repeat(32);
    expect(() => rebuildFromManifest(tamperedSalt)).to.throw(/root mismatch/);

    const wrongCount = clone();
    wrongCount.recordCount = 99;
    expect(() => rebuildFromManifest(wrongCount)).to.throw(/recordCount/);

    const wrongSchema = clone();
    wrongSchema.schema = "other";
    expect(() => rebuildFromManifest(wrongSchema)).to.throw(/unsupported manifest schema/);

    const wrongDomain = clone();
    wrongDomain.leafDomain = "0x" + "00".repeat(32);
    expect(() => rebuildFromManifest(wrongDomain)).to.throw(/leafDomain/);

    const wrongTypes = clone();
    wrongTypes.leafTypes = ["bytes32"];
    expect(() => rebuildFromManifest(wrongTypes)).to.throw(/leafTypes/);

    const unsorted = clone();
    unsorted.records.reverse();
    expect(() => rebuildFromManifest(unsorted)).to.throw(/root mismatch|sorted order/);

    const dup = clone();
    dup.records[1] = { ...dup.records[0] };
    expect(() => rebuildFromManifest(dup)).to.throw(/duplicate leaf key|root mismatch/);

    expect(() => rebuildFromManifest(null)).to.throw(/manifest must be an object/);
    expect(() => rebuildFromManifest([])).to.throw(/manifest must be an object/);
    const noRecords = clone();
    noRecords.records = [];
    noRecords.recordCount = 0;
    expect(() => rebuildFromManifest(noRecords)).to.throw(/non-empty/);
    const badRecordDate = clone();
    badRecordDate.records[0].businessDate = DATE + 1;
    expect(() => rebuildFromManifest(badRecordDate)).to.throw(/does not match snapshot date/);
  });

  describe("manifest encryption (AES-256-GCM)", function () {
    it("round-trips and hides plaintext", function () {
      const key = newManifestKey();
      expect(ethers.isHexString(key, 32)).to.equal(true);
      const built = buildSnapshot({ businessDate: DATE, version: 1, records: makeRecords(), createdAt: "t" });
      const envelope = encryptManifest(built.manifest, key);
      expect(envelope).to.not.include("0000000001");
      expect(envelope).to.not.include(built.manifest.records[0].salt);
      expect(envelope).to.not.include("SEC-A");
      const parsed = JSON.parse(envelope);
      expect(parsed.algorithm).to.equal("aes-256-gcm");
      expect(parsed.envelopeVersion).to.equal(1);
      expect(decryptManifest(envelope, key)).to.deep.equal(built.manifest);
    });

    it("uses a fresh IV each time", function () {
      const key = newManifestKey();
      const m = buildSnapshot({ businessDate: DATE, version: 1, records: makeRecords(), createdAt: "t" }).manifest;
      const e1 = JSON.parse(encryptManifest(m, key));
      const e2 = JSON.parse(encryptManifest(m, key));
      expect(e1.iv).to.not.equal(e2.iv);
      expect(e1.ciphertext).to.not.equal(e2.ciphertext);
    });

    it("fails on wrong key, tampered ciphertext, malformed envelope and bad key", function () {
      const key = newManifestKey();
      const otherKey = newManifestKey();
      const m = buildSnapshot({ businessDate: DATE, version: 1, records: makeRecords(), createdAt: "t" }).manifest;
      const envelope = encryptManifest(m, key);
      expect(() => decryptManifest(envelope, otherKey)).to.throw(/wrong key or tampered/);

      const parsed = JSON.parse(envelope);
      const ct = Buffer.from(parsed.ciphertext, "base64");
      ct[0] ^= 0xff;
      const tamperedCt = JSON.stringify({ ...parsed, ciphertext: ct.toString("base64") });
      expect(() => decryptManifest(tamperedCt, key)).to.throw(/wrong key or tampered/);

      const tamperedTag = JSON.stringify({ ...parsed, tag: "00".repeat(16) });
      expect(() => decryptManifest(tamperedTag, key)).to.throw(/wrong key or tampered/);

      expect(() => decryptManifest("not json", key)).to.throw(/not valid JSON/);
      expect(() => decryptManifest(JSON.stringify({ envelopeVersion: 2 }), key)).to.throw(/malformed/);
      const badIv = JSON.stringify({ ...parsed, iv: "00" });
      expect(() => decryptManifest(badIv, key)).to.throw(/IV or tag/);
      expect(() => encryptManifest(m, "0x1234")).to.throw(/32-byte hex/);
      expect(() => decryptManifest(envelope, "0x1234")).to.throw(/32-byte hex/);
    });
  });
});
