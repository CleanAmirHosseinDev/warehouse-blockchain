const { expect } = require("chai");
const { ethers } = require("ethers");
const {
  buildSnapshot,
  rebuildFromData,
  assertManifest,
  createManifest,
  assertManifestMatchesData,
  MANIFEST_SCHEMA,
  BACKUP_SCHEMA,
  SCHEMA_VERSION,
  PROOF_SCHEMA,
  ENCRYPTION_VERSION,
  computeSnapshotId,
  generateSalt,
  canonicalJson,
  manifestHash,
  LEAF_DOMAIN,
  LEAF_TYPES
} = require("../src/index");
const { DATE, makeRecords, counterSaltFn, keySaltFn } = require("./helpers");

const FAKE_BACKUP_HASH = "0x" + "ab".repeat(32);

describe("snapshot builder, data model and manifest", function () {
  function built(overrides = {}) {
    return buildSnapshot({
      businessDate: overrides.businessDate ?? DATE,
      version: overrides.version ?? 1,
      records: overrides.records ?? makeRecords(),
      createdAt: overrides.createdAt ?? "2026-12-01T21:00:00.000Z",
      saltFn: overrides.saltFn
    });
  }

  it("builds snapshot data with fresh salts and sorted records", function () {
    const b = built();
    const d = b.data;
    expect(d.schema).to.equal(BACKUP_SCHEMA);
    expect(d.schemaVersion).to.equal(SCHEMA_VERSION);
    expect(d.snapshotId).to.equal(computeSnapshotId(DATE, 1));
    expect(b.snapshotId).to.equal(d.snapshotId);
    expect(d.leafDomain).to.equal(LEAF_DOMAIN);
    expect(d.leafTypes).to.deep.equal(LEAF_TYPES);
    expect(d.businessDate).to.equal(DATE);
    expect(d.version).to.equal(1);
    expect(d.recordCount).to.equal(3);
    expect(d.createdAt).to.equal("2026-12-01T21:00:00.000Z");
    expect(d.merkleRoot).to.equal(b.root);
    expect(b.root).to.match(/^0x[0-9a-f]{64}$/);

    expect(d.records.map((r) => r.customerId)).to.deep.equal(["0000000001", "0000000002", "0000000003"]);
    const salts = new Set(d.records.map((r) => r.salt));
    expect(salts.size).to.equal(3);
    for (const r of d.records) expect(ethers.isHexString(r.salt, 32)).to.equal(true);
    expect(d.records[0].assetQuantity).to.equal("1500");
    expect(d.records[0].debtAmountRial).to.equal("300000000");

    const rebuilt = rebuildFromData(d);
    expect(rebuilt.tree.root).to.equal(b.root);
    expect(rebuilt.normalized.length).to.equal(3);
  });

  it("creates a public manifest with the required fields and no customer data", function () {
    const b = built();
    const manifest = createManifest(b.data, FAKE_BACKUP_HASH);
    expect(manifest).to.deep.equal({
      schema: MANIFEST_SCHEMA,
      schemaVersion: SCHEMA_VERSION,
      snapshotId: b.snapshotId,
      businessDate: DATE,
      version: 1,
      recordCount: 3,
      merkleRoot: b.root,
      encryptedBackupHash: FAKE_BACKUP_HASH,
      encryptionVersion: ENCRYPTION_VERSION,
      createdAt: "2026-12-01T21:00:00.000Z"
    });
    const text = JSON.stringify(manifest);
    for (const secret of ["0000000001", "SEC-A", "WH-1", "salt", "records"]) {
      expect(text).to.not.include(secret);
    }
    expect(() => assertManifest(manifest)).to.not.throw();
    expect(() => assertManifestMatchesData(manifest, b.data)).to.not.throw();
  });

  it("is deterministic with the same salts regardless of input order", function () {
    const records = makeRecords();
    const a = built({ records, saltFn: keySaltFn });
    const c = built({ records: records.slice().reverse(), saltFn: keySaltFn });
    expect(a.root).to.equal(c.root);
    expect(canonicalJson(a.data)).to.equal(canonicalJson(c.data));
  });

  it("changes root and manifest hash when salts change", function () {
    const a = built({ saltFn: counterSaltFn(0) });
    const c = built({ saltFn: counterSaltFn(100) });
    expect(a.root).to.not.equal(c.root);
    expect(createManifest(a.data, FAKE_BACKUP_HASH)).to.not.deep.equal(createManifest(c.data, FAKE_BACKUP_HASH));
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
    expect(() => built({ records })).to.throw(/duplicate leaf key/);
  });

  it("allows the same customer with different asset, warehouse or another date", function () {
    const records = [
      { customerId: "0000000001", securitiesCode: "SEC-A", warehouseCode: "WH-1", assetQuantity: "1", assetUnit: "GRAM", debtAmountRial: "0" },
      { customerId: "0000000001", securitiesCode: "SEC-B", warehouseCode: "WH-1", assetQuantity: "2", assetUnit: "GRAM", debtAmountRial: "0" },
      { customerId: "0000000001", securitiesCode: "SEC-A", warehouseCode: "WH-2", assetQuantity: "3", assetUnit: "GRAM", debtAmountRial: "0" }
    ];
    const day1 = built({ records });
    const day2 = built({ businessDate: 20261202, records });
    expect(day1.data.recordCount).to.equal(3);
    expect(day1.root).to.not.equal(day2.root);
    expect(day1.snapshotId).to.not.equal(day2.snapshotId);
  });

  it("produces a different snapshotId per version", function () {
    const v1 = built({ version: 1 });
    const v2 = built({ version: 2 });
    expect(v1.snapshotId).to.not.equal(v2.snapshotId);
    expect(computeSnapshotId(DATE, 1)).to.equal(v1.snapshotId);
  });

  it("rejects invalid snapshot inputs", function () {
    expect(() => built({ businessDate: 20261301 })).to.throw(/businessDate/);
    expect(() => built({ version: 0 })).to.throw(/version/);
    expect(() => built({ records: [] })).to.throw(/non-empty array/);
    expect(() => built({ records: "nope" })).to.throw(/non-empty array/);
    const bad = makeRecords();
    bad[0].assetUnit = "SACK";
    expect(() => built({ records: bad })).to.throw(/assetUnit/);
  });

  it("hashes canonical JSON independent of key order (RFC 8785-style subset)", function () {
    const b = built();
    const manifest = createManifest(b.data, FAKE_BACKUP_HASH);
    const reordered = {
      createdAt: manifest.createdAt,
      encryptionVersion: manifest.encryptionVersion,
      encryptedBackupHash: manifest.encryptedBackupHash,
      merkleRoot: manifest.merkleRoot,
      recordCount: manifest.recordCount,
      version: manifest.version,
      businessDate: manifest.businessDate,
      snapshotId: manifest.snapshotId,
      schemaVersion: manifest.schemaVersion,
      schema: manifest.schema
    };
    expect(canonicalJson(reordered)).to.equal(canonicalJson(manifest));
    expect(manifestHash(reordered)).to.equal(manifestHash(manifest));
    expect(manifestHash(manifest)).to.equal(ethers.keccak256(ethers.toUtf8Bytes(canonicalJson(manifest))));
    expect(canonicalJson(null)).to.equal("null");
    expect(canonicalJson({ b: 1, a: "x" })).to.equal('{"a":"x","b":1}');
    expect(canonicalJson({ a: undefined, b: true })).to.equal('{"b":true}');
    expect(() => canonicalJson({ x: NaN })).to.throw(/non-finite/);
    expect(() => canonicalJson({ x: 1.5 })).to.throw(/integers/);
    expect(() => canonicalJson({ x: 2 ** 60 })).to.throw(/safe integer/);
    expect(() => canonicalJson({ x: () => 1 })).to.throw(/unsupported/);
    expect(() => canonicalJson(undefined)).to.throw(/unsupported/);
  });

  it("detects tampering and malformed data on rebuild", function () {
    const b = built();
    const clone = () => JSON.parse(JSON.stringify(b.data));

    const tamperedAmount = clone();
    tamperedAmount.records[0].debtAmountRial = "300000001";
    expect(() => rebuildFromData(tamperedAmount)).to.throw(/root mismatch/);

    const tamperedSalt = clone();
    tamperedSalt.records[0].salt = "0x" + "99".repeat(32);
    expect(() => rebuildFromData(tamperedSalt)).to.throw(/root mismatch/);

    const wrongCount = clone();
    wrongCount.recordCount = 99;
    expect(() => rebuildFromData(wrongCount)).to.throw(/recordCount/);

    const wrongSchema = clone();
    wrongSchema.schema = "other";
    expect(() => rebuildFromData(wrongSchema)).to.throw(/unsupported snapshot data schema/);

    const wrongVersion = clone();
    wrongVersion.schemaVersion = "other";
    expect(() => rebuildFromData(wrongVersion)).to.throw(/schemaVersion/);

    const wrongDomain = clone();
    wrongDomain.leafDomain = "0x" + "00".repeat(32);
    expect(() => rebuildFromData(wrongDomain)).to.throw(/leafDomain/);

    const wrongTypes = clone();
    wrongTypes.leafTypes = ["bytes32"];
    expect(() => rebuildFromData(wrongTypes)).to.throw(/leafTypes/);

    const wrongId = clone();
    wrongId.snapshotId = "0x" + "00".repeat(32);
    expect(() => rebuildFromData(wrongId)).to.throw(/snapshotId/);

    const wrongRoot = clone();
    wrongRoot.merkleRoot = "0x" + "00".repeat(32);
    expect(() => rebuildFromData(wrongRoot)).to.throw(/root mismatch/);

    const badCreated = clone();
    badCreated.createdAt = "";
    expect(() => rebuildFromData(badCreated)).to.throw(/createdAt/);

    const unsorted = clone();
    unsorted.records.reverse();
    expect(() => rebuildFromData(unsorted)).to.throw(/root mismatch|sorted order/);

    const dup = clone();
    dup.records[1] = { ...dup.records[0] };
    expect(() => rebuildFromData(dup)).to.throw(/duplicate leaf key|root mismatch/);

    expect(() => rebuildFromData(null)).to.throw(/must be an object/);
    expect(() => rebuildFromData([])).to.throw(/must be an object/);
    const noRecords = clone();
    noRecords.records = [];
    noRecords.recordCount = 0;
    expect(() => rebuildFromData(noRecords)).to.throw(/non-empty/);
    const badRecordDate = clone();
    badRecordDate.records[0].businessDate = DATE + 1;
    expect(() => rebuildFromData(badRecordDate)).to.throw(/does not match snapshot date/);
  });

  it("validates manifest shape and data binding", function () {
    const b = built();
    const manifest = createManifest(b.data, FAKE_BACKUP_HASH);
    const clone = () => JSON.parse(JSON.stringify(manifest));

    expect(() => assertManifest(null)).to.throw(/manifest must be an object/);
    expect(() => assertManifest({ ...clone(), schema: "x" })).to.throw(/unsupported manifest schema/);
    expect(() => assertManifest({ ...clone(), schemaVersion: "x" })).to.throw(/schemaVersion/);
    expect(() => assertManifest({ ...clone(), businessDate: 20261301 })).to.throw(/businessDate/);
    expect(() => assertManifest({ ...clone(), version: 0 })).to.throw(/version/);
    expect(() => assertManifest({ ...clone(), snapshotId: "0x12" })).to.throw(/snapshotId/);
    expect(() => assertManifest({ ...clone(), snapshotId: "0x" + "00".repeat(32) })).to.throw(/does not match/);
    expect(() => assertManifest({ ...clone(), merkleRoot: "0x12" })).to.throw(/merkleRoot/);
    expect(() => assertManifest({ ...clone(), recordCount: 0 })).to.throw(/recordCount/);
    expect(() => assertManifest({ ...clone(), encryptionVersion: 2 })).to.throw(/encryptionVersion/);
    expect(() => assertManifest({ ...clone(), encryptedBackupHash: "0x12" })).to.throw(/encryptedBackupHash/);
    expect(() => assertManifest({ ...clone(), encryptedBackupHash: undefined })).to.throw(/encryptedBackupHash/);
    expect(() => assertManifest({ ...clone(), encryptedBackupHash: undefined }, { requireBackupHash: false })).to.not.throw();
    expect(() => assertManifest({ ...clone(), createdAt: "" })).to.throw(/createdAt/);

    expect(() => createManifest(b.data, "0x12")).to.throw(/encryptedBackupHash/);
    const other = built({ version: 2 });
    expect(() => assertManifestMatchesData(manifest, other.data)).to.throw(/does not match manifest/);
    expect(() => assertManifestMatchesData(manifest, null)).to.throw(/must be an object/);
    expect(PROOF_SCHEMA).to.equal("warehouse-proof-v3");
  });
});
