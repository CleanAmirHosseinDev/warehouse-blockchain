/**
 * Tests for the .NET artifact-shaped documents: build, lossless parse and
 * integrity verification (mirrors SnapshotArtifactVerifier.IsIntact).
 */
const { expect } = require("chai");
const {
  buildArtifact,
  parseDotnetArtifact,
  verifyArtifactIntegrity,
  generateSalt,
  ARTIFACT_STATE
} = require("../src/index");
const { makeRecords, counterSaltFn, loadDotnetFixture, DATE } = require("./helpers");

const CREATED = "2026-12-01T21:00:00.000Z";

function buildWith(records = makeRecords(), overrides = {}) {
  return buildArtifact({
    businessDay: DATE,
    records,
    createdAtUtc: CREATED,
    saltFor: counterSaltFn(),
    ...overrides
  });
}

function tamper(artifact, mutate) {
  const copy = JSON.parse(JSON.stringify(artifact));
  mutate(copy);
  return copy;
}

describe(".NET artifact build / parse / verify", function () {
  describe("buildArtifact", function () {
    it("is deterministic with fixed salts", function () {
      const a = buildWith();
      const b = buildWith();
      expect(a.rootHash).to.equal(b.rootHash);
      expect(a.records.map((r) => r.leafHash)).to.deep.equal(b.records.map((r) => r.leafHash));
      expect(JSON.stringify(a.records.map((r) => r.proof))).to.equal(JSON.stringify(b.records.map((r) => r.proof)));
      expect(a.state).to.equal(ARTIFACT_STATE.Finalized);
      expect(a.encodingVersion).to.equal(1);
      expect(a.hashAlgorithm).to.equal("SHA-256");
    });

    it("canonically orders shuffled input to the same leaf sequence and root", function () {
      const records = makeRecords();
      const forward = buildWith(records);
      const backward = buildWith([...records].reverse());
      expect(forward.records.map((r) => r.canonicalHash)).to.deep.equal(backward.records.map((r) => r.canonicalHash));
      expect(forward.rootHash).to.equal(backward.rootHash);
    });

    it("rejects duplicate records, empty input and businessDay mismatch", function () {
      const records = makeRecords();
      expect(() => buildWith([...records, { ...records[0] }])).to.throw(/duplicate/);
      expect(() => buildWith([])).to.throw(/non-empty/);
      expect(() =>
        buildArtifact({ businessDay: DATE + 1, records, createdAtUtc: CREATED, saltFor: counterSaltFn() })
      ).to.throw(/businessDay/);
    });

    it("generates random 32-byte salts by default", function () {
      const s1 = generateSalt();
      const s2 = generateSalt();
      expect(s1).to.match(/^[0-9a-f]{64}$/);
      expect(s2).to.match(/^[0-9a-f]{64}$/);
      expect(s1).to.not.equal(s2);
    });
  });

  describe("verifyArtifactIntegrity", function () {
    it("accepts a freshly built artifact", function () {
      const artifact = buildWith();
      const result = verifyArtifactIntegrity(artifact);
      expect(result.valid, result.error).to.equal(true);
      expect(result.computedRoot).to.equal(artifact.rootHash);
    });

    it("rejects a tampered amount", function () {
      const result = verifyArtifactIntegrity(tamper(buildWith(), (a) => { a.records[0].amount = "13.000000"; }));
      expect(result.valid).to.equal(false);
    });

    it("rejects a tampered salt", function () {
      const result = verifyArtifactIntegrity(
        tamper(buildWith(), (a) => {
          const salt = Buffer.from(a.records[0].salt, "hex");
          salt[0] ^= 0xff;
          a.records[0].salt = salt.toString("hex");
        })
      );
      expect(result.valid).to.equal(false);
    });

    it("rejects a tampered leafHash / canonicalHash / rootHash", function () {
      for (const field of ["leafHash", "canonicalHash", "rootHash"]) {
        const result = verifyArtifactIntegrity(
          tamper(buildWith(), (a) => {
            a.records[0][field] = "11".repeat(32);
            if (field === "rootHash") a.rootHash = "11".repeat(32);
          })
        );
        expect(result.valid, field).to.equal(false);
      }
    });

    it("rejects reordered records", function () {
      const result = verifyArtifactIntegrity(
        tamper(buildWith(), (a) => {
          const first = a.records[0];
          a.records[0] = a.records[1];
          a.records[1] = first;
        })
      );
      expect(result.valid).to.equal(false);
    });

    it("rejects a removed record", function () {
      const result = verifyArtifactIntegrity(tamper(buildWith(), (a) => { a.records.pop(); }));
      expect(result.valid).to.equal(false);
    });

    it("rejects a flipped proof step", function () {
      const result = verifyArtifactIntegrity(
        tamper(buildWith(), (a) => {
          const step = a.records[0].proof[0];
          const sib = Buffer.from(step.hash, "hex");
          sib[0] ^= 0xff;
          step.hash = sib.toString("hex");
        })
      );
      expect(result.valid).to.equal(false);
    });

    it("rejects Failed-state artifacts and unknown states", function () {
      expect(verifyArtifactIntegrity(tamper(buildWith(), (a) => { a.state = "Failed"; })).valid).to.equal(false);
      expect(verifyArtifactIntegrity(tamper(buildWith(), (a) => { a.state = "Whatever"; })).valid).to.equal(false);
    });
  });

  describe("parseDotnetArtifact", function () {
    it("maps the real .NET fixture exactly and verifies it", function () {
      const fixture = loadDotnetFixture();
      const artifact = parseDotnetArtifact(fixture.artifactJson);
      expect(artifact.snapshotId).to.equal(fixture.dotnetSnapshotId);
      expect(artifact.businessDay).to.equal(fixture.businessDate);
      expect(artifact.state).to.equal("Finalized");
      expect(artifact.rootHash).to.equal(fixture.rootHash);
      expect(artifact.recordCount).to.equal(fixture.recordCount);
      expect(artifact.leafCount).to.equal(fixture.leafCount);
      expect(artifact.encodingVersion).to.equal(fixture.encodingVersion);
      expect(artifact.hashAlgorithm).to.equal(fixture.hashAlgorithm);
      expect(artifact.merkleAlgorithmVersion).to.equal(fixture.merkleAlgorithmVersion);
      expect(artifact.records).to.have.lengthOf(fixture.recordCount);
      const integrity = verifyArtifactIntegrity(artifact);
      expect(integrity.valid, integrity.error).to.equal(true);
      expect(integrity.computedRoot).to.equal(fixture.rootHash);
    });

    it("preserves int64 and amount tokens losslessly (no float round-trip)", function () {
      // 9007199254740993 = 2^53 + 1: NOT exactly representable as a float64.
      // JSON.parse alone would yield ...992; the raw-token capture must keep ...993.
      const text =
        '{"SnapshotId":"3fa85f64-5717-4562-b3fc-2c963f66afa6","BusinessDay":20261201,"State":"Finalized",' +
        '"SchemaVersion":"1.0","EncodingVersion":1,"HashAlgorithm":"SHA-256","MerkleAlgorithmVersion":1,' +
        `"RootHash":"${"ab".repeat(32)}","LeafCount":1,"RecordCount":1,` +
        '"CreatedAtUtc":"2026-12-01T21:00:00.000Z","FinalizedAtUtc":"2026-12-01T21:00:01.000Z","Records":[{' +
        '"RecordIndex":0,"CustomerId":9007199254740993,"CustomerUniqueCode":1,"CustomerDisplayCode":null,' +
        '"CustomerDerivativesCode":null,"WarehouseGroupId":null,"WarehouseGroupName":null,"CommodityId":null,' +
        '"UnitName":null,"RecordKind":1,"WalletType":1,"WalletScope":0,"Amount":12345678901234.56789,' +
        '"BusinessDay":20261201,' +
        `"Salt":"${"cd".repeat(32)}","CanonicalHash":"${"ef".repeat(32)}","LeafHash":"${"12".repeat(32)}","Proof":[]}]}`;
      const artifact = parseDotnetArtifact(text);
      expect(artifact.records[0].customerId).to.equal("9007199254740993");
      expect(artifact.records[0].amount).to.equal("12345678901234.567890");
      expect(artifact.records[0].warehouseGroupId).to.equal(null);
      expect(artifact.records[0].commodityId).to.equal(null);
    });

    it("maps Proof steps {Hash, IsLeft} to {hash, isLeft}", function () {
      const text =
        '{"SnapshotId":"3fa85f64-5717-4562-b3fc-2c963f66afa6","BusinessDay":20261201,"State":"Finalized",' +
        '"SchemaVersion":"1.0","EncodingVersion":1,"HashAlgorithm":"SHA-256","MerkleAlgorithmVersion":1,' +
        `"RootHash":"${"ab".repeat(32)}","LeafCount":1,"RecordCount":1,` +
        '"CreatedAtUtc":"2026-12-01T21:00:00.000Z","FinalizedAtUtc":null,"Records":[{' +
        '"RecordIndex":0,"CustomerId":1,"CustomerUniqueCode":2,"CustomerDisplayCode":null,' +
        '"CustomerDerivativesCode":null,"WarehouseGroupId":1,"WarehouseGroupName":null,"CommodityId":null,' +
        '"UnitName":null,"RecordKind":1,"WalletType":1,"WalletScope":0,"Amount":1.5,"BusinessDay":20261201,' +
        `"Salt":"${"cd".repeat(32)}","CanonicalHash":"${"ef".repeat(32)}","LeafHash":null,` +
        `"Proof":[{"Hash":"${"21".repeat(32)}","IsLeft":false}]}]}`;
      const artifact = parseDotnetArtifact(text);
      expect(artifact.records[0].proof).to.deep.equal([{ hash: "21".repeat(32), isLeft: false }]);
      expect(artifact.records[0].leafHash).to.equal(null);
      expect(artifact.finalizedAtUtc).to.equal(null);
    });

    it("rejects exponent amount tokens instead of guessing", function () {
      const text =
        '{"SnapshotId":"3fa85f64-5717-4562-b3fc-2c963f66afa6","BusinessDay":20261201,"State":"Finalized",' +
        '"SchemaVersion":"1.0","EncodingVersion":1,"HashAlgorithm":"SHA-256","MerkleAlgorithmVersion":1,' +
        `"RootHash":"${"ab".repeat(32)}","LeafCount":1,"RecordCount":1,` +
        '"CreatedAtUtc":"2026-12-01T21:00:00.000Z","FinalizedAtUtc":null,"Records":[{' +
        '"RecordIndex":0,"CustomerId":1,"CustomerUniqueCode":2,"CustomerDisplayCode":null,' +
        '"CustomerDerivativesCode":null,"WarehouseGroupId":null,"WarehouseGroupName":null,"CommodityId":null,' +
        '"UnitName":null,"RecordKind":1,"WalletType":1,"WalletScope":0,"Amount":1e3,"BusinessDay":20261201,' +
        `"Salt":"${"cd".repeat(32)}","CanonicalHash":"${"ef".repeat(32)}","LeafHash":null,"Proof":[]}]}`;
      expect(() => parseDotnetArtifact(text)).to.throw(/does not align/);
    });

    it("rejects invalid JSON and missing identity fields", function () {
      expect(() => parseDotnetArtifact("{not json")).to.throw(/invalid/);
      expect(() => parseDotnetArtifact('{"BusinessDay":20261201}')).to.throw(/SnapshotId/);
    });
  });
});
