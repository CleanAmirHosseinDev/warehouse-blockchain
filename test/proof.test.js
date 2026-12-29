/**
 * Tests for single-leaf proof bundles under the ordered SHA-256 protocol.
 * Uses the REAL .NET fixture artifact (test/fixtures/e2e-dotnet-fixture.json).
 */
const { expect } = require("chai");
const {
  createProof,
  verifyBundle,
  PROOF_SCHEMA,
  parseDotnetArtifact,
  createManifest,
  manifestHash,
  verifyArtifactIntegrity
} = require("../src/index");
const { loadDotnetFixture } = require("./helpers");

const flipHex = (hex) => {
  const b = Buffer.from(hex, "hex");
  b[0] ^= 0xff;
  return b.toString("hex");
};

describe("proof bundles (.NET-aligned ordered proofs)", function () {
  const fixture = loadDotnetFixture();
  const artifact = parseDotnetArtifact(fixture.artifactJson);

  it("creates proofs for every record of the .NET fixture", function () {
    for (let i = 0; i < artifact.records.length; i++) {
      const bundle = createProof(artifact, i);
      expect(bundle.schema).to.equal(PROOF_SCHEMA);
      expect(bundle.recordIndex).to.equal(i);
      expect(bundle.dotnetSnapshotId).to.equal(fixture.dotnetSnapshotId);
      expect(bundle.businessDate).to.equal(fixture.businessDate);
      expect(bundle.root).to.equal(fixture.rootHash);
      const result = verifyBundle(bundle, { expectedRoot: fixture.rootHash });
      expect(result.valid, `record ${i}: ${result.error || JSON.stringify(result.checks)}`).to.equal(true);
    }
  });

  it("rejects invalid record indices", function () {
    expect(() => createProof(artifact, -1)).to.throw(RangeError);
    expect(() => createProof(artifact, artifact.records.length)).to.throw(RangeError);
    expect(() => createProof(artifact, 1.5)).to.throw(RangeError);
  });

  it("carries exactly one leaf and no bulk data (privacy)", function () {
    const bundle = createProof(artifact, 0);
    expect(bundle.records).to.equal(undefined);
    expect(bundle.leaf).to.be.an("object");
    expect(bundle.salt).to.match(/^[0-9a-f]{64}$/);
    expect(bundle.leafHash).to.match(/^[0-9a-f]{64}$/);
    expect(bundle.root).to.match(/^[0-9a-f]{64}$/);
    expect(bundle.proof).to.be.an("array");
  });

  it("fails loudly when the artifact is inconsistent", function () {
    const tampered = JSON.parse(JSON.stringify(artifact));
    tampered.records[0].leafHash = "11".repeat(32);
    expect(() => createProof(tampered, 0)).to.throw(/leafHash does not match/);
  });

  it("rejects a tampered leaf amount", function () {
    const bundle = createProof(artifact, 0);
    bundle.leaf.amount = "13.000000";
    const result = verifyBundle(bundle, { expectedRoot: fixture.rootHash });
    expect(result.valid).to.equal(false);
    expect(result.checks.leafHashMatches).to.equal(false);
  });

  it("rejects a tampered salt", function () {
    const bundle = createProof(artifact, 0);
    bundle.salt = flipHex(bundle.salt);
    const result = verifyBundle(bundle, { expectedRoot: fixture.rootHash });
    expect(result.valid).to.equal(false);
    expect(result.checks.leafHashMatches).to.equal(false);
  });

  it("rejects a flipped sibling hash", function () {
    const bundle = createProof(artifact, 0);
    bundle.proof[0].hash = flipHex(bundle.proof[0].hash);
    const result = verifyBundle(bundle, { expectedRoot: fixture.rootHash });
    expect(result.valid).to.equal(false);
    expect(result.checks.proofValid).to.equal(false);
  });

  it("rejects a flipped isLeft on a non-duplicated step", function () {
    const bundle = createProof(artifact, 0);
    bundle.proof[0].isLeft = !bundle.proof[0].isLeft;
    const result = verifyBundle(bundle, { expectedRoot: fixture.rootHash });
    expect(result.valid).to.equal(false);
    expect(result.checks.proofValid).to.equal(false);
  });

  it("rejects a reversed proof order", function () {
    const bundle = createProof(artifact, 0);
    bundle.proof.reverse();
    const result = verifyBundle(bundle, { expectedRoot: fixture.rootHash });
    expect(result.valid).to.equal(false);
    expect(result.checks.proofValid).to.equal(false);
  });

  it("rejects a wrong expected root", function () {
    const bundle = createProof(artifact, 0);
    const result = verifyBundle(bundle, { expectedRoot: "22".repeat(32) });
    expect(result.valid).to.equal(false);
    expect(result.checks.expectedRootMatches).to.equal(false);
  });

  it("binds to the manifest (root/date/version/count/identity)", function () {
    const integrity = verifyArtifactIntegrity(artifact);
    expect(integrity.valid, integrity.error).to.equal(true);
    const manifest = createManifest({
      dotnetSnapshotId: artifact.snapshotId,
      businessDate: artifact.businessDay,
      version: 1,
      recordCount: artifact.recordCount,
      merkleRoot: integrity.computedRoot,
      encodingVersion: artifact.encodingVersion,
      createdAt: artifact.createdAtUtc
    });
    const mHash = manifestHash(manifest);
    const bundle = createProof(artifact, 2, { version: 1 });
    const ok = verifyBundle(bundle, { expectedRoot: fixture.rootHash, manifest, expectedManifestHash: mHash });
    expect(ok.valid, ok.error).to.equal(true);

    const wrongVersion = createProof(artifact, 2, { version: 2 });
    expect(verifyBundle(wrongVersion, { manifest, expectedManifestHash: mHash }).checks.manifestMatches).to.equal(false);

    const wrongHash = verifyBundle(bundle, { manifest, expectedManifestHash: "33".repeat(32) });
    expect(wrongHash.checks.manifestHashMatches).to.equal(false);
  });

  it("reports malformed bundles without throwing", function () {
    const result = verifyBundle(null, {});
    expect(result.valid).to.equal(false);
    expect(result.error).to.be.a("string");

    const wrongSchema = { ...createProof(artifact, 0), schema: "wrong" };
    expect(verifyBundle(wrongSchema, {}).valid).to.equal(false);

    const badStep = createProof(artifact, 0);
    badStep.proof = [{ hash: "zz", isLeft: true }];
    expect(verifyBundle(badStep, {}).valid).to.equal(false);

    const badRecord = createProof(artifact, 0);
    badRecord.leaf = { ...badRecord.leaf, amount: 1.5 }; // floats rejected
    expect(verifyBundle(badRecord, {}).valid).to.equal(false);
  });
});
