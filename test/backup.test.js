/**
 * Tests for the .NET encrypted envelope adapter (AES-256-GCM + AAD binding).
 * Uses the REAL envelope produced by the .NET AesGcmSnapshotArtifactCipher in
 * test/fixtures/e2e-dotnet-fixture.json (synthetic data, synthetic key).
 */
const { expect } = require("chai");
const {
  parseDotnetEnvelope,
  contentHashOf,
  verifyContentHash,
  decryptEnvelope,
  decryptEnvelopeArtifact,
  buildAdditionalAuthenticatedData,
  parseDotnetArtifact
} = require("../src/index");
const { loadDotnetFixture } = require("./helpers");

const flipHex = (hex) => {
  const b = Buffer.from(hex, "hex");
  b[0] ^= 0xff;
  return b.toString("hex");
};

describe(".NET encrypted envelope adapter", function () {
  const fixture = loadDotnetFixture();
  let envelope;

  beforeEach(function () {
    envelope = parseDotnetEnvelope(fixture.envelopeJson);
  });

  it("parses the .NET PascalCase envelope from the fixture", function () {
    expect(envelope.formatVersion).to.equal(1);
    expect(envelope.algorithm).to.equal("AES-256-GCM");
    expect(envelope.snapshotId).to.equal(fixture.dotnetSnapshotId);
    expect(envelope.keyId).to.equal(fixture.keyId);
    expect(envelope.nonce).to.match(/^[0-9a-f]{24}$/);
    expect(envelope.authenticationTag).to.match(/^[0-9a-f]{32}$/);
  });

  it("verifies the fixture content hash (SHA-256 of ciphertext)", function () {
    expect(verifyContentHash(envelope)).to.equal(true);
    expect(contentHashOf(envelope)).to.equal(String(envelope.contentHash).toLowerCase());
  });

  it("decrypts the fixture envelope to the exact artifact JSON", function () {
    const plaintext = decryptEnvelope(envelope, fixture.keyHex);
    expect(plaintext).to.equal(fixture.artifactJson);
    const artifact = parseDotnetArtifact(plaintext);
    expect(artifact.snapshotId).to.equal(fixture.dotnetSnapshotId);
  });

  it("decryptEnvelopeArtifact returns envelope + plaintext with identity intact", function () {
    const result = decryptEnvelopeArtifact(fixture.envelopeJson, fixture.keyHex);
    expect(result.envelope.snapshotId).to.equal(fixture.dotnetSnapshotId);
    expect(result.plaintext).to.equal(fixture.artifactJson);
  });

  it("rejects a wrong key with a single non-leaky authentication error", function () {
    expect(() => decryptEnvelope(envelope, "0x" + "44".repeat(32))).to.throw(/failed authentication/);
  });

  it("rejects tampered ciphertext", function () {
    const tampered = { ...envelope, ciphertext: flipHex(envelope.ciphertext) };
    expect(() => decryptEnvelope(tampered, fixture.keyHex)).to.throw(/failed authentication/);
  });

  it("rejects a tampered nonce", function () {
    const tampered = { ...envelope, nonce: flipHex(envelope.nonce) };
    expect(() => decryptEnvelope(tampered, fixture.keyHex)).to.throw(/failed authentication/);
  });

  it("rejects a tampered authentication tag", function () {
    const tampered = { ...envelope, authenticationTag: flipHex(envelope.authenticationTag) };
    expect(() => decryptEnvelope(tampered, fixture.keyHex)).to.throw(/failed authentication/);
  });

  it("rejects KeyId substitution via AAD (even with a structurally valid key id)", function () {
    const tampered = { ...envelope, keyId: "f".repeat(16) };
    expect(() => decryptEnvelope(tampered, fixture.keyHex)).to.throw(/failed authentication/);
  });

  it("rejects SnapshotId substitution via AAD", function () {
    const tampered = { ...envelope, snapshotId: "11111111-2222-3333-4444-555555555555" };
    expect(() => decryptEnvelope(tampered, fixture.keyHex)).to.throw(/failed authentication/);
  });

  it("rejects wrong format version and algorithm at structural validation", function () {
    expect(() => parseDotnetEnvelope({ ...envelope, formatVersion: 2 })).to.throw(/format version/);
    expect(() => parseDotnetEnvelope({ ...envelope, algorithm: "aes-256-cbc" })).to.throw(/algorithm/);
    expect(() => parseDotnetEnvelope({ ...envelope, keyId: "" })).to.throw(/missing key or snapshot identity/);
  });

  it("reports content-hash mismatch before any decryption attempt", function () {
    const tampered = { ...envelope, ciphertext: flipHex(envelope.ciphertext) };
    expect(() => decryptEnvelopeArtifact(tampered, fixture.keyHex)).to.throw(/content hash mismatch/);
  });

  it("builds the AAD exactly like .NET (BE32 version + length-prefixed UTF-8 strings)", function () {
    const aad = buildAdditionalAuthenticatedData(envelope);
    expect(aad.subarray(0, 4).toString("hex")).to.equal("00000001");
    const algo = Buffer.from("AES-256-GCM", "utf8");
    expect(aad.readUInt32BE(4)).to.equal(algo.length);
    expect(aad.subarray(8, 8 + algo.length).toString("utf8")).to.equal("AES-256-GCM");
    let offset = 8 + algo.length;
    const keyId = Buffer.from(envelope.keyId, "utf8");
    expect(aad.readUInt32BE(offset)).to.equal(keyId.length);
    offset += 4;
    expect(aad.subarray(offset, offset + keyId.length).toString("utf8")).to.equal(envelope.keyId);
    offset += keyId.length;
    const snapshotId = Buffer.from(envelope.snapshotId, "utf8");
    expect(aad.readUInt32BE(offset)).to.equal(snapshotId.length);
    offset += 4;
    expect(aad.subarray(offset, offset + snapshotId.length).toString("utf8")).to.equal(envelope.snapshotId);
    expect(offset + snapshotId.length).to.equal(aad.length);
  });

  it("rejects malformed envelopes", function () {
    expect(() => parseDotnetEnvelope("{not json")).to.throw(/not a valid encrypted envelope/);
    expect(() => parseDotnetEnvelope(JSON.stringify({ FormatVersion: 1 }))).to.throw();
    expect(() => parseDotnetEnvelope([])).to.throw(/must be an object/);
  });
});
