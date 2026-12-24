const { expect } = require("chai");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const zlib = require("zlib");
const { ethers } = require("ethers");
const {
  sealSnapshot,
  encryptBackup,
  decryptBackup,
  encryptedBackupHash,
  verifyEncryptedBackupHash,
  validateEnvelope,
  newBackupKey,
  buildSnapshot,
  manifestHash,
  canonicalJson,
  assertManifest,
  DirectoryDestination,
  storeSnapshot,
  assertDestinations,
  MANIFEST_FILE,
  BACKUP_FILE
} = require("../src/index");
const { DATE, makeRecords, tempDir, removeDir, clone } = require("./helpers");

const FIXED_IV = "0x" + "11".repeat(12);

function sealed(overrides = {}) {
  return sealSnapshot({
    businessDate: overrides.businessDate ?? DATE,
    version: overrides.version ?? 1,
    records: overrides.records ?? makeRecords(),
    createdAt: overrides.createdAt ?? "2026-12-01T21:00:00.000Z",
    saltFn: overrides.saltFn,
    keyHex: overrides.keyHex ?? newBackupKey(),
    iv: overrides.iv
  });
}

describe("backup package (gzip + AES-256-GCM)", function () {
  it("seals snapshot data into an encrypted backup and a public manifest", function () {
    const key = newBackupKey();
    const s = sealed({ key: key, keyHex: key });
    const envelope = s.envelope;
    expect(envelope.envelopeVersion).to.equal(1);
    expect(envelope.encryptionVersion).to.equal(1);
    expect(envelope.algorithm).to.equal("aes-256-gcm");
    expect(envelope.compression).to.equal("gzip");
    expect(envelope.iv).to.have.length(24);
    expect(envelope.tag).to.have.length(32);

    // Hash binding: manifest.encryptedBackupHash = keccak256(ciphertext).
    const ciphertext = Buffer.from(envelope.ciphertext, "base64");
    expect(s.encryptedBackupHash).to.equal(ethers.keccak256(ciphertext));
    expect(s.manifest.encryptedBackupHash).to.equal(s.encryptedBackupHash);
    expect(verifyEncryptedBackupHash(envelope, s.manifest.encryptedBackupHash)).to.equal(true);
    expect(verifyEncryptedBackupHash(envelope, "0x" + "00".repeat(32))).to.equal(false);
    expect(s.manifestHash).to.equal(manifestHash(s.manifest));
    expect(s.manifest.merkleRoot).to.equal(s.root);
    expect(assertManifest(s.manifest)).to.equal(s.manifest);

    // Envelope and manifest contain no plaintext customer data or salts.
    const envelopeText = JSON.stringify(envelope);
    for (const secret of ["0000000001", "SEC-A", "WH-1", "salt", "records"]) {
      expect(envelopeText).to.not.include(secret);
      expect(JSON.stringify(s.manifest)).to.not.include(secret);
    }

    // Decrypt returns identical snapshot data.
    expect(decryptBackup(envelope, key)).to.deep.equal(s.data);
    expect(decryptBackup(s.envelopeBytes.toString("utf8"), key)).to.deep.equal(s.data);
  });

  it("compresses before encryption", function () {
    const key = newBackupKey();
    const built = buildSnapshot({ businessDate: DATE, version: 1, records: makeRecords(), createdAt: "t", saltFn: () => "0x" + "22".repeat(32) });
    const plaintext = Buffer.from(canonicalJson(built.data), "utf8");
    const backup = encryptBackup(built.data, key);
    const ciphertext = Buffer.from(backup.envelope.ciphertext, "base64");
    const compressed = zlib.gzipSync(plaintext, { level: 9 });
    expect(compressed.length).to.be.lessThan(plaintext.length);
    expect(ciphertext.length).to.equal(compressed.length);
    expect(backup.plaintextBytes).to.equal(plaintext.length);
    expect(backup.compressedBytes).to.equal(compressed.length);
  });

  it("uses a fresh IV for every encryption (no nonce reuse)", function () {
    const key = newBackupKey();
    const s1 = sealed({ keyHex: key });
    const s2 = sealed({ keyHex: key });
    expect(s1.envelope.iv).to.not.equal(s2.envelope.iv);
    expect(s1.envelope.ciphertext).to.not.equal(s2.envelope.ciphertext);
    expect(s1.envelope.tag).to.not.equal(s2.envelope.tag);
    expect(s1.encryptedBackupHash).to.not.equal(s2.encryptedBackupHash);
    expect(Buffer.from(s1.envelope.iv, "hex")).to.have.length(12);
  });

  it("deterministic with an injected IV (test vectors only)", function () {
    const key = "0x" + "33".repeat(32);
    const s1 = sealed({ keyHex: key, iv: FIXED_IV, saltFn: (r) => ethers.keccak256(ethers.toUtf8Bytes(r.customerId)) });
    const s2 = sealed({ keyHex: key, iv: FIXED_IV, saltFn: (r) => ethers.keccak256(ethers.toUtf8Bytes(r.customerId)) });
    expect(s1.envelope).to.deep.equal(s2.envelope);
    expect(s1.encryptedBackupHash).to.equal(s2.encryptedBackupHash);
    expect(s1.manifest).to.deep.equal(s2.manifest);
    expect(() => encryptBackup(s1.data, key, { iv: "0x1234" })).to.throw(/IV/);
  });

  it("fails on wrong key, tampered ciphertext, tag, IV and malformed envelopes", function () {
    const key = newBackupKey();
    const otherKey = newBackupKey();
    const s = sealed({ keyHex: key });

    expect(() => decryptBackup(s.envelope, otherKey)).to.throw(/wrong key or tampered/);

    const parsed = clone(s.envelope);
    const ct = Buffer.from(parsed.ciphertext, "base64");
    ct[0] ^= 0xff;
    expect(() => decryptBackup({ ...parsed, ciphertext: ct.toString("base64") }, key)).to.throw(/wrong key or tampered/);

    expect(() => decryptBackup({ ...parsed, tag: "00".repeat(16) }, key)).to.throw(/wrong key or tampered/);

    const iv = Buffer.from(parsed.iv, "hex");
    iv[0] ^= 0xff;
    expect(() => decryptBackup({ ...parsed, iv: iv.toString("hex") }, key)).to.throw(/wrong key or tampered/);

    expect(() => decryptBackup("not json", key)).to.throw(/not valid JSON/);
    expect(() => decryptBackup(null, key)).to.throw(/must be an object/);
    expect(() => decryptBackup([], key)).to.throw(/must be an object/);
    expect(() => decryptBackup({ ...parsed, envelopeVersion: 2 }, key)).to.throw(/envelopeVersion/);
    expect(() => decryptBackup({ ...parsed, encryptionVersion: 2 }, key)).to.throw(/encryptionVersion/);
    expect(() => decryptBackup({ ...parsed, algorithm: "aes-256-cbc" }, key)).to.throw(/algorithm/);
    expect(() => decryptBackup({ ...parsed, compression: "none" }, key)).to.throw(/compression/);
    expect(() => decryptBackup({ ...parsed, iv: "00" }, key)).to.throw(/IV length/);
    expect(() => decryptBackup({ ...parsed, tag: "00" }, key)).to.throw(/tag length/);
    expect(() => decryptBackup({ ...parsed, ciphertext: "" }, key)).to.throw(/ciphertext is empty/);
    expect(() => decryptBackup({ ...parsed, ciphertext: 5 }, key)).to.throw(/malformed/);
    expect(() => decryptBackup(s.envelope, "0x1234")).to.throw(/32-byte hex/);
    expect(() => encryptBackup(s.data, "0x1234")).to.throw(/32-byte hex/);
    expect(() => validateEnvelope("{}")).to.throw(/envelopeVersion/);
  });

  it("rejects corrupted compressed data after authentic decryption", function () {
    // Valid AES-GCM ciphertext whose plaintext is not gzip data.
    const key = newBackupKey();
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", Buffer.from(ethers.getBytes(key)), iv, { authTagLength: 16 });
    const ciphertext = Buffer.concat([cipher.update(Buffer.from("not-gzip")), cipher.final()]);
    const envelope = {
      envelopeVersion: 1,
      encryptionVersion: 1,
      algorithm: "aes-256-gcm",
      compression: "gzip",
      iv: iv.toString("hex"),
      tag: cipher.getAuthTag().toString("hex"),
      ciphertext: ciphertext.toString("base64")
    };
    expect(() => decryptBackup(envelope, key)).to.throw(/decompression failed/);
    expect(verifyEncryptedBackupHash(envelope, "0x" + "00".repeat(32))).to.equal(false);
  });

  it("rejects invalid snapshot data before encrypting", function () {
    const key = newBackupKey();
    const b = buildSnapshot({ businessDate: DATE, version: 1, records: makeRecords(), createdAt: "t" });
    expect(() => encryptBackup(null, key)).to.throw(/must be an object/);
    expect(() => encryptBackup({ ...b.data, recordCount: 1 }, key)).to.throw(/recordCount/);
    expect(() => verifyEncryptedBackupHash(sealSnapshot({ businessDate: DATE, version: 1, records: makeRecords(), keyHex: key }).envelope, "0x12")).to.throw(/32-byte/);
  });
});

describe("independent backup destinations", function () {
  let root;

  beforeEach(function () {
    root = tempDir();
  });

  afterEach(function () {
    removeDir(root);
  });

  function destinations() {
    return {
      destinations: [
        new DirectoryDestination({ name: "primary", dir: path.join(root, "store-a") }),
        new DirectoryDestination({ name: "secondary", dir: path.join(root, "store-b") })
      ],
      immutable: new DirectoryDestination({ name: "worm", dir: path.join(root, "worm"), immutable: true })
    };
  }

  it("stores and verifies manifest and encrypted backup in 2 destinations + immutable copy", function () {
    const s = sealed();
    const { destinations: dests, immutable } = destinations();
    const res = storeSnapshot({
      destinations: dests,
      immutableDestination: immutable,
      snapshotId: s.snapshotId,
      manifest: s.manifest,
      manifestHash: s.manifestHash,
      envelopeBytes: s.envelopeBytes
    });
    expect(res.stored).to.have.length(3);
    expect(res.verified).to.have.length(3);
    for (const d of [...dests, immutable]) {
      const copy = d.get(s.snapshotId);
      expect(copy[MANIFEST_FILE].toString("utf8")).to.equal(s.manifestBytes.toString("utf8"));
      expect(copy[BACKUP_FILE].toString("utf8")).to.equal(s.envelopeBytes.toString("utf8"));
    }
  });

  it("requires at least two distinct destinations and an immutable copy", function () {
    const s = sealed();
    const { destinations: dests, immutable } = destinations();
    const args = {
      snapshotId: s.snapshotId,
      manifest: s.manifest,
      manifestHash: s.manifestHash,
      envelopeBytes: s.envelopeBytes
    };
    expect(() => assertDestinations([dests[0]], immutable)).to.throw(/at least two/);
    expect(() => assertDestinations(dests, null)).to.throw(/immutable or offline/);
    expect(() => assertDestinations([dests[0], dests[0]], immutable)).to.throw(/distinct/);
    expect(() => assertDestinations([dests[0], immutable], immutable)).to.throw(/distinct/);
    expect(() => assertDestinations([{ name: "bad" }, dests[1]], immutable)).to.throw(/put\(\) and get\(\)/);
    expect(() => assertDestinations("nope", immutable)).to.throw(/at least two/);
    expect(() => storeSnapshot({ ...args, destinations: dests, immutableDestination: null })).to.throw(/immutable or offline/);
  });

  it("does not allow an immutable copy to be replaced with different content", function () {
    const s = sealed();
    const { destinations: dests, immutable } = destinations();
    const files = { [MANIFEST_FILE]: s.manifestBytes, [BACKUP_FILE]: s.envelopeBytes };
    immutable.put(s.snapshotId, files);
    // Same bytes: idempotent.
    expect(() => immutable.put(s.snapshotId, files)).to.not.throw();
    // Different bytes: rejected.
    const changed = { ...files, [MANIFEST_FILE]: Buffer.from("{}") };
    expect(() => immutable.put(s.snapshotId, changed)).to.throw(/immutable destination/);
    // A normal destination also refuses silent overwrite.
    dests[0].put(s.snapshotId, files);
    expect(() => dests[0].put(s.snapshotId, changed)).to.throw(/already has different/);
  });

  it("reports missing files, bad snapshotId and bad inputs", function () {
    const { destinations: dests, immutable } = destinations();
    expect(() => dests[0].get("0x" + "aa".repeat(32))).to.throw(/backup file missing/);
    expect(() => dests[0].get("0x1234")).to.throw(/32-byte/);
    expect(() => dests[0].put("0x1234", {})).to.throw(/32-byte/);
    expect(() => dests[0].put("0x" + "aa".repeat(32), { x: "not-buffer" })).to.throw(/Buffer/);
    expect(() => new DirectoryDestination({ name: "", dir: root })).to.throw(/name/);
    expect(() => new DirectoryDestination({ name: "x", dir: "" })).to.throw(/directory/);
    const s = sealed();
    expect(() =>
      storeSnapshot({
        destinations: dests,
        immutableDestination: immutable,
        snapshotId: s.snapshotId,
        manifest: s.manifest,
        manifestHash: s.manifestHash,
        envelopeBytes: Buffer.from("not-envelope")
      })
    ).to.throw(/envelopeVersion|JSON/);
  });

  it("aborts when a destination fails to store or returns corrupted bytes", function () {
    const s = sealed();
    const { destinations: dests, immutable } = destinations();
    const base = {
      snapshotId: s.snapshotId,
      manifest: s.manifest,
      manifestHash: s.manifestHash,
      envelopeBytes: s.envelopeBytes
    };

    const failing = {
      name: "failing",
      put() {
        throw new Error("disk full");
      },
      get() {
        throw new Error("unreachable");
      }
    };
    expect(() => storeSnapshot({ ...base, destinations: [dests[0], failing], immutableDestination: immutable })).to.throw(/disk full/);

    const lying = {
      name: "lying",
      put() {},
      get() {
        return { [MANIFEST_FILE]: Buffer.from("{}"), [BACKUP_FILE]: s.envelopeBytes };
      }
    };
    expect(() => storeSnapshot({ ...base, destinations: [dests[0], lying], immutableDestination: immutable })).to.throw(
      /manifest readback mismatch/
    );

    const badBackup = {
      name: "bad-backup",
      put() {},
      get() {
        return { [MANIFEST_FILE]: s.manifestBytes, [BACKUP_FILE]: Buffer.from("{}") };
      }
    };
    expect(() => storeSnapshot({ ...base, destinations: [dests[0], badBackup], immutableDestination: immutable })).to.throw(
      /envelopeVersion/
    );
  });

  it("keeps stored copies when a later destination fails", function () {
    const s = sealed();
    const { destinations: dests, immutable } = destinations();
    const failing = {
      name: "failing",
      put() {
        throw new Error("disk full");
      },
      get() {
        throw new Error("unreachable");
      }
    };
    try {
      storeSnapshot({
        destinations: [dests[0], dests[1], failing],
        immutableDestination: immutable,
        snapshotId: s.snapshotId,
        manifest: s.manifest,
        manifestHash: s.manifestHash,
        envelopeBytes: s.envelopeBytes
      });
    } catch (e) {
      // expected
    }
    // Copies already written remain readable and intact.
    const copy = dests[0].get(s.snapshotId);
    expect(copy[BACKUP_FILE].toString("utf8")).to.equal(s.envelopeBytes.toString("utf8"));
    expect(fs.existsSync(path.join(dests[0].dir, s.snapshotId, BACKUP_FILE))).to.equal(true);
  });
});
