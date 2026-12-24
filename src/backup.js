const crypto = require("crypto");
const zlib = require("zlib");
const { ethers } = require("ethers");
const { canonicalJson, manifestHash, parseKey } = require("./manifest");
const { buildSnapshot, assertDataShape, assertManifest, createManifest, ENCRYPTION_VERSION } = require("./snapshot");

/**
 * Encrypted backup package (Phase 1).
 *
 * Pipeline: canonical JSON bytes -> gzip compression -> AES-256-GCM
 * encryption with a fresh random 12-byte IV (96-bit nonce) per operation.
 * The 16-byte authentication tag is stored in the envelope and verified on
 * decrypt.
 *
 * Envelope (public metadata + ciphertext):
 *   { envelopeVersion: 1, encryptionVersion: 1, algorithm: "aes-256-gcm",
 *     compression: "gzip", iv, tag, ciphertext (base64) }
 *
 * encryptedBackupHash = keccak256(ciphertext bytes). It is stored in the
 * manifest, so the on-chain manifestHash binds the chain record to the
 * exact ciphertext. The plaintext backup is never written to disk and the
 * key is never stored beside the backup.
 *
 * The key must come from a key-management process. This module accepts a
 * 32-byte key value; production MUST use a KMS/HSM to obtain it. No two
 * encryptions may reuse an IV with the same key; a fresh random IV is
 * generated for every call unless `iv` is injected (test vectors only).
 */

const ENVELOPE_VERSION = 1;
const ALGORITHM = "aes-256-gcm";
const COMPRESSION = "gzip";
const IV_BYTES = 12;
const TAG_BYTES = 16;

function newBackupKey() {
  return "0x" + crypto.randomBytes(32).toString("hex");
}

function envelopeMeta() {
  return {
    envelopeVersion: ENVELOPE_VERSION,
    encryptionVersion: ENCRYPTION_VERSION,
    algorithm: ALGORITHM,
    compression: COMPRESSION
  };
}

function validateEnvelope(raw) {
  let envelope = raw;
  if (typeof raw === "string") {
    try {
      envelope = JSON.parse(raw);
    } catch (e) {
      throw new Error("encrypted backup is not valid JSON");
    }
  }
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) {
    throw new Error("encrypted backup envelope must be an object");
  }
  if (envelope.envelopeVersion !== ENVELOPE_VERSION) {
    throw new Error("unsupported or malformed encrypted backup envelopeVersion");
  }
  if (envelope.encryptionVersion !== ENCRYPTION_VERSION) {
    throw new Error("unsupported encryptionVersion");
  }
  if (envelope.algorithm !== ALGORITHM) throw new Error("unsupported backup encryption algorithm");
  if (envelope.compression !== COMPRESSION) throw new Error("unsupported backup compression");
  if (typeof envelope.iv !== "string" || typeof envelope.tag !== "string" || typeof envelope.ciphertext !== "string") {
    throw new Error("unsupported or malformed encrypted backup envelope");
  }
  const iv = Buffer.from(envelope.iv, "hex");
  const tag = Buffer.from(envelope.tag, "hex");
  const ciphertext = Buffer.from(envelope.ciphertext, "base64");
  if (iv.length !== IV_BYTES) throw new Error("invalid backup envelope IV length");
  if (tag.length !== TAG_BYTES) throw new Error("invalid backup envelope tag length");
  if (ciphertext.length === 0) throw new Error("backup envelope ciphertext is empty");
  return { envelope, iv, tag, ciphertext };
}

/** keccak256 of the ciphertext bytes of an envelope. */
function encryptedBackupHash(envelopeOrJson) {
  const { ciphertext } = validateEnvelope(envelopeOrJson);
  return ethers.keccak256(ciphertext);
}

/** Compresses and encrypts snapshot data. Returns envelope bytes and hash. */
function encryptBackup(data, keyHex, options = {}) {
  assertDataShape(data);
  const key = parseKey(keyHex);
  const plaintext = Buffer.from(canonicalJson(data), "utf8");
  const compressed = zlib.gzipSync(plaintext, { level: 9 });

  let iv;
  if (options.iv !== undefined) {
    if (!ethers.isHexString(options.iv) || ethers.getBytes(options.iv).length !== IV_BYTES) {
      throw new Error("injected IV must be 12 bytes of hex");
    }
    iv = Buffer.from(ethers.getBytes(options.iv));
  } else {
    iv = crypto.randomBytes(IV_BYTES);
  }

  const cipher = crypto.createCipheriv(ALGORITHM, key, iv, { authTagLength: TAG_BYTES });
  const ciphertext = Buffer.concat([cipher.update(compressed), cipher.final()]);
  const tag = cipher.getAuthTag();

  const envelope = {
    ...envelopeMeta(),
    iv: iv.toString("hex"),
    tag: tag.toString("hex"),
    ciphertext: ciphertext.toString("base64")
  };
  const envelopeBytes = Buffer.from(canonicalJson(envelope), "utf8");
  const hash = ethers.keccak256(ciphertext);

  return {
    envelope,
    envelopeBytes,
    encryptedBackupHash: hash,
    plaintextBytes: plaintext.length,
    compressedBytes: compressed.length,
    ciphertextBytes: ciphertext.length
  };
}

/** Decrypts and decompresses a backup envelope. Throws on any auth failure. */
function decryptBackup(envelopeOrJson, keyHex) {
  const { envelope, iv, tag, ciphertext } = validateEnvelope(envelopeOrJson);
  const key = parseKey(keyHex);
  const decipher = crypto.createDecipheriv(ALGORITHM, key, iv, { authTagLength: TAG_BYTES });
  decipher.setAuthTag(tag);

  let compressed;
  try {
    compressed = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch (e) {
    throw new Error("backup decryption failed: wrong key or tampered data");
  }

  let plaintext;
  try {
    plaintext = zlib.gunzipSync(compressed);
  } catch (e) {
    throw new Error("backup decompression failed: corrupted compressed data");
  }

  let data;
  try {
    data = JSON.parse(plaintext.toString("utf8"));
  } catch (e) {
    throw new Error("decrypted backup is not valid JSON");
  }
  assertDataShape(data);
  return data;
}

function verifyEncryptedBackupHash(envelopeOrJson, expectedHash) {
  if (typeof expectedHash !== "string" || !ethers.isHexString(expectedHash, 32)) {
    throw new Error("expected encryptedBackupHash must be a 32-byte hex string");
  }
  return encryptedBackupHash(envelopeOrJson).toLowerCase() === expectedHash.toLowerCase();
}

/**
 * Full sealing step: build snapshot -> compress + encrypt backup -> build
 * manifest with encryptedBackupHash -> manifestHash.
 * Returns everything needed to store and publish.
 */
function sealSnapshot({ businessDate, version, records, createdAt, saltFn, keyHex, iv }) {
  const built = buildSnapshot({ businessDate, version, records, createdAt, saltFn });
  const backup = encryptBackup(built.data, keyHex, { iv });
  const manifest = createManifest(built.data, backup.encryptedBackupHash);
  assertManifest(manifest);
  return {
    snapshotId: built.snapshotId,
    root: built.root,
    createdAt: built.createdAt,
    data: built.data,
    manifest,
    manifestHash: manifestHash(manifest),
    manifestBytes: Buffer.from(canonicalJson(manifest), "utf8"),
    envelope: backup.envelope,
    envelopeBytes: backup.envelopeBytes,
    encryptedBackupHash: backup.encryptedBackupHash
  };
}

module.exports = {
  ENVELOPE_VERSION,
  ALGORITHM,
  COMPRESSION,
  IV_BYTES,
  TAG_BYTES,
  newBackupKey,
  validateEnvelope,
  encryptedBackupHash,
  verifyEncryptedBackupHash,
  encryptBackup,
  decryptBackup,
  sealSnapshot
};
