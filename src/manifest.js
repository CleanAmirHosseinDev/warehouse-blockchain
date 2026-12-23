const crypto = require("crypto");
const { ethers } = require("ethers");

/**
 * Manifest canonical form and encryption at rest.
 *
 * manifestHash on-chain = keccak256(UTF-8 bytes of canonical JSON of the
 * plaintext manifest). canonicalJson sorts object keys and keeps array order
 * (records are sorted by leaf key by the snapshot builder).
 *
 * The manifest contains customer IDs and all leaf salts. It MUST be stored
 * encrypted. AES-256-GCM with a fresh random 12-byte IV; the 32-byte key
 * must live in a KMS/HSM and be backed up separately from the manifest.
 */

const ENVELOPE_VERSION = 1;
const ALGORITHM = "aes-256-gcm";
const IV_BYTES = 12;

function canonicalJson(value) {
  if (value === null) return "null";
  if (Array.isArray(value)) return "[" + value.map((v) => canonicalJson(v)).join(",") + "]";
  if (typeof value === "object") {
    const keys = Object.keys(value).sort();
    const parts = [];
    for (const key of keys) {
      if (value[key] === undefined) continue;
      parts.push(JSON.stringify(key) + ":" + canonicalJson(value[key]));
    }
    return "{" + parts.join(",") + "}";
  }
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") {
    if (typeof value === "number" && !Number.isFinite(value)) throw new Error("manifest cannot contain non-finite numbers");
    return JSON.stringify(value);
  }
  throw new Error(`unsupported manifest value type: ${typeof value}`);
}

function manifestBytes(manifest) {
  return ethers.toUtf8Bytes(canonicalJson(manifest));
}

function manifestHash(manifest) {
  return ethers.keccak256(manifestBytes(manifest));
}

function parseKey(keyHex) {
  if (typeof keyHex !== "string" || !ethers.isHexString(keyHex, 32)) {
    throw new Error("manifest encryption key must be a 32-byte hex string");
  }
  return Buffer.from(ethers.getBytes(keyHex));
}

function encryptManifest(manifest, keyHex) {
  const key = parseKey(keyHex);
  const iv = crypto.randomBytes(IV_BYTES);
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv, { authTagLength: 16 });
  const plaintext = Buffer.from(manifestBytes(manifest));
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return JSON.stringify({
    envelopeVersion: ENVELOPE_VERSION,
    algorithm: ALGORITHM,
    iv: iv.toString("hex"),
    tag: tag.toString("hex"),
    ciphertext: ciphertext.toString("base64")
  });
}

function decryptManifest(envelopeJson, keyHex) {
  let envelope;
  try {
    envelope = JSON.parse(envelopeJson);
  } catch (e) {
    throw new Error("encrypted manifest is not valid JSON");
  }
  if (
    !envelope ||
    envelope.envelopeVersion !== ENVELOPE_VERSION ||
    envelope.algorithm !== ALGORITHM ||
    typeof envelope.iv !== "string" ||
    typeof envelope.tag !== "string" ||
    typeof envelope.ciphertext !== "string"
  ) {
    throw new Error("unsupported or malformed encrypted manifest envelope");
  }
  const key = parseKey(keyHex);
  const iv = Buffer.from(envelope.iv, "hex");
  const tag = Buffer.from(envelope.tag, "hex");
  if (iv.length !== IV_BYTES || tag.length !== 16) throw new Error("invalid manifest envelope IV or tag length");
  const decipher = crypto.createDecipheriv(ALGORITHM, key, iv, { authTagLength: 16 });
  decipher.setAuthTag(tag);
  let plaintext;
  try {
    plaintext = Buffer.concat([decipher.update(Buffer.from(envelope.ciphertext, "base64")), decipher.final()]);
  } catch (e) {
    throw new Error("manifest decryption failed: wrong key or tampered data");
  }
  try {
    return JSON.parse(plaintext.toString("utf8"));
  } catch (e) {
    throw new Error("decrypted manifest is not valid JSON");
  }
}

function newManifestKey() {
  return "0x" + crypto.randomBytes(32).toString("hex");
}

module.exports = {
  canonicalJson,
  manifestBytes,
  manifestHash,
  encryptManifest,
  decryptManifest,
  newManifestKey
};
