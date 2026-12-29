/**
 * .NET encrypted backup envelope adapter.
 *
 * Authoritative source (warehouse-management-server, Reporting.App):
 *   Services/AesGcmSnapshotArtifactCipher.cs
 *   Services/CustomerAssetSnapshotBackupService.cs
 *   Dtos/SnapshotArtifactEnvelope.cs
 *
 * This module ONLY consumes .NET envelopes as-is:
 *   { FormatVersion: 1, Algorithm: "AES-256-GCM", KeyId, SnapshotId,
 *     ContentHash: sha256hex(ciphertext), Nonce: hex(12B),
 *     Ciphertext: hex, AuthenticationTag: hex(16B) }
 * It never creates its own backup format, never writes plaintext, never
 * generates keys, and never applies gzip (the .NET envelope has none).
 *
 * Authentication model (both checks are independent and both are required):
 *   1. ContentHash  = SHA-256(ciphertext) — integrity binding of the exact
 *      ciphertext to the manifest. It does NOT authenticate anything by
 *      itself; it detects corruption/mismatch.
 *   2. AES-256-GCM  — decryption requires the correct 32-byte key, the GCM
 *      authentication tag AND the exact AAD. ContentHash never replaces GCM
 *      authentication.
 *
 * AAD layout (mirrors BuildAdditionalAuthenticatedData):
 *   BE32(FormatVersion) || BE32len+UTF8(Algorithm) || BE32len+UTF8(KeyId)
 *   || BE32len+UTF8(SnapshotId)
 * Binding KeyId and SnapshotId into the AAD means substituting another
 * existing key, or re-pointing the envelope at a different snapshot, fails
 * authentication.
 */

const { createDecipheriv, createHash } = require("crypto");
const { parseKey } = require("./manifest");
const { fromHex } = require("./merkle");

const ENVELOPE_FORMAT_VERSION = 1;
const ALGORITHM = "AES-256-GCM";
const NONCE_SIZE_IN_BYTES = 12;
const TAG_SIZE_IN_BYTES = 16;

function assertFixedHex(value, expectedBytes, fieldName, { allowAnyPositive = false } = {}) {
  if (typeof value !== "string" || !/^(0x)?[0-9a-fA-F]+$/.test(value)) {
    throw new Error(`Snapshot backup envelope field '${fieldName}' is not valid hex.`);
  }
  const plain = value.startsWith("0x") || value.startsWith("0X") ? value.slice(2) : value;
  if (plain.length % 2 !== 0) {
    throw new Error(`Snapshot backup envelope field '${fieldName}' has an invalid length.`);
  }
  if (expectedBytes > 0 && plain.length !== expectedBytes * 2) {
    throw new Error(`Snapshot backup envelope field '${fieldName}' has an invalid length.`);
  }
  if (expectedBytes < 0 && plain.length === 0) {
    throw new Error(`Snapshot backup envelope field '${fieldName}' has an invalid length.`);
  }
  return Buffer.from(plain, "hex");
}

/** Accepts .NET PascalCase JSON (string or object) or camelCase objects. */
function parseDotnetEnvelope(input) {
  let raw = input;
  if (typeof input === "string") {
    try {
      raw = JSON.parse(input);
    } catch (e) {
      throw new Error("Snapshot backup file is not a valid encrypted envelope.");
    }
  }
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("Snapshot backup envelope must be an object.");
  }
  const pick = (pascal, camel) => (raw[pascal] !== undefined ? raw[pascal] : raw[camel]);
  const envelope = {
    formatVersion: pick("FormatVersion", "formatVersion"),
    algorithm: pick("Algorithm", "algorithm"),
    keyId: pick("KeyId", "keyId"),
    snapshotId: pick("SnapshotId", "snapshotId"),
    contentHash: pick("ContentHash", "contentHash"),
    nonce: pick("Nonce", "nonce"),
    ciphertext: pick("Ciphertext", "ciphertext"),
    authenticationTag: pick("AuthenticationTag", "authenticationTag")
  };
  validateDotnetEnvelope(envelope);
  return envelope;
}

function validateDotnetEnvelope(envelope) {
  if (envelope.formatVersion !== ENVELOPE_FORMAT_VERSION) {
    throw new Error(`Unsupported snapshot backup format version '${envelope.formatVersion}'.`);
  }
  if (envelope.algorithm !== ALGORITHM) {
    throw new Error(`Unsupported snapshot backup algorithm '${envelope.algorithm}'.`);
  }
  if (typeof envelope.keyId !== "string" || envelope.keyId.length === 0 ||
      typeof envelope.snapshotId !== "string" || envelope.snapshotId.length === 0) {
    throw new Error("Snapshot backup envelope is missing key or snapshot identity.");
  }
  assertFixedHex(envelope.nonce, NONCE_SIZE_IN_BYTES, "Nonce");
  assertFixedHex(envelope.authenticationTag, TAG_SIZE_IN_BYTES, "AuthenticationTag");
  assertFixedHex(envelope.ciphertext, -1, "Ciphertext");
  assertFixedHex(envelope.contentHash, 32, "ContentHash");
  return envelope;
}

function ciphertextBytes(envelope) {
  return fromHex(envelope.ciphertext, "ciphertext");
}

/** SHA-256 of the ciphertext bytes (mirrors .NET ContentHash semantics). */
function contentHashOf(envelope) {
  return createHash("sha256").update(ciphertextBytes(envelope)).digest("hex");
}

function verifyContentHash(envelope) {
  return contentHashOf(envelope) === String(envelope.contentHash).toLowerCase();
}

function be32(value) {
  const buffer = Buffer.alloc(4);
  buffer.writeInt32BE(value, 0);
  return buffer;
}

function lengthPrefixed(value) {
  const bytes = Buffer.from(String(value ?? ""), "utf8");
  return Buffer.concat([be32(bytes.length), bytes]);
}

/** Mirrors AesGcmSnapshotArtifactCipher.BuildAdditionalAuthenticatedData. */
function buildAdditionalAuthenticatedData(envelope) {
  return Buffer.concat([
    be32(envelope.formatVersion),
    lengthPrefixed(envelope.algorithm),
    lengthPrefixed(envelope.keyId),
    lengthPrefixed(envelope.snapshotId)
  ]);
}

/**
 * Decrypts a .NET envelope. Throws a single non-leaky authentication error on
 * any GCM/AAD failure (wrong key, modified ciphertext, modified tag, or
 * envelope identity fields substituted).
 */
function decryptEnvelope(envelope, keyHex) {
  validateDotnetEnvelope(envelope);
  const key = parseKey(keyHex);
  const decipher = createDecipheriv("aes-256-gcm", key, fromHex(envelope.nonce, "Nonce"));
  decipher.setAuthTag(fromHex(envelope.authenticationTag, "AuthenticationTag"));
  decipher.setAAD(buildAdditionalAuthenticatedData(envelope));
  let plaintext;
  try {
    plaintext = Buffer.concat([decipher.update(ciphertextBytes(envelope)), decipher.final()]);
  } catch (e) {
    throw new Error(
      "Snapshot artifact envelope failed authentication; it was modified or the key does not match. The artifact was not modified."
    );
  }
  return plaintext.toString("utf8");
}

/**
 * Full consume path mirroring CustomerAssetSnapshotBackupService.RestoreAsync
 * ordering: parse envelope -> verify ContentHash -> decrypt (GCM tag + AAD).
 * Returns the envelope and the plaintext artifact JSON (never written anywhere).
 */
function decryptEnvelopeArtifact(envelopeInput, keyHex) {
  const envelope = parseDotnetEnvelope(envelopeInput);
  if (!verifyContentHash(envelope)) {
    throw new Error("Snapshot backup content hash mismatch; the backup file is corrupted.");
  }
  const plaintext = decryptEnvelope(envelope, keyHex);
  return { envelope, plaintext };
}

module.exports = {
  ENVELOPE_FORMAT_VERSION,
  ALGORITHM,
  NONCE_SIZE_IN_BYTES,
  TAG_SIZE_IN_BYTES,
  parseDotnetEnvelope,
  validateDotnetEnvelope,
  ciphertextBytes,
  contentHashOf,
  verifyContentHash,
  buildAdditionalAuthenticatedData,
  decryptEnvelope,
  decryptEnvelopeArtifact
};
