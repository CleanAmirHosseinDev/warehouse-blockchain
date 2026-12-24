const crypto = require("crypto");
const { ethers } = require("ethers");
const { LEAF_DOMAIN, LEAF_TYPES, assertBusinessDate, assertVersion, normalizeRecord, leafKey, leafValues, toManifestRecord, fromManifestRecord } = require("./normalize");
const { computeLeafHash, buildTree } = require("./merkle");

/**
 * Snapshot builder and split data model (Phase 1).
 *
 * Two documents are produced:
 *
 * 1. Snapshot data (SENSITIVE, kept only inside the encrypted backup):
 *    records with salts + leaf schema + Merkle root. Never stored in plaintext.
 *
 * 2. Manifest (PUBLIC metadata, no customer data):
 *    schema, schemaVersion, snapshotId, businessDate, version, recordCount,
 *    merkleRoot, encryptedBackupHash, encryptionVersion, createdAt.
 *    manifestHash = keccak256(canonical JSON) is anchored on-chain.
 *
 * snapshotId = keccak256(abi.encode(uint32 businessDate, uint32 version)).
 * Rebuilding and verification use the snapshot data; the manifest binds the
 * on-chain record to the encrypted backup package.
 */

const SCHEMA_VERSION = "warehouse-snapshot-v4";
const MANIFEST_SCHEMA = "warehouse-snapshot-manifest-v4";
const BACKUP_SCHEMA = "warehouse-snapshot-backup-v4";
const PROOF_SCHEMA = "warehouse-proof-v3";
const ENCRYPTION_VERSION = 1;

const abiCoder = ethers.AbiCoder.defaultAbiCoder();

function generateSalt() {
  return "0x" + crypto.randomBytes(32).toString("hex");
}

function computeSnapshotId(businessDate, version) {
  assertBusinessDate(businessDate);
  assertVersion(version);
  return ethers.keccak256(abiCoder.encode(["uint32", "uint32"], [businessDate, version]));
}

function compareKeys(a, b) {
  return Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}

function isHex32(value) {
  return ethers.isHexString(value, 32);
}

function buildSnapshot({ businessDate, version, records, createdAt, saltFn = generateSalt }) {
  assertBusinessDate(businessDate);
  assertVersion(version);
  if (!Array.isArray(records) || records.length === 0) {
    throw new Error("records must be a non-empty array");
  }

  const seen = new Set();
  const prepared = [];
  for (let i = 0; i < records.length; i++) {
    const normalized = normalizeRecord(records[i], businessDate);
    const key = leafKey(normalized);
    if (seen.has(key)) {
      throw new Error(`duplicate leaf key at record ${i}: ${key}`);
    }
    seen.add(key);
    const salt = saltFn(normalized);
    prepared.push({ key, normalized, salt });
  }

  prepared.sort((a, b) => compareKeys(a.key, b.key));

  const leafHashes = new Array(prepared.length);
  for (let i = 0; i < prepared.length; i++) {
    const values = leafValues(prepared[i].normalized, prepared[i].salt);
    leafHashes[i] = computeLeafHash(values, LEAF_TYPES);
  }

  const tree = buildTree(leafHashes);
  const snapshotId = computeSnapshotId(businessDate, version);
  const created = createdAt ?? new Date().toISOString();

  const data = {
    schema: BACKUP_SCHEMA,
    schemaVersion: SCHEMA_VERSION,
    snapshotId,
    leafDomain: LEAF_DOMAIN,
    leafTypes: LEAF_TYPES,
    businessDate,
    version,
    recordCount: prepared.length,
    merkleRoot: tree.root,
    createdAt: created,
    records: prepared.map((p) => toManifestRecord(p.normalized, p.salt))
  };

  return {
    snapshotId,
    root: tree.root,
    createdAt: created,
    data
  };
}

function assertDataShape(data) {
  if (data === null || typeof data !== "object" || Array.isArray(data)) {
    throw new Error("snapshot data must be an object");
  }
  if (data.schema !== BACKUP_SCHEMA) throw new Error(`unsupported snapshot data schema: ${data.schema}`);
  if (data.schemaVersion !== SCHEMA_VERSION) throw new Error(`unsupported snapshot schemaVersion: ${data.schemaVersion}`);
  if (data.leafDomain !== LEAF_DOMAIN) throw new Error("snapshot leafDomain mismatch");
  if (JSON.stringify(data.leafTypes) !== JSON.stringify(LEAF_TYPES)) {
    throw new Error("snapshot leafTypes mismatch");
  }
  assertBusinessDate(data.businessDate);
  assertVersion(data.version);
  if (!isHex32(data.snapshotId)) throw new Error("snapshotId must be a 32-byte hex string");
  if (data.snapshotId !== computeSnapshotId(data.businessDate, data.version)) {
    throw new Error("snapshotId does not match businessDate and version");
  }
  if (!isHex32(data.merkleRoot)) throw new Error("merkleRoot must be a 32-byte hex string");
  if (typeof data.createdAt !== "string" || data.createdAt.length === 0) {
    throw new Error("createdAt must be a non-empty string");
  }
  if (!Array.isArray(data.records) || data.records.length === 0) {
    throw new Error("records must be a non-empty array");
  }
  if (data.recordCount !== data.records.length) {
    throw new Error(`recordCount ${data.recordCount} does not match ${data.records.length} records`);
  }
}

/**
 * Validates a manifest (public metadata). Manifests without
 * encryptedBackupHash are allowed only before sealing by checking the field
 * explicitly where needed.
 */
function assertManifest(manifest, { requireBackupHash = true } = {}) {
  if (manifest === null || typeof manifest !== "object" || Array.isArray(manifest)) {
    throw new Error("manifest must be an object");
  }
  if (manifest.schema !== MANIFEST_SCHEMA) throw new Error(`unsupported manifest schema: ${manifest.schema}`);
  if (manifest.schemaVersion !== SCHEMA_VERSION) throw new Error(`unsupported manifest schemaVersion: ${manifest.schemaVersion}`);
  assertBusinessDate(manifest.businessDate);
  assertVersion(manifest.version);
  if (!isHex32(manifest.snapshotId)) throw new Error("manifest snapshotId must be a 32-byte hex string");
  if (manifest.snapshotId !== computeSnapshotId(manifest.businessDate, manifest.version)) {
    throw new Error("manifest snapshotId does not match businessDate and version");
  }
  if (!isHex32(manifest.merkleRoot)) throw new Error("manifest merkleRoot must be a 32-byte hex string");
  if (!Number.isInteger(manifest.recordCount) || manifest.recordCount < 1) {
    throw new Error("manifest recordCount must be a positive integer");
  }
  if (manifest.encryptionVersion !== ENCRYPTION_VERSION) {
    throw new Error(`unsupported manifest encryptionVersion: ${manifest.encryptionVersion}`);
  }
  if (requireBackupHash && !isHex32(manifest.encryptedBackupHash)) {
    throw new Error("manifest encryptedBackupHash must be a 32-byte hex string");
  }
  if (manifest.encryptedBackupHash !== undefined && !isHex32(manifest.encryptedBackupHash)) {
    throw new Error("manifest encryptedBackupHash must be a 32-byte hex string");
  }
  if (typeof manifest.createdAt !== "string" || manifest.createdAt.length === 0) {
    throw new Error("manifest createdAt must be a non-empty string");
  }
  return manifest;
}

/** Builds the public manifest that binds a snapshot to its encrypted backup. */
function createManifest(data, encryptedBackupHash) {
  const draft = {
    schema: MANIFEST_SCHEMA,
    schemaVersion: SCHEMA_VERSION,
    snapshotId: data.snapshotId,
    businessDate: data.businessDate,
    version: data.version,
    recordCount: data.recordCount,
    merkleRoot: data.merkleRoot,
    encryptedBackupHash,
    encryptionVersion: ENCRYPTION_VERSION,
    createdAt: data.createdAt
  };
  return assertManifest(draft);
}

/** Checks that a decrypted snapshot data object belongs to a manifest. */
function assertManifestMatchesData(manifest, data) {
  assertManifest(manifest);
  assertDataShape(data);
  const fields = ["schemaVersion", "snapshotId", "businessDate", "version", "recordCount", "merkleRoot", "createdAt"];
  for (const field of fields) {
    if (manifest[field] !== data[field]) {
      throw new Error(`snapshot data ${field} does not match manifest`);
    }
  }
}

/**
 * Validates snapshot data and rebuilds its Merkle tree. Throws if any record
 * is invalid, if a duplicate leaf key exists, if records are not in canonical
 * sorted order, or if the stored merkleRoot does not match.
 */
function rebuildFromData(data) {
  assertDataShape(data);

  const seen = new Set();
  const keys = [];
  const normalized = [];
  const leafHashes = new Array(data.records.length);

  for (let i = 0; i < data.records.length; i++) {
    const rec = fromManifestRecord(data.records[i], data.businessDate);
    const key = leafKey(rec);
    if (seen.has(key)) throw new Error(`duplicate leaf key in snapshot at index ${i}: ${key}`);
    seen.add(key);
    keys.push(key);
    normalized.push(rec);
    leafHashes[i] = computeLeafHash(leafValues(rec, rec.salt), LEAF_TYPES);
  }

  for (let i = 1; i < keys.length; i++) {
    if (compareKeys(keys[i - 1], keys[i]) >= 0) {
      throw new Error("snapshot records are not in canonical sorted order");
    }
  }

  const tree = buildTree(leafHashes);
  if (tree.root !== data.merkleRoot) {
    throw new Error(`snapshot root mismatch: data has ${data.merkleRoot}, computed ${tree.root}`);
  }

  return { tree, keys, normalized, leafHashes };
}

module.exports = {
  SCHEMA_VERSION,
  MANIFEST_SCHEMA,
  BACKUP_SCHEMA,
  PROOF_SCHEMA,
  ENCRYPTION_VERSION,
  generateSalt,
  computeSnapshotId,
  buildSnapshot,
  assertDataShape,
  assertManifest,
  createManifest,
  assertManifestMatchesData,
  rebuildFromData
};
