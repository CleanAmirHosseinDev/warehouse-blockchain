const crypto = require("crypto");
const { LEAF_DOMAIN, LEAF_TYPES, assertBusinessDate, assertVersion, normalizeRecord, leafKey, leafValues, toManifestRecord, fromManifestRecord } = require("./normalize");
const { computeLeafHash, buildTree } = require("./merkle");
const { manifestHash } = require("./manifest");

/**
 * Snapshot builder.
 *
 * - Validates and normalizes every record (explicit integer units).
 * - Rejects duplicate leaf keys: (customerId, securitiesCode, warehouseCode, businessDate).
 * - Generates a fresh random 32-byte salt per leaf.
 * - Sorts records by leaf key (UTF-8 byte order) for a deterministic manifest.
 * - Builds a StandardMerkleTree standard-v1 compatible tree.
 * - Returns the plaintext manifest and its keccak256 hash.
 *
 * The plaintext manifest contains customer IDs and salts. Encrypt it before
 * writing it to disk (see src/manifest.js).
 */

const MANIFEST_SCHEMA = "warehouse-snapshot-manifest-v3";
const PROOF_SCHEMA = "warehouse-proof-v3";

function generateSalt() {
  return "0x" + crypto.randomBytes(32).toString("hex");
}

function compareKeys(a, b) {
  return Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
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

  const manifest = {
    schema: MANIFEST_SCHEMA,
    leafDomain: LEAF_DOMAIN,
    leafTypes: LEAF_TYPES,
    businessDate,
    version,
    recordCount: prepared.length,
    root: tree.root,
    createdAt: createdAt ?? new Date().toISOString(),
    records: prepared.map((p) => toManifestRecord(p.normalized, p.salt))
  };

  return {
    manifest,
    root: tree.root,
    manifestHash: manifestHash(manifest)
  };
}

function assertManifestShape(manifest) {
  if (manifest === null || typeof manifest !== "object" || Array.isArray(manifest)) {
    throw new Error("manifest must be an object");
  }
  if (manifest.schema !== MANIFEST_SCHEMA) throw new Error(`unsupported manifest schema: ${manifest.schema}`);
  if (manifest.leafDomain !== LEAF_DOMAIN) throw new Error("manifest leafDomain mismatch");
  if (JSON.stringify(manifest.leafTypes) !== JSON.stringify(LEAF_TYPES)) {
    throw new Error("manifest leafTypes mismatch");
  }
  assertBusinessDate(manifest.businessDate);
  assertVersion(manifest.version);
  if (!Array.isArray(manifest.records) || manifest.records.length === 0) {
    throw new Error("manifest records must be a non-empty array");
  }
  if (manifest.recordCount !== manifest.records.length) {
    throw new Error(`manifest recordCount ${manifest.recordCount} does not match ${manifest.records.length} records`);
  }
}

/**
 * Validates a manifest and rebuilds its Merkle tree. Throws if any record is
 * invalid, if a duplicate leaf key exists, or if the stored root does not match.
 */
function rebuildFromManifest(manifest) {
  assertManifestShape(manifest);

  const seen = new Set();
  const keys = [];
  const normalized = [];
  const leafHashes = new Array(manifest.records.length);

  for (let i = 0; i < manifest.records.length; i++) {
    const rec = fromManifestRecord(manifest.records[i], manifest.businessDate);
    const key = leafKey(rec);
    if (seen.has(key)) throw new Error(`duplicate leaf key in manifest at index ${i}: ${key}`);
    seen.add(key);
    keys.push(key);
    normalized.push(rec);
    leafHashes[i] = computeLeafHash(leafValues(rec, rec.salt), LEAF_TYPES);
  }

  for (let i = 1; i < keys.length; i++) {
    if (compareKeys(keys[i - 1], keys[i]) >= 0) {
      throw new Error("manifest records are not in canonical sorted order");
    }
  }

  const tree = buildTree(leafHashes);
  if (tree.root !== manifest.root) {
    throw new Error(`manifest root mismatch: manifest has ${manifest.root}, computed ${tree.root}`);
  }

  return { tree, keys, normalized, leafHashes };
}

module.exports = {
  MANIFEST_SCHEMA,
  PROOF_SCHEMA,
  generateSalt,
  buildSnapshot,
  assertManifestShape,
  rebuildFromManifest
};
