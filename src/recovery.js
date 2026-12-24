const { ethers } = require("ethers");
const { manifestHash } = require("./manifest");
const { assertManifest, rebuildFromData } = require("./snapshot");
const {
  validateEnvelope,
  encryptedBackupHash,
  decryptBackup
} = require("./backup");

/**
 * Recovery verification workflow (Phase 1).
 *
 * Recovery is a chain of separate checks. Every check is reported on its own:
 *   manifestValid             - public manifest shape/fields
 *   encryptedBackupHashMatches- ciphertext hash equals manifest.encryptedBackupHash
 *   decrypted                 - AES-256-GCM auth tag + gunzip + parse succeeded
 *   payloadMatchesManifest    - snapshot data belongs to the manifest
 *   merkleRootMatchesLocal    - rebuilt Merkle root equals the manifest root
 *   recordCountMatches        - record count equals metadata
 *   manifestHashMatches       - manifest hash equals the expected/on-chain hash
 *   onChain.*                 - comparison with the on-chain record
 *
 * A successful Merkle check alone is NOT full recovery; decryption and
 * database restoration are verified separately (see restoreSnapshot).
 *
 * The encryption key is obtained by the caller through the configured
 * key-management process (KMS/HSM). This module does not store keys.
 */

function bytesFrom(value) {
  if (Buffer.isBuffer(value)) return value;
  if (value instanceof Uint8Array) return Buffer.from(value);
  if (typeof value === "string") return Buffer.from(value, "utf8");
  return null;
}

async function recoverSnapshot({ envelope, manifest, expectedManifestHash, keyHex, getOnChainRecord }) {
  const result = {
    valid: false,
    snapshotId: undefined,
    businessDate: undefined,
    version: undefined,
    manifestValid: false,
    encryptedBackupHashMatches: false,
    decrypted: false,
    payloadMatchesManifest: false,
    merkleRootMatchesLocal: false,
    recordCountMatches: false,
    manifestHashMatches: false,
    onChain: {
      checked: false,
      rootMatches: false,
      manifestHashMatches: false,
      recordCountMatches: false,
      snapshotIdentityMatches: false
    },
    records: null,
    data: null,
    computedRoot: null,
    error: null
  };

  let manifestObj = manifest;
  try {
    assertManifest(manifestObj);
    result.manifestValid = true;
  } catch (e) {
    result.error = `manifest invalid: ${e.message}`;
    return result;
  }

  result.snapshotId = manifestObj.snapshotId;
  result.businessDate = manifestObj.businessDate;
  result.version = manifestObj.version;

  let envelopeObj;
  try {
    envelopeObj = validateEnvelope(envelope).envelope;
  } catch (e) {
    // Try envelopeBytes or JSON string passed in.
    const buf = bytesFrom(envelope);
    if (buf) {
      try {
        envelopeObj = validateEnvelope(buf.toString("utf8")).envelope;
      } catch (inner) {
        result.error = `encrypted backup invalid: ${inner.message}`;
        return result;
      }
    } else {
      result.error = `encrypted backup invalid: ${e.message}`;
      return result;
    }
  }

  // 1. Ciphertext hash must match the manifest before trusting anything else.
  const computedBackupHash = encryptedBackupHash(envelopeObj);
  result.encryptedBackupHashMatches =
    computedBackupHash.toLowerCase() === manifestObj.encryptedBackupHash.toLowerCase();
  if (!result.encryptedBackupHashMatches) {
    result.error = "encrypted backup hash does not match manifest";
    return result;
  }

  // 2. Decrypt (AES-GCM validates the authentication tag) and decompress.
  let data;
  try {
    data = decryptBackup(envelopeObj, keyHex);
    result.decrypted = true;
  } catch (e) {
    result.error = e.message;
    return result;
  }
  result.data = data;

  // 3. The decrypted payload must belong to this manifest.
  const fields = ["schemaVersion", "snapshotId", "businessDate", "version", "recordCount", "merkleRoot", "createdAt"];
  result.payloadMatchesManifest = fields.every((field) => data[field] === manifestObj[field]);
  if (!result.payloadMatchesManifest) {
    result.error = "decrypted snapshot data does not match manifest";
    return result;
  }

  // 4. Rebuild the Merkle tree and compare roots.
  let rebuilt;
  try {
    rebuilt = rebuildFromData(data);
    result.computedRoot = rebuilt.tree.root;
    result.merkleRootMatchesLocal = rebuilt.tree.root.toLowerCase() === manifestObj.merkleRoot.toLowerCase();
  } catch (e) {
    result.error = `merkle rebuild failed: ${e.message}`;
    return result;
  }
  result.recordCountMatches = rebuilt.normalized.length === manifestObj.recordCount;

  // 5. Manifest hash must match the expected (on-chain) hash when provided.
  const computedManifestHash = manifestHash(manifestObj);
  result.manifestHash = computedManifestHash;
  result.manifestHashMatches =
    expectedManifestHash === undefined
      ? true
      : computedManifestHash.toLowerCase() === String(expectedManifestHash).toLowerCase();

  // 6. Compare with the on-chain record when a reader is supplied.
  if (typeof getOnChainRecord === "function") {
    result.onChain.checked = true;
    try {
      const onChain = await getOnChainRecord(manifestObj.businessDate, manifestObj.version);
      const chainRoot = onChain.root ?? onChain[0];
      const chainManifestHash = onChain.manifestHash ?? onChain[1];
      const chainRecordCount = onChain.recordCount ?? onChain[2];
      result.onChain.rootMatches = String(chainRoot).toLowerCase() === manifestObj.merkleRoot.toLowerCase();
      result.onChain.manifestHashMatches = String(chainManifestHash).toLowerCase() === computedManifestHash.toLowerCase();
      result.onChain.recordCountMatches = chainRecordCount.toString() === String(manifestObj.recordCount);
      // Snapshot identity: the chain entry must exist under (businessDate, version)
      // and its stored data must agree with the manifest identity.
      result.onChain.snapshotIdentityMatches =
        result.onChain.rootMatches && result.onChain.recordCountMatches && result.onChain.manifestHashMatches;
    } catch (e) {
      result.onChain.error = e.message;
    }
  }

  result.records = rebuilt.normalized.map((rec) => ({
    customerId: rec.customerId,
    securitiesCode: rec.securitiesCode,
    warehouseCode: rec.warehouseCode,
    assetQuantity: rec.assetQuantity.toString(),
    assetUnit: rec.assetUnit,
    debtAmountRial: rec.debtAmountRial.toString(),
    businessDate: rec.businessDate
  }));

  result.valid =
    result.manifestValid &&
    result.encryptedBackupHashMatches &&
    result.decrypted &&
    result.payloadMatchesManifest &&
    result.merkleRootMatchesLocal &&
    result.recordCountMatches &&
    result.manifestHashMatches &&
    (!result.onChain.checked ||
      (result.onChain.rootMatches &&
        result.onChain.manifestHashMatches &&
        result.onChain.recordCountMatches &&
        result.onChain.snapshotIdentityMatches));

  return result;
}

/**
 * In-memory restoration target for tests and local verification only.
 * A production SQL Server target must implement the same interface:
 *   restore(snapshotId, records) - replaces the snapshot records in one transaction
 *   read(snapshotId)             - reads restored records back in the same shape
 * Phase 1 does NOT include a SQL Server adapter (external infrastructure).
 */
class MemoryRestoreTarget {
  constructor() {
    this.store = new Map();
  }

  async restore(snapshotId, records) {
    this.store.set(snapshotId, JSON.parse(JSON.stringify(records)));
  }

  async read(snapshotId) {
    const value = this.store.get(snapshotId);
    return value === undefined ? null : JSON.parse(JSON.stringify(value));
  }
}

/**
 * Restores verified records into a target and validates the result.
 * Separate from Merkle verification: a restore failure does not change the
 * fact that the backup was authentic, and vice versa.
 */
async function restoreSnapshot({ snapshotId, records, target }) {
  if (!Array.isArray(records) || records.length === 0) {
    throw new Error("records must be a non-empty array");
  }
  if (!target || typeof target.restore !== "function" || typeof target.read !== "function") {
    throw new Error("restore target must provide restore() and read()");
  }

  let restoreSucceeded = false;
  let postRestoreValid = false;
  let error = null;
  try {
    await target.restore(snapshotId, records);
    restoreSucceeded = true;
    const readback = await target.read(snapshotId);
    if (!Array.isArray(readback) || readback.length !== records.length) {
      throw new Error("restored record count does not match");
    }
    const seen = new Set();
    for (const rec of readback) {
      if (!rec || typeof rec !== "object") throw new Error("restored record is not an object");
      if (typeof rec.customerId !== "string" || typeof rec.assetQuantity !== "string" || typeof rec.debtAmountRial !== "string") {
        throw new Error("restored record has invalid fields");
      }
      const key = JSON.stringify([rec.customerId, rec.securitiesCode, rec.warehouseCode, rec.businessDate]);
      if (seen.has(key)) throw new Error("restored records contain a duplicate leaf key");
      seen.add(key);
    }
    // Compare each restored record with the verified source record.
    const byKey = new Map(records.map((r) => [JSON.stringify([r.customerId, r.securitiesCode, r.warehouseCode, r.businessDate]), r]));
    for (const rec of readback) {
      const key = JSON.stringify([rec.customerId, rec.securitiesCode, rec.warehouseCode, rec.businessDate]);
      const source = byKey.get(key);
      if (!source) throw new Error("restored record not present in verified snapshot");
      const fields = ["customerId", "securitiesCode", "warehouseCode", "assetQuantity", "assetUnit", "debtAmountRial", "businessDate"];
      for (const field of fields) {
        if (source[field] !== rec[field]) throw new Error(`restored record field mismatch: ${field}`);
      }
    }
    postRestoreValid = true;
  } catch (e) {
    error = e.message;
  }

  return { snapshotId, restoreSucceeded, postRestoreValid, restoredCount: restoreSucceeded ? records.length : 0, error };
}

module.exports = {
  recoverSnapshot,
  MemoryRestoreTarget,
  restoreSnapshot
};
