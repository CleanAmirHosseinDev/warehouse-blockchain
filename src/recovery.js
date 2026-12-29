const { manifestHash, assertManifest } = require("./manifest");
const { parseDotnetEnvelope, contentHashOf, decryptEnvelope } = require("./backup");
const { parseDotnetArtifact, verifyArtifactIntegrity } = require("./snapshot");
const { normalizeRecord, canonicalHashHex } = require("./normalize");
const { plainHex } = require("./proof");

/**
 * Recovery verification workflow (.NET-aligned protocol).
 *
 * Recovery is a chain of separate checks; every check is reported on its own:
 *   manifestValid             - public manifest shape/fields
 *   contentHashMatches        - SHA-256(ciphertext) equals manifest.contentHash
 *   decrypted                 - AES-256-GCM tag + AAD verification succeeded
 *   payloadMatchesManifest    - the .NET artifact belongs to the manifest
 *   merkleRootMatchesLocal    - rebuilt Merkle root equals the manifest root
 *                               (full integrity: canonical hashes, salt
 *                               bindings, leaf hashes, root, every proof)
 *   recordCountMatches        - record count equals metadata
 *   manifestHashMatches       - manifest hash equals the expected/on-chain hash
 *   onChain.*                 - comparison with the on-chain record
 *
 * A successful Merkle check alone is NOT full recovery; decryption and
 * restoration are verified separately (see restoreSnapshot).
 *
 * The encryption key is obtained by the caller through the configured
 * key-management process. This module never stores keys and never writes
 * plaintext to disk.
 */

async function recoverSnapshot({ envelope, manifest, expectedManifestHash, keyHex, getOnChainRecord }) {
  const result = {
    valid: false,
    dotnetSnapshotId: undefined,
    businessDate: undefined,
    version: undefined,
    manifestValid: false,
    contentHashMatches: false,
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
    computedRoot: null,
    error: null
  };

  let manifestObj;
  try {
    manifestObj = assertManifest(manifest);
    result.manifestValid = true;
  } catch (e) {
    result.error = `manifest invalid: ${e.message}`;
    return result;
  }

  result.dotnetSnapshotId = manifestObj.dotnetSnapshotId;
  result.businessDate = manifestObj.businessDate;
  result.version = manifestObj.version;

  // 1. Parse the .NET envelope and verify the ciphertext hash against the
  //    manifest BEFORE trusting anything else.
  let parsedEnvelope;
  try {
    parsedEnvelope = parseDotnetEnvelope(envelope);
  } catch (e) {
    result.error = `encrypted backup invalid: ${e.message}`;
    return result;
  }
  result.contentHashMatches = contentHashOf(parsedEnvelope) === String(manifestObj.contentHash).toLowerCase();
  if (!result.contentHashMatches) {
    result.error = "encrypted backup hash does not match manifest";
    return result;
  }

  // 2. Decrypt (AES-256-GCM authentication tag + AAD binding of
  //    FormatVersion/Algorithm/KeyId/SnapshotId).
  let plaintext;
  try {
    plaintext = decryptEnvelope(parsedEnvelope, keyHex);
    result.decrypted = true;
  } catch (e) {
    result.error = e.message;
    return result;
  }

  // 3. The decrypted payload must be a .NET artifact belonging to this manifest.
  let artifact;
  try {
    artifact = parseDotnetArtifact(plaintext);
  } catch (e) {
    result.error = `decrypted payload is not a valid artifact: ${e.message}`;
    return result;
  }
  result.payloadMatchesManifest =
    String(artifact.snapshotId).toLowerCase() === String(manifestObj.dotnetSnapshotId).toLowerCase() &&
    artifact.businessDay === manifestObj.businessDate &&
    plainHex(artifact.rootHash) === plainHex(manifestObj.merkleRoot) &&
    artifact.recordCount === manifestObj.recordCount;
  if (!result.payloadMatchesManifest) {
    result.error = "decrypted artifact does not match manifest";
    return result;
  }

  // 4. Full integrity re-verification and root comparison.
  const integrity = verifyArtifactIntegrity(artifact);
  result.computedRoot = integrity.computedRoot;
  result.merkleRootMatchesLocal =
    integrity.valid &&
    integrity.computedRoot !== null &&
    plainHex(integrity.computedRoot) === plainHex(manifestObj.merkleRoot);
  if (!result.merkleRootMatchesLocal) {
    result.error = integrity.error || "merkle root does not match the manifest";
    return result;
  }
  result.recordCountMatches = artifact.records.length === manifestObj.recordCount;

  // 5. Manifest hash must match the expected (on-chain) hash when provided.
  const computedManifestHash = manifestHash(manifestObj);
  result.manifestHashMatches =
    expectedManifestHash === undefined ? true : computedManifestHash === plainHex(expectedManifestHash);

  // 6. Compare with the on-chain record when a reader is supplied.
  if (typeof getOnChainRecord === "function") {
    result.onChain.checked = true;
    try {
      const onChain = await getOnChainRecord(manifestObj.businessDate, manifestObj.version);
      const chainRoot = plainHex(onChain.root ?? onChain[0]);
      const chainManifestHash = plainHex(onChain.manifestHash ?? onChain[1]);
      const chainRecordCount = String((onChain.recordCount ?? onChain[2]).toString());
      result.onChain.rootMatches = chainRoot === plainHex(manifestObj.merkleRoot);
      result.onChain.manifestHashMatches = chainManifestHash === computedManifestHash;
      result.onChain.recordCountMatches = chainRecordCount === String(manifestObj.recordCount);
      // Snapshot identity: the chain entry must exist under (businessDate,
      // version) and its stored data must agree with the manifest identity.
      result.onChain.snapshotIdentityMatches =
        result.onChain.rootMatches &&
        result.onChain.recordCountMatches &&
        result.onChain.manifestHashMatches;
    } catch (e) {
      result.onChain.error = e.message;
    }
  }

  // Normalized records for the separate restore step.
  try {
    result.records = artifact.records.map((r) => normalizeRecord(r, `recovered record ${r.recordIndex}`));
  } catch (e) {
    result.error = `recovered records invalid: ${e.message}`;
    return result;
  }

  result.valid =
    result.manifestValid &&
    result.contentHashMatches &&
    result.decrypted &&
    result.payloadMatchesManifest &&
    result.merkleRootMatchesLocal &&
    result.recordCountMatches &&
    result.manifestHashMatches &&
    (!result.onChain.checked ||
      (result.onChain.rootMatches &&
        result.onChain.recordCountMatches &&
        result.onChain.manifestHashMatches &&
        result.onChain.snapshotIdentityMatches));

  return result;
}

/**
 * In-memory restoration target for tests and local verification only.
 * A production SQL Server target must implement the same interface:
 *   restore(snapshotId, records) - replaces the snapshot records in one transaction
 *   read(snapshotId)             - reads restored records back in the same shape
 * The SQL Server adapter is external infrastructure and not part of this repo.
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

  const normalizedSource = records.map((r, i) => normalizeRecord(r, `record ${i}`));
  const seen = new Set();
  for (const rec of normalizedSource) {
    const hash = canonicalHashHex(rec);
    if (seen.has(hash)) throw new Error("verified records contain a duplicate canonical record");
    seen.add(hash);
  }

  let restoreSucceeded = false;
  let postRestoreValid = false;
  let error = null;
  try {
    await target.restore(snapshotId, normalizedSource.map((r) => ({ ...r })));
    restoreSucceeded = true;
    const readback = await target.read(snapshotId);
    if (!Array.isArray(readback) || readback.length !== normalizedSource.length) {
      throw new Error("restored record count does not match");
    }
    const byCanonical = new Map(normalizedSource.map((r) => [canonicalHashHex(r), r]));
    const seenBack = new Set();
    for (const raw of readback) {
      const rec = normalizeRecord(raw, "restored record");
      const hash = canonicalHashHex(rec);
      if (seenBack.has(hash)) throw new Error("restored records contain a duplicate canonical record");
      seenBack.add(hash);
      const source = byCanonical.get(hash);
      if (!source) throw new Error("restored record not present in verified snapshot");
      for (const field of Object.keys(source)) {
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
