const { sealSnapshot, decryptBackup, encryptedBackupHash, validateEnvelope } = require("./backup");
const { canonicalJson, manifestHash } = require("./manifest");
const { assertManifest, assertDataShape, assertManifestMatchesData, computeSnapshotId } = require("./snapshot");
const { normalizeRecord, leafKey } = require("./normalize");
const { storeSnapshot, MANIFEST_FILE, BACKUP_FILE } = require("./storage");

/**
 * Publish workflow (Phase 1).
 *
 * Order of operations is strict:
 *   1. Build snapshot, compress and encrypt backup, build manifest. If a
 *      verified backup for the same snapshotId already exists in the first
 *      destination, that exact backup is reused (idempotent resume).
 *   2. Store manifest + encrypted backup in every destination (at least two
 *      independent destinations plus one immutable copy).
 *   3. Read every stored copy back and verify manifest hash and ciphertext hash.
 *   4. Only then publish the root and manifestHash on-chain.
 *
 * Failure handling:
 * - Any failure before step 4 stops the workflow; nothing is published.
 * - A failed, timed-out or duplicated transaction never deletes a backup copy.
 * - Retries re-read chain state first. If the earlier attempt was mined, the
 *   workflow returns "already-published" instead of sending again.
 * - Re-running after a failure reuses the stored backup for the same
 *   snapshotId, so salts and root do not change and write-once copies keep
 *   working.
 * - If the version is already published with different content, the workflow
 *   stops with a conflict error. The snapshotId is (businessDate, version).
 */

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function withTimeout(promise, ms) {
  if (!ms || ms <= 0) return promise;
  let timer;
  return Promise.race([
    promise,
    new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error("transaction wait timed out")), ms);
    })
  ]).finally(() => clearTimeout(timer));
}

function recordMatches(record, manifest, expectedManifestHash) {
  if (!record) return false;
  const root = record.root ?? record[0];
  const mHash = record.manifestHash ?? record[1];
  const count = record.recordCount ?? record[2];
  return (
    String(root).toLowerCase() === manifest.merkleRoot.toLowerCase() &&
    String(mHash).toLowerCase() === expectedManifestHash.toLowerCase() &&
    String(count) === String(manifest.recordCount)
  );
}

async function chainState(registry, manifest, expectedManifestHash) {
  const latest = Number(await registry.latestVersion(manifest.businessDate));
  if (manifest.version > latest) {
    return latest + 1 === manifest.version ? "next" : "gap";
  }
  const existing = await registry.getRoot(manifest.businessDate, manifest.version);
  return recordMatches(existing, manifest, expectedManifestHash) ? "published" : "conflict";
}

function normalizedKeyFields(rec, businessDate) {
  const n = normalizeRecord(rec, businessDate);
  return {
    key: leafKey(n),
    fields: [n.customerId, n.securitiesCode, n.warehouseCode, n.assetQuantity.toString(), n.assetUnit, n.debtAmountRial.toString(), n.businessDate]
  };
}

function inputRecordsMatchData(data, records, businessDate) {
  if (!Array.isArray(records) || records.length !== data.records.length) return false;
  const map = new Map();
  for (const rec of records) {
    const n = normalizedKeyFields(rec, businessDate);
    if (map.has(n.key)) return false;
    map.set(n.key, n.fields.join("|"));
  }
  for (const rec of data.records) {
    const n = normalizedKeyFields(rec, businessDate);
    if (!map.has(n.key) || map.get(n.key) !== n.fields.join("|")) return false;
    map.delete(n.key);
  }
  return map.size === 0;
}

/**
 * Loads and verifies an already stored backup for snapshotId from the first
 * destination. Returns null when no backup exists. Throws when a stored
 * backup exists but is invalid or does not match the requested records.
 */
async function loadExistingBackup({ destinations, snapshotId, keyHex, records, businessDate, version }) {
  if (!Array.isArray(destinations) || destinations.length === 0) return null;
  const first = destinations.find((d) => typeof d.get === "function");
  if (!first) return null;

  let copy;
  try {
    copy = first.get(snapshotId);
  } catch (e) {
    if (/missing/i.test(e.message)) return null;
    throw e;
  }
  const manifestRaw = copy[MANIFEST_FILE];
  const backupRaw = copy[BACKUP_FILE];
  const mBytes = Buffer.isBuffer(manifestRaw) ? manifestRaw : Buffer.from(String(manifestRaw || ""), "utf8");
  const bBytes = Buffer.isBuffer(backupRaw) ? backupRaw : Buffer.from(String(backupRaw || ""), "utf8");
  if (mBytes.length === 0 || bBytes.length === 0) throw new Error(`stored backup for ${snapshotId} is incomplete`);

  let manifest;
  try {
    manifest = JSON.parse(mBytes.toString("utf8"));
  } catch (e) {
    throw new Error(`stored manifest for ${snapshotId} is not valid JSON`);
  }
  assertManifest(manifest);
  if (manifest.snapshotId.toLowerCase() !== String(snapshotId).toLowerCase()) {
    throw new Error("stored manifest snapshotId does not match the requested snapshot");
  }
  if (manifest.businessDate !== businessDate || manifest.version !== version) {
    throw new Error("stored manifest businessDate/version does not match the requested snapshot");
  }

  const envelope = validateEnvelope(bBytes.toString("utf8")).envelope;
  if (encryptedBackupHash(envelope).toLowerCase() !== manifest.encryptedBackupHash.toLowerCase()) {
    throw new Error("stored encrypted backup hash does not match stored manifest");
  }

  let data;
  try {
    data = decryptBackup(envelope, keyHex);
  } catch (e) {
    throw new Error(`stored backup cannot be decrypted with the provided key: ${e.message}`);
  }
  assertDataShape(data);
  assertManifestMatchesData(manifest, data);
  if (!inputRecordsMatchData(data, records, businessDate)) {
    throw new Error(`input records do not match the existing backup for snapshot ${snapshotId}; refusing to overwrite`);
  }

  const sealed = {
    snapshotId: manifest.snapshotId,
    root: manifest.merkleRoot,
    createdAt: manifest.createdAt,
    data,
    manifest,
    manifestHash: manifestHash(manifest),
    manifestBytes: Buffer.from(canonicalJson(manifest), "utf8"),
    envelope,
    envelopeBytes: Buffer.from(canonicalJson(envelope), "utf8"),
    encryptedBackupHash: manifest.encryptedBackupHash
  };
  return sealed;
}

async function publishSnapshot({
  businessDate,
  version,
  records,
  createdAt,
  saltFn,
  keyHex,
  iv,
  destinations,
  immutableDestination,
  registry,
  signer,
  retries = 3,
  retryDelayMs = 250,
  txTimeoutMs = 60000
}) {
  if (!registry || typeof registry.publishRoot !== "function") {
    throw new Error("registry contract is required");
  }
  const maxAttempts = Number.isInteger(retries) && retries > 0 ? retries : 1;

  // Steps 1-3: backup first. Nothing below touches the chain until this passes.
  // Resume an existing verified backup for the same snapshotId when present.
  const snapshotId = computeSnapshotId(businessDate, version);
  let sealed = await loadExistingBackup({ destinations, snapshotId, keyHex, records, businessDate, version });
  const resumed = Boolean(sealed);
  if (!sealed) {
    sealed = sealSnapshot({ businessDate, version, records, createdAt, saltFn, keyHex, iv });
  }

  const storageResult = storeSnapshot({
    destinations,
    immutableDestination,
    snapshotId: sealed.snapshotId,
    manifest: sealed.manifest,
    manifestHash: sealed.manifestHash,
    envelopeBytes: sealed.envelopeBytes
  });

  const base = {
    snapshotId: sealed.snapshotId,
    businessDate: sealed.manifest.businessDate,
    version: sealed.manifest.version,
    root: sealed.root,
    manifestHash: sealed.manifestHash,
    encryptedBackupHash: sealed.encryptedBackupHash,
    recordCount: sealed.manifest.recordCount,
    manifest: sealed.manifest,
    data: sealed.data,
    envelope: sealed.envelope,
    envelopeBytes: sealed.envelopeBytes,
    resumed,
    stored: storageResult.stored,
    verified: storageResult.verified
  };

  // Step 4: publish with idempotency and safe retry.
  const contract = signer ? registry.connect(signer) : registry;
  let lastError = null;

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    let state;
    try {
      state = await chainState(registry, sealed.manifest, sealed.manifestHash);
    } catch (e) {
      lastError = e;
      if (attempt < maxAttempts) {
        await sleep(retryDelayMs);
        continue;
      }
      break;
    }

    if (state === "published") {
      return {
        status: attempt === 1 ? "already-published" : "published",
        txHash: null,
        recovered: attempt > 1,
        attempts: attempt,
        ...base
      };
    }
    if (state === "conflict") {
      throw new Error(
        `snapshot already published for date ${businessDate} version ${version} with different content; backups are preserved`
      );
    }
    if (state === "gap") {
      throw new Error(`version ${version} is not latestVersion + 1 for date ${businessDate}; backups are preserved`);
    }

    let txHash = null;
    try {
      const tx = await contract.publishRoot(
        sealed.manifest.businessDate,
        sealed.manifest.version,
        sealed.manifest.merkleRoot,
        sealed.manifestHash,
        sealed.manifest.recordCount
      );
      txHash = tx.hash;
      const receipt = await withTimeout(tx.wait(), txTimeoutMs);
      if (receipt && receipt.status === 0) throw new Error("transaction reverted");
      return { status: "published", txHash, receipt, attempts: attempt, ...base };
    } catch (e) {
      lastError = e;
      // The transaction may have landed even if wait() failed or timed out.
      try {
        const after = await chainState(registry, sealed.manifest, sealed.manifestHash);
        if (after === "published") {
          return {
            status: "published",
            txHash,
            recovered: true,
            attempts: attempt,
            warning: e.message,
            ...base
          };
        }
        if (after === "conflict") {
          throw new Error(
            `snapshot already published for date ${businessDate} version ${version} with different content; backups are preserved`
          );
        }
      } catch (checkError) {
        if (checkError.message.includes("different content")) throw checkError;
        lastError = checkError;
      }
      if (attempt < maxAttempts) await sleep(retryDelayMs);
    }
  }

  throw new Error(
    `publish failed after ${maxAttempts} attempt(s); backups are preserved in ${storageResult.verified.length} destination(s): ${
      lastError ? lastError.message : "unknown error"
    }`
  );
}

module.exports = {
  publishSnapshot,
  recordMatches,
  chainState,
  loadExistingBackup,
  inputRecordsMatchData
};
