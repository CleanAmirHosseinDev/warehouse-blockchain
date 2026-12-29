const { verifyArtifactIntegrity } = require("./snapshot");
const { createManifest, manifestHash } = require("./manifest");
const { storeSnapshot } = require("./storage");
const { parseDotnetEnvelope, verifyContentHash, contentHashOf } = require("./backup");

/**
 * Publish workflow (.NET-aligned protocol).
 *
 * Order of operations is strict:
 *   1. Validate the .NET artifact (Finalized + full integrity re-verification:
 *      canonical hashes, salt bindings, leaf hashes, root, every proof).
 *   2. Optionally bind the .NET encrypted backup envelope (verify content
 *      hash + snapshot identity). This pipeline NEVER creates plaintext
 *      backups; backups are created and owned by .NET Phase 5. Only the
 *      envelope ciphertext copy is stored here, when provided.
 *   3. Build the public manifest (binds artifact GUID, businessDate, version,
 *      root, recordCount, contentHash) and manifestHash = SHA-256 of its
 *      canonical JSON.
 *   4. Store manifest (+ envelope copy) in every destination, read every copy
 *      back and verify bytes/hashes.
 *   5. Only then publish root + manifestHash on-chain.
 *
 * Failure handling:
 * - Any failure before step 5 stops the workflow; nothing is published.
 * - A failed, timed-out or duplicated transaction never deletes stored copies.
 * - Retries re-read chain state first; if the earlier attempt landed, the
 *   workflow returns "already-published" instead of sending again.
 * - Re-storing identical content is idempotent; different content for the
 *   same snapshot is refused (never overwritten).
 * - The same version published with different content is a conflict.
 */

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function withTimeout(promise, ms) {
  if (!ms || ms <= 0) return promise;
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error("transaction wait timed out")), ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

function plainHex(value) {
  const s = String(value);
  return (s.startsWith("0x") || s.startsWith("0X") ? s.slice(2) : s).toLowerCase();
}

function recordMatches(record, manifest, expectedManifestHash) {
  if (!record) return false;
  const root = record.root ?? record[0];
  const mHash = record.manifestHash ?? record[1];
  const count = record.recordCount ?? record[2];
  return (
    plainHex(root) === plainHex(manifest.merkleRoot) &&
    plainHex(mHash) === plainHex(expectedManifestHash) &&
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

async function publishSnapshot({
  artifact,
  businessDate,
  version,
  envelope,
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
  if (!artifact) throw new Error("artifact is required");
  if (artifact.state !== "Finalized") {
    throw new Error(`only Finalized artifacts can be published (state: ${artifact.state})`);
  }
  if (artifact.businessDay !== businessDate) {
    throw new Error(`artifact businessDay ${artifact.businessDay} does not match publication businessDate ${businessDate}`);
  }

  // Step 1: full integrity re-verification of the .NET artifact.
  const integrity = verifyArtifactIntegrity(artifact);
  if (!integrity.valid) {
    throw new Error(`artifact failed integrity verification: ${integrity.error}`);
  }
  const root = plainHex(integrity.computedRoot);
  if (root !== plainHex(artifact.rootHash)) {
    throw new Error("artifact rootHash does not match the recomputed root");
  }

  // Step 2: optional .NET encrypted backup binding (ciphertext copy only).
  let contentHash;
  let envelopeBytes = null;
  if (envelope !== undefined && envelope !== null) {
    const parsed = parseDotnetEnvelope(envelope);
    if (parsed.snapshotId.toLowerCase() !== String(artifact.snapshotId).toLowerCase()) {
      throw new Error("envelope SnapshotId does not match the artifact");
    }
    if (!verifyContentHash(parsed)) {
      throw new Error("envelope content hash mismatch; the backup is corrupted");
    }
    contentHash = contentHashOf(parsed);
    envelopeBytes = Buffer.isBuffer(envelope)
      ? envelope
      : Buffer.from(typeof envelope === "string" ? envelope : JSON.stringify(envelope), "utf8");
  }

  // Step 3: public manifest + SHA-256 manifest hash.
  const manifest = createManifest({
    dotnetSnapshotId: artifact.snapshotId,
    businessDate,
    version,
    recordCount: artifact.recordCount,
    merkleRoot: root,
    contentHash,
    encodingVersion: artifact.encodingVersion,
    createdAt: artifact.createdAtUtc
  });
  const mHash = manifestHash(manifest);

  // Step 4: store + readback verification BEFORE any chain transaction.
  const storageResult = storeSnapshot({
    destinations,
    immutableDestination,
    snapshotId: artifact.snapshotId,
    manifest,
    manifestHash: mHash,
    envelopeBytes
  });

  const base = {
    snapshotId: artifact.snapshotId,
    businessDate: manifest.businessDate,
    version: manifest.version,
    root,
    manifestHash: mHash,
    contentHash,
    recordCount: manifest.recordCount,
    manifest,
    resumed: false,
    stored: storageResult.stored,
    verified: storageResult.verified
  };

  // Step 5: publish with idempotency and safe retry.
  const maxAttempts = Number.isInteger(retries) && retries > 0 ? retries : 1;
  const contract = signer ? registry.connect(signer) : registry;
  let lastError = null;

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    let state;
    try {
      state = await chainState(registry, manifest, mHash);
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
        ...base,
        status: attempt === 1 ? "already-published" : "published",
        txHash: null,
        recovered: attempt > 1,
        attempts: attempt
      };
    }
    if (state === "conflict") {
      throw new Error(
        `snapshot already published for date ${businessDate} version ${version} with different content; stored copies are preserved`
      );
    }
    if (state === "gap") {
      throw new Error(`version ${version} is not latestVersion + 1 for date ${businessDate}; stored copies are preserved`);
    }

    let txHash = null;
    try {
      const tx = await contract.publishRoot(
        manifest.businessDate,
        manifest.version,
        "0x" + root,
        "0x" + mHash,
        manifest.recordCount
      );
      txHash = tx.hash;
      const receipt = await withTimeout(tx.wait(), txTimeoutMs);
      if (receipt && receipt.status === 0) throw new Error("transaction reverted");
      return { ...base, status: "published", txHash, receipt, attempts: attempt };
    } catch (e) {
      lastError = e;
      // The transaction may have landed even if wait() failed or timed out.
      try {
        const after = await chainState(registry, manifest, mHash);
        if (after === "published") {
          return { ...base, status: "published", txHash, recovered: true, attempts: attempt, warning: e.message };
        }
        if (after === "conflict") {
          throw new Error(
            `snapshot already published for date ${businessDate} version ${version} with different content; stored copies are preserved`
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
    `publish failed after ${maxAttempts} attempt(s); stored copies are preserved in ${storageResult.verified.length} destination(s): ${
      lastError ? lastError.message : "unknown error"
    }`
  );
}

module.exports = {
  publishSnapshot,
  recordMatches,
  chainState
};
