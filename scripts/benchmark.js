/**
 * Benchmark (synthetic data only).
 *
 * Phase A (default N = 1,000,000 records):
 *   leaf hashing, Merkle tree build, proof generation and proof verification.
 *
 * Phase B (default B = 100,000 records):
 *   full snapshot build (normalize + salts + sort + tree + manifest),
 *   backup package creation (gzip + AES-256-GCM), decryption, full recovery
 *   verification (hash check + decrypt + rebuild + root compare), proof
 *   creation/verification and in-memory restore validation.
 *
 * Reports wall-clock times and memory. Environment is included so numbers
 * can be interpreted. Nothing here touches a network or disk.
 */
const crypto = require("crypto");
const os = require("os");
const { performance } = require("perf_hooks");
const {
  LEAF_DOMAIN,
  LEAF_TYPES,
  computeLeafHash,
  buildTree,
  getProof,
  verifyProof,
  buildSnapshot,
  sealSnapshot,
  decryptBackup,
  recoverSnapshot,
  createProof,
  verifyBundle,
  restoreSnapshot,
  MemoryRestoreTarget,
  newBackupKey
} = require("../src/index");

function arg(name, fallback) {
  const i = process.argv.indexOf(`--${name}`);
  return i !== -1 && process.argv[i + 1] ? process.argv[i + 1] : fallback;
}

function mb(bytes) {
  return Number((bytes / (1024 * 1024)).toFixed(1));
}

function ms(start) {
  return Math.round(performance.now() - start);
}

function makeRecords(n, businessDate) {
  const records = new Array(n);
  for (let i = 0; i < n; i++) {
    records[i] = {
      customerId: String(i % 10000000000).padStart(10, "0"),
      securitiesCode: `SEC-${i % 1000}`,
      warehouseCode: `WH-${i % 50}`,
      assetQuantity: String((i + 1) * 1000),
      assetUnit: "GRAM",
      debtAmountRial: String(i % 100000),
      businessDate
    };
  }
  return records;
}

async function main() {
  const n = Number(arg("records", "1000000"));
  const b = Number(arg("backup-records", "100000"));
  if (!Number.isInteger(n) || n < 1) throw new Error("--records must be a positive integer");
  if (!Number.isInteger(b) || b < 1) throw new Error("--backup-records must be a positive integer");
  const businessDate = 20261201;

  const environment = {
    cpu: (os.cpus()[0] && os.cpus()[0].model) || "unknown",
    logicalCpus: os.cpus().length,
    totalMemoryGb: Number((os.totalmem() / 1024 / 1024 / 1024).toFixed(1)),
    platform: `${os.platform()} ${os.release()} ${os.arch()}`,
    node: process.version
  };

  // ---------------- Phase A: large Merkle tree ----------------
  const m0 = process.memoryUsage();
  const t0 = performance.now();
  const leafHashes = new Array(n);
  for (let i = 0; i < n; i++) {
    const salt = "0x" + crypto.randomBytes(32).toString("hex");
    const values = [
      LEAF_DOMAIN,
      salt,
      String(i % 10000000000).padStart(10, "0"),
      `SEC-${i % 1000}`,
      `WH-${i % 50}`,
      BigInt(i + 1) * 1000n,
      "GRAM",
      BigInt(i % 100000),
      businessDate
    ];
    leafHashes[i] = computeLeafHash(values, LEAF_TYPES);
  }
  const leafHashingMs = ms(t0);
  const m1 = process.memoryUsage();

  const t1 = performance.now();
  const tree = buildTree(leafHashes);
  const treeBuildMs = ms(t1);
  const m2 = process.memoryUsage();

  const probe = leafHashes[Math.floor(n / 2)];
  const tp = performance.now();
  const proof = getProof(tree, probe);
  const proofGenMs = ms(tp);
  const tv = performance.now();
  const proofOk = verifyProof(tree.root, probe, proof);
  const proofVerifyMs = ms(tv);
  if (!proofOk) throw new Error("internal error: proof did not verify");

  const maxRss = process.resourceUsage().maxRSS * 1024;
  const merkle = {
    records: n,
    root: tree.root,
    leafHashingMs,
    treeBuildMs,
    totalTreeMs: leafHashingMs + treeBuildMs,
    proofLength: proof.length,
    proofGenerationMs: proofGenMs,
    proofVerificationMs: proofVerifyMs,
    proofVerified: true,
    memoryMb: {
      beforeRss: mb(m0.rss),
      afterLeafHashingHeapUsed: mb(m1.heapUsed),
      afterTreeHeapUsed: mb(m2.heapUsed),
      afterTreeRss: mb(m2.rss),
      peakRss: mb(maxRss)
    }
  };
  // Free large arrays before Phase B.
  leafHashes.length = 0;
  tree.nodes.length = 0;
  tree.sortedLeaves.length = 0;

  // ---------------- Phase B: backup + recovery ----------------
  const key = newBackupKey();
  const records = makeRecords(b, businessDate);

  const tb0 = performance.now();
  const snapshot = buildSnapshot({ businessDate, version: 1, records, createdAt: "2026-12-01T21:00:00.000Z" });
  const snapshotBuildMs = ms(tb0);

  const te0 = performance.now();
  const sealed = sealSnapshot({
    businessDate,
    version: 1,
    records,
    createdAt: "2026-12-01T21:00:00.000Z",
    keyHex: key
  });
  const sealMs = ms(te0);

  const td0 = performance.now();
  const decryptedData = decryptBackup(sealed.envelope, key);
  const decryptMs = ms(td0);
  if (decryptedData.recordCount !== b) throw new Error("internal error: decrypted count mismatch");

  const tr0 = performance.now();
  const recovered = await recoverSnapshot({
    envelope: sealed.envelope,
    manifest: sealed.manifest,
    expectedManifestHash: sealed.manifestHash,
    keyHex: key
  });
  const recoveryVerifyMs = ms(tr0);
  if (!recovered.valid) throw new Error("internal error: recovery failed");

  const tp0 = performance.now();
  const singleProof = createProof(sealed.data, {
    customerId: records[0].customerId,
    securitiesCode: records[0].securitiesCode,
    warehouseCode: records[0].warehouseCode
  });
  const proofCreateMs = ms(tp0);

  const tv0 = performance.now();
  const singleProofValid = verifyBundle(singleProof, {
    expectedRoot: sealed.root,
    manifest: sealed.manifest,
    expectedManifestHash: sealed.manifestHash
  }).valid;
  const singleProofVerifyMs = ms(tv0);
  if (!singleProofValid) throw new Error("internal error: bundle proof failed");

  const restoreTarget = new MemoryRestoreTarget();
  const ts0 = performance.now();
  const restoreResult = await restoreSnapshot({
    snapshotId: sealed.snapshotId,
    records: recovered.records,
    target: restoreTarget
  });
  const restoreMs = ms(ts0);
  if (!restoreResult.postRestoreValid) throw new Error("internal error: restore validation failed");

  const backup = {
    records: b,
    snapshotId: sealed.snapshotId,
    root: sealed.root,
    manifestHash: sealed.manifestHash,
    encryptedBackupHash: sealed.encryptedBackupHash,
    snapshotBuildMs,
    sealMs,
    encryptMs: Math.max(0, sealMs - snapshotBuildMs),
    plaintextBytes: sealed.envelopeBytes ? undefined : undefined,
    ciphertextBytes: Buffer.from(sealed.envelope.ciphertext, "base64").length,
    decryptMs,
    recoveryVerifyMs,
    proofCreateMs,
    proofVerifyMs: singleProofVerifyMs,
    proofLength: singleProof.proof.length,
    restoreAndValidateMs: restoreMs,
    restoredValid: restoreResult.postRestoreValid
  };

  console.log(
    JSON.stringify(
      {
        note: "Synthetic data. Times are wall-clock milliseconds on the machine below; no disk or network I/O included.",
        environment,
        merkle,
        backup
      },
      null,
      2
    )
  );
}

main().catch((e) => {
  console.error(e.message || e);
  process.exitCode = 1;
});
