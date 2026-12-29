/**
 * Benchmark (synthetic data only).
 *
 * Phase A (default N = 1,000,000 records):
 *   normalize + canonical encoding, SHA-256 leaf hashing, ordered Merkle tree
 *   build, proof generation and proof verification.
 *
 * Phase B (default B = 100,000 records):
 *   full artifact build (normalize + canonical order + duplicate check + salts
 *   + tree + proofs), integrity verification, manifest + SHA-256 manifestHash,
 *   single-leaf proof create/verify and in-memory restore validation.
 *
 * Note: encrypted backups are the .NET Phase 5 domain
 * (CustomerAssetSnapshotBackupService); the JS pipeline consumes .NET envelopes
 * and never creates its own backups, so no encryption timing is included here.
 *
 * Reports wall-clock times and memory. Nothing here touches a network or disk.
 */
const crypto = require("crypto");
const os = require("os");
const { performance } = require("perf_hooks");
const {
  normalizeRecord,
  canonicalBytes,
  leafHash,
  buildTree,
  buildLevels,
  generateProof,
  verifyProof,
  buildArtifact,
  verifyArtifactIntegrity,
  createManifest,
  manifestHash,
  createProof,
  verifyBundle,
  restoreSnapshot,
  MemoryRestoreTarget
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

const UNITS = ["GRAM", "KILOGRAM", "TONNE", "PIECE", "BALE", "BAR", "SHEET"];

/** Synthetic .NET-shaped records. Amounts are built as F6 strings without floats. */
function makeNetRecords(n, businessDate) {
  const records = new Array(n);
  for (let i = 0; i < n; i++) {
    const isNone = i % 10 === 0;
    const isDebt = !isNone && i % 2 === 0;
    records[i] = {
      customerId: String(i + 1),
      customerUniqueCode: String(1000000000 + (i % 1000000000)),
      customerDisplayCode: `C-${i % 100000}`,
      customerDerivativesCode: i % 3 === 0 ? null : `D-${i % 100000}`,
      warehouseGroupId: isNone ? null : String(1 + (i % 500)),
      warehouseGroupName: isNone ? null : `WG-${i % 50}`,
      commodityId: isNone ? null : String(1 + (i % 20)),
      unitName: isNone ? null : UNITS[i % UNITS.length],
      recordKind: isNone ? 0 : isDebt ? 2 : 1,
      walletType: isNone ? 0 : 1 + (i % 7),
      walletScope: isNone ? 0 : i % 3,
      amount: isNone ? "0.000000" : isDebt ? `-${(i % 99991) + 1}.250000` : `${(i % 99991) + 1}.500000`,
      businessDay: businessDate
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

  // ---------------- Phase A: large ordered SHA-256 Merkle tree ----------------
  const m0 = process.memoryUsage();
  const t0 = performance.now();
  const raw = makeNetRecords(n, businessDate);
  const normalized = raw.map((r, i) => normalizeRecord(r, `record ${i}`));
  const canonical = normalized.map((r) => canonicalBytes(r));
  const leafHashes = new Array(n);
  for (let i = 0; i < n; i++) {
    leafHashes[i] = leafHash(crypto.randomBytes(32), canonical[i]);
  }
  const hashingMs = ms(t0);
  const m1 = process.memoryUsage();

  const t1 = performance.now();
  const tree = buildTree(leafHashes);
  const treeBuildMs = ms(t1);
  const m2 = process.memoryUsage();

  const centerIndex = Math.floor(n / 2);
  const levels = buildLevels(leafHashes);
  const tp = performance.now();
  const proof = generateProof(levels, centerIndex);
  const proofGenMs = ms(tp);
  const tv = performance.now();
  const proofOk = verifyProof(leafHashes[centerIndex], proof, tree.rootBuffer);
  const proofVerifyMs = ms(tv);
  if (!proofOk) throw new Error("internal error: proof did not verify");

  const maxRss = process.resourceUsage().maxRSS * 1024;
  const merkle = {
    records: n,
    root: tree.root,
    hashingMs,
    treeBuildMs,
    totalTreeMs: hashingMs + treeBuildMs,
    proofLength: proof.length,
    proofGenerationMs: proofGenMs,
    proofVerificationMs: proofVerifyMs,
    proofVerified: true,
    memoryMb: {
      beforeRss: mb(m0.rss),
      afterHashingHeapUsed: mb(m1.heapUsed),
      afterTreeHeapUsed: mb(m2.heapUsed),
      afterTreeRss: mb(m2.rss),
      peakRss: mb(maxRss)
    }
  };
  // Free large arrays before Phase B.
  raw.length = 0;
  normalized.length = 0;
  canonical.length = 0;
  leafHashes.length = 0;

  // ---------------- Phase B: artifact build + verify + proof + restore ----------------
  const tb0 = performance.now();
  const records = makeNetRecords(b, businessDate);
  const artifact = buildArtifact({
    businessDay: businessDate,
    records,
    createdAtUtc: "2026-12-01T21:00:00.000Z"
  });
  const buildMs = ms(tb0);

  const ti0 = performance.now();
  const integrity = verifyArtifactIntegrity(artifact);
  const integrityMs = ms(ti0);
  if (!integrity.valid) throw new Error(`internal error: artifact integrity failed: ${integrity.error}`);

  const manifest = createManifest({
    dotnetSnapshotId: artifact.snapshotId,
    businessDate,
    version: 1,
    recordCount: artifact.recordCount,
    merkleRoot: integrity.computedRoot,
    encodingVersion: artifact.encodingVersion,
    createdAt: artifact.createdAtUtc
  });
  const mHash = manifestHash(manifest);

  const tp0 = performance.now();
  const singleProof = createProof(artifact, Math.floor(b / 2));
  const proofCreateMs = ms(tp0);

  const tv0 = performance.now();
  const singleProofValid = verifyBundle(singleProof, {
    expectedRoot: integrity.computedRoot,
    manifest,
    expectedManifestHash: mHash
  }).valid;
  const singleProofVerifyMs = ms(tv0);
  if (!singleProofValid) throw new Error("internal error: bundle proof failed");

  const restoreTarget = new MemoryRestoreTarget();
  const ts0 = performance.now();
  const restoreResult = await restoreSnapshot({
    snapshotId: artifact.snapshotId,
    records: artifact.records.map((r) => ({ ...r })),
    target: restoreTarget
  });
  const restoreMs = ms(ts0);
  if (!restoreResult.postRestoreValid) throw new Error(`internal error: restore validation failed: ${restoreResult.error}`);

  const pipeline = {
    records: b,
    snapshotId: artifact.snapshotId,
    root: artifact.rootHash,
    manifestHash: mHash,
    artifactBuildMs: buildMs,
    integrityVerifyMs,
    proofCreateMs,
    proofVerifyMs: singleProofVerifyMs,
    proofLength: singleProof.proof.length,
    restoreAndValidateMs: restoreMs,
    restoredValid: restoreResult.postRestoreValid
  };

  console.log(
    JSON.stringify(
      {
        note:
          "Synthetic data. Times are wall-clock milliseconds on the machine below; no disk or network I/O included. " +
          "Encrypted backups are owned by .NET Phase 5; the JS pipeline consumes .NET envelopes.",
        environment,
        merkle,
        pipeline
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
