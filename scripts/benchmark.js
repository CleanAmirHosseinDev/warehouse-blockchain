/**
 * Benchmark: builds a StandardMerkleTree-compatible tree with N synthetic
 * records (default 1,000,000) and reports time and memory.
 *
 * Synthetic data only. Leaves are hashed as they are generated, so the
 * benchmark measures leaf hashing + tree building without keeping full
 * manifest records in memory.
 */
const crypto = require("crypto");
const { performance } = require("perf_hooks");
const { LEAF_DOMAIN, LEAF_TYPES, computeLeafHash, buildTree, getProof, verifyProof } = require("../src/index");

function arg(name, fallback) {
  const i = process.argv.indexOf(`--${name}`);
  return i !== -1 && process.argv[i + 1] ? process.argv[i + 1] : fallback;
}

function mb(bytes) {
  return (bytes / (1024 * 1024)).toFixed(1) + " MB";
}

function main() {
  const n = Number(arg("records", "1000000"));
  if (!Number.isInteger(n) || n < 1) throw new Error("--records must be a positive integer");
  const businessDate = 20261201;

  const m0 = process.memoryUsage();
  const t0 = performance.now();

  const leafHashes = new Array(n);
  for (let i = 0; i < n; i++) {
    const salt = "0x" + crypto.randomBytes(32).toString("hex");
    const values = [
      LEAF_DOMAIN,
      salt,
      String(i).padStart(10, "0"),
      `SEC-${i % 1000}`,
      `WH-${i % 50}`,
      BigInt(i + 1) * 1000n,
      "GRAM",
      BigInt(i % 100000),
      businessDate
    ];
    leafHashes[i] = computeLeafHash(values, LEAF_TYPES);
  }
  const t1 = performance.now();
  const m1 = process.memoryUsage();

  const tree = buildTree(leafHashes);
  const t2 = performance.now();
  const m2 = process.memoryUsage();

  // Sanity check: build and verify a proof for the middle leaf.
  const probe = leafHashes[Math.floor(n / 2)];
  const proof = getProof(tree, probe);
  if (!verifyProof(tree.root, probe, proof)) throw new Error("internal error: proof did not verify");

  const maxRss = process.resourceUsage().maxRSS * 1024;
  const report = {
    records: n,
    root: tree.root,
    leafHashingMs: Math.round(t1 - t0),
    treeBuildMs: Math.round(t2 - t1),
    totalMs: Math.round(t2 - t0),
    proofLength: proof.length,
    proofVerified: true,
    memory: {
      beforeRss: mb(m0.rss),
      afterLeafHashingHeapUsed: mb(m1.heapUsed),
      afterTreeHeapUsed: mb(m2.heapUsed),
      afterTreeRss: mb(m2.rss),
      peakRss: mb(maxRss)
    }
  };
  console.log(JSON.stringify(report, null, 2));
}

main();
