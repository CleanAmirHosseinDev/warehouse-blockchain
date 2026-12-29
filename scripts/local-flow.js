/**
 * One-command local end-to-end flow — runs on the Hardhat in-process network
 * (no external chain, no public deployment):
 *
 *   npm run local:flow
 *
 * Uses the REAL .NET fixture (test/fixtures/e2e-dotnet-fixture.json; regenerate
 * with `npm run vectors:e2e`) and exercises: deploy -> role separation -> second
 * publisher -> parse/verify the .NET artifact -> publish v1 (manifest + .NET
 * envelope copies across 3 destinations) -> read the on-chain root back ->
 * proof verification (local + on-chain) -> tamper rejection -> idempotent
 * re-publish -> v2 correction by a second operator -> old version kept and
 * still verifiable -> replay/stranger rejection -> recovery from a destination
 * copy -> restore validation -> no-plaintext-in-storage check.
 *
 * Synthetic data only.
 */
const hre = require("hardhat");
const fs = require("fs");
const os = require("os");
const path = require("path");
const {
  parseDotnetArtifact,
  verifyArtifactIntegrity,
  prepareOrderedRecords,
  buildArtifact,
  publishSnapshot,
  createProof,
  verifyBundle,
  verifyOnChain,
  recoverSnapshot,
  restoreSnapshot,
  MemoryRestoreTarget,
  DirectoryDestination,
  manifestHash,
  MANIFEST_FILE,
  BACKUP_FILE
} = require("../src/index");

function line(name, ok, extra = "") {
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${extra ? "  " + extra : ""}`);
  if (!ok) process.exitCode = 1;
}

async function run() {
  const fixturePath = path.join(__dirname, "..", "test", "fixtures", "e2e-dotnet-fixture.json");
  if (!fs.existsSync(fixturePath)) {
    throw new Error("Fixture missing. Run: npm run vectors:e2e");
  }
  const fixture = JSON.parse(fs.readFileSync(fixturePath, "utf8"));

  const [deployer, admin, uploader, uploader2, stranger] = await hre.ethers.getSigners();
  const registry = await hre.ethers.deployContract("DailyRootRegistry", [admin.address, uploader.address, 0]);
  await registry.waitForDeployment();
  console.log("DailyRootRegistry deployed at:", await registry.getAddress());

  const ADMIN_ROLE = await registry.DEFAULT_ADMIN_ROLE();
  const UPLOADER_ROLE = await registry.UPLOADER_ROLE();
  line(
    "roles separated at deployment",
    (await registry.hasRole(ADMIN_ROLE, admin.address)) &&
      !(await registry.hasRole(UPLOADER_ROLE, admin.address)) &&
      !(await registry.hasRole(ADMIN_ROLE, uploader.address)) &&
      (await registry.hasRole(UPLOADER_ROLE, uploader.address)) &&
      !(await registry.hasRole(ADMIN_ROLE, deployer.address))
  );

  await (await registry.connect(admin).grantRole(UPLOADER_ROLE, uploader2.address)).wait();
  line("admin granted second publisher", await registry.hasRole(UPLOADER_ROLE, uploader2.address));

  // Parse + independently verify the real .NET artifact.
  const artifact = parseDotnetArtifact(fixture.artifactJson);
  const integrity = verifyArtifactIntegrity(artifact);
  line(".NET artifact integrity + root reproduced in JS", integrity.valid && integrity.computedRoot === fixture.rootHash);
  const reversed = [...artifact.records].reverse();
  line(
    ".NET ordering reproduced by the JS comparator",
    JSON.stringify(prepareOrderedRecords(reversed).canonicalHashes) ===
      JSON.stringify(artifact.records.map((r) => String(r.canonicalHash).toLowerCase()))
  );

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "warehouse-flow-"));
  const dest1 = new DirectoryDestination({ name: "dest-1", dir: path.join(tmpRoot, "store-a") });
  const dest2 = new DirectoryDestination({ name: "dest-2", dir: path.join(tmpRoot, "store-b") });
  const immutable = new DirectoryDestination({ name: "immutable", dir: path.join(tmpRoot, "worm"), immutable: true });

  // --- Version 1: full workflow with the .NET encrypted backup binding ---
  const published1 = await publishSnapshot({
    artifact,
    businessDate: fixture.businessDate,
    version: 1,
    envelope: fixture.envelopeJson,
    destinations: [dest1, dest2],
    immutableDestination: immutable,
    registry,
    signer: uploader
  });
  line("v1 published with 3 verified copies", published1.status === "published" && published1.verified.length === 3);
  console.log("publishRoot v1 tx:", published1.txHash, "gasUsed:", published1.receipt.gasUsed.toString());

  const onChain1 = await registry.getRoot(fixture.businessDate, 1);
  line(
    "on-chain record matches the .NET root, manifest hash and publisher",
    onChain1.root === "0x" + published1.root &&
      onChain1.manifestHash === "0x" + published1.manifestHash &&
      onChain1.recordCount === BigInt(fixture.recordCount) &&
      onChain1.publisher.toLowerCase() === uploader.address.toLowerCase()
  );

  const proof1 = createProof(artifact, 2, { version: 1 });
  line(
    "v1 proof verifies locally",
    verifyBundle(proof1, {
      expectedRoot: published1.root,
      manifest: published1.manifest,
      expectedManifestHash: published1.manifestHash
    }).valid
  );
  const onchain1 = await verifyOnChain(proof1, registry, {
    manifest: published1.manifest,
    expectedManifestHash: published1.manifestHash
  });
  line("v1 proof verifies against the on-chain root", onchain1.valid, `root=${String(onchain1.onChainRoot).slice(0, 18)}...`);
  line("proof reveals only one leaf", proof1.records === undefined && proof1.leaf !== undefined);

  const tampered = JSON.parse(JSON.stringify(proof1));
  tampered.leaf.amount = "13.000000";
  line("tampered leaf is rejected", verifyBundle(tampered, { expectedRoot: published1.root }).valid === false);

  // Idempotent re-publish: no new transaction.
  const again = await publishSnapshot({
    artifact,
    businessDate: fixture.businessDate,
    version: 1,
    envelope: fixture.envelopeJson,
    destinations: [dest1, dest2],
    immutableDestination: immutable,
    registry,
    signer: uploader
  });
  line("duplicate submission is idempotent", again.status === "already-published" && again.txHash === null);

  // --- Version 2 (correction) by the second operator ---
  const v2Records = artifact.records.map((r) => ({ ...r }));
  v2Records[1].amount = "77.000000";
  const artifactV2 = buildArtifact({
    businessDay: fixture.businessDate,
    records: v2Records,
    createdAtUtc: "2026-12-02T09:00:00.000Z"
  });
  const published2 = await publishSnapshot({
    artifact: artifactV2,
    businessDate: fixture.businessDate,
    version: 2,
    destinations: [dest1, dest2],
    immutableDestination: immutable,
    registry,
    signer: uploader2
  });
  line("v2 published by second operator", published2.status === "published");
  console.log("publishRoot v2 tx:", published2.txHash, "gasUsed:", published2.receipt.gasUsed.toString());

  const oldRec = await registry.getRoot(fixture.businessDate, 1);
  const latestRec = await registry.getLatestRoot(fixture.businessDate);
  line(
    "v1 is kept and v2 is latest",
    oldRec.root === "0x" + published1.root &&
      latestRec.root === "0x" + published2.root &&
      (await registry.latestVersion(fixture.businessDate)) === 2n
  );

  const oldCheck = await verifyOnChain(proof1, registry, {
    manifest: published1.manifest,
    expectedManifestHash: published1.manifestHash
  });
  line("older version v1 proof still verifies", oldCheck.valid && oldCheck.version === 1);
  line("no other version published", (await registry.totalRoots()) === 2n);

  let replayRejected = false;
  try {
    await registry
      .connect(uploader)
      .publishRoot(fixture.businessDate, 2, "0x" + published2.root, "0x" + published2.manifestHash, published2.recordCount);
  } catch (e) {
    replayRejected = true;
  }
  line("replayed version is rejected", replayRejected && (await registry.totalRoots()) === 2n);

  let strangerRejected = false;
  try {
    await registry.connect(stranger).publishRoot(fixture.businessDate, 3, hre.ethers.ZeroHash, hre.ethers.ZeroHash, 1);
  } catch (e) {
    strangerRejected = true;
  }
  line("stranger cannot publish", strangerRejected && (await registry.totalRoots()) === 2n);

  // --- Recovery from an independent destination ---
  const copy = dest2.get(artifact.snapshotId);
  const storedManifest = JSON.parse(copy[MANIFEST_FILE].toString("utf8"));
  const recovered = await recoverSnapshot({
    envelope: copy[BACKUP_FILE].toString("utf8"),
    manifest: storedManifest,
    expectedManifestHash: published1.manifestHash,
    keyHex: fixture.keyHex,
    getOnChainRecord: (date, version) => registry.getRoot(date, version)
  });
  line(
    "encrypted backup recovers and matches the on-chain root",
    recovered.valid &&
      recovered.contentHashMatches &&
      recovered.decrypted &&
      recovered.merkleRootMatchesLocal &&
      recovered.onChain.rootMatches &&
      recovered.onChain.manifestHashMatches &&
      recovered.onChain.recordCountMatches &&
      recovered.onChain.snapshotIdentityMatches
  );
  line("manifest hash matches canonical manifest", manifestHash(storedManifest) === published1.manifestHash);

  const restoreTarget = new MemoryRestoreTarget();
  const restored = await restoreSnapshot({
    snapshotId: artifact.snapshotId,
    records: recovered.records,
    target: restoreTarget
  });
  line(
    "restored snapshot records validate",
    restored.restoreSucceeded && restored.postRestoreValid && restored.restoredCount === fixture.recordCount
  );

  // --- No plaintext customer data in storage ---
  const folder = path.join(dest1.dir, artifact.snapshotId);
  const files = fs.readdirSync(folder).sort();
  const envText = fs.readFileSync(path.join(folder, BACKUP_FILE), "utf8");
  line(
    "storage holds only manifest + encrypted envelope (no plaintext)",
    JSON.stringify(files) === JSON.stringify([BACKUP_FILE, MANIFEST_FILE].sort()) &&
      !envText.includes("customerId") &&
      !envText.includes("Records")
  );

  fs.rmSync(tmpRoot, { recursive: true, force: true });
  console.log("");
  console.log(process.exitCode ? "LOCAL FLOW: FAIL" : "LOCAL FLOW: PASS");
}

run().catch((e) => {
  console.error("LOCAL FLOW ERROR:", e.message || e);
  process.exitCode = 1;
});
