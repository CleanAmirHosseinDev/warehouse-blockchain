/**
 * One-command local end-to-end flow (Anvil):
 * start Anvil -> deploy DailyRootRegistry -> build snapshot -> build Merkle
 * tree -> create manifest -> compress + AES-256-GCM encrypt backup -> store
 * in two independent destinations + one immutable copy -> verify stored
 * copies -> publish root + manifestHash -> read on-chain record -> verify
 * proof -> verify manifest -> retrieve backup from a destination -> decrypt
 * -> rebuild tree -> compare on-chain root -> restore snapshot -> verify
 * restored records. Then: v2 correction, old version kept, replay rejected,
 * stranger rejected, idempotent re-publish, tamper detection.
 *
 * Synthetic data only. Requires `hardhat compile` first (npm run local:flow does it).
 */
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { ethers } = require("ethers");
const {
  publishSnapshot,
  createProof,
  verifyBundle,
  verifyOnChain,
  recoverSnapshot,
  restoreSnapshot,
  MemoryRestoreTarget,
  newBackupKey,
  DirectoryDestination,
  manifestHash,
  MANIFEST_FILE,
  BACKUP_FILE
} = require("../src/index");

const PORT = Number(process.env.ANVIL_PORT || 8547);
const MNEMONIC = "test test test test test test test test test test test junk";
const BUSINESS_DATE = 20261201;

function wallet(provider, index) {
  return ethers.HDNodeWallet.fromPhrase(MNEMONIC, undefined, `m/44'/60'/0'/0/${index}`).connect(provider);
}

async function waitForRpc(provider, timeoutMs = 20000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      await provider.getBlockNumber();
      return;
    } catch (e) {
      await new Promise((r) => setTimeout(r, 250));
    }
  }
  throw new Error("Anvil did not start in time");
}

function makeRecords(assetQuantityOverride) {
  return [
    {
      customerId: "0000000001",
      securitiesCode: "SEC-GOLD-01",
      warehouseCode: "WH-TEH-01",
      assetQuantity: assetQuantityOverride ?? "1500",
      assetUnit: "GRAM",
      debtAmountRial: "300000000"
    },
    {
      customerId: "0000000002",
      securitiesCode: "زعفران-درجه۱",
      warehouseCode: "WH-MSH-02",
      assetQuantity: "12",
      assetUnit: "KILOGRAM",
      debtAmountRial: "0"
    },
    {
      customerId: "0000000003",
      securitiesCode: "SEC-PISTACHIO-07",
      warehouseCode: "WH-KRM-03",
      assetQuantity: "45",
      assetUnit: "BALE",
      debtAmountRial: "12500000"
    },
    {
      customerId: "0000000004",
      securitiesCode: "SEC-COPPER-02",
      warehouseCode: "WH-TEH-01",
      assetQuantity: "250000",
      assetUnit: "PIECE",
      debtAmountRial: "750000000"
    },
    {
      customerId: "0000000005",
      securitiesCode: "SEC-GOLD-01",
      warehouseCode: "WH-ESF-04",
      assetQuantity: "0",
      assetUnit: "GRAM",
      debtAmountRial: "4500000"
    }
  ];
}

function line(name, ok, extra = "") {
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${extra ? "  " + extra : ""}`);
  if (!ok) process.exitCode = 1;
}

async function run() {
  const artifactPath = path.join(__dirname, "..", "artifacts", "contracts", "DailyRootRegistry.sol", "DailyRootRegistry.json");
  if (!fs.existsSync(artifactPath)) {
    throw new Error("Artifact not found. Run `npm run compile` (or `npm run local:flow`).");
  }
  const artifact = JSON.parse(fs.readFileSync(artifactPath, "utf8"));
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "warehouse-flow-"));
  const dest1 = new DirectoryDestination({ name: "dest-1", dir: path.join(tmpRoot, "store-a") });
  const dest2 = new DirectoryDestination({ name: "dest-2", dir: path.join(tmpRoot, "store-b") });
  const immutable = new DirectoryDestination({ name: "immutable", dir: path.join(tmpRoot, "worm"), immutable: true });

  console.log(`Starting Anvil on 127.0.0.1:${PORT} ...`);
  const anvil = spawn("anvil", ["--port", String(PORT), "--silent"], { stdio: "ignore" });
  let anvilError = null;
  anvil.on("error", (e) => {
    anvilError = e;
  });

  const provider = new ethers.JsonRpcProvider(`http://127.0.0.1:${PORT}`, 31337, {
    staticNetwork: true,
    cacheTimeout: -1
  });

  try {
    await waitForRpc(provider);
    if (anvilError) throw anvilError;

    const admin = wallet(provider, 0);
    const uploader = wallet(provider, 1);
    const uploader2 = wallet(provider, 3);
    const stranger = wallet(provider, 2);
    const chainId = (await provider.getNetwork()).chainId;
    console.log("Anvil chainId:", chainId.toString());
    const adminAddress = await admin.getAddress();
    const uploaderAddress = await uploader.getAddress();
    const uploader2Address = await uploader2.getAddress();
    const strangerAddress = await stranger.getAddress();
    console.log("Admin / deployer:", adminAddress);
    console.log("Uploader 1:", uploaderAddress);
    console.log("Uploader 2:", uploader2Address);
    console.log("Stranger:", strangerAddress);

    const factory = new ethers.ContractFactory(artifact.abi, artifact.bytecode, admin);
    const registry = await factory.deploy(adminAddress, uploaderAddress, 0);
    await registry.waitForDeployment();
    const address = await registry.getAddress();
    console.log("DailyRootRegistry deployed at:", address);

    const hasAdminRole = await registry.hasRole(await registry.DEFAULT_ADMIN_ROLE(), adminAddress);
    const adminHasUploader = await registry.hasRole(await registry.UPLOADER_ROLE(), adminAddress);
    const uploaderHasAdmin = await registry.hasRole(await registry.DEFAULT_ADMIN_ROLE(), uploaderAddress);
    const uploaderHasUploader = await registry.hasRole(await registry.UPLOADER_ROLE(), uploaderAddress);
    line("roles separated at deployment", hasAdminRole && !adminHasUploader && !uploaderHasAdmin && uploaderHasUploader);

    // Admin grants the second operational publisher.
    await (await registry.connect(admin).grantRole(await registry.UPLOADER_ROLE(), uploader2Address)).wait();
    line("admin granted second publisher", await registry.hasRole(await registry.UPLOADER_ROLE(), uploader2Address));

    const keyHex = newBackupKey();

    // --- Version 1: full workflow ---
    const published1 = await publishSnapshot({
      businessDate: BUSINESS_DATE,
      version: 1,
      records: makeRecords(),
      keyHex,
      destinations: [dest1, dest2],
      immutableDestination: immutable,
      registry,
      signer: uploader
    });
    console.log("publishRoot v1 tx:", published1.txHash, "gasUsed:", published1.receipt.gasUsed.toString());
    line("v1 backups stored and verified in 3 copies", published1.verified.length === 3 && published1.status === "published");

    const onChain1 = await registry.getRoot(BUSINESS_DATE, 1);
    line(
      "on-chain record matches manifest and publisher",
      onChain1.root === published1.root &&
        onChain1.manifestHash === published1.manifestHash &&
        onChain1.recordCount === BigInt(published1.recordCount) &&
        onChain1.publisher.toLowerCase() === uploaderAddress.toLowerCase()
    );

    // Proof verification for one customer.
    const proof1 = createProof(published1.data, {
      customerId: "0000000002",
      securitiesCode: "زعفران-درجه۱",
      warehouseCode: "WH-MSH-02"
    });
    const local1 = verifyBundle(proof1, {
      expectedRoot: published1.root,
      manifest: published1.manifest,
      expectedManifestHash: published1.manifestHash
    });
    line("v1 proof verifies locally", local1.valid);
    const onchain1 = await verifyOnChain(proof1, registry, {
      manifest: published1.manifest,
      expectedManifestHash: published1.manifestHash
    });
    line("v1 proof verifies against on-chain root", onchain1.valid, `root=${onchain1.onChainRoot.slice(0, 18)}...`);
    line("proof reveals only one leaf", proof1.leaf.customerId === "0000000002" && proof1.proof.length > 0 && proof1.data === undefined);

    const tampered = JSON.parse(JSON.stringify(proof1));
    tampered.leaf.assetQuantity = "13";
    line("tampered leaf is rejected", verifyBundle(tampered, { expectedRoot: published1.root }).valid === false);

    // Recovery from an independent destination: retrieve -> verify hash ->
    // decrypt -> rebuild tree -> compare chain -> restore -> validate.
    const copy = dest2.get(published1.snapshotId);
    const storedManifest = JSON.parse(copy[MANIFEST_FILE].toString("utf8"));
    const storedBackup = copy[BACKUP_FILE].toString("utf8");
    const recovered = await recoverSnapshot({
      envelope: storedBackup,
      manifest: storedManifest,
      expectedManifestHash: published1.manifestHash,
      keyHex,
      getOnChainRecord: (date, version) => registry.getRoot(date, version)
    });
    line(
      "encrypted backup recovers and matches on-chain root",
      recovered.valid &&
        recovered.encryptedBackupHashMatches &&
        recovered.decrypted &&
        recovered.merkleRootMatchesLocal &&
        recovered.onChain.rootMatches &&
        recovered.onChain.manifestHashMatches &&
        recovered.onChain.recordCountMatches &&
        recovered.onChain.snapshotIdentityMatches
    );
    line(
      "manifest hash matches canonical manifest",
      manifestHash(storedManifest) === published1.manifestHash
    );

    const restoreTarget = new MemoryRestoreTarget();
    const restored = await restoreSnapshot({
      snapshotId: published1.snapshotId,
      records: recovered.records,
      target: restoreTarget
    });
    line("restored snapshot records validate", restored.restoreSucceeded && restored.postRestoreValid && restored.restoredCount === 5);

    // Re-publish the same version: idempotent, no new transaction.
    const again = await publishSnapshot({
      businessDate: BUSINESS_DATE,
      version: 1,
      records: makeRecords(),
      keyHex,
      destinations: [dest1, dest2],
      immutableDestination: immutable,
      registry,
      signer: uploader
    });
    line("duplicate submission is idempotent", again.status === "already-published" && again.txHash === null);

    // --- Version 2 (correction), published by the second operator ---
    const published2 = await publishSnapshot({
      businessDate: BUSINESS_DATE,
      version: 2,
      records: makeRecords("1600"),
      keyHex,
      destinations: [dest1, dest2],
      immutableDestination: immutable,
      registry,
      signer: uploader2
    });
    console.log("publishRoot v2 tx:", published2.txHash, "gasUsed:", published2.receipt.gasUsed.toString());
    const proof2 = createProof(published2.data, {
      customerId: "0000000001",
      securitiesCode: "SEC-GOLD-01",
      warehouseCode: "WH-TEH-01"
    });
    const onchain2 = await verifyOnChain(proof2, registry, {
      manifest: published2.manifest,
      expectedManifestHash: published2.manifestHash
    });
    line("v2 proof verifies against v2 on-chain root", onchain2.valid && proof2.version === 2);

    const oldRec = await registry.getRoot(BUSINESS_DATE, 1);
    const latestRec = await registry.getLatestRoot(BUSINESS_DATE);
    line(
      "v1 is kept and v2 is latest",
      oldRec.root === published1.root &&
        oldRec.manifestHash === published1.manifestHash &&
        latestRec.root === published2.root &&
        (await registry.latestVersion(BUSINESS_DATE)) === 2n
    );

    const oldProofCheck = await verifyOnChain(proof1, registry, {
      manifest: published1.manifest,
      expectedManifestHash: published1.manifestHash
    });
    line("older version v1 proof still verifies", oldProofCheck.valid && oldProofCheck.version === 1);

    line("no other version of v1 published", (await registry.totalRoots()) === 2n);

    let replayRejected = false;
    try {
      await registry.connect(uploader).publishRoot(BUSINESS_DATE, 2, published2.root, published2.manifestHash, published2.recordCount);
    } catch (e) {
      replayRejected = true;
    }
    line("replayed version is rejected", replayRejected && (await registry.totalRoots()) === 2n);

    let strangerRejected = false;
    try {
      await registry.connect(stranger).publishRoot(BUSINESS_DATE, 3, published2.root, published2.manifestHash, published2.recordCount);
    } catch (e) {
      strangerRejected = true;
    }
    line("stranger cannot publish", strangerRejected && (await registry.totalRoots()) === 2n);

    console.log("");
    console.log(process.exitCode ? "LOCAL FLOW: FAIL" : "LOCAL FLOW: PASS");
  } finally {
    provider.destroy();
    anvil.kill();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
}

run().catch((e) => {
  console.error("LOCAL FLOW ERROR:", e.message || e);
  process.exitCode = 1;
});
