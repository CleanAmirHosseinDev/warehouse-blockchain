/**
 * One-command local flow (Anvil):
 * start Anvil -> deploy DailyRootRegistry -> build snapshot v1 -> publish ->
 * build proof -> verify locally and on-chain -> build corrected v2 -> publish ->
 * verify v2 and verify that v1 is still valid -> check unauthorized call fails.
 *
 * Synthetic data only. Requires `hardhat compile` first (npm run local:flow does it).
 */
const { spawn } = require("child_process");
const fs = require("fs");
const path = require("path");
const { ethers } = require("ethers");
const { buildSnapshot, createProof, verifyBundle, verifyOnChain } = require("../src/index");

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
  const artifactPath = path.join(
    __dirname,
    "..",
    "artifacts",
    "contracts",
    "DailyRootRegistry.sol",
    "DailyRootRegistry.json"
  );
  if (!fs.existsSync(artifactPath)) {
    throw new Error("Artifact not found. Run `npm run compile` (or `npm run local:flow`).");
  }
  const artifact = JSON.parse(fs.readFileSync(artifactPath, "utf8"));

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
    const stranger = wallet(provider, 2);
    const chainId = (await provider.getNetwork()).chainId;
    console.log("Anvil chainId:", chainId.toString());
    const adminAddress = await admin.getAddress();
    const uploaderAddress = await uploader.getAddress();
    const strangerAddress = await stranger.getAddress();
    console.log("Admin / deployer:", adminAddress);
    console.log("Uploader:", uploaderAddress);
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

    // --- Version 1 ---
    const v1 = buildSnapshot({ businessDate: BUSINESS_DATE, version: 1, records: makeRecords() });
    const publish1 = await registry
      .connect(uploader)
      .publishRoot(BUSINESS_DATE, 1, v1.root, v1.manifestHash, v1.manifest.recordCount);
    const receipt1 = await publish1.wait();
    console.log("publishRoot v1 tx:", publish1.hash, "gasUsed:", receipt1.gasUsed.toString());

    const proof1 = createProof(v1.manifest, {
      customerId: "0000000002",
      securitiesCode: "زعفران-درجه۱",
      warehouseCode: "WH-MSH-02"
    });
    const local1 = verifyBundle(proof1, {
      expectedRoot: v1.root,
      manifest: v1.manifest,
      expectedManifestHash: v1.manifestHash
    });
    line("v1 proof verifies locally", local1.valid);
    const onchain1 = await verifyOnChain(proof1, registry, {
      manifest: v1.manifest,
      expectedManifestHash: v1.manifestHash
    });
    line("v1 proof verifies against on-chain root", onchain1.valid, `root=${onchain1.onChainRoot.slice(0, 18)}...`);
    line("proof reveals only one leaf", proof1.leaf.customerId === "0000000002" && proof1.proof.length > 0 && proof1.manifest === undefined);

    const tampered = JSON.parse(JSON.stringify(proof1));
    tampered.leaf.assetQuantity = "13";
    const tamperedResult = verifyBundle(tampered, { expectedRoot: v1.root });
    line("tampered leaf is rejected", tamperedResult.valid === false);

    // --- Version 2 (correction) ---
    const v2 = buildSnapshot({ businessDate: BUSINESS_DATE, version: 2, records: makeRecords("1600") });
    const publish2 = await registry
      .connect(uploader)
      .publishRoot(BUSINESS_DATE, 2, v2.root, v2.manifestHash, v2.manifest.recordCount);
    const receipt2 = await publish2.wait();
    console.log("publishRoot v2 tx:", publish2.hash, "gasUsed:", receipt2.gasUsed.toString());

    const proof2 = createProof(v2.manifest, {
      customerId: "0000000001",
      securitiesCode: "SEC-GOLD-01",
      warehouseCode: "WH-TEH-01"
    });
    const onchain2 = await verifyOnChain(proof2, registry, {
      manifest: v2.manifest,
      expectedManifestHash: v2.manifestHash
    });
    line("v2 proof verifies against v2 on-chain root", onchain2.valid && proof2.version === 2);

    const oldRec = await registry.getRoot(BUSINESS_DATE, 1);
    const latestRec = await registry.getLatestRoot(BUSINESS_DATE);
    line(
      "v1 is kept and v2 is latest",
      oldRec.root === v1.root && oldRec.manifestHash === v1.manifestHash && latestRec.root === v2.root && (await registry.latestVersion(BUSINESS_DATE)) === 2n
    );

    // Proof from v1 still checks against the old on-chain root (v1).
    const oldProofCheck = await verifyOnChain(proof1, registry, {
      manifest: v1.manifest,
      expectedManifestHash: v1.manifestHash
    });
    line("older version v1 proof still verifies", oldProofCheck.valid && oldProofCheck.version === 1);

    let replayRejected = false;
    try {
      await registry
        .connect(uploader)
        .publishRoot(BUSINESS_DATE, 2, v2.root, v2.manifestHash, v2.manifest.recordCount);
    } catch (e) {
      replayRejected = true;
    }
    line(
      "replayed version is rejected",
      replayRejected &&
        (await registry.latestVersion(BUSINESS_DATE)) === 2n &&
        (await registry.totalRoots()) === 2n
    );

    let strangerRejected = false;
    try {
      await registry
        .connect(stranger)
        .publishRoot(BUSINESS_DATE, 3, v2.root, v2.manifestHash, v2.manifest.recordCount);
    } catch (e) {
      strangerRejected = true;
    }
    line(
      "stranger cannot publish",
      strangerRejected &&
        (await registry.latestVersion(BUSINESS_DATE)) === 2n &&
        (await registry.totalRoots()) === 2n
    );

    console.log("");
    console.log(process.exitCode ? "LOCAL FLOW: FAIL" : "LOCAL FLOW: PASS");
  } finally {
    provider.destroy();
    anvil.kill();
  }
}

run().catch((e) => {
  console.error("LOCAL FLOW ERROR:", e.message || e);
  process.exitCode = 1;
});
