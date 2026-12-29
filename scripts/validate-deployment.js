const hre = require("hardhat");

/**
 * Read-only deployment validation (no transactions).
 *
 *   CONTRACT_ADDRESS=0x... ADMIN_ADDRESS=0x... UPLOADER_ADDRESS=0x... \
 *   UPLOADER2_ADDRESS=0x... npm run validate:deploy -- --network arbitrumSepolia
 *
 * Optional: --date 20261201 --version 1 reads back a published snapshot.
 * Checks: chain ID, deployed bytecode, admin role, publisher roles and
 * separation of duties, and optional on-chain snapshot record.
 */

const ARBITRUM_SEPOLIA_CHAIN_ID = 421614n;

function arg(name) {
  const i = process.argv.indexOf(`--${name}`);
  return i !== -1 && process.argv[i + 1] ? process.argv[i + 1] : undefined;
}

async function main() {
  const networkName = hre.network.name;
  const net = await hre.ethers.provider.getNetwork();
  const expected = networkName === "arbitrumSepolia" ? ARBITRUM_SEPOLIA_CHAIN_ID : 31337n;
  if ((networkName === "arbitrumSepolia" || networkName === "localhost" || networkName === "hardhat") && net.chainId !== expected) {
    throw new Error(`Chain ID mismatch: expected ${expected}, got ${net.chainId}`);
  }
  if (networkName !== "arbitrumSepolia" && networkName !== "localhost" && networkName !== "hardhat") {
    throw new Error(`Refusing network ${networkName}: Phase 1 is Arbitrum Sepolia only`);
  }

  const address = arg("contract") || process.env.CONTRACT_ADDRESS;
  const admin = arg("admin") || process.env.ADMIN_ADDRESS;
  const uploader = arg("uploader") || process.env.UPLOADER_ADDRESS;
  const uploader2 = arg("uploader2") || process.env.UPLOADER2_ADDRESS;
  if (!address || !hre.ethers.isAddress(address)) throw new Error("CONTRACT_ADDRESS is required");
  if (!admin || !hre.ethers.isAddress(admin)) throw new Error("ADMIN_ADDRESS is required");
  if (!uploader || !hre.ethers.isAddress(uploader)) throw new Error("UPLOADER_ADDRESS is required");

  console.log("Network:", networkName, "chainId:", net.chainId.toString());
  console.log("Contract:", address);

  const code = await hre.ethers.provider.getCode(address);
  const codeOk = Boolean(code && code !== "0x");
  console.log("Bytecode exists:", codeOk, `(${(code.length - 2) / 2} bytes)`);

  const registry = await hre.ethers.getContractAt("DailyRootRegistry", address);
  const ADMIN_ROLE = await registry.DEFAULT_ADMIN_ROLE();
  const UPLOADER_ROLE = await registry.UPLOADER_ROLE();
  const defaultAdmin = await registry.defaultAdmin();

  const checks = {
    bytecodeExists: codeOk,
    defaultAdminMatches: defaultAdmin.toLowerCase() === admin.toLowerCase(),
    adminHasAdminRole: await registry.hasRole(ADMIN_ROLE, admin),
    adminHasNoUploaderRole: !(await registry.hasRole(UPLOADER_ROLE, admin)),
    uploaderHasUploaderRole: await registry.hasRole(UPLOADER_ROLE, uploader),
    uploaderHasNoAdminRole: !(await registry.hasRole(ADMIN_ROLE, uploader))
  };
  if (uploader2) {
    checks.uploader2HasUploaderRole = await registry.hasRole(UPLOADER_ROLE, uploader2);
    checks.uploader2HasNoAdminRole = !(await registry.hasRole(ADMIN_ROLE, uploader2));
  }
  for (const [name, ok] of Object.entries(checks)) console.log(`${ok ? "PASS" : "FAIL"}  ${name}`);

  const date = Number(arg("date"));
  if (date) {
    const version = Number(arg("version") || "1");
    const rec = await registry.getRoot(date, version);
    console.log("Snapshot record:", {
      businessDate: date,
      version,
      root: rec.root,
      manifestHash: rec.manifestHash,
      recordCount: rec.recordCount.toString(),
      publishedAt: rec.publishedAt.toString(),
      publisher: rec.publisher
    });
    await registry.verifyProof(date, version, rec.root, [], []); // read-only call must not revert
  }

  const failed = Object.entries(checks).filter(([, ok]) => !ok).map(([name]) => name);
  if (failed.length > 0) throw new Error(`Deployment validation failed: ${failed.join(", ")}`);
  console.log("DEPLOYMENT VALIDATION: PASS");
}

main().catch((e) => {
  console.error(e.message || e);
  process.exitCode = 1;
});
