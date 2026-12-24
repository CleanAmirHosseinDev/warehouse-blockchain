const hre = require("hardhat");

/**
 * Phase 1 deployment script.
 *
 * Target: Arbitrum Sepolia (chainId 421614) ONLY.
 * Localhost (chainId 31337) is allowed for a local rehearsal.
 * The script validates the network name and the real chainId from the RPC
 * before it sends any transaction.
 */

const ARBITRUM_SEPOLIA_CHAIN_ID = 421614n;
const LOCAL_CHAIN_ID = 31337n;

function requiredEnv(name) {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is required (see .env.example)`);
  return value;
}

function explorerBase(networkName, chainId) {
  if (networkName === "arbitrumSepolia") return "https://sepolia.arbiscan.io";
  if (chainId === LOCAL_CHAIN_ID) return null;
  return null;
}

async function main() {
  const networkName = hre.network.name;
  if (networkName !== "arbitrumSepolia" && networkName !== "localhost" && networkName !== "hardhat") {
    throw new Error(`Phase 1 deployment target is Arbitrum Sepolia only. Refusing network: ${networkName}`);
  }

  const provider = hre.ethers.provider;
  const net = await provider.getNetwork();
  const chainId = net.chainId;
  console.log("Network:", networkName, "chainId:", chainId.toString());

  if (networkName === "arbitrumSepolia") {
    if (chainId !== ARBITRUM_SEPOLIA_CHAIN_ID) {
      throw new Error(`Chain ID mismatch: expected 421614 for Arbitrum Sepolia, got ${chainId}`);
    }
    if (!process.env.ARBITRUM_SEPOLIA_RPC_URL || !process.env.ARBITRUM_SEPOLIA_RPC_URL.includes("sepolia-rollup.arbitrum.io/rpc")) {
      console.warn("WARNING: ARBITRUM_SEPOLIA_RPC_URL is not the documented public Arbitrum Sepolia endpoint.");
    }
  } else if (chainId !== LOCAL_CHAIN_ID) {
    throw new Error(`Local network must have chainId 31337, got ${chainId}`);
  }

  const [deployer] = await hre.ethers.getSigners();
  if (!deployer) throw new Error("No deployer signer. Set DEPLOYER_PRIVATE_KEY in .env.");

  const admin = requiredEnv("ADMIN_ADDRESS");
  const uploader = requiredEnv("UPLOADER_ADDRESS");
  if (!hre.ethers.isAddress(admin)) throw new Error("ADMIN_ADDRESS is not a valid address");
  if (!hre.ethers.isAddress(uploader)) throw new Error("UPLOADER_ADDRESS is not a valid address");
  if (admin.toLowerCase() === uploader.toLowerCase()) {
    throw new Error("ADMIN_ADDRESS and UPLOADER_ADDRESS must be different accounts");
  }

  const delayRaw = process.env.ADMIN_TRANSFER_DELAY || "172800";
  const delay = Number(delayRaw);
  if (!Number.isInteger(delay) || delay < 0 || delay > 0xffffffffffff) {
    throw new Error("ADMIN_TRANSFER_DELAY must be a non-negative integer (seconds)");
  }

  console.log("Deployer (pays gas, gets no role):", deployer.address);
  console.log("Admin (DEFAULT_ADMIN_ROLE):", admin);
  console.log("Uploader 1 (UPLOADER_ROLE):", uploader);
  if (process.env.UPLOADER2_ADDRESS) {
    console.log("Uploader 2 (to be granted by admin after deploy):", process.env.UPLOADER2_ADDRESS);
  }
  console.log("Admin transfer delay (seconds):", delay);

  const registry = await hre.ethers.deployContract("DailyRootRegistry", [admin, uploader, delay]);
  await registry.waitForDeployment();
  const address = await registry.getAddress();
  const deploymentTx = registry.deploymentTransaction();

  // Post-deploy checks: bytecode, roles and separation of duties.
  const code = await provider.getCode(address);
  if (!code || code === "0x") throw new Error("Deployed bytecode not found at the contract address");

  const ADMIN_ROLE = await registry.DEFAULT_ADMIN_ROLE();
  const UPLOADER_ROLE = await registry.UPLOADER_ROLE();
  const checks = {
    defaultAdmin: (await registry.defaultAdmin()).toLowerCase() === admin.toLowerCase(),
    adminHasAdminRole: await registry.hasRole(ADMIN_ROLE, admin),
    adminHasNoUploaderRole: !(await registry.hasRole(UPLOADER_ROLE, admin)),
    uploaderHasUploaderRole: await registry.hasRole(UPLOADER_ROLE, uploader),
    uploaderHasNoAdminRole: !(await registry.hasRole(ADMIN_ROLE, uploader)),
    deployerHasNoRole:
      !(await registry.hasRole(ADMIN_ROLE, deployer.address)) && !(await registry.hasRole(UPLOADER_ROLE, deployer.address))
  };
  const failed = Object.entries(checks).filter(([, ok]) => !ok).map(([name]) => name);
  if (failed.length > 0) {
    throw new Error(`Post-deploy role check failed: ${failed.join(", ")}`);
  }

  const base = explorerBase(networkName, chainId);
  console.log("");
  console.log("DailyRootRegistry deployed to:", address);
  console.log("Deployment tx:", deploymentTx ? deploymentTx.hash : "(unknown)");
  if (base) console.log(`Explorer: ${base}/address/${address}`);
  if (base && deploymentTx) console.log(`Transaction: ${base}/tx/${deploymentTx.hash}`);
  console.log("Post-deploy role checks: PASS", checks);
  console.log("");
  console.log("Verify source on the block explorer:");
  console.log(`  npx hardhat verify --network ${networkName} ${address} "${admin}" "${uploader}" ${delay}`);
  console.log("");
  if (process.env.UPLOADER2_ADDRESS) {
    console.log("Grant the second publisher role (run by the admin account):");
    console.log(`  ADMIN_PRIVATE_KEY=... npm run grant-uploader -- --network ${networkName} --contract ${address} --account ${process.env.UPLOADER2_ADDRESS}`);
    console.log("");
  }
  console.log("Next: run the read-only deployment checks with npm run validate:deploy.");
  console.log("Do not deploy to mainnet. Do not put real data on testnet.");
}

main().catch((error) => {
  console.error(error.message || error);
  process.exitCode = 1;
});
