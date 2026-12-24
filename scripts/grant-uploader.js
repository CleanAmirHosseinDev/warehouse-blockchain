const hre = require("hardhat");

/**
 * Grants UPLOADER_ROLE to an additional operational publisher.
 * Must be run by the admin account (DEFAULT_ADMIN_ROLE).
 *
 *   ADMIN_PRIVATE_KEY=... npx hardhat run scripts/grant-uploader.js --network arbitrumSepolia
 *
 * Reads contract address from --contract or CONTRACT_ADDRESS, account from
 * --account or UPLOADER2_ADDRESS. The key is read from the environment only
 * and is never logged. Prefer a hardware wallet or multisig for the admin.
 */

const ARBITRUM_SEPOLIA_CHAIN_ID = 421614n;

function arg(name) {
  const i = process.argv.indexOf(`--${name}`);
  return i !== -1 && process.argv[i + 1] ? process.argv[i + 1] : undefined;
}

async function main() {
  const networkName = hre.network.name;
  const net = await hre.ethers.provider.getNetwork();
  if (networkName === "arbitrumSepolia") {
    if (net.chainId !== ARBITRUM_SEPOLIA_CHAIN_ID) throw new Error(`Chain ID mismatch: expected 421614, got ${net.chainId}`);
  } else if (networkName === "localhost" || networkName === "hardhat") {
    if (net.chainId !== 31337n) throw new Error(`Chain ID mismatch: expected 31337, got ${net.chainId}`);
  } else {
    throw new Error(`Refusing network ${networkName}: Phase 1 is Arbitrum Sepolia only`);
  }

  const contractAddress = arg("contract") || process.env.CONTRACT_ADDRESS || process.env.REGISTRY_ADDRESS;
  if (!contractAddress || !hre.ethers.isAddress(contractAddress)) throw new Error("contract address is required (--contract)");
  const account = arg("account") || process.env.UPLOADER2_ADDRESS;
  if (!account || !hre.ethers.isAddress(account)) throw new Error("account address is required (--account)");

  const adminKey = process.env.ADMIN_PRIVATE_KEY;
  if (!adminKey) throw new Error("ADMIN_PRIVATE_KEY env is required (admin account only; never commit it)");
  const provider = hre.ethers.provider;
  const signer = new hre.ethers.Wallet(adminKey, provider);

  const registry = await hre.ethers.getContractAt("DailyRootRegistry", contractAddress, signer);
  const admin = await registry.defaultAdmin();
  if ((await signer.getAddress()).toLowerCase() !== admin.toLowerCase()) {
    throw new Error("Signer is not the current default admin");
  }
  const uploaderRole = await registry.UPLOADER_ROLE();
  if (await registry.hasRole(uploaderRole, signer.address)) {
    throw new Error("Admin cannot hold UPLOADER_ROLE");
  }
  if (await registry.hasRole(uploaderRole, account)) {
    console.log("Account already has UPLOADER_ROLE:", account);
    return;
  }

  const tx = await registry.grantRole(uploaderRole, account);
  const receipt = await tx.wait();
  const ok = await registry.hasRole(uploaderRole, account);
  console.log("grantRole tx:", tx.hash, "status:", receipt.status, "hasRole:", ok);
  if (!ok || receipt.status !== 1) throw new Error("grantRole did not take effect");
}

main().catch((e) => {
  console.error(e.message || e);
  process.exitCode = 1;
});
