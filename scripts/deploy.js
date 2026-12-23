const hre = require("hardhat");

function requiredEnv(name) {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is required (see .env.example)`);
  return value;
}

async function main() {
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
  if (!Number.isInteger(delay) || delay < 0) throw new Error("ADMIN_TRANSFER_DELAY must be a non-negative integer (seconds)");

  console.log("Network:", hre.network.name);
  console.log("Deployer (pays gas, gets no role):", deployer.address);
  console.log("Admin (DEFAULT_ADMIN_ROLE):", admin);
  console.log("Uploader (UPLOADER_ROLE):", uploader);
  console.log("Admin transfer delay (seconds):", delay);

  const registry = await hre.ethers.deployContract("DailyRootRegistry", [admin, uploader, delay]);
  await registry.waitForDeployment();
  const address = await registry.getAddress();

  console.log("");
  console.log("DailyRootRegistry deployed to:", address);
  console.log("");
  console.log("Verify source on the block explorer:");
  console.log(
    `  npx hardhat verify --network ${hre.network.name} ${address} "${admin}" "${uploader}" ${delay}`
  );
  console.log("");
  console.log("Never deploy to mainnet without explicit approval. Do not put real data on testnet.");
}

main().catch((error) => {
  console.error(error.message || error);
  process.exitCode = 1;
});
