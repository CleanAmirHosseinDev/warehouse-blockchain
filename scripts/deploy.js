const hre = require("hardhat");

async function main() {
  const [deployer] = await hre.ethers.getSigners();
  console.log("Network:", hre.network.name);
  console.log("Deployer:", deployer.address);

  const registry = await hre.ethers.deployContract("CustomerAssetRegistry");
  await registry.waitForDeployment();

  const address = await registry.getAddress();
  console.log("CustomerAssetRegistry deployed to:", address);
  console.log("");
  console.log("Record this address + network name. Queries/verification use it.");
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
