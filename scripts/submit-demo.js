const hre = require("hardhat");
const { newSalt, buildCustomerPseudonym, buildSnapshotCommitment } = require("../src/commitment");

/**
 * End-to-end demo on a local/test network:
 * 1. deploy the registry
 * 2. build OFF-CHAIN salts + fake sample customer snapshots (TEST DATA ONLY)
 * 3. compute pseudonym + commitment hashes (schema V2: abi.encode + domain tags)
 * 4. submit only the hashes on-chain (single + batch)
 * 5. read back and verify (re-hash == on-chain commitment)
 *
 * NEVER use real customer data in this phase — fake values only.
 */
async function main() {
  const [deployer] = await hre.ethers.getSigners();
  console.log("Network:", hre.network.name, "| Signer:", deployer.address);

  const registry = await hre.ethers.deployContract("CustomerAssetRegistry");
  await registry.waitForDeployment();
  const registryAddress = await registry.getAddress();
  console.log("CustomerAssetRegistry deployed at:", registryAddress);

  const identitySalt = newSalt();
  const snapshotSalt = newSalt();

  const sampleCustomer = {
    nationalId: "0000000001",
    securitiesCode: "TEST-SEC-001",
    symbol: "TEST-GOLD",
    warehouseCode: "WH-100",
    totalAsset: "1500000.00",
    totalDebt: "300000.00",
    periodEnd: 20261201,
    version: 1
  };

  const pseudonym = buildCustomerPseudonym(identitySalt, sampleCustomer.nationalId);
  const commitment = buildSnapshotCommitment(snapshotSalt, sampleCustomer);

  console.log("\n--- OFF-CHAIN (kept in warehouse DB, NEVER uploaded) ---");
  console.log("identitySalt :", identitySalt);
  console.log("snapshotSalt :", snapshotSalt);
  console.log("sample data  :", JSON.stringify(sampleCustomer));

  console.log("\n--- ON-CHAIN (only these two hashes) ---");
  console.log("customerPseudonym:", pseudonym);
  console.log("dataCommitment   :", commitment);

  const tx = await registry.submitSnapshot(pseudonym, commitment, sampleCustomer.periodEnd, sampleCustomer.version);
  await tx.wait();
  console.log("\nsubmitSnapshot tx:", tx.hash);

  const snapshot = await registry.getLatestSnapshot(pseudonym);
  console.log("\n--- READ BACK FROM CHAIN ---");
  console.log("dataCommitment:", snapshot.dataCommitment);
  console.log("periodEnd     :", snapshot.periodEnd.toString());
  console.log("version       :", snapshot.version.toString());
  console.log("submittedAt   :", snapshot.submittedAt.toString());

  const match = snapshot.dataCommitment === commitment;
  console.log("\nVerification (off-chain re-hash == on-chain):", match ? "PASS" : "FAIL");
  if (!match) process.exitCode = 1;

  // Batch submission demo: two more synthetic records in one transaction.
  console.log("\n--- BATCH DEMO (2 synthetic records, one tx) ---");
  const batch = [2, 3].map((n) => {
    const idSalt = newSalt();
    const snapSalt = newSalt();
    const data = {
      nationalId: `000000000${n}`,
      securitiesCode: `TEST-SEC-00${n}`,
      symbol: "TEST-GOLD",
      warehouseCode: "WH-100",
      totalAsset: "100.00",
      totalDebt: "0.00",
      periodEnd: 20261201,
      version: 1
    };
    return {
      pseudonym: buildCustomerPseudonym(idSalt, data.nationalId),
      commitment: buildSnapshotCommitment(snapSalt, data),
      periodEnd: data.periodEnd,
      version: data.version
    };
  });

  const batchTx = await registry.submitSnapshotBatch(
    batch.map((b) => b.pseudonym),
    batch.map((b) => b.commitment),
    batch.map((b) => b.periodEnd),
    batch.map((b) => b.version)
  );
  await batchTx.wait();
  console.log("submitSnapshotBatch tx:", batchTx.hash);
  console.log("snapshotCount now:", (await registry.snapshotCount()).toString(), "(expected 3)");

  for (const b of batch) {
    const s = await registry.getLatestSnapshot(b.pseudonym);
    const ok = s.dataCommitment === b.commitment;
    console.log(`pseudonym ${b.pseudonym.slice(0, 18)}... verified:`, ok ? "PASS" : "FAIL");
    if (!ok) process.exitCode = 1;
  }
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});