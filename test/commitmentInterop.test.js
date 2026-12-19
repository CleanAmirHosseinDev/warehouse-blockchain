const { expect } = require("chai");
const { ethers } = require("hardhat");
const {
  newSalt,
  buildCustomerPseudonym,
  buildSnapshotCommitment,
  normalizeAmount,
  PSEUDONYM_DOMAIN,
  SNAPSHOT_DOMAIN
} = require("../src/commitment");

/**
 * Proves the off-chain (JavaScript) and on-chain-capable (Solidity) implementations of
 * the commitment encoding spec produce IDENTICAL hashes for identical inputs.
 * This is the guard against encoding drift (field order, types, domain tags, scaling).
 */
describe("commitment encoding: JavaScript <-> Solidity interop", function () {
  async function fixture() {
    const hasher = await ethers.deployContract("CommitmentHasher");
    await hasher.waitForDeployment();
    return { hasher };
  }

  it("exposes identical domain tags", async function () {
    const { hasher } = await fixture();
    expect(await hasher.PSEUDONYM_DOMAIN()).to.equal(PSEUDONYM_DOMAIN);
    expect(await hasher.SNAPSHOT_DOMAIN()).to.equal(SNAPSHOT_DOMAIN);
  });

  it("produces identical pseudonyms in JavaScript and Solidity", async function () {
    const { hasher } = await fixture();
    const salt = newSalt();
    const nationalId = "0000000001";

    const js = buildCustomerPseudonym(salt, nationalId);
    const solidity = await hasher.hashCustomerPseudonym(salt, nationalId);

    expect(solidity).to.equal(js);
  });

  it("produces identical snapshot commitments in JavaScript and Solidity", async function () {
    const { hasher } = await fixture();
    const cases = [
      {
        name: "full record",
        data: {
          nationalId: "0000000001",
          securitiesCode: "SEC-1",
          symbol: "SYM-1",
          warehouseCode: "WH-1",
          totalAsset: "1000.50",
          totalDebt: "200.25",
          periodEnd: 20261201,
          version: 1
        }
      },
      {
        name: "empty optional fields",
        data: {
          nationalId: "0000000002",
          totalAsset: "0",
          totalDebt: "0",
          periodEnd: 20261231,
          version: 7
        }
      },
      {
        name: "large amounts with 6 decimals",
        data: {
          nationalId: "0000000003",
          securitiesCode: "SEC-3",
          symbol: "SYM-3",
          warehouseCode: "WH-3",
          totalAsset: "1234567890123.000001",
          totalDebt: "0.000001",
          periodEnd: 20270228,
          version: 42
        }
      },
      {
        name: "zero amounts",
        data: {
          nationalId: "0000000004",
          securitiesCode: "",
          symbol: "",
          warehouseCode: "",
          totalAsset: "0",
          totalDebt: "0",
          periodEnd: 19700101,
          version: 1
        }
      }
    ];

    for (const testCase of cases) {
      const salt = newSalt();
      const js = buildSnapshotCommitment(salt, testCase.data);
      const solidity = await hasher.hashSnapshot(
        salt,
        testCase.data.nationalId,
        testCase.data.securitiesCode ?? "",
        testCase.data.symbol ?? "",
        testCase.data.warehouseCode ?? "",
        normalizeAmount(testCase.data.totalAsset ?? "0"),
        normalizeAmount(testCase.data.totalDebt ?? "0"),
        testCase.data.periodEnd,
        testCase.data.version ?? 1
      );
      expect(solidity, testCase.name).to.equal(js, testCase.name);
    }
  });

  it("is deterministic across repeated invocations in both languages", async function () {
    const { hasher } = await fixture();
    const salt = newSalt();
    const data = {
      nationalId: "0000000005",
      securitiesCode: "SEC-5",
      symbol: "SYM-5",
      warehouseCode: "WH-5",
      totalAsset: "10.00",
      totalDebt: "1.00",
      periodEnd: 20261201,
      version: 1
    };

    const jsResults = new Set();
    for (let i = 0; i < 5; i++) jsResults.add(buildSnapshotCommitment(salt, data));
    expect(jsResults.size).to.equal(1);

    const solidityResults = new Set();
    for (let i = 0; i < 5; i++) {
      solidityResults.add(
        await hasher.hashSnapshot(
          salt,
          data.nationalId,
          data.securitiesCode,
          data.symbol,
          data.warehouseCode,
          normalizeAmount(data.totalAsset),
          normalizeAmount(data.totalDebt),
          data.periodEnd,
          data.version
        )
      );
    }
    expect(solidityResults.size).to.equal(1);
    expect([...solidityResults][0]).to.equal([...jsResults][0]);
  });

  it("end-to-end: commitment submitted via the registry verifies against the Solidity reference hash", async function () {
    const [/* admin */, uploader] = await ethers.getSigners();
    const registry = await ethers.deployContract("CustomerAssetRegistry");
    const hasher = await ethers.deployContract("CommitmentHasher");
    await registry.waitForDeployment();
    await hasher.waitForDeployment();
    await registry.grantRole(await registry.UPLOADER_ROLE(), uploader.address);

    const identitySalt = newSalt();
    const snapshotSalt = newSalt();
    const data = {
      nationalId: "0000000006",
      securitiesCode: "SEC-6",
      symbol: "SYM-6",
      warehouseCode: "WH-6",
      totalAsset: "500.25",
      totalDebt: "0.00",
      periodEnd: 20261201,
      version: 1
    };

    const pseudonym = buildCustomerPseudonym(identitySalt, data.nationalId);
    const commitment = buildSnapshotCommitment(snapshotSalt, data);
    await registry.connect(uploader).submitSnapshot(pseudonym, commitment, data.periodEnd, data.version);

    const stored = await registry.getLatestSnapshot(pseudonym);

    // A verifier holding the salts recomputes with the Solidity reference implementation:
    const solidityPseudonym = await hasher.hashCustomerPseudonym(identitySalt, data.nationalId);
    const solidityCommitment = await hasher.hashSnapshot(
      snapshotSalt,
      data.nationalId,
      data.securitiesCode,
      data.symbol,
      data.warehouseCode,
      normalizeAmount(data.totalAsset),
      normalizeAmount(data.totalDebt),
      data.periodEnd,
      data.version
    );

    expect(solidityPseudonym).to.equal(pseudonym);
    expect(solidityCommitment).to.equal(stored.dataCommitment);
  });
});