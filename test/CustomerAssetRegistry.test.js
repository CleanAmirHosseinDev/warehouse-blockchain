const { expect } = require("chai");
const { ethers } = require("hardhat");
const { newSalt, buildCustomerPseudonym, buildSnapshotCommitment } = require("../src/commitment");

describe("CustomerAssetRegistry", function () {
  async function deployFixture() {
    const [admin, uploader, stranger] = await ethers.getSigners();
    const registry = await ethers.deployContract("CustomerAssetRegistry");
    await registry.waitForDeployment();
    const UPLOADER_ROLE = await registry.UPLOADER_ROLE();
    await registry.grantRole(UPLOADER_ROLE, uploader.address);
    return { registry, admin, uploader, stranger, UPLOADER_ROLE };
  }

  // Build a pseudonym/commitment pair from explicit salts (for round-trip tests).
  function snapshotWithSalts(salts, overrides = {}) {
    const data = {
      nationalId: "0000000001",
      securitiesCode: "SEC-1",
      symbol: "SYM-1",
      warehouseCode: "WH-1",
      totalAsset: "1000.50",
      totalDebt: "200.25",
      periodEnd: 20261201,
      version: 1,
      ...overrides
    };
    return {
      data,
      pseudonym: buildCustomerPseudonym(salts.identity, data.nationalId),
      commitment: buildSnapshotCommitment(salts.snapshot, data)
    };
  }

  // Unique per call (counter-seeded) so tests never collide on duplicate/version checks.
  let uniqueCounter = 0;
  const anyPseudonym = () => ethers.keccak256(ethers.toUtf8Bytes(`pseudonym-${uniqueCounter++}`));
  const anyCommitment = () => ethers.keccak256(ethers.toUtf8Bytes(`commitment-${uniqueCounter++}`));

  describe("deployment & roles", function () {
    it("grants admin and uploader roles to the deployer", async function () {
      const { registry, admin, UPLOADER_ROLE } = await deployFixture();
      expect(await registry.hasRole(UPLOADER_ROLE, admin.address)).to.equal(true);
      expect(await registry.hasRole(await registry.DEFAULT_ADMIN_ROLE(), admin.address)).to.equal(true);
    });

    it("starts with snapshotCount = 0", async function () {
      const { registry } = await deployFixture();
      expect(await registry.snapshotCount()).to.equal(0n);
    });

    it("lets admin grant UPLOADER_ROLE to a new account and revoke it", async function () {
      const { registry, admin, stranger, UPLOADER_ROLE } = await deployFixture();
      const p = anyPseudonym();
      const c = anyCommitment();

      await registry.connect(admin).grantRole(UPLOADER_ROLE, stranger.address);
      expect(await registry.hasRole(UPLOADER_ROLE, stranger.address)).to.equal(true);
      await registry.connect(stranger).submitSnapshot(p, c, 20261201, 1);

      await registry.connect(admin).revokeRole(UPLOADER_ROLE, stranger.address);
      expect(await registry.hasRole(UPLOADER_ROLE, stranger.address)).to.equal(false);
      await expect(
        registry.connect(stranger).submitSnapshot(anyPseudonym(), anyCommitment(), 20261201, 1)
      ).to.be.revertedWithCustomError(registry, "AccessControlUnauthorizedAccount");
    });

    it("rejects submissions from accounts without UPLOADER_ROLE", async function () {
      const { registry, stranger } = await deployFixture();
      await expect(
        registry.connect(stranger).submitSnapshot(anyPseudonym(), anyCommitment(), 20261201, 1)
      ).to.be.revertedWithCustomError(registry, "AccessControlUnauthorizedAccount");
    });

    it("rejects batch submissions from accounts without UPLOADER_ROLE", async function () {
      const { registry, stranger } = await deployFixture();
      await expect(
        registry
          .connect(stranger)
          .submitSnapshotBatch([anyPseudonym()], [anyCommitment()], [20261201], [1])
      ).to.be.revertedWithCustomError(registry, "AccessControlUnauthorizedAccount");
    });
  });

  describe("submitSnapshot validation", function () {
    it("stores a valid snapshot, emits the event, and is retrievable", async function () {
      const { registry, uploader } = await deployFixture();
      const { data, pseudonym, commitment } = snapshotWithSalts({ identity: newSalt(), snapshot: newSalt() });

      await expect(registry.connect(uploader).submitSnapshot(pseudonym, commitment, data.periodEnd, data.version))
        .to.emit(registry, "SnapshotSubmitted")
        .withArgs(pseudonym, commitment, data.periodEnd, data.version, (v) => v > 0n, 1n);

      const snapshot = await registry.getLatestSnapshot(pseudonym);
      expect(snapshot.dataCommitment).to.equal(commitment);
      expect(snapshot.periodEnd).to.equal(BigInt(data.periodEnd));
      expect(snapshot.version).to.equal(BigInt(data.version));
      expect(snapshot.submittedAt).to.be.greaterThan(0n);
      expect(await registry.snapshotCount()).to.equal(1n);
    });

    it("rejects zero pseudonym", async function () {
      const { registry } = await deployFixture();
      await expect(
        registry.submitSnapshot(ethers.ZeroHash, anyCommitment(), 20261201, 1)
      ).to.be.revertedWithCustomError(registry, "ZeroPseudonym");
    });

    it("rejects zero commitment", async function () {
      const { registry } = await deployFixture();
      await expect(registry.submitSnapshot(anyPseudonym(), ethers.ZeroHash, 20261201, 1))
        .to.be.revertedWithCustomError(registry, "ZeroCommitment");
    });

    it("rejects malformed periodEnd values", async function () {
      const { registry } = await deployFixture();
      const p = anyPseudonym();
      const c = anyCommitment();
      for (const bad of [0, 19691231, 21000101, 20261301, 20260230, 20260229, 20260431, 20261200]) {
        await expect(registry.submitSnapshot(p, c, bad, 1))
          .to.be.revertedWithCustomError(registry, "InvalidPeriodEnd")
          .withArgs(bad);
      }
    });

    it("accepts boundary and leap-day periods", async function () {
      const { registry } = await deployFixture();
      const cases = [19700101, 20991231, 20280229, 20261201];
      for (const period of cases) {
        await registry.submitSnapshot(anyPseudonym(), anyCommitment(), period, 1);
      }
      expect(await registry.snapshotCount()).to.equal(BigInt(cases.length));
    });

    it("rejects version 0", async function () {
      const { registry } = await deployFixture();
      await expect(registry.submitSnapshot(anyPseudonym(), anyCommitment(), 20261201, 0))
        .to.be.revertedWithCustomError(registry, "InvalidVersion")
        .withArgs(0);
    });

    it("rejects version downgrade (v2 then v1)", async function () {
      const { registry } = await deployFixture();
      const p = anyPseudonym();
      await registry.submitSnapshot(p, anyCommitment(), 20261201, 2);
      await expect(registry.submitSnapshot(p, anyCommitment(), 20261231, 1))
        .to.be.revertedWithCustomError(registry, "VersionNotIncreasing")
        .withArgs(2, 1);
    });

    it("rejects re-submission of the same version", async function () {
      const { registry } = await deployFixture();
      const p = anyPseudonym();
      await registry.submitSnapshot(p, anyCommitment(), 20261201, 1);
      await expect(registry.submitSnapshot(p, anyCommitment(), 20261201, 1))
        .to.be.revertedWithCustomError(registry, "VersionNotIncreasing")
        .withArgs(1, 1);
    });

    it("rejects a duplicate commitment even with a higher version", async function () {
      const { registry } = await deployFixture();
      const p = anyPseudonym();
      const c = anyCommitment();
      await registry.submitSnapshot(p, c, 20261201, 1);
      await expect(registry.submitSnapshot(p, c, 20261231, 2))
        .to.be.revertedWithCustomError(registry, "DuplicateCommitment")
        .withArgs(c);
    });

    it("overwrites with a strictly newer version", async function () {
      const { registry } = await deployFixture();
      const p = anyPseudonym();
      const c1 = anyCommitment();
      const c2 = anyCommitment();
      await registry.submitSnapshot(p, c1, 20261201, 1);
      await registry.submitSnapshot(p, c2, 20261231, 2);

      const snapshot = await registry.getLatestSnapshot(p);
      expect(snapshot.dataCommitment).to.equal(c2);
      expect(snapshot.periodEnd).to.equal(20261231n);
      expect(snapshot.version).to.equal(2n);
      expect(await registry.snapshotCount()).to.equal(2n);
    });

    it("reverts when reading an unknown pseudonym", async function () {
      const { registry } = await deployFixture();
      await expect(registry.getLatestSnapshot(anyPseudonym())).to.be.revertedWithCustomError(
        registry,
        "SnapshotNotFound"
      );
    });
  });

  describe("submitSnapshotBatch", function () {
    it("stores a valid batch atomically with one event per item", async function () {
      const { registry, uploader } = await deployFixture();
      const n = 3;
      const pseudonyms = [];
      const commitments = [];
      const periods = [];
      const versions = [];
      for (let i = 0; i < n; i++) {
        pseudonyms.push(anyPseudonym());
        commitments.push(anyCommitment());
        periods.push(20261201 + i);
        versions.push(1);
      }

      const tx = registry.connect(uploader).submitSnapshotBatch(pseudonyms, commitments, periods, versions);
      await expect(tx).to.emit(registry, "SnapshotSubmitted");
      expect(await registry.snapshotCount()).to.equal(BigInt(n));

      for (let i = 0; i < n; i++) {
        const snapshot = await registry.getLatestSnapshot(pseudonyms[i]);
        expect(snapshot.dataCommitment).to.equal(commitments[i]);
        expect(snapshot.version).to.equal(1n);
      }
    });

    it("rejects an empty batch", async function () {
      const { registry } = await deployFixture();
      await expect(registry.submitSnapshotBatch([], [], [], [])).to.be.revertedWithCustomError(
        registry,
        "EmptyBatch"
      );
    });

    it("rejects mismatched array lengths", async function () {
      const { registry } = await deployFixture();
      await expect(
        registry.submitSnapshotBatch([anyPseudonym()], [anyCommitment(), anyCommitment()], [20261201], [1])
      ).to.be.revertedWithCustomError(registry, "BatchLengthMismatch");
    });

    it("rejects batches larger than MAX_BATCH_SIZE", async function () {
      const { registry } = await deployFixture();
      const max = await registry.MAX_BATCH_SIZE();
      const items = Array.from({ length: Number(max) + 1 }, () => anyPseudonym());
      const commitments = Array.from({ length: Number(max) + 1 }, () => anyCommitment());
      const periods = Array.from({ length: Number(max) + 1 }, () => 20261201);
      const versions = Array.from({ length: Number(max) + 1 }, () => 1);
      await expect(
        registry.submitSnapshotBatch(items, commitments, periods, versions)
      ).to.be.revertedWithCustomError(registry, "BatchTooLarge");
    });

    it("is atomic: one invalid item reverts the entire batch", async function () {
      const { registry } = await deployFixture();
      const goodP = anyPseudonym();
      const badP = anyPseudonym();
      await expect(
        registry.submitSnapshotBatch(
          [goodP, badP],
          [anyCommitment(), anyCommitment()],
          [20261201, 20261301], // second item has an invalid period
          [1, 1]
        )
      ).to.be.revertedWithCustomError(registry, "InvalidPeriodEnd");

      expect(await registry.snapshotCount()).to.equal(0n);
      await expect(registry.getLatestSnapshot(goodP)).to.be.revertedWithCustomError(
        registry,
        "SnapshotNotFound"
      );
    });

    it("enforces version ordering inside a batch (duplicate pseudonym)", async function () {
      const { registry } = await deployFixture();
      const p = anyPseudonym();
      await expect(
        registry.submitSnapshotBatch([p, p], [anyCommitment(), anyCommitment()], [20261201, 20261201], [1, 1])
      ).to.be.revertedWithCustomError(registry, "VersionNotIncreasing");
    });
  });

  describe("off-chain round-trip", function () {
    it("re-hashing off-chain with the saved salts reproduces the on-chain commitment", async function () {
      const { registry, uploader } = await deployFixture();
      const salts = { identity: newSalt(), snapshot: newSalt() };
      const { data, pseudonym, commitment } = snapshotWithSalts(salts);

      await registry.connect(uploader).submitSnapshot(pseudonym, commitment, data.periodEnd, data.version);

      // What the warehouse backend does later: load salts + record from the DB, re-hash, compare.
      const recomputedPseudonym = buildCustomerPseudonym(salts.identity, "0000000001");
      const recomputedCommitment = buildSnapshotCommitment(salts.snapshot, data);
      const snapshot = await registry.getLatestSnapshot(recomputedPseudonym);

      expect(recomputedPseudonym).to.equal(pseudonym);
      expect(snapshot.dataCommitment).to.equal(recomputedCommitment);
      expect(snapshot.dataCommitment).to.equal(commitment);
    });
  });
});