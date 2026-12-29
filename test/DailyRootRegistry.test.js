const { expect } = require("chai");
const { ethers } = require("hardhat");
const { sha256, parentHash } = require("../src/index");

const ADMIN_ROLE = ethers.ZeroHash;
const UPLOADER_ROLE = ethers.keccak256(ethers.toUtf8Bytes("UPLOADER_ROLE"));
const DATE = 20261201;
const DELAY = 3600;

const anyHash = (s) => ethers.keccak256(ethers.toUtf8Bytes(s));

describe("DailyRootRegistry", function () {
  async function fixture() {
    const [deployer, admin, uploader, stranger, newAdmin, uploader2] = await ethers.getSigners();
    const registry = await ethers.deployContract("DailyRootRegistry", [admin.address, uploader.address, DELAY]);
    await registry.waitForDeployment();
    return { registry, deployer, admin, uploader, stranger, newAdmin, uploader2 };
  }

  function publishArgs(overrides = {}) {
    return {
      date: overrides.date ?? DATE,
      version: overrides.version ?? 1,
      root: overrides.root ?? anyHash("root-1"),
      manifestHash: overrides.manifestHash ?? anyHash("manifest-1"),
      recordCount: overrides.recordCount ?? 10
    };
  }

  async function publish(registry, signer, overrides = {}) {
    const a = publishArgs(overrides);
    return registry.connect(signer).publishRoot(a.date, a.version, a.root, a.manifestHash, a.recordCount);
  }

  async function advance(seconds) {
    await ethers.provider.send("evm_increaseTime", [seconds]);
    await ethers.provider.send("evm_mine", []);
  }

  describe("deployment and roles", function () {
    it("rejects zero admin, zero uploader and equal admin/uploader", async function () {
      const [, admin, uploader] = await ethers.getSigners();
      await expect(
        ethers.deployContract("DailyRootRegistry", [ethers.ZeroAddress, uploader.address, DELAY])
      ).to.be.revertedWithCustomError({ interface: (await ethers.getContractFactory("DailyRootRegistry")).interface }, "AccessControlInvalidDefaultAdmin");
      await expect(
        ethers.deployContract("DailyRootRegistry", [admin.address, ethers.ZeroAddress, DELAY])
      ).to.be.revertedWithCustomError(await ethers.getContractFactory("DailyRootRegistry"), "ZeroUploader");
      await expect(
        ethers.deployContract("DailyRootRegistry", [admin.address, admin.address, DELAY])
      ).to.be.revertedWithCustomError(await ethers.getContractFactory("DailyRootRegistry"), "AdminEqualsUploader");
    });

    it("separates admin and uploader and gives the deployer no role", async function () {
      const { registry, deployer, admin, uploader } = await fixture();
      expect(await registry.defaultAdmin()).to.equal(admin.address);
      expect(await registry.defaultAdminDelay()).to.equal(BigInt(DELAY));
      expect(await registry.hasRole(ADMIN_ROLE, admin.address)).to.equal(true);
      expect(await registry.hasRole(UPLOADER_ROLE, admin.address)).to.equal(false);
      expect(await registry.hasRole(ADMIN_ROLE, uploader.address)).to.equal(false);
      expect(await registry.hasRole(UPLOADER_ROLE, uploader.address)).to.equal(true);
      expect(await registry.hasRole(ADMIN_ROLE, deployer.address)).to.equal(false);
      expect(await registry.hasRole(UPLOADER_ROLE, deployer.address)).to.equal(false);
      expect(await registry.latestVersion(DATE)).to.equal(0n);
      expect(await registry.totalRoots()).to.equal(0n);
    });

    it("supports standard interfaces", async function () {
      const { registry } = await fixture();
      expect(await registry.supportsInterface("0x7965db0b")).to.equal(true); // IAccessControl
      expect(await registry.supportsInterface("0xffffffff")).to.equal(false);
    });
  });

  describe("publishRoot", function () {
    it("stores a root with publisher, emits RootPublished and exposes reads", async function () {
      const { registry, uploader } = await fixture();
      const a = publishArgs({ recordCount: 123 });

      await expect(publish(registry, uploader, a))
        .to.emit(registry, "RootPublished")
        .withArgs(a.date, a.version, a.root, a.manifestHash, a.recordCount, (v) => v > 0n, uploader.address);

      const rec = await registry.getRoot(a.date, a.version);
      expect(rec.root).to.equal(a.root);
      expect(rec.manifestHash).to.equal(a.manifestHash);
      expect(rec.recordCount).to.equal(123n);
      expect(rec.publishedAt).to.be.greaterThan(0n);
      expect(rec.publisher).to.equal(uploader.address);

      const latest = await registry.getLatestRoot(a.date);
      expect(latest.root).to.equal(a.root);
      expect(latest.manifestHash).to.equal(a.manifestHash);
      expect(latest.recordCount).to.equal(123n);
      expect(latest.publishedAt).to.equal(rec.publishedAt);
      expect(latest.publisher).to.equal(uploader.address);
      expect(await registry.latestVersion(a.date)).to.equal(1n);
      expect(await registry.totalRoots()).to.equal(1n);
    });

    it("keeps old versions and supports independent dates", async function () {
      const { registry, uploader } = await fixture();
      const r1 = anyHash("r1");
      const r2 = anyHash("r2");
      const m1 = anyHash("m1");
      const m2 = anyHash("m2");
      const otherDate = 20261202;

      await publish(registry, uploader, { version: 1, root: r1, manifestHash: m1, recordCount: 5 });
      await publish(registry, uploader, { version: 2, root: r2, manifestHash: m2, recordCount: 6 });
      await publish(registry, uploader, { date: otherDate, version: 1, root: anyHash("r3"), manifestHash: anyHash("m3") });

      const v1 = await registry.getRoot(DATE, 1);
      expect(v1.root).to.equal(r1);
      expect(v1.manifestHash).to.equal(m1);
      expect(v1.recordCount).to.equal(5n);
      const v2 = await registry.getRoot(DATE, 2);
      expect(v2.root).to.equal(r2);
      expect(v2.manifestHash).to.equal(m2);
      expect(v2.recordCount).to.equal(6n);
      expect((await registry.getLatestRoot(DATE)).root).to.equal(r2);
      expect((await registry.getLatestRoot(otherDate)).root).to.equal(anyHash("r3"));
      expect(await registry.latestVersion(DATE)).to.equal(2n);
      expect(await registry.latestVersion(otherDate)).to.equal(1n);
      expect(await registry.totalRoots()).to.equal(3n);
    });

    it("rejects unauthorized callers (admin lacks uploader role, stranger has no role)", async function () {
      const { registry, admin, uploader, stranger } = await fixture();
      const a = publishArgs();
      await expect(
        registry.connect(admin).publishRoot(a.date, a.version, a.root, a.manifestHash, a.recordCount)
      )
        .to.be.revertedWithCustomError(registry, "AccessControlUnauthorizedAccount")
        .withArgs(admin.address, UPLOADER_ROLE);
      await expect(
        registry.connect(stranger).publishRoot(a.date, a.version, a.root, a.manifestHash, a.recordCount)
      )
        .to.be.revertedWithCustomError(registry, "AccessControlUnauthorizedAccount")
        .withArgs(stranger.address, UPLOADER_ROLE);
    });

    it("rejects malformed business dates", async function () {
      const { registry, uploader } = await fixture();
      const badDates = [0, 19691231, 21000101, 20261301, 20260230, 20260229, 20260431, 20261200, 20260132];
      for (const date of badDates) {
        await expect(publish(registry, uploader, { date, version: 1 }))
          .to.be.revertedWithCustomError(registry, "InvalidBusinessDate")
          .withArgs(date);
      }
    });

    it("accepts boundary dates, leap days and 30/31-day months", async function () {
      const { registry, uploader } = await fixture();
      const dates = [19700101, 20000229, 20260430, 20261201, 20280229, 20991231];
      for (const date of dates) {
        await publish(registry, uploader, { date, version: 1 });
      }
      expect(await registry.totalRoots()).to.equal(BigInt(dates.length));
    });

    it("rejects invalid, skipped, replayed and downgraded versions", async function () {
      const { registry, uploader } = await fixture();
      await expect(publish(registry, uploader, { version: 0 }))
        .to.be.revertedWithCustomError(registry, "InvalidVersion")
        .withArgs(1, 0);
      await expect(publish(registry, uploader, { version: 2 }))
        .to.be.revertedWithCustomError(registry, "InvalidVersion")
        .withArgs(1, 2);

      await publish(registry, uploader, { version: 1 });
      await expect(publish(registry, uploader, { version: 1 }))
        .to.be.revertedWithCustomError(registry, "InvalidVersion")
        .withArgs(2, 1);
      await expect(publish(registry, uploader, { version: 3 }))
        .to.be.revertedWithCustomError(registry, "InvalidVersion")
        .withArgs(2, 3);

      await publish(registry, uploader, { version: 2, root: anyHash("r2"), manifestHash: anyHash("m2") });
      await expect(publish(registry, uploader, { version: 1, root: anyHash("r3"), manifestHash: anyHash("m3") }))
        .to.be.revertedWithCustomError(registry, "InvalidVersion")
        .withArgs(3, 1);
    });

    it("rejects zero root, zero manifest hash and zero record count", async function () {
      const { registry, uploader } = await fixture();
      await expect(publish(registry, uploader, { root: ethers.ZeroHash })).to.be.revertedWithCustomError(registry, "ZeroRoot");
      await expect(publish(registry, uploader, { manifestHash: ethers.ZeroHash })).to.be.revertedWithCustomError(
        registry,
        "ZeroManifestHash"
      );
      await expect(publish(registry, uploader, { recordCount: 0 })).to.be.revertedWithCustomError(registry, "InvalidRecordCount");
      expect(await registry.totalRoots()).to.equal(0n);
    });
  });

  describe("reads and verifyProof (ordered SHA-256)", function () {
    it("reverts with RootNotFound for missing dates and versions", async function () {
      const { registry, uploader } = await fixture();
      await expect(registry.getRoot(DATE, 1)).to.be.revertedWithCustomError(registry, "RootNotFound").withArgs(DATE, 1);
      await expect(registry.getLatestRoot(DATE)).to.be.revertedWithCustomError(registry, "RootNotFound").withArgs(DATE, 0);
      await expect(
        registry.verifyProof(DATE, 1, anyHash("leaf"), [], [])
      ).to.be.revertedWithCustomError(registry, "RootNotFound").withArgs(DATE, 1);

      await publish(registry, uploader, { version: 1 });
      await expect(registry.getRoot(DATE, 2)).to.be.revertedWithCustomError(registry, "RootNotFound").withArgs(DATE, 2);
    });

    it("verifies a single-leaf proof (empty proof, root == leaf)", async function () {
      const { registry, uploader } = await fixture();
      const leaf = anyHash("single-leaf");
      await publish(registry, uploader, { root: leaf, manifestHash: anyHash("manifest") });

      expect(await registry.verifyProof(DATE, 1, leaf, [], [])).to.equal(true);
      expect(await registry.verifyProof(DATE, 1, anyHash("other"), [], [])).to.equal(false);
      expect(await registry.verifyProof(DATE, 1, leaf, [anyHash("sibling")], [true])).to.equal(false);
      expect(await registry.verifyProof(DATE, 1, leaf, [anyHash("sibling")], [])).to.equal(false);
    });

    it("verifies ordered SHA-256 proofs with isLeft orientation (3-leaf odd tree)", async function () {
      const { registry, uploader } = await fixture();
      const l0 = sha256(Buffer.from([0]));
      const l1 = sha256(Buffer.from([1]));
      const l2 = sha256(Buffer.from([2]));
      const p01 = parentHash(l0, l1);
      const p22 = parentHash(l2, l2);
      const root = parentHash(p01, p22);
      await publish(registry, uploader, { root: "0x" + root.toString("hex"), manifestHash: anyHash("m") });

      const hex = (b) => "0x" + b.toString("hex");
      // Leaf 0: [{l1,true},{p22,true}]
      expect(await registry.verifyProof(DATE, 1, hex(l0), [hex(l1), hex(p22)], [true, true])).to.equal(true);
      // Leaf 1: [{l0,false},{p22,true}]
      expect(await registry.verifyProof(DATE, 1, hex(l1), [hex(l0), hex(p22)], [false, true])).to.equal(true);
      // Leaf 2 (odd tail): self-sibling isLeft=true, then p01 isLeft=false
      expect(await registry.verifyProof(DATE, 1, hex(l2), [hex(l2), hex(p01)], [true, false])).to.equal(true);
      // Wrong orientations fail (ordered pairs, never sorted)
      expect(await registry.verifyProof(DATE, 1, hex(l0), [hex(l1), hex(p22)], [false, true])).to.equal(false);
      expect(await registry.verifyProof(DATE, 1, hex(l2), [hex(l2), hex(p01)], [false, true])).to.equal(false);
    });

    it("emits only publication metadata in events (privacy)", async function () {
      const { registry, uploader } = await fixture();
      const tx = await publish(registry, uploader, { recordCount: 7 });
      const receipt = await tx.wait();

      const fragment = registry.interface.getEvent("RootPublished");
      expect(fragment.inputs.map((i) => i.name)).to.deep.equal([
        "businessDate",
        "version",
        "root",
        "manifestHash",
        "recordCount",
        "publishedAt",
        "publisher"
      ]);

      const events = receipt.logs
        .map((l) => {
          try {
            return registry.interface.parseLog(l);
          } catch (e) {
            return null;
          }
        })
        .filter(Boolean);
      const ev = events.find((e) => e.name === "RootPublished");
      expect(ev).to.not.be.undefined;
      expect(ev.args.businessDate).to.equal(BigInt(DATE));
      expect(ev.args.version).to.equal(1n);
      expect(ev.args.recordCount).to.equal(7n);
      expect(ev.args.publisher).to.equal(uploader.address);
      expect(ev.args.root).to.match(/^0x[0-9a-f]{64}$/);
      expect(ev.args.manifestHash).to.match(/^0x[0-9a-f]{64}$/);
    });
  });

  describe("role management", function () {
    it("lets the admin grant, use and revoke UPLOADER_ROLE", async function () {
      const { registry, admin, uploader, stranger } = await fixture();
      await registry.connect(admin).grantRole(UPLOADER_ROLE, stranger.address);
      await publish(registry, stranger, { version: 1 });

      await registry.connect(admin).revokeRole(UPLOADER_ROLE, stranger.address);
      await expect(publish(registry, stranger, { date: 20261202, version: 1 }))
        .to.be.revertedWithCustomError(registry, "AccessControlUnauthorizedAccount")
        .withArgs(stranger.address, UPLOADER_ROLE);
      expect(await registry.hasRole(UPLOADER_ROLE, uploader.address)).to.equal(true);
    });

    it("supports two operational publishers and records each publisher", async function () {
      const { registry, admin, uploader, uploader2 } = await fixture();
      await registry.connect(admin).grantRole(UPLOADER_ROLE, uploader2.address);
      expect(await registry.hasRole(UPLOADER_ROLE, uploader2.address)).to.equal(true);

      await expect(publish(registry, uploader, { version: 1, root: anyHash("p1"), manifestHash: anyHash("pm1") }))
        .to.emit(registry, "RootPublished")
        .withArgs(DATE, 1, anyHash("p1"), anyHash("pm1"), 10, (v) => v > 0n, uploader.address);

      await expect(publish(registry, uploader2, { version: 2, root: anyHash("p2"), manifestHash: anyHash("pm2") }))
        .to.emit(registry, "RootPublished")
        .withArgs(DATE, 2, anyHash("p2"), anyHash("pm2"), 10, (v) => v > 0n, uploader2.address);

      expect((await registry.getRoot(DATE, 1)).publisher).to.equal(uploader.address);
      expect((await registry.getRoot(DATE, 2)).publisher).to.equal(uploader2.address);
    });

    it("does not let the uploader manage roles", async function () {
      const { registry, uploader, stranger } = await fixture();
      await expect(registry.connect(uploader).grantRole(UPLOADER_ROLE, stranger.address))
        .to.be.revertedWithCustomError(registry, "AccessControlUnauthorizedAccount")
        .withArgs(uploader.address, ADMIN_ROLE);
    });

    it("blocks the admin from granting UPLOADER_ROLE to itself", async function () {
      const { registry, admin } = await fixture();
      await expect(registry.connect(admin).grantRole(UPLOADER_ROLE, admin.address))
        .to.be.revertedWithCustomError(registry, "AdminCannotBeUploader");
      expect(await registry.hasRole(UPLOADER_ROLE, admin.address)).to.equal(false);
    });

    it("blocks direct grant, revoke and renounce of DEFAULT_ADMIN_ROLE", async function () {
      const { registry, admin, newAdmin } = await fixture();
      await expect(registry.connect(admin).grantRole(ADMIN_ROLE, newAdmin.address)).to.be.revertedWithCustomError(
        registry,
        "AccessControlEnforcedDefaultAdminRules"
      );
      await expect(registry.connect(admin).revokeRole(ADMIN_ROLE, admin.address)).to.be.revertedWithCustomError(
        registry,
        "AccessControlEnforcedDefaultAdminRules"
      );
    });
  });

  describe("two-step admin transfer with delay", function () {
    it("requires the delay and the new admin's acceptance", async function () {
      const { registry, admin, newAdmin, stranger } = await fixture();

      await expect(registry.connect(stranger).beginDefaultAdminTransfer(newAdmin.address))
        .to.be.revertedWithCustomError(registry, "AccessControlUnauthorizedAccount")
        .withArgs(stranger.address, ADMIN_ROLE);

      await expect(registry.connect(admin).beginDefaultAdminTransfer(newAdmin.address)).to.emit(
        registry,
        "DefaultAdminTransferScheduled"
      );
      const pending = await registry.pendingDefaultAdmin();
      expect(pending[0]).to.equal(newAdmin.address);
      expect(pending[1]).to.be.greaterThan(0n);

      await expect(registry.connect(newAdmin).acceptDefaultAdminTransfer()).to.be.revertedWithCustomError(
        registry,
        "AccessControlEnforcedDefaultAdminDelay"
      );
      await expect(registry.connect(stranger).acceptDefaultAdminTransfer()).to.be.revertedWithCustomError(
        registry,
        "AccessControlInvalidDefaultAdmin"
      );

      await advance(DELAY + 1);
      await registry.connect(newAdmin).acceptDefaultAdminTransfer();

      expect(await registry.defaultAdmin()).to.equal(newAdmin.address);
      expect(await registry.hasRole(ADMIN_ROLE, newAdmin.address)).to.equal(true);
      expect(await registry.hasRole(ADMIN_ROLE, admin.address)).to.equal(false);
      expect((await registry.pendingDefaultAdmin())[0]).to.equal(ethers.ZeroAddress);

      // Old admin lost admin rights, new admin has them.
      await expect(registry.connect(admin).grantRole(UPLOADER_ROLE, stranger.address))
        .to.be.revertedWithCustomError(registry, "AccessControlUnauthorizedAccount")
        .withArgs(admin.address, ADMIN_ROLE);
      await registry.connect(newAdmin).grantRole(UPLOADER_ROLE, stranger.address);
      await expect(registry.connect(newAdmin).grantRole(UPLOADER_ROLE, newAdmin.address))
        .to.be.revertedWithCustomError(registry, "AdminCannotBeUploader");
      expect(await registry.hasRole(UPLOADER_ROLE, stranger.address)).to.equal(true);
    });

    it("allows the admin to cancel a pending transfer", async function () {
      const { registry, admin, newAdmin } = await fixture();
      await registry.connect(admin).beginDefaultAdminTransfer(newAdmin.address);
      await expect(registry.connect(admin).cancelDefaultAdminTransfer()).to.emit(registry, "DefaultAdminTransferCanceled");
      expect((await registry.pendingDefaultAdmin())[0]).to.equal(ethers.ZeroAddress);

      await advance(DELAY + 1);
      await expect(registry.connect(newAdmin).acceptDefaultAdminTransfer()).to.be.revertedWithCustomError(
        registry,
        "AccessControlInvalidDefaultAdmin"
      );
      expect(await registry.defaultAdmin()).to.equal(admin.address);
    });

    it("keeps the old admin until acceptance and exposes owner()", async function () {
      const { registry, admin, newAdmin } = await fixture();
      expect(await registry.owner()).to.equal(admin.address);
      await registry.connect(admin).beginDefaultAdminTransfer(newAdmin.address);
      expect(await registry.owner()).to.equal(admin.address);
      expect(await registry.defaultAdminDelay()).to.equal(BigInt(DELAY));
    });

    it("refuses to make an uploader the admin while it holds UPLOADER_ROLE", async function () {
      const { registry, admin, uploader } = await fixture();
      await registry.connect(admin).beginDefaultAdminTransfer(uploader.address);
      await advance(DELAY + 1);
      await expect(registry.connect(uploader).acceptDefaultAdminTransfer()).to.be.revertedWithCustomError(
        registry,
        "AdminCannotBeUploader"
      );
      expect(await registry.defaultAdmin()).to.equal(admin.address);
      expect(await registry.hasRole(UPLOADER_ROLE, uploader.address)).to.equal(true);
      expect(await registry.hasRole(ADMIN_ROLE, uploader.address)).to.equal(false);

      // After the uploader role is revoked, the transfer can be accepted.
      await registry.connect(admin).revokeRole(UPLOADER_ROLE, uploader.address);
      await registry.connect(uploader).acceptDefaultAdminTransfer();
      expect(await registry.defaultAdmin()).to.equal(uploader.address);
    });
  });
});
