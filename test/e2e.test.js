const { expect } = require("chai");
const { ethers } = require("hardhat");
const path = require("path");
const fs = require("fs");
const {
  publishSnapshot,
  createProof,
  verifyBundle,
  verifyOnChain,
  recoverSnapshot,
  restoreSnapshot,
  MemoryRestoreTarget,
  newBackupKey,
  DirectoryDestination,
  manifestHash,
  canonicalJson,
  computeSnapshotId,
  MANIFEST_FILE,
  BACKUP_FILE
} = require("../src/index");
const { DATE, makeRecords, tempDir, removeDir, clone } = require("./helpers");

async function expectReject(promise, pattern) {
  let error = null;
  try {
    await promise;
  } catch (e) {
    error = e;
  }
  expect(error, "expected the call to fail").to.be.instanceOf(Error);
  expect(error.message).to.match(pattern);
}

describe("Phase 1 end-to-end workflow (Hardhat local network)", function () {
  let root;
  let registry;
  let admin;
  let uploader;
  let stranger;
  let keyHex;

  beforeEach(async function () {
    root = tempDir();
    [admin, uploader, stranger] = await ethers.getSigners();
    registry = await ethers.deployContract("DailyRootRegistry", [admin.address, uploader.address, 3600]);
    await registry.waitForDeployment();
    keyHex = newBackupKey();
  });

  afterEach(function () {
    removeDir(root);
  });

  function stores() {
    return {
      destinations: [
        new DirectoryDestination({ name: "store-a", dir: path.join(root, "a") }),
        new DirectoryDestination({ name: "store-b", dir: path.join(root, "b") })
      ],
      immutableDestination: new DirectoryDestination({ name: "worm", dir: path.join(root, "worm"), immutable: true })
    };
  }

  it("runs the complete workflow: snapshot -> backup -> publish -> verify -> recover -> restore", async function () {
    const s = stores();
    const published = await publishSnapshot({
      businessDate: DATE,
      version: 1,
      records: makeRecords(),
      createdAt: "2026-12-01T21:00:00.000Z",
      keyHex,
      destinations: s.destinations,
      immutableDestination: s.immutableDestination,
      registry,
      signer: uploader
    });

    expect(published.status).to.equal("published");
    expect(published.txHash).to.match(/^0x[0-9a-f]{64}$/);
    expect(published.verified).to.have.length(3);
    expect(published.snapshotId).to.equal(computeSnapshotId(DATE, 1));

    // On-chain record matches manifest and publisher.
    const onChain = await registry.getRoot(DATE, 1);
    expect(onChain.root).to.equal(published.root);
    expect(onChain.manifestHash).to.equal(published.manifestHash);
    expect(onChain.manifestHash).to.equal(manifestHash(published.manifest));
    expect(onChain.recordCount).to.equal(3n);
    expect(onChain.publisher).to.equal(uploader.address);
    expect(await registry.latestVersion(DATE)).to.equal(1n);
    expect(await registry.totalRoots()).to.equal(1n);

    // Proof verification (local and on-chain view calls).
    const proof = createProof(published.data, {
      customerId: "0000000002",
      securitiesCode: "SEC-B",
      warehouseCode: "WH-2"
    });
    expect(
      verifyBundle(proof, {
        expectedRoot: published.root,
        manifest: published.manifest,
        expectedManifestHash: published.manifestHash
      }).valid
    ).to.equal(true);
    const onchainProof = await verifyOnChain(proof, registry, {
      manifest: published.manifest,
      expectedManifestHash: published.manifestHash
    });
    expect(onchainProof.valid).to.equal(true);
    expect(onchainProof.onChainPublisher).to.equal(uploader.address);

    // Retrieve the encrypted backup from the second independent destination.
    const copy = s.destinations[1].get(published.snapshotId);
    const storedManifest = JSON.parse(copy[MANIFEST_FILE].toString("utf8"));
    const storedBackup = copy[BACKUP_FILE].toString("utf8");
    expect(manifestHash(storedManifest)).to.equal(published.manifestHash);
    expect(storedBackup).to.not.include("0000000001");

    const recovered = await recoverSnapshot({
      envelope: storedBackup,
      manifest: storedManifest,
      expectedManifestHash: published.manifestHash,
      keyHex,
      getOnChainRecord: (date, version) => registry.getRoot(date, version)
    });
    expect(recovered.valid).to.equal(true);
    expect(recovered.manifestValid).to.equal(true);
    expect(recovered.encryptedBackupHashMatches).to.equal(true);
    expect(recovered.decrypted).to.equal(true);
    expect(recovered.payloadMatchesManifest).to.equal(true);
    expect(recovered.merkleRootMatchesLocal).to.equal(true);
    expect(recovered.recordCountMatches).to.equal(true);
    expect(recovered.manifestHashMatches).to.equal(true);
    expect(recovered.onChain.rootMatches).to.equal(true);
    expect(recovered.onChain.manifestHashMatches).to.equal(true);
    expect(recovered.onChain.recordCountMatches).to.equal(true);
    expect(recovered.onChain.snapshotIdentityMatches).to.equal(true);
    expect(recovered.computedRoot).to.equal(onChain.root);
    expect(recovered.records).to.have.length(3);

    // Restore into the target and validate restored records (separate check).
    const target = new MemoryRestoreTarget();
    const restored = await restoreSnapshot({ snapshotId: published.snapshotId, records: recovered.records, target });
    expect(restored.restoreSucceeded).to.equal(true);
    expect(restored.postRestoreValid).to.equal(true);
    expect(restored.restoredCount).to.equal(3);
    expect(await target.read(published.snapshotId)).to.deep.equal(recovered.records);

    // The encrypted copy in the immutable destination is identical.
    const imm = s.immutableDestination.get(published.snapshotId);
    expect(imm[MANIFEST_FILE].toString("utf8")).to.equal(canonicalJson(published.manifest));
    expect(imm[BACKUP_FILE].toString("utf8")).to.equal(canonicalJson(published.envelope));
  });

  it("does not publish when a storage destination fails, and keeps the copies already written", async function () {
    const s = stores();
    const failing = {
      name: "failing",
      put() {
        throw new Error("storage offline");
      },
      get() {
        throw new Error("storage offline");
      }
    };
    await expectReject(
      publishSnapshot({
        businessDate: DATE,
        version: 1,
        records: makeRecords(),
        keyHex,
        destinations: [s.destinations[0], failing],
        immutableDestination: s.immutableDestination,
        registry,
        signer: uploader
      }),
      /storage offline/
    );

    expect(await registry.totalRoots()).to.equal(0n);
    expect(await registry.latestVersion(DATE)).to.equal(0n);
    // First copy stays on disk. A rerun with the same records resumes it and publishes.
    const snapshotId = computeSnapshotId(DATE, 1);
    expect(fs.existsSync(path.join(s.destinations[0].dir, snapshotId, BACKUP_FILE))).to.equal(true);

    const resumed = await publishSnapshot({
      businessDate: DATE,
      version: 1,
      records: makeRecords(),
      keyHex,
      destinations: s.destinations,
      immutableDestination: s.immutableDestination,
      registry,
      signer: uploader
    });
    expect(resumed.status).to.equal("published");
    expect(resumed.resumed).to.equal(true);
    expect(await registry.totalRoots()).to.equal(1n);
  });

  it("keeps backups when the transaction fails and succeeds on rerun with the same backup", async function () {
    const s = stores();
    const failingRegistry = {
      connect: () => failingRegistry,
      latestVersion: (...a) => registry.latestVersion(...a),
      getRoot: (...a) => registry.getRoot(...a),
      publishRoot: async () => {
        throw new Error("RPC timeout");
      }
    };
    await expectReject(
      publishSnapshot({
        businessDate: DATE,
        version: 1,
        records: makeRecords(),
        keyHex,
        destinations: s.destinations,
        immutableDestination: s.immutableDestination,
        registry: failingRegistry,
        signer: uploader,
        retries: 2,
        retryDelayMs: 1
      }),
      /backups are preserved/
    );
    expect(await registry.totalRoots()).to.equal(0n);

    const snapshotId = computeSnapshotId(DATE, 1);
    for (const d of [...s.destinations, s.immutableDestination]) {
      expect(fs.existsSync(path.join(d.dir, snapshotId, BACKUP_FILE))).to.equal(true);
    }

    const rerun = await publishSnapshot({
      businessDate: DATE,
      version: 1,
      records: makeRecords(),
      keyHex,
      destinations: s.destinations,
      immutableDestination: s.immutableDestination,
      registry,
      signer: uploader
    });
    expect(rerun.status).to.equal("published");
    expect(rerun.resumed).to.equal(true);
    expect(await registry.totalRoots()).to.equal(1n);

    // A duplicate submission of the same snapshot is idempotent (no second tx).
    const duplicate = await publishSnapshot({
      businessDate: DATE,
      version: 1,
      records: makeRecords(),
      keyHex,
      destinations: s.destinations,
      immutableDestination: s.immutableDestination,
      registry,
      signer: uploader
    });
    expect(duplicate.status).to.equal("already-published");
    expect(duplicate.txHash).to.equal(null);
    expect(await registry.totalRoots()).to.equal(1n);
  });

  it("recovers when the transaction wait times out after the transaction was mined", async function () {
    const s = stores();
    const realConnected = registry.connect(uploader);
    const timeoutRegistry = {
      connect: () => timeoutRegistry,
      latestVersion: (...a) => registry.latestVersion(...a),
      getRoot: (...a) => registry.getRoot(...a),
      publishRoot: async (...args) => {
        const tx = await realConnected.publishRoot(...args);
        return {
          hash: tx.hash,
          wait: () => new Promise(() => {})
        };
      }
    };
    const result = await publishSnapshot({
      businessDate: DATE,
      version: 1,
      records: makeRecords(),
      keyHex,
      destinations: s.destinations,
      immutableDestination: s.immutableDestination,
      registry: timeoutRegistry,
      signer: uploader,
      retries: 1,
      txTimeoutMs: 20
    });
    expect(result.status).to.equal("published");
    expect(result.recovered).to.equal(true);
    expect(await registry.totalRoots()).to.equal(1n);
  });

  it("rejects conflicting content for an already published version and refuses mismatched input on resume", async function () {
    const s = stores();
    const first = await publishSnapshot({
      businessDate: DATE,
      version: 1,
      records: makeRecords(),
      keyHex,
      destinations: s.destinations,
      immutableDestination: s.immutableDestination,
      registry,
      signer: uploader
    });
    expect(first.status).to.equal("published");

    // Different records for the same published snapshotId: conflict, backups kept.
    await expectReject(
      publishSnapshot({
        businessDate: DATE,
        version: 1,
        records: makeRecords("9999"),
        createdAt: "2026-12-02T21:00:00.000Z",
        keyHex,
        destinations: s.destinations,
        immutableDestination: s.immutableDestination,
        registry,
        signer: uploader
      }),
      /do not match the existing backup/
    );

    expect(await registry.totalRoots()).to.equal(1n);
    expect((await registry.getRoot(DATE, 1)).root).to.equal(first.root);

    // Skipped version is refused.
    await expectReject(
      publishSnapshot({
        businessDate: DATE,
        version: 3,
        records: makeRecords("7777"),
        keyHex,
        destinations: s.destinations,
        immutableDestination: s.immutableDestination,
        registry,
        signer: uploader
      }),
      /not latestVersion \+ 1/
    );
    expect(await registry.totalRoots()).to.equal(1n);
  });

  it("verifies v2 alongside kept v1 and rejects unauthorized publishers", async function () {
    const s = stores();
    const v1 = await publishSnapshot({
      businessDate: DATE,
      version: 1,
      records: makeRecords(),
      keyHex,
      destinations: s.destinations,
      immutableDestination: s.immutableDestination,
      registry,
      signer: uploader
    });
    const v2 = await publishSnapshot({
      businessDate: DATE,
      version: 2,
      records: makeRecords("1600"),
      keyHex,
      destinations: s.destinations,
      immutableDestination: s.immutableDestination,
      registry,
      signer: uploader
    });
    expect(v1.snapshotId).to.not.equal(v2.snapshotId);
    expect(await registry.latestVersion(DATE)).to.equal(2n);
    expect((await registry.getRoot(DATE, 1)).root).to.equal(v1.root);
    expect((await registry.getLatestRoot(DATE)).root).to.equal(v2.root);

    await expectReject(
      publishSnapshot({
        businessDate: DATE,
        version: 3,
        records: makeRecords("1700"),
        keyHex,
        destinations: s.destinations,
        immutableDestination: s.immutableDestination,
        registry,
        signer: stranger
      }),
      /AccessControlUnauthorizedAccount|unauthorized|backups are preserved/i
    );
    expect(await registry.totalRoots()).to.equal(2n);
  });

  it("detects backup hash mismatch, corrupt ciphertext, wrong key, tampered manifest and bad chain record", async function () {
    const s = stores();
    const published = await publishSnapshot({
      businessDate: DATE,
      version: 1,
      records: makeRecords(),
      keyHex,
      destinations: s.destinations,
      immutableDestination: s.immutableDestination,
      registry,
      signer: uploader
    });
    const copy = s.destinations[0].get(published.snapshotId);
    const manifest = JSON.parse(copy[MANIFEST_FILE].toString("utf8"));
    const envelope = JSON.parse(copy[BACKUP_FILE].toString("utf8"));
    const base = {
      envelope,
      manifest,
      expectedManifestHash: published.manifestHash,
      keyHex,
      getOnChainRecord: (date, version) => registry.getRoot(date, version)
    };

    // Wrong key: decryption fails, recovery is not valid.
    const wrongKey = await recoverSnapshot({ ...base, keyHex: newBackupKey() });
    expect(wrongKey.valid).to.equal(false);
    expect(wrongKey.encryptedBackupHashMatches).to.equal(true);
    expect(wrongKey.decrypted).to.equal(false);

    // Corrupted ciphertext: hash mismatch stops recovery before decryption.
    const badCt = clone(envelope);
    const buf = Buffer.from(badCt.ciphertext, "base64");
    buf[0] ^= 0xff;
    badCt.ciphertext = buf.toString("base64");
    const badHash = await recoverSnapshot({ ...base, envelope: badCt });
    expect(badHash.valid).to.equal(false);
    expect(badHash.encryptedBackupHashMatches).to.equal(false);
    expect(badHash.decrypted).to.equal(false);

    // Tampered authentication tag.
    const badTag = { ...clone(envelope), tag: "00".repeat(16) };
    const tagResult = await recoverSnapshot({ ...base, envelope: badTag });
    expect(tagResult.valid).to.equal(false);
    expect(tagResult.encryptedBackupHashMatches).to.equal(true);
    expect(tagResult.decrypted).to.equal(false);

    // Manifest mismatch: wrong encryptedBackupHash in manifest.
    const badManifest = { ...clone(manifest), encryptedBackupHash: "0x" + "00".repeat(32) };
    const manifestResult = await recoverSnapshot({ ...base, manifest: badManifest });
    expect(manifestResult.valid).to.equal(false);
    expect(manifestResult.encryptedBackupHashMatches).to.equal(false);

    // Tampered manifest field without updating hash.
    const tamperedManifest = { ...clone(manifest), recordCount: 4 };
    const tamperedResult = await recoverSnapshot({ ...base, manifest: tamperedManifest });
    expect(tamperedResult.valid).to.equal(false);
    expect(tamperedResult.manifestHashMatches).to.equal(false);

    // On-chain record belongs to another version: root mismatch.
    const wrongChain = await recoverSnapshot({
      ...base,
      getOnChainRecord: async () => ({ root: "0x" + "11".repeat(32), manifestHash: published.manifestHash, recordCount: 3n })
    });
    expect(wrongChain.valid).to.equal(false);
    expect(wrongChain.onChain.rootMatches).to.equal(false);

    // Valid recovery passes all checks.
    const good = await recoverSnapshot(base);
    expect(good.valid).to.equal(true);
  });

  it("reports restore failures separately from backup verification", async function () {
    const s = stores();
    const published = await publishSnapshot({
      businessDate: DATE,
      version: 1,
      records: makeRecords(),
      keyHex,
      destinations: s.destinations,
      immutableDestination: s.immutableDestination,
      registry,
      signer: uploader
    });
    const copy = s.destinations[0].get(published.snapshotId);
    const recovered = await recoverSnapshot({
      envelope: copy[BACKUP_FILE].toString("utf8"),
      manifest: JSON.parse(copy[MANIFEST_FILE].toString("utf8")),
      expectedManifestHash: published.manifestHash,
      keyHex
    });
    expect(recovered.valid).to.equal(true);

    const throwingTarget = {
      async restore() {
        throw new Error("database unavailable");
      },
      async read() {
        return null;
      }
    };
    const failed = await restoreSnapshot({ snapshotId: published.snapshotId, records: recovered.records, target: throwingTarget });
    expect(failed.restoreSucceeded).to.equal(false);
    expect(failed.postRestoreValid).to.equal(false);
    expect(failed.error).to.match(/database unavailable/);

    const corruptingTarget = {
      async restore(_id, records) {
        await new MemoryRestoreTarget().restore(_id, records);
        this.records = records.map((r) => ({ ...r }));
        this.records[0].assetQuantity = "1";
      },
      async read() {
        return this.records;
      }
    };
    const badRestore = await restoreSnapshot({
      snapshotId: published.snapshotId,
      records: recovered.records,
      target: corruptingTarget
    });
    expect(badRestore.restoreSucceeded).to.equal(true);
    expect(badRestore.postRestoreValid).to.equal(false);
    expect(badRestore.error).to.match(/field mismatch/);

    let err1 = null;
    try {
      await restoreSnapshot({ snapshotId: published.snapshotId, records: [], target: new MemoryRestoreTarget() });
    } catch (e) {
      err1 = e;
    }
    expect(err1 && err1.message).to.match(/non-empty/);
    let err2 = null;
    try {
      await restoreSnapshot({ snapshotId: published.snapshotId, records: recovered.records, target: null });
    } catch (e) {
      err2 = e;
    }
    expect(err2 && err2.message).to.match(/restore target/);
  });
});
