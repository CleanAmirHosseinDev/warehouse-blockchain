/**
 * End-to-end integration: REAL .NET fixture -> JS pipeline -> local chain.
 *
 * Uses test/fixtures/e2e-dotnet-fixture.json, produced by the REAL .NET
 * CustomerAssetSnapshotCryptoService + AesGcmSnapshotArtifactCipher (regenerate
 * with: npm run vectors:e2e). Synthetic data only; local Hardhat network only.
 *
 * Demonstrates the mission workflow:
 *   1-7  .NET produced records/canonical/salts/leaves/tree/root/proofs (fixture)
 *   JS   independently re-verifies the artifact and reproduces the .NET order
 *   8    passes the root into the blockchain publication pipeline
 *   9    publishes on the local chain
 *   10-11 reads the stored root back; it equals the .NET root
 *   12   verifies a valid proof (off-chain + on-chain)
 *   13   verifies a modified proof fails
 * Plus: idempotent re-publish, conflict refusal, v2 correction, old-version
 * retention, replay/stranger rejection, encrypted recovery, restore validation
 * and the no-plaintext-in-storage guarantee.
 */
const { expect } = require("chai");
const { ethers } = require("hardhat");
const fs = require("fs");
const path = require("path");
const {
  parseDotnetArtifact,
  verifyArtifactIntegrity,
  prepareOrderedRecords,
  buildArtifact,
  publishSnapshot,
  createProof,
  verifyBundle,
  verifyOnChain,
  recoverSnapshot,
  restoreSnapshot,
  MemoryRestoreTarget,
  DirectoryDestination,
  parseDotnetEnvelope,
  manifestHash,
  MANIFEST_FILE,
  BACKUP_FILE
} = require("../src/index");
const { loadDotnetFixture, tempDir, removeDir } = require("./helpers");

describe("end-to-end .NET -> JS -> Solidity integration", function () {
  const tmpRoots = [];
  afterEach(function () {
    for (const d of tmpRoots) removeDir(d);
    tmpRoots.length = 0;
  });

  function makeDests() {
    const root = tempDir("wh-e2e-");
    tmpRoots.push(root);
    return [
      new DirectoryDestination({ name: "dest-1", dir: path.join(root, "a") }),
      new DirectoryDestination({ name: "dest-2", dir: path.join(root, "b") }),
      new DirectoryDestination({ name: "immutable", dir: path.join(root, "worm"), immutable: true })
    ];
  }

  it("runs the full workflow with the real .NET fixture", async function () {
    const fixture = loadDotnetFixture();
    const [, admin, uploader, uploader2, stranger] = await ethers.getSigners();
    const registry = await ethers.deployContract("DailyRootRegistry", [admin.address, uploader.address, 3600]);
    await registry.waitForDeployment();

    // Steps 1-7: .NET produced the fixture; JS independently re-verifies it.
    const artifact = parseDotnetArtifact(fixture.artifactJson);
    expect(artifact.state).to.equal("Finalized");
    const integrity = verifyArtifactIntegrity(artifact);
    expect(integrity.valid, integrity.error).to.equal(true);
    expect(integrity.computedRoot).to.equal(fixture.rootHash);

    // Comparator cross-check: JS ordering of the REVERSED artifact records
    // reproduces the .NET RecordIndex sequence exactly.
    const reversed = [...artifact.records].reverse();
    const prepared = prepareOrderedRecords(reversed);
    expect(prepared.canonicalHashes).to.deep.equal(
      artifact.records.map((r) => String(r.canonicalHash).toLowerCase())
    );

    // Step 8: publish through the blockchain pipeline (manifest + envelope).
    const dests = makeDests();
    const published = await publishSnapshot({
      artifact,
      businessDate: fixture.businessDate,
      version: 1,
      envelope: fixture.envelopeJson,
      destinations: dests.slice(0, 2),
      immutableDestination: dests[2],
      registry,
      signer: uploader
    });
    expect(published.status).to.equal("published");
    expect(published.root).to.equal(fixture.rootHash);
    expect(published.contentHash).to.equal(
      String(parseDotnetEnvelope(fixture.envelopeJson).contentHash).toLowerCase()
    );

    // Steps 10-11: read the stored root back; it equals the .NET root.
    const rec = await registry.getRoot(fixture.businessDate, 1);
    expect(rec.root).to.equal("0x" + published.root);
    expect(rec.manifestHash).to.equal("0x" + published.manifestHash);
    expect(rec.recordCount).to.equal(BigInt(fixture.recordCount));
    expect(rec.publisher).to.equal(uploader.address);

    // Step 12: verify a valid proof (off-chain + on-chain).
    const bundle = createProof(artifact, 4, { version: 1 });
    const local = verifyBundle(bundle, {
      expectedRoot: published.root,
      manifest: published.manifest,
      expectedManifestHash: published.manifestHash
    });
    expect(local.valid, local.error).to.equal(true);
    const onchain = await verifyOnChain(bundle, registry, {
      manifest: published.manifest,
      expectedManifestHash: published.manifestHash
    });
    expect(onchain.valid, JSON.stringify(onchain.checks)).to.equal(true);
    expect(onchain.proofValidOnChain).to.equal(true);

    // Step 13: modified proofs and leaves fail.
    const badLeaf = JSON.parse(JSON.stringify(bundle));
    badLeaf.leaf.amount = "13.000000";
    expect(verifyBundle(badLeaf, { expectedRoot: published.root }).valid).to.equal(false);

    const badProof = JSON.parse(JSON.stringify(bundle));
    const flipped = Buffer.from(badProof.proof[0].hash, "hex");
    flipped[0] ^= 0xff;
    badProof.proof[0].hash = flipped.toString("hex");
    const onchainBad = await registry.verifyProof(
      fixture.businessDate,
      1,
      "0x" + badProof.leafHash,
      badProof.proof.map((s) => "0x" + s.hash),
      badProof.proof.map((s) => s.isLeft)
    );
    expect(onchainBad).to.equal(false);

    // Idempotent re-publish: no new transaction.
    const again = await publishSnapshot({
      artifact,
      businessDate: fixture.businessDate,
      version: 1,
      envelope: fixture.envelopeJson,
      destinations: dests.slice(0, 2),
      immutableDestination: dests[2],
      registry,
      signer: uploader
    });
    expect(again.status).to.equal("already-published");
    expect(again.txHash).to.equal(null);

    // Different content for the same snapshot+version is refused, never overwritten.
    const changedRecords = artifact.records.map((r, i) =>
      i === 0 ? { ...r, amount: "9999999999999999.999999" } : r
    );
    const conflicting = buildArtifact({
      businessDay: fixture.businessDate,
      records: changedRecords,
      createdAtUtc: artifact.createdAtUtc,
      snapshotId: artifact.snapshotId
    });
    let conflictError = null;
    try {
      await publishSnapshot({
        artifact: conflicting,
        businessDate: fixture.businessDate,
        version: 1,
        destinations: dests.slice(0, 2),
        immutableDestination: dests[2],
        registry,
        signer: uploader
      });
    } catch (e) {
      conflictError = e;
    }
    expect(conflictError).to.not.equal(null);
    expect(conflictError.message).to.match(/already has different/);

    // v2 correction by the second publisher; v1 stays readable and verifiable.
    await registry.connect(admin).grantRole(await registry.UPLOADER_ROLE(), uploader2.address);
    const v2Records = artifact.records.map((r) => ({ ...r }));
    v2Records[1].amount = "77.000000";
    const artifactV2 = buildArtifact({
      businessDay: fixture.businessDate,
      records: v2Records,
      createdAtUtc: "2026-12-02T09:00:00.000Z"
    });
    const published2 = await publishSnapshot({
      artifact: artifactV2,
      businessDate: fixture.businessDate,
      version: 2,
      destinations: dests.slice(0, 2),
      immutableDestination: dests[2],
      registry,
      signer: uploader2
    });
    expect(published2.status).to.equal("published");
    expect(await registry.latestVersion(fixture.businessDate)).to.equal(2n);
    expect(await registry.totalRoots()).to.equal(2n);

    const v1Rec = await registry.getRoot(fixture.businessDate, 1);
    expect(v1Rec.root).to.equal("0x" + published.root);
    const oldBundle = createProof(artifact, 4, { version: 1 });
    const oldCheck = await verifyOnChain(oldBundle, registry, {
      manifest: published.manifest,
      expectedManifestHash: published.manifestHash
    });
    expect(oldCheck.valid).to.equal(true);
    expect(oldCheck.version).to.equal(1);

    // Replay and stranger rejection.
    await expect(
      registry
        .connect(uploader)
        .publishRoot(
          fixture.businessDate,
          2,
          "0x" + published2.root,
          "0x" + published2.manifestHash,
          published2.recordCount
        )
    ).to.be.revertedWithCustomError(registry, "InvalidVersion");
    await expect(
      registry.connect(stranger).publishRoot(fixture.businessDate, 3, ethers.ZeroHash, ethers.ZeroHash, 1)
    ).to.be.revertedWithCustomError(registry, "AccessControlUnauthorizedAccount");
    expect(await registry.totalRoots()).to.equal(2n);

    // Recovery from a stored destination copy (envelope + manifest + key + chain).
    const dest1 = dests[0];
    const copy = dest1.get(artifact.snapshotId);
    const storedManifest = JSON.parse(copy[MANIFEST_FILE].toString("utf8"));
    const recovered = await recoverSnapshot({
      envelope: copy[BACKUP_FILE].toString("utf8"),
      manifest: storedManifest,
      expectedManifestHash: published.manifestHash,
      keyHex: fixture.keyHex,
      getOnChainRecord: (date, version) => registry.getRoot(date, version)
    });
    expect(recovered.valid, recovered.error).to.equal(true);
    expect(recovered.contentHashMatches).to.equal(true);
    expect(recovered.decrypted).to.equal(true);
    expect(recovered.merkleRootMatchesLocal).to.equal(true);
    expect(recovered.onChain.rootMatches).to.equal(true);
    expect(recovered.onChain.manifestHashMatches).to.equal(true);
    expect(recovered.onChain.snapshotIdentityMatches).to.equal(true);
    expect(manifestHash(storedManifest)).to.equal(published.manifestHash);

    // Restore + validate (separate from Merkle verification).
    const target = new MemoryRestoreTarget();
    const restored = await restoreSnapshot({
      snapshotId: artifact.snapshotId,
      records: recovered.records,
      target
    });
    expect(restored.restoreSucceeded).to.equal(true);
    expect(restored.postRestoreValid).to.equal(true);
    expect(restored.restoredCount).to.equal(fixture.recordCount);

    // No plaintext customer data in any destination.
    for (const dest of dests) {
      const folder = path.join(dest.dir, artifact.snapshotId);
      const files = fs.readdirSync(folder).sort();
      expect(files).to.deep.equal([BACKUP_FILE, MANIFEST_FILE].sort());
      const envelopeText = fs.readFileSync(path.join(folder, BACKUP_FILE), "utf8");
      expect(envelopeText).to.not.include("customerId");
      expect(envelopeText).to.not.include("CustomerDisplayCode");
      expect(envelopeText).to.not.include("Records");
      const manifestText = fs.readFileSync(path.join(folder, MANIFEST_FILE), "utf8");
      expect(manifestText).to.not.include("customerId");
      expect(manifestText).to.not.include("amount");
    }
  });
});
