const { ethers } = require("ethers");
const {
  assertBusinessDate,
  assertVersion,
  assertSalt,
  normalizeRecord,
  normalizeCustomerId,
  normalizeCode,
  leafKey,
  leafValues
} = require("./normalize");
const { computeLeafHash, getProof, verifyProof } = require("./merkle");
const { manifestHash } = require("./manifest");
const { PROOF_SCHEMA, rebuildFromData, assertManifest } = require("./snapshot");

/**
 * Proof creation and verification.
 *
 * A proof bundle carries exactly ONE leaf (record + its salt), the leaf hash,
 * the Merkle proof (sibling hashes), root, businessDate, version, snapshotId
 * and count. It never carries the full backup, the manifest records or other
 * leaves.
 *
 * Input to createProof is the decrypted snapshot data (records + salts).
 * verifyBundle accepts the public manifest (metadata only) for binding checks.
 */

function createProof(data, args) {
  if (args === null || typeof args !== "object") throw new Error("createProof needs customerId, securitiesCode and warehouseCode");
  const { customerId: rawCustomerId, securitiesCode, warehouseCode } = args;
  const { tree, normalized, leafHashes } = rebuildFromData(data);
  const customerId = normalizeCustomerId(rawCustomerId);
  const secCode = normalizeCode(securitiesCode, "securitiesCode");
  const whCode = normalizeCode(warehouseCode, "warehouseCode");
  const targetKey = leafKey({
    customerId,
    securitiesCode: secCode,
    warehouseCode: whCode,
    businessDate: data.businessDate
  });

  let index = -1;
  for (let i = 0; i < normalized.length; i++) {
    if (leafKey(normalized[i]) === targetKey) {
      index = i;
      break;
    }
  }
  if (index === -1) throw new Error("record is not in this snapshot");

  const rec = normalized[index];
  const leafHash = "0x" + leafHashes[index].toString("hex");
  const proof = getProof(tree, leafHashes[index]);

  return {
    schema: PROOF_SCHEMA,
    snapshotId: data.snapshotId,
    businessDate: data.businessDate,
    version: data.version,
    root: data.merkleRoot,
    recordCount: data.recordCount,
    leaf: {
      customerId: rec.customerId,
      securitiesCode: rec.securitiesCode,
      warehouseCode: rec.warehouseCode,
      assetQuantity: rec.assetQuantity.toString(),
      assetUnit: rec.assetUnit,
      debtAmountRial: rec.debtAmountRial.toString(),
      businessDate: rec.businessDate,
      salt: rec.salt
    },
    leafHash,
    proof
  };
}

function isHex32(value) {
  return ethers.isHexString(value, 32);
}

/**
 * Verifies a proof bundle locally.
 * Options:
 *   expectedRoot         - root to compare with (e.g. read from chain or manifest)
 *   manifest             - public manifest to cross-check root/date/version/count/snapshotId
 *   expectedManifestHash - on-chain manifestHash; requires manifest
 * Returns { valid, ... , checks } without throwing for a valid-shaped bundle
 * whose proof or bindings fail.
 */
function verifyBundle(bundle, options = {}) {
  if (bundle === null || typeof bundle !== "object" || Array.isArray(bundle)) {
    throw new Error("proof bundle must be an object");
  }
  if (bundle.schema !== PROOF_SCHEMA) throw new Error(`unsupported proof schema: ${bundle.schema}`);
  assertBusinessDate(bundle.businessDate);
  assertVersion(bundle.version);
  if (!isHex32(bundle.root)) throw new Error("bundle root must be a 32-byte hex string");
  if (!Number.isInteger(bundle.recordCount) || bundle.recordCount < 1) {
    throw new Error("bundle recordCount must be a positive integer");
  }
  if (!Array.isArray(bundle.proof)) throw new Error("bundle proof must be an array");
  for (const node of bundle.proof) {
    if (!isHex32(node)) throw new Error("bundle proof nodes must be 32-byte hex strings");
  }
  const rawLeaf = bundle.leaf;
  if (rawLeaf === null || typeof rawLeaf !== "object" || Array.isArray(rawLeaf)) {
    throw new Error("bundle leaf must be an object");
  }
  if (rawLeaf.businessDate !== bundle.businessDate) {
    throw new Error("bundle leaf businessDate does not match bundle businessDate");
  }
  assertSalt(rawLeaf.salt);

  const rec = normalizeRecord(
    {
      customerId: rawLeaf.customerId,
      securitiesCode: rawLeaf.securitiesCode,
      warehouseCode: rawLeaf.warehouseCode,
      assetQuantity: rawLeaf.assetQuantity,
      assetUnit: rawLeaf.assetUnit,
      debtAmountRial: rawLeaf.debtAmountRial
    },
    bundle.businessDate
  );

  const computedLeafHash = "0x" + computeLeafHash(leafValues(rec, rawLeaf.salt)).toString("hex");

  const leafHashMatches = bundle.leafHash === undefined || bundle.leafHash === computedLeafHash;
  const proofValid = verifyProof(bundle.root, computedLeafHash, bundle.proof);

  const checks = {
    leafHashMatches,
    proofValid,
    expectedRootMatches: true,
    manifestMatches: true,
    manifestHashMatches: true
  };

  if (options.expectedRoot !== undefined) {
    if (!isHex32(options.expectedRoot)) throw new Error("expectedRoot must be a 32-byte hex string");
    checks.expectedRootMatches = options.expectedRoot.toLowerCase() === bundle.root.toLowerCase();
  }

  if (options.manifest !== undefined) {
    assertManifest(options.manifest);
    const m = options.manifest;
    checks.manifestMatches =
      m.merkleRoot.toLowerCase() === bundle.root.toLowerCase() &&
      m.businessDate === bundle.businessDate &&
      m.version === bundle.version &&
      m.recordCount === bundle.recordCount &&
      (bundle.snapshotId === undefined || m.snapshotId.toLowerCase() === String(bundle.snapshotId).toLowerCase());
  }

  if (options.expectedManifestHash !== undefined) {
    if (options.manifest === undefined) {
      throw new Error("expectedManifestHash requires the plaintext manifest");
    }
    if (!isHex32(options.expectedManifestHash)) throw new Error("expectedManifestHash must be a 32-byte hex string");
    checks.manifestHashMatches = manifestHash(options.manifest).toLowerCase() === options.expectedManifestHash.toLowerCase();
  }

  const valid =
    checks.leafHashMatches && checks.proofValid && checks.expectedRootMatches && checks.manifestMatches && checks.manifestHashMatches;

  return {
    valid,
    snapshotId: bundle.snapshotId,
    businessDate: bundle.businessDate,
    version: bundle.version,
    root: bundle.root,
    recordCount: bundle.recordCount,
    computedLeafHash,
    checks
  };
}

/**
 * Verifies a bundle against the on-chain record using read-only calls.
 * getRoot and verifyProof are view calls (eth_call), never transactions.
 */
async function verifyOnChain(bundle, registryContract, options = {}) {
  const local = verifyBundle(bundle, options);
  const onChain = await registryContract.getRoot(bundle.businessDate, bundle.version);
  const onChainRoot = onChain.root ?? onChain[0];
  const onChainManifestHash = onChain.manifestHash ?? onChain[1];
  const onChainRecordCount = onChain.recordCount ?? onChain[2];
  const onChainPublisher = onChain.publisher ?? onChain[4];
  const proofValidOnChain = await registryContract.verifyProof(
    bundle.businessDate,
    bundle.version,
    local.computedLeafHash,
    bundle.proof
  );

  const rootMatchesOnChain = onChainRoot.toLowerCase() === bundle.root.toLowerCase();
  const recordCountMatchesOnChain = onChainRecordCount.toString() === String(bundle.recordCount);
  const localWithChainRoot = verifyBundle(bundle, { ...options, expectedRoot: onChainRoot });
  let manifestHashMatches = local.checks.manifestHashMatches;
  if (options.manifest !== undefined) {
    manifestHashMatches =
      manifestHashMatches && manifestHash(options.manifest).toLowerCase() === onChainManifestHash.toLowerCase();
  }

  return {
    valid:
      local.valid &&
      local.checks.proofValid &&
      rootMatchesOnChain &&
      recordCountMatchesOnChain &&
      localWithChainRoot.valid &&
      proofValidOnChain === true &&
      manifestHashMatches,
    snapshotId: bundle.snapshotId,
    businessDate: bundle.businessDate,
    version: bundle.version,
    root: bundle.root,
    onChainRoot,
    onChainManifestHash,
    onChainRecordCount: onChainRecordCount.toString(),
    onChainPublisher: onChainPublisher ? String(onChainPublisher) : undefined,
    proofValidOnChain,
    rootMatchesOnChain,
    recordCountMatchesOnChain,
    manifestHashMatches,
    checks: localWithChainRoot.checks
  };
}

module.exports = {
  createProof,
  verifyBundle,
  verifyOnChain
};
