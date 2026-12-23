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
const { PROOF_SCHEMA, rebuildFromManifest } = require("./snapshot");

/**
 * Proof creation and verification.
 *
 * A proof bundle carries exactly ONE leaf (record + its salt), the leaf hash,
 * the Merkle proof (sibling hashes), root, businessDate, version and count.
 * It never carries the manifest or other leaves.
 */

function createProof(manifest, args) {
  if (args === null || typeof args !== "object") throw new Error("createProof needs customerId, securitiesCode and warehouseCode");
  const { customerId: rawCustomerId, securitiesCode, warehouseCode } = args;
  const { tree, normalized, leafHashes } = rebuildFromManifest(manifest);
  const customerId = normalizeCustomerId(rawCustomerId);
  const secCode = normalizeCode(securitiesCode, "securitiesCode");
  const whCode = normalizeCode(warehouseCode, "warehouseCode");
  const targetKey = leafKey({
    customerId,
    securitiesCode: secCode,
    warehouseCode: whCode,
    businessDate: manifest.businessDate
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
    businessDate: manifest.businessDate,
    version: manifest.version,
    root: manifest.root,
    recordCount: manifest.recordCount,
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
 *   expectedRoot        - root to compare with (e.g. read from chain or manifest)
 *   manifest            - plaintext manifest to cross-check root/version/date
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
    const rebuilt = rebuildFromManifest(options.manifest);
    checks.manifestMatches =
      rebuilt.tree.root === bundle.root &&
      options.manifest.businessDate === bundle.businessDate &&
      options.manifest.version === bundle.version &&
      options.manifest.recordCount === bundle.recordCount;
    const inManifest = rebuilt.normalized.some(
      (r) => leafKey(r) === leafKey(rec) && r.salt === rawLeaf.salt
    );
    checks.manifestMatches = checks.manifestMatches && inManifest;
  }

  if (options.expectedManifestHash !== undefined) {
    if (options.manifest === undefined) {
      throw new Error("expectedManifestHash requires the plaintext manifest");
    }
    if (!isHex32(options.expectedManifestHash)) throw new Error("expectedManifestHash must be a 32-byte hex string");
    checks.manifestHashMatches =
      manifestHash(options.manifest).toLowerCase() === options.expectedManifestHash.toLowerCase();
  }

  const valid =
    checks.leafHashMatches &&
    checks.proofValid &&
    checks.expectedRootMatches &&
    checks.manifestMatches &&
    checks.manifestHashMatches;

  return {
    valid,
    businessDate: bundle.businessDate,
    version: bundle.version,
    root: bundle.root,
    recordCount: bundle.recordCount,
    computedLeafHash,
    checks
  };
}

/**
 * Verifies a bundle against the on-chain root using read-only calls.
 * getRoot is an eth_call. verifyProof is also a view call (eth_call), never a
 * transaction, so no proof data is published on-chain.
 */
async function verifyOnChain(bundle, registryContract, options = {}) {
  const local = verifyBundle(bundle, options);
  const onChain = await registryContract.getRoot(bundle.businessDate, bundle.version);
  const onChainRoot = onChain.root ?? onChain[0];
  const onChainManifestHash = onChain.manifestHash ?? onChain[1];
  const onChainRecordCount = onChain.recordCount ?? onChain[2];
  const proofValidOnChain = await registryContract.verifyProof(
    bundle.businessDate,
    bundle.version,
    local.computedLeafHash,
    bundle.proof
  );

  const rootMatchesOnChain = onChainRoot.toLowerCase() === bundle.root.toLowerCase();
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
      localWithChainRoot.valid &&
      proofValidOnChain === true &&
      manifestHashMatches,
    businessDate: bundle.businessDate,
    version: bundle.version,
    root: bundle.root,
    onChainRoot,
    onChainManifestHash,
    onChainRecordCount: onChainRecordCount.toString(),
    proofValidOnChain,
    rootMatchesOnChain,
    manifestHashMatches,
    checks: localWithChainRoot.checks
  };
}

module.exports = {
  createProof,
  verifyBundle,
  verifyOnChain
};
