/**
 * Proof creation and verification — .NET-aligned ordered SHA-256 protocol.
 *
 * A proof bundle carries exactly ONE leaf (record + its salt), the leaf hash,
 * the ordered Merkle proof steps [{ hash, isLeft }], the root, businessDate,
 * the .NET artifact identity (GUID), recordCount and recordIndex. It never
 * carries the full artifact, the manifest records or other leaves.
 *
 * isLeft semantics (mirrors .NET SnapshotMerkleTree.VerifyProof):
 *   isLeft=true  -> current = parentHash(current, sibling)   (0x01 prefix)
 *   isLeft=false -> current = parentHash(sibling, current)
 * Sibling hashes are NEVER sorted; steps are processed bottom-up in order.
 *
 * All hashes are plain lowercase 64-char hex internally; ethers byte32
 * conversion ("0x" prefix) happens only at the contract-call boundary.
 */

const { createHash } = require("crypto");
const { normalizeRecord, recordFields, canonicalBytes, isHex32 } = require("./normalize");
const { leafHash, fromHex, toHex, verifyProof } = require("./merkle");
const { manifestHash, assertManifest, assertBusinessDate } = require("./manifest");

const PROOF_SCHEMA = "warehouse-dotnet-proof-v1";

function toBytes32(plainHex) {
  return "0x" + plainHex;
}

function plainHex(value) {
  const s = String(value);
  return (s.startsWith("0x") || s.startsWith("0X") ? s.slice(2) : s).toLowerCase();
}

/**
 * Creates a single-leaf proof bundle from a Finalized .NET artifact document.
 * Fails loudly if the stored canonicalHash, leafHash or proof do not match
 * recomputation — a proof is never emitted from an inconsistent artifact.
 */
function createProof(artifact, recordIndex, { version } = {}) {
  if (!artifact || artifact.state !== "Finalized") throw new Error("proofs require a Finalized artifact");
  if (!Array.isArray(artifact.records)) throw new Error("artifact.records must be an array");
  if (!Number.isInteger(recordIndex) || recordIndex < 0 || recordIndex >= artifact.records.length) {
    throw new RangeError(`recordIndex ${recordIndex} is out of range`);
  }
  const stored = artifact.records[recordIndex];
  if (stored.recordIndex !== recordIndex) {
    throw new Error(`record at index ${recordIndex} has recordIndex ${stored.recordIndex}`);
  }

  const rec = normalizeRecord(recordFields(stored), `proof record ${recordIndex}`);
  const canonical = canonicalBytes(rec);
  const computedCanonicalHash = toHex(createHash("sha256").update(canonical).digest());
  if (computedCanonicalHash !== plainHex(stored.canonicalHash)) {
    throw new Error(`record ${recordIndex}: stored canonicalHash does not match recomputation`);
  }
  if (!isHex32(stored.salt)) throw new Error(`record ${recordIndex}: salt must be 32 bytes`);
  const computedLeaf = toHex(leafHash(fromHex(stored.salt, "salt"), canonical));
  if (computedLeaf !== plainHex(stored.leafHash)) {
    throw new Error(`record ${recordIndex}: stored leafHash does not match recomputation from salt + canonical`);
  }
  const rootBuf = fromHex(artifact.rootHash, "rootHash");
  const steps = stored.proof.map((s) => ({ hash: s.hash, isLeft: s.isLeft }));
  if (!verifyProof(fromHex(computedLeaf, "leaf"), steps, rootBuf)) {
    throw new Error(`record ${recordIndex}: stored proof does not verify against the artifact root`);
  }

  const bundle = {
    schema: PROOF_SCHEMA,
    dotnetSnapshotId: artifact.snapshotId,
    businessDate: artifact.businessDay,
    root: plainHex(artifact.rootHash),
    recordCount: artifact.recordCount,
    recordIndex,
    leaf: recordFields(rec),
    salt: plainHex(stored.salt),
    leafHash: computedLeaf,
    proof: steps.map((s) => ({ hash: plainHex(s.hash), isLeft: s.isLeft }))
  };
  if (version !== undefined) bundle.version = version;
  return bundle;
}

/**
 * Verifies a proof bundle locally. Never throws for a valid-shaped bundle
 * whose leaf binding, proof or manifest bindings fail; reports each check
 * independently.
 */
function verifyBundle(bundle, options = {}) {
  const checks = {
    leafHashMatches: false,
    proofValid: false,
    expectedRootMatches: true,
    manifestMatches: true,
    manifestHashMatches: true
  };
  let computedLeafHash = null;
  let error = null;
  try {
    if (bundle === null || typeof bundle !== "object") throw new Error("bundle must be an object");
    if (bundle.schema !== PROOF_SCHEMA) throw new Error(`unsupported proof schema: ${bundle.schema}`);
    assertBusinessDate(bundle.businessDate, "bundle.businessDate");
    if (!Number.isInteger(bundle.recordCount) || bundle.recordCount < 1) {
      throw new Error("bundle.recordCount must be a positive integer");
    }
    if (typeof bundle.root !== "string" || !isHex32(bundle.root)) throw new Error("bundle.root must be 64 hex characters");
    if (!isHex32(bundle.salt)) throw new Error("bundle.salt must be 32 bytes");
    if (!Array.isArray(bundle.proof)) throw new Error("bundle.proof must be an array");
    for (const step of bundle.proof) {
      if (!step || typeof step.hash !== "string" || !isHex32(step.hash) || typeof step.isLeft !== "boolean") {
        throw new Error("each proof step must be { hash: 64-hex, isLeft: boolean }");
      }
    }

    const rec = normalizeRecord(bundle.leaf, "bundle.leaf");
    const canonical = canonicalBytes(rec);
    computedLeafHash = toHex(leafHash(fromHex(bundle.salt, "salt"), canonical));
    checks.leafHashMatches = typeof bundle.leafHash === "string" && plainHex(bundle.leafHash) === computedLeafHash;

    const rootBuf = fromHex(bundle.root, "root");
    checks.proofValid = verifyProof(fromHex(computedLeafHash, "leaf"), bundle.proof, rootBuf);

    if (options.expectedRoot !== undefined) {
      checks.expectedRootMatches = plainHex(options.expectedRoot) === bundle.root;
    }
    if (options.manifest !== undefined) {
      const m = assertManifest(options.manifest, { requireContentHash: false });
      checks.manifestMatches =
        plainHex(m.merkleRoot) === bundle.root &&
        m.businessDate === bundle.businessDate &&
        (bundle.version === undefined || m.version === bundle.version) &&
        m.recordCount === bundle.recordCount &&
        (bundle.dotnetSnapshotId === undefined ||
          String(m.dotnetSnapshotId).toLowerCase() === String(bundle.dotnetSnapshotId).toLowerCase());
      if (options.expectedManifestHash !== undefined) {
        checks.manifestHashMatches = manifestHash(m) === plainHex(options.expectedManifestHash);
      }
    }
  } catch (e) {
    error = e.message;
    checks.leafHashMatches = false;
    checks.proofValid = false;
  }

  const valid =
    !error &&
    checks.leafHashMatches &&
    checks.proofValid &&
    checks.expectedRootMatches &&
    checks.manifestMatches &&
    checks.manifestHashMatches;

  return {
    valid,
    error,
    computedLeafHash,
    checks,
    dotnetSnapshotId: bundle && bundle.dotnetSnapshotId,
    businessDate: bundle && bundle.businessDate,
    version: bundle && bundle.version,
    recordCount: bundle && bundle.recordCount,
    root: bundle && bundle.root
  };
}

/**
 * Verifies a bundle against the on-chain record using read-only calls
 * (getRoot + verifyProof are view functions / eth_call — never transactions).
 * Privacy: calldata of eth_call requests may be visible to the RPC provider;
 * real customer leaves must only be checked against nodes you trust.
 */
async function verifyOnChain(bundle, registry, options = {}) {
  const local = verifyBundle(bundle, options);
  const onChain = await registry.getRoot(bundle.businessDate, bundle.version);
  const onChainRoot = onChain.root ?? onChain[0];
  const onChainManifestHash = onChain.manifestHash ?? onChain[1];
  const onChainRecordCount = onChain.recordCount ?? onChain[2];
  const onChainPublisher = onChain.publisher ?? onChain[4];

  const proofValidOnChain = await registry.verifyProof(
    bundle.businessDate,
    bundle.version,
    toBytes32(local.computedLeafHash),
    bundle.proof.map((s) => toBytes32(plainHex(s.hash))),
    bundle.proof.map((s) => s.isLeft)
  );

  const rootMatchesOnChain = plainHex(onChainRoot) === plainHex(bundle.root);
  const recordCountMatchesOnChain = onChainRecordCount.toString() === String(bundle.recordCount);
  const localWithChainRoot = verifyBundle(bundle, { ...options, expectedRoot: onChainRoot });
  let manifestHashMatches = local.checks.manifestHashMatches;
  if (options.manifest !== undefined) {
    manifestHashMatches = manifestHashMatches && manifestHash(options.manifest) === plainHex(onChainManifestHash);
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
    dotnetSnapshotId: bundle.dotnetSnapshotId,
    businessDate: bundle.businessDate,
    version: bundle.version,
    root: bundle.root,
    onChainRoot,
    onChainManifestHash,
    onChainRecordCount,
    onChainPublisher,
    proofValidOnChain,
    rootMatchesOnChain,
    recordCountMatchesOnChain,
    manifestHashMatches,
    checks: localWithChainRoot.checks
  };
}

module.exports = {
  PROOF_SCHEMA,
  toBytes32,
  plainHex,
  createProof,
  verifyBundle,
  verifyOnChain
};
