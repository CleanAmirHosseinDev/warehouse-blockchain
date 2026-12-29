/**
 * .NET artifact-shaped snapshot documents: build, parse and integrity verify.
 *
 * Authoritative shapes (warehouse-management-server, Reporting.App):
 *   Dtos/SnapshotArtifactDocument.cs, SnapshotArtifactRecord.cs
 *   Services/SnapshotArtifactVerifier.cs   (IsIntact logic mirrored here)
 *   Services/CustomerAssetSnapshotCryptoService.cs (build/order/policy mirrored)
 *
 * The JS document is the camelCase mirror of the .NET PascalCase artifact:
 *   { snapshotId, businessDay, state, schemaVersion, encodingVersion,
 *     hashAlgorithm, merkleAlgorithmVersion, rootHash, leafCount, recordCount,
 *     createdAtUtc, finalizedAtUtc, records: [{ recordIndex, ...13 canonical
 *     fields..., salt, canonicalHash, leafHash, proof: [{ hash, isLeft }] }] }
 *
 * parseDotnetArtifact reads real .NET artifact JSON WITHOUT float round-trips:
 * int64 fields (CustomerId, CustomerUniqueCode, WarehouseGroupId, CommodityId)
 * and Amount are captured as raw numeric TOKENS from the JSON text and kept as
 * strings; only structural data goes through JSON.parse. Amount tokens are
 * normalized to canonical F6 by zero-padding only (never rounded; higher
 * scales are rejected).
 */

const { randomBytes, randomUUID, createHash } = require("crypto");
const {
  ENCODING_VERSION,
  normalizeRecord,
  recordFields,
  canonicalBytes,
  canonicalHashHex,
  prepareOrderedRecords,
  assertNoDuplicateCanonicalRecords,
  normalizeAmount,
  normalizeBusinessDay,
  isHex32,
  toPlainHex
} = require("./normalize");
const { leafHash, buildTree, buildRoot, generateProof, verifyProof, toHex, fromHex, HASH_SIZE_IN_BYTES } = require("./merkle");

const ARTIFACT_STATE = Object.freeze({ Pending: "Pending", Finalized: "Finalized", Failed: "Failed" });
const DOTNET_SCHEMA_VERSION = "1.0";
const HASH_ALGORITHM = "SHA-256";
const MERKLE_ALGORITHM_VERSION = 1;

function generateSalt() {
  return toHex(randomBytes(HASH_SIZE_IN_BYTES));
}

/**
 * Builds a Finalized artifact document from raw records, mirroring the .NET
 * crypto service policy: canonical order (business keys + CanonicalHash
 * tie-breaker), duplicate abort, one random 32-byte salt per record, ordered
 * SHA-256 tree, proofs for every record.
 *
 * Empty record sets are rejected here because the registry requires
 * recordCount > 0 to publish; empty-root behavior is covered at tree level.
 */
function buildArtifact({ businessDay, records, createdAtUtc, snapshotId, saltFor } = {}) {
  normalizeBusinessDay(businessDay, "businessDay");
  if (!Array.isArray(records) || records.length === 0) {
    throw new Error("records must be a non-empty array for a publishable artifact");
  }
  const { records: ordered, canonicalHashes } = prepareOrderedRecords(records);
  assertNoDuplicateCanonicalRecords(canonicalHashes);
  for (const rec of ordered) {
    if (rec.businessDay !== businessDay) {
      throw new Error(`record businessDay ${rec.businessDay} does not match snapshot businessDay ${businessDay}`);
    }
  }

  const saltFn = saltFor || generateSalt;
  const prepared = ordered.map((rec, index) => {
    const saltHex = toPlainHex(saltFn(rec, index), "salt");
    if (!isHex32(saltHex)) throw new Error(`salt for record ${index} must be 32 bytes`);
    const canonical = canonicalBytes(rec);
    const leaf = leafHash(fromHex(saltHex, "salt"), canonical);
    return { rec, saltHex, canonical, leaf };
  });

  const leaves = prepared.map((p) => p.leaf);
  const tree = buildTree(leaves);
  const outRecords = prepared.map((p, i) => ({
    recordIndex: i,
    ...recordFields(p.rec),
    salt: p.saltHex,
    canonicalHash: toHex(createHash("sha256").update(p.canonical).digest()),
    leafHash: toHex(p.leaf),
    proof: tree.levels ? generateProof(tree.levels, i).map((s) => ({ hash: s.hash, isLeft: s.isLeft })) : []
  }));

  return {
    snapshotId: snapshotId || randomUUID(),
    businessDay,
    state: ARTIFACT_STATE.Finalized,
    schemaVersion: DOTNET_SCHEMA_VERSION,
    encodingVersion: ENCODING_VERSION,
    hashAlgorithm: HASH_ALGORITHM,
    merkleAlgorithmVersion: MERKLE_ALGORITHM_VERSION,
    rootHash: tree.root,
    leafCount: leaves.length,
    recordCount: leaves.length,
    createdAtUtc: createdAtUtc || new Date().toISOString(),
    finalizedAtUtc: new Date().toISOString(),
    records: outRecords
  };
}

function numberTokenRegex(field) {
  // The trailing lookahead rejects truncated exponent tokens: "Amount":1e3
  // must NOT silently capture "1". A numeric token must not be followed by
  // another word character or a dot; anything else fails loudly downstream
  // (token-count mismatch) instead of guessing.
  return new RegExp(`"${field}"\\s*:\\s*(-?\\d+(?:\\.\\d+)?|null)(?![\\w.])`, "g");
}

/** Captures raw numeric tokens for one field, in document order. No floats. */
function extractNumberTokens(text, field) {
  const regex = numberTokenRegex(field);
  const tokens = [];
  let match;
  while ((match = regex.exec(text)) !== null) tokens.push(match[1]);
  return tokens;
}

function requireIntToken(token, context, field) {
  if (token === "null" || !/^-?\d+$/.test(token)) {
    throw new Error(`${context}.${field} must be an integer token in the artifact JSON`);
  }
  return token;
}

function nullableStringField(value, context, field) {
  if (value === null || value === undefined) return null;
  if (typeof value !== "string") throw new Error(`${context}.${field} must be a string or null`);
  return value;
}

function intField(value, context, field) {
  if (!Number.isInteger(value)) throw new Error(`${context}.${field} must be an integer`);
  return value;
}

function hexField(value, context, field, { required = true } = {}) {
  if (value === null || value === undefined) {
    if (required) throw new Error(`${context}.${field} is required`);
    return null;
  }
  if (typeof value !== "string") throw new Error(`${context}.${field} must be a hex string`);
  return toPlainHex(value, `${context}.${field}`);
}

/**
 * Parses real .NET artifact JSON (PascalCase) into the JS camelCase document.
 * int64 and Amount values are captured as raw tokens (lossless); all other
 * structural data is JSON-parsed.
 */
function parseDotnetArtifact(text) {
  if (typeof text !== "string") throw new Error("artifact must be a JSON string");
  let raw;
  try {
    raw = JSON.parse(text);
  } catch (e) {
    throw new Error(`artifact JSON is invalid: ${e.message}`);
  }
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) throw new Error("artifact must be a JSON object");

  const recordsRaw = Array.isArray(raw.Records) ? raw.Records : [];
  const amountTokens = extractNumberTokens(text, "Amount");
  const customerIdTokens = extractNumberTokens(text, "CustomerId");
  const uniqueCodeTokens = extractNumberTokens(text, "CustomerUniqueCode");
  const wgTokens = extractNumberTokens(text, "WarehouseGroupId");
  const commodityTokens = extractNumberTokens(text, "CommodityId");
  for (const [name, tokens] of [
    ["Amount", amountTokens],
    ["CustomerId", customerIdTokens],
    ["CustomerUniqueCode", uniqueCodeTokens],
    ["WarehouseGroupId", wgTokens],
    ["CommodityId", commodityTokens]
  ]) {
    if (tokens.length !== recordsRaw.length) {
      throw new Error(`artifact numeric token capture for ${name} (${tokens.length}) does not align with record count (${recordsRaw.length})`);
    }
  }

  const records = recordsRaw.map((r, i) => {
    const context = `artifact record ${i}`;
    if (r === null || typeof r !== "object") throw new Error(`${context} is not an object`);
    if (amountTokens[i] === "null") throw new Error(`${context}.Amount must not be null`);
    return {
      recordIndex: intField(r.RecordIndex, context, "RecordIndex"),
      customerId: requireIntToken(customerIdTokens[i], context, "CustomerId"),
      customerUniqueCode: requireIntToken(uniqueCodeTokens[i], context, "CustomerUniqueCode"),
      customerDisplayCode: nullableStringField(r.CustomerDisplayCode, context, "CustomerDisplayCode"),
      customerDerivativesCode: nullableStringField(r.CustomerDerivativesCode, context, "CustomerDerivativesCode"),
      warehouseGroupId: wgTokens[i] === "null" ? null : requireIntToken(wgTokens[i], context, "WarehouseGroupId"),
      warehouseGroupName: nullableStringField(r.WarehouseGroupName, context, "WarehouseGroupName"),
      commodityId: commodityTokens[i] === "null" ? null : requireIntToken(commodityTokens[i], context, "CommodityId"),
      unitName: nullableStringField(r.UnitName, context, "UnitName"),
      recordKind: intField(r.RecordKind, context, "RecordKind"),
      walletType: intField(r.WalletType, context, "WalletType"),
      walletScope: intField(r.WalletScope, context, "WalletScope"),
      amount: normalizeAmount(amountTokens[i], `${context}.Amount`),
      businessDay: intField(r.BusinessDay, context, "BusinessDay"),
      salt: hexField(r.Salt, context, "Salt"),
      canonicalHash: hexField(r.CanonicalHash, context, "CanonicalHash"),
      leafHash: hexField(r.LeafHash, context, "LeafHash", { required: false }),
      proof: Array.isArray(r.Proof)
        ? r.Proof.map((s) => ({ hash: s.Hash, isLeft: s.IsLeft }))
        : []
    };
  });

  return {
    snapshotId: typeof raw.SnapshotId === "string" ? raw.SnapshotId : (() => { throw new Error("artifact.SnapshotId is required"); })(),
    businessDay: intField(raw.BusinessDay, "artifact", "BusinessDay"),
    state: typeof raw.State === "string" ? raw.State : (() => { throw new Error("artifact.State is required"); })(),
    schemaVersion: typeof raw.SchemaVersion === "string" ? raw.SchemaVersion : (() => { throw new Error("artifact.SchemaVersion is required"); })(),
    encodingVersion: intField(raw.EncodingVersion, "artifact", "EncodingVersion"),
    hashAlgorithm: typeof raw.HashAlgorithm === "string" ? raw.HashAlgorithm : (() => { throw new Error("artifact.HashAlgorithm is required"); })(),
    merkleAlgorithmVersion: intField(raw.MerkleAlgorithmVersion, "artifact", "MerkleAlgorithmVersion"),
    rootHash: raw.RootHash === null || raw.RootHash === undefined ? null : hexField(raw.RootHash, "artifact", "RootHash"),
    leafCount: intField(raw.LeafCount, "artifact", "LeafCount"),
    recordCount: intField(raw.RecordCount, "artifact", "RecordCount"),
    createdAtUtc: typeof raw.CreatedAtUtc === "string" ? raw.CreatedAtUtc : (() => { throw new Error("artifact.CreatedAtUtc is required"); })(),
    finalizedAtUtc: raw.FinalizedAtUtc === null || raw.FinalizedAtUtc === undefined ? null : String(raw.FinalizedAtUtc),
    records
  };
}

function hexEquals(a, b) {
  return String(a).toLowerCase() === String(b).toLowerCase();
}

/**
 * Mirrors SnapshotArtifactVerifier.IsIntact: recomputes every canonical hash,
 * salt binding, leaf hash, the Merkle root and every proof. Pending artifacts
 * are checked for canonical/salt binding only; Failed artifacts are invalid.
 * Returns { valid, computedRoot, error } without throwing on invalid content.
 */
function verifyArtifactIntegrity(artifact) {
  try {
    if (!artifact || typeof artifact !== "object") throw new Error("artifact must be an object");
    const { state, records } = artifact;
    if (!Object.values(ARTIFACT_STATE).includes(state)) throw new Error(`unknown artifact state: ${state}`);
    if (state === ARTIFACT_STATE.Failed) throw new Error("failed artifacts are not verifiable");
    if (!Array.isArray(records)) throw new Error("artifact.records must be an array");
    if (!Number.isInteger(artifact.recordCount) || artifact.recordCount < 0) throw new Error("recordCount must be a non-negative integer");
    if (!Number.isInteger(artifact.leafCount) || artifact.leafCount < 0) throw new Error("leafCount must be a non-negative integer");

    const isFinalized = state === ARTIFACT_STATE.Finalized;
    if (isFinalized) {
      if (records.length !== artifact.recordCount || artifact.recordCount !== artifact.leafCount) {
        throw new Error("record/leaf counts do not match the record list");
      }
    } else {
      if (records.length !== artifact.recordCount) throw new Error("record count does not match the record list");
      if (artifact.leafCount !== 0) throw new Error("pending artifacts must have leafCount 0");
    }

    const leaves = [];
    for (let i = 0; i < records.length; i++) {
      const record = records[i];
      if (record.recordIndex !== i) throw new Error(`record at position ${i} has recordIndex ${record.recordIndex}`);
      const rec = normalizeRecord(recordFields(record), `artifact record ${i}`);
      const canonical = canonicalBytes(rec);
      const canonicalHash = toHex(createHash("sha256").update(canonical).digest());
      if (!hexEquals(canonicalHash, record.canonicalHash)) {
        throw new Error(`record ${i}: canonicalHash does not match recomputation`);
      }
      if (!isHex32(record.salt)) throw new Error(`record ${i}: salt must be 32 bytes`);
      const saltBuf = fromHex(record.salt, `record ${i} salt`);
      const leaf = leafHash(saltBuf, canonical);
      if (!isFinalized) {
        if (record.leafHash !== null && record.leafHash !== undefined) {
          throw new Error(`record ${i}: pending artifact must not carry leafHash`);
        }
        continue;
      }
      if (!hexEquals(toHex(leaf), record.leafHash)) {
        throw new Error(`record ${i}: leafHash does not match recomputation from salt + canonical`);
      }
      leaves.push(leaf);
    }

    if (!isFinalized) return { valid: true, computedRoot: null, error: null };

    const root = buildRoot(leaves);
    const computedRoot = toHex(root);
    if (!hexEquals(computedRoot, artifact.rootHash)) {
      throw new Error(`rootHash does not match recomputation (computed ${computedRoot})`);
    }
    for (let i = 0; i < records.length; i++) {
      if (!verifyProof(leaves[i], records[i].proof, root)) {
        throw new Error(`record ${i}: proof does not verify against the root`);
      }
    }
    return { valid: true, computedRoot, error: null };
  } catch (e) {
    return { valid: false, computedRoot: null, error: e.message };
  }
}

function assertFinalizedArtifact(artifact) {
  if (!artifact || artifact.state !== ARTIFACT_STATE.Finalized) {
    throw new Error("only Finalized artifacts can be published or backed up");
  }
}

module.exports = {
  ARTIFACT_STATE,
  DOTNET_SCHEMA_VERSION,
  HASH_ALGORITHM,
  MERKLE_ALGORITHM_VERSION,
  generateSalt,
  buildArtifact,
  parseDotnetArtifact,
  verifyArtifactIntegrity,
  assertFinalizedArtifact
};
