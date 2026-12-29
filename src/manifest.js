/**
 * Deterministic JSON canonicalization + manifest hashing (.NET-aligned protocol).
 *
 * Canonical JSON is unchanged (the project subset of RFC 8785 / JCS):
 * - object keys sorted by UTF-16 code units, no whitespace, arrays keep order
 * - standard JSON string escaping
 * - numbers must be safe integers; large integers travel as decimal strings
 * - `undefined` properties are omitted
 *
 * The ONLY protocol change vs the legacy pipeline: manifestHash is now
 * SHA-256 (not Keccak-256), because SHA-256 is the single authoritative hash
 * standard of the .NET-aligned protocol (warehouse-management-server).
 *
 * manifestHash = sha256(UTF-8 bytes of canonicalJson(manifest)), lowercase hex.
 *
 * The manifest is PUBLIC metadata (no customer records, no salts). It binds the
 * on-chain publication to the .NET artifact identity and, when a .NET encrypted
 * backup is referenced, to its exact ciphertext via `contentHash`
 * (= SHA-256 of the .NET envelope ciphertext). AES-GCM authentication of the
 * envelope itself is NOT replaced by contentHash; both checks are independent.
 */

const { createHash } = require("crypto");

const MAX_SAFE_INTEGER = Number.MAX_SAFE_INTEGER;

const MANIFEST_SCHEMA = "warehouse-dotnet-manifest-v1";
const SCHEMA_VERSION = "1.0"; // .NET artifact SchemaVersion
const HASH_ALGORITHM = "SHA-256";
const MERKLE_ALGORITHM_VERSION = 1;
const ENCRYPTION_VERSION = 1; // .NET envelope FormatVersion

const GUID_REGEX = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const PLAIN_HEX64_REGEX = /^[0-9a-f]{64}$/;

function canonicalJson(value) {
  if (value === null) return "null";
  if (Array.isArray(value)) {
    return "[" + value.map((v) => canonicalJson(v)).join(",") + "]";
  }
  if (typeof value === "object") {
    const keys = Object.keys(value).sort();
    const parts = [];
    for (const key of keys) {
      if (value[key] === undefined) continue;
      parts.push(JSON.stringify(key) + ":" + canonicalJson(value[key]));
    }
    return "{" + parts.join(",") + "}";
  }
  if (typeof value === "string" || typeof value === "boolean") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error("canonical JSON does not allow non-finite numbers");
    if (!Number.isInteger(value)) throw new Error("canonical JSON allows only safe integers, not fractions");
    if (!Number.isSafeInteger(value)) throw new Error("canonical JSON number exceeds safe integer range; use a decimal string");
    return JSON.stringify(value === 0 ? 0 : value);
  }
  throw new Error(`unsupported canonical JSON value type: ${typeof value}`);
}

function manifestBytes(manifest) {
  return Buffer.from(canonicalJson(manifest), "utf8");
}

function manifestHash(manifest) {
  return createHash("sha256").update(manifestBytes(manifest)).digest("hex");
}

function parseKey(keyHex) {
  if (typeof keyHex !== "string" || !/^(0x)?[0-9a-fA-F]{64}$/.test(keyHex)) {
    throw new Error("encryption key must be a 32-byte hex string");
  }
  return Buffer.from(keyHex.startsWith("0x") ? keyHex.slice(2) : keyHex, "hex");
}

function assertBusinessDate(value, name = "businessDate") {
  if (!Number.isInteger(value) || value < 19700101 || value > 20991231) {
    throw new Error(`${name} must be an integer yyyymmdd within 19700101..20991231: ${value}`);
  }
  const year = Math.floor(value / 10000);
  const month = Math.floor(value / 100) % 100;
  const day = value % 100;
  if (month < 1 || month > 12 || day < 1) throw new Error(`${name} is not a valid calendar date: ${value}`);
  const leap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
  const daysInMonth = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  if (day > daysInMonth[month - 1]) throw new Error(`${name} is not a valid calendar date: ${value}`);
  return value;
}

function assertVersion(value, name = "version") {
  if (!Number.isInteger(value) || value < 1 || value > MAX_SAFE_INTEGER) {
    throw new Error(`${name} must be an integer in [1, ${MAX_SAFE_INTEGER}]: ${value}`);
  }
  return value;
}

function assertHex64(value, name) {
  if (typeof value !== "string" || !PLAIN_HEX64_REGEX.test(value)) {
    throw new Error(`${name} must be 64 lowercase hex characters (plain, no 0x): ${value}`);
  }
  return value;
}

/**
 * Builds and validates the public manifest for a .NET artifact publication.
 * `contentHash` is included only when a .NET encrypted backup is referenced;
 * `undefined` properties are omitted from canonical JSON by design.
 */
function createManifest({
  dotnetSnapshotId,
  businessDate,
  version,
  recordCount,
  merkleRoot,
  contentHash,
  createdAt,
  schemaVersion = SCHEMA_VERSION,
  encodingVersion,
  hashAlgorithm = HASH_ALGORITHM,
  merkleAlgorithmVersion = MERKLE_ALGORITHM_VERSION
}) {
  if (typeof dotnetSnapshotId !== "string" || !GUID_REGEX.test(dotnetSnapshotId)) {
    throw new Error("dotnetSnapshotId must be the .NET artifact GUID string");
  }
  if (!Number.isInteger(encodingVersion) || encodingVersion < 1) {
    throw new Error("encodingVersion must be the .NET CanonicalRecordEncoder.EncodingVersion (>= 1)");
  }
  const manifest = {
    schema: MANIFEST_SCHEMA,
    schemaVersion,
    encodingVersion,
    dotnetSnapshotId,
    businessDate: assertBusinessDate(businessDate),
    version: assertVersion(version),
    recordCount,
    merkleRoot,
    ...(contentHash !== undefined && contentHash !== null ? { contentHash } : {}),
    hashAlgorithm,
    merkleAlgorithmVersion,
    createdAt
  };
  // contentHash presence is decided by envelope binding; storeSnapshot
  // enforces "envelope present  <=>  manifest.contentHash present".
  return assertManifest(manifest, { requireContentHash: false });
}

/**
 * Validates a manifest (public metadata). With requireContentHash=true the
 * manifest must reference a .NET encrypted backup via its contentHash.
 */
function assertManifest(manifest, { requireContentHash = true } = {}) {
  if (manifest === null || typeof manifest !== "object" || Array.isArray(manifest)) {
    throw new Error("manifest must be an object");
  }
  if (manifest.schema !== MANIFEST_SCHEMA) throw new Error(`unsupported manifest schema: ${manifest.schema}`);
  if (typeof manifest.schemaVersion !== "string" || manifest.schemaVersion.length === 0) {
    throw new Error("manifest.schemaVersion must be a non-empty string");
  }
  if (!Number.isInteger(manifest.encodingVersion) || manifest.encodingVersion < 1) {
    throw new Error(`unsupported manifest encodingVersion: ${manifest.encodingVersion}`);
  }
  if (typeof manifest.dotnetSnapshotId !== "string" || !GUID_REGEX.test(manifest.dotnetSnapshotId)) {
    throw new Error("manifest.dotnetSnapshotId must be the .NET artifact GUID");
  }
  assertBusinessDate(manifest.businessDate);
  assertVersion(manifest.version);
  if (!Number.isInteger(manifest.recordCount) || manifest.recordCount < 1) {
    throw new Error(`manifest.recordCount must be a positive integer (the registry requires > 0): ${manifest.recordCount}`);
  }
  assertHex64(manifest.merkleRoot, "manifest.merkleRoot");
  if (manifest.contentHash !== undefined) assertHex64(manifest.contentHash, "manifest.contentHash");
  if (requireContentHash && manifest.contentHash === undefined) {
    throw new Error("manifest.contentHash is required when a .NET encrypted backup is referenced");
  }
  if (manifest.hashAlgorithm !== HASH_ALGORITHM) {
    throw new Error(`unsupported manifest hashAlgorithm: ${manifest.hashAlgorithm}`);
  }
  if (!Number.isInteger(manifest.merkleAlgorithmVersion) || manifest.merkleAlgorithmVersion < 1) {
    throw new Error(`unsupported manifest merkleAlgorithmVersion: ${manifest.merkleAlgorithmVersion}`);
  }
  if (typeof manifest.createdAt !== "string" || manifest.createdAt.length === 0) {
    throw new Error("manifest.createdAt must be a non-empty string");
  }
  return manifest;
}

module.exports = {
  MANIFEST_SCHEMA,
  SCHEMA_VERSION,
  HASH_ALGORITHM,
  MERKLE_ALGORITHM_VERSION,
  ENCRYPTION_VERSION,
  canonicalJson,
  manifestBytes,
  manifestHash,
  parseKey,
  assertBusinessDate,
  assertVersion,
  assertHex64,
  createManifest,
  assertManifest
};
