/**
 * Regenerates vectors/golden-vectors.json (deterministic test vectors for
 * Node.js <-> .NET canonicalization and hash compatibility).
 *
 *   node scripts/generate-vectors.js
 *
 * Fixed salts, fixed key and fixed IV are used here ONLY to produce stable
 * test vectors. Production code always uses random salts and random IVs.
 */
const fs = require("fs");
const path = require("path");
const { ethers } = require("ethers");
const {
  LEAF_DOMAIN,
  LEAF_TYPES,
  computeLeafHash,
  leafValues,
  normalizeRecord,
  sealSnapshot,
  createProof,
  canonicalJson
} = require("../src/index");

const DATE = 20261201;
const KEY = "0x" + "33".repeat(32);
const IV = "0x" + "11".repeat(12);

function saltFor(rec) {
  return ethers.keccak256(ethers.toUtf8Bytes(`vector-salt|${rec.customerId}|${rec.securitiesCode}|${rec.warehouseCode}`));
}

const records = [
  { customerId: "0000000002", securitiesCode: "SEC-B", warehouseCode: "WH-2", assetQuantity: "12", assetUnit: "KILOGRAM", debtAmountRial: "0" },
  { customerId: "0000000001", securitiesCode: "SEC-A", warehouseCode: "WH-1", assetQuantity: "1500", assetUnit: "GRAM", debtAmountRial: "300000000" },
  { customerId: "0000000003", securitiesCode: "زعفران-درجه۱", warehouseCode: "WH-3", assetQuantity: "45", assetUnit: "PIECE", debtAmountRial: "12500000" }
];

const sealed = sealSnapshot({
  businessDate: DATE,
  version: 1,
  records,
  createdAt: "2026-12-01T21:00:00.000Z",
  saltFn: saltFor,
  keyHex: KEY,
  iv: IV
});

const leafRecord = sealed.data.records[0];
const leafRec = normalizeRecord(leafRecord, DATE);
const leafSalt = leafRecord.salt;
const leafHash = "0x" + computeLeafHash(leafValues(leafRec, leafSalt), LEAF_TYPES).toString("hex");

const proof = createProof(sealed.data, {
  customerId: "0000000002",
  securitiesCode: "SEC-B",
  warehouseCode: "WH-2"
});

const vectors = {
  note:
    "Golden Phase 1 vectors. Canonical JSON is the project subset of RFC 8785: keys sorted by UTF-16 code units, no whitespace, safe integers only, standard JSON string escaping. manifestHash = keccak256(UTF-8(canonicalJson(manifest))). encryptedBackupHash = keccak256(ciphertext bytes).",
  leaf: {
    types: LEAF_TYPES,
    leafDomain: LEAF_DOMAIN,
    values: [LEAF_DOMAIN, leafSalt, leafRec.customerId, leafRec.securitiesCode, leafRec.warehouseCode, leafRec.assetQuantity.toString(), leafRec.assetUnit, leafRec.debtAmountRial.toString(), leafRec.businessDate].map(String),
    valueTypes: LEAF_TYPES,
    uintValues: { assetQuantity: leafRec.assetQuantity.toString(), debtAmountRial: leafRec.debtAmountRial.toString(), businessDate: String(leafRec.businessDate) },
    leafHash
  },
  backup: {
    key: KEY,
    iv: IV,
    snapshotInput: { businessDate: DATE, version: 1, createdAt: "2026-12-01T21:00:00.000Z", records, saltRule: "keccak256(utf8('vector-salt|' + customerId + '|' + securitiesCode + '|' + warehouseCode))" },
    envelope: sealed.envelope,
    envelopeCanonicalJson: sealed.envelopeBytes.toString("utf8"),
    encryptedBackupHash: sealed.encryptedBackupHash
  },
  manifest: {
    manifest: sealed.manifest,
    canonicalJson: sealed.manifestBytes.toString("utf8"),
    manifestHash: sealed.manifestHash
  },
  proof: {
    bundle: proof
  }
};

// Sanity: canonical JSON strings are stable.
if (canonicalJson(sealed.manifest) !== vectors.manifest.canonicalJson) throw new Error("manifest canonicalization mismatch");
if (canonicalJson(sealed.envelope) !== vectors.backup.envelopeCanonicalJson) throw new Error("envelope canonicalization mismatch");

const outPath = path.join(__dirname, "..", "vectors", "golden-vectors.json");
fs.mkdirSync(path.dirname(outPath), { recursive: true });
fs.writeFileSync(outPath, JSON.stringify(vectors, null, 2) + "\n");
console.log("Wrote", outPath);
console.log("leafHash:", leafHash);
console.log("snapshotId:", sealed.snapshotId);
console.log("merkleRoot:", sealed.root);
console.log("manifestHash:", sealed.manifestHash);
console.log("encryptedBackupHash:", sealed.encryptedBackupHash);
