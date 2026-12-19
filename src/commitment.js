const { ethers } = require("ethers");
const crypto = require("crypto");

/**
 * Off-chain commitment engine (schema V2).
 *
 * ENCODING SPEC (must stay byte-identical to contracts/test/CommitmentHasher.sol):
 *   pseudonym  = keccak256(abi.encode(PSEUDONYM_DOMAIN, identitySalt, nationalId))
 *   commitment = keccak256(abi.encode(SNAPSHOT_DOMAIN, snapshotSalt, nationalId,
 *                securitiesCode, symbol, warehouseCode, totalAsset, totalDebt,
 *                periodEnd, version))
 *
 * WHY abi.encode AND NOT abi.encodePacked:
 * - Packed encoding concatenates dynamic fields (strings) with NO delimiters, so
 *   ("ab","c") and ("a","bc") produce the same bytes — a real ambiguity/collision class.
 * - abi.encode pads every item to a 32-byte word and length-prefixes dynamic data,
 *   making the encoding unambiguous and identical to what Solidity produces.
 *
 * WHY keccak256 (and not NIST SHA3-256 / SHA-256):
 * - keccak256 is the Ethereum-native hash (used by the EVM, addresses, events, and this
 *   registry's storage model). NIST FIPS 202 SHA3-256 is a DIFFERENT padding standard and
 *   would buy nothing here. See README "Hashing & NIST notes" — do not swap algorithms
 *   casually; it would invalidate every stored commitment.
 *
 * DOMAIN SEPARATION:
 * - Each purpose (pseudonym vs snapshot commitment) is prefixed with its own domain tag,
 *   so the same salt+id can never collide across purposes.
 *
 * FINANCIAL VALUES:
 * - Never floats. Amounts are canonicalized to fixed-point integers scaled by 1e6
 *   ("micro-units") via BigInt string math, so "1000.50", "1000.5" and "1000.500000"
 *   all hash identically, and >6-decimal or malformed values are rejected instead of
 *   being silently rounded.
 *
 * SECURITY RULES:
 * - Salts are random 32-byte secrets (crypto.randomBytes). They must be stored OFF-CHAIN
 *   (warehouse DB), never on-chain, never in logs/repositories.
 * - Use a DIFFERENT salt per purpose (identity vs snapshot). For unlinkability across
 *   periods, rotate the identity salt per record — but note that a STABLE identity salt
 *   makes the same pseudonym appear in every snapshot of that customer (correlation is
 *   possible). See README "Privacy limitations".
 * - National IDs are low-entropy (10 digits, check-digit constrained). WITHOUT a salt
 *   they can be brute-forced offline. WITH a random 32-byte salt they cannot.
 */

const abiCoder = ethers.AbiCoder.defaultAbiCoder();

const AMOUNT_SCALE = 10n ** 6n; // fixed-point scale: 1 unit = 1_000_000 micro-units
const AMOUNT_DECIMALS = 6;

const PSEUDONYM_DOMAIN = ethers.keccak256(ethers.toUtf8Bytes("WAREHOUSE_PSEUDONYM_V2"));
const SNAPSHOT_DOMAIN = ethers.keccak256(ethers.toUtf8Bytes("WAREHOUSE_SNAPSHOT_V2"));

const MAX_STRING_FIELD_LENGTH = 128;

function newSalt() {
  return ethers.hexlify(crypto.randomBytes(32));
}

function assertSalt(salt, name) {
  if (!ethers.isHexString(salt, 32)) {
    throw new Error(`${name} must be a 32-byte hex string (0x + 64 hex chars)`);
  }
}

function assertStringField(value, name, { required = false } = {}) {
  const s = value == null ? "" : String(value);
  if (required && s.length === 0) {
    throw new Error(`${name} is required and must not be empty`);
  }
  if (s.length > MAX_STRING_FIELD_LENGTH) {
    throw new Error(`${name} exceeds max length of ${MAX_STRING_FIELD_LENGTH}`);
  }
  return s;
}

/**
 * Canonicalizes a financial amount to a fixed-point BigInt scaled by 1e6.
 * Accepts a decimal string ("1500.50") or a BigInt already in micro-units.
 * Rejects: floats/numbers, negatives, non-numeric strings, >6 decimal places.
 */
function normalizeAmount(value, name = "amount") {
  if (typeof value === "bigint") {
    if (value < 0n) throw new Error(`${name} must not be negative`);
    return value;
  }
  if (typeof value === "number") {
    throw new Error(`${name} must be a decimal string or BigInt — never a JS number (float precision)`);
  }
  const s = String(value ?? "").trim();
  const m = /^(\d+)(?:\.(\d+))?$/.exec(s);
  if (!m) {
    throw new Error(`${name} is not a valid non-negative decimal string: "${s}"`);
  }
  const frac = m[2] ?? "";
  if (frac.length > AMOUNT_DECIMALS) {
    throw new Error(`${name} has more than ${AMOUNT_DECIMALS} decimal places: "${s}"`);
  }
  const scaledFrac = BigInt(frac.padEnd(AMOUNT_DECIMALS, "0"));
  return BigInt(m[1]) * AMOUNT_SCALE + scaledFrac;
}

/**
 * Mirrors the contract's _isValidPeriodEnd(): yyyymmdd calendar date,
 * 1970-01-01 .. 2099-12-31, leap-year aware. Fails fast off-chain instead of
 * wasting a transaction on-chain.
 */
function isValidPeriodEnd(periodEnd) {
  const p = Number(periodEnd);
  if (!Number.isInteger(p) || p < 19700101 || p > 20991231) return false;
  const year = Math.floor(p / 10000);
  const month = Math.floor(p / 100) % 100;
  const day = p % 100;
  if (month < 1 || month > 12 || day < 1) return false;
  const daysInMonth = [31, year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0) ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  return day <= daysInMonth[month - 1];
}

function assertPeriodEnd(periodEnd) {
  if (!isValidPeriodEnd(periodEnd)) {
    throw new Error(`periodEnd is not a valid yyyymmdd date: ${periodEnd}`);
  }
  return Number(periodEnd);
}

function assertVersion(version) {
  const v = Number(version ?? 1);
  if (!Number.isInteger(v) || v < 1 || v > 0xffffffff) {
    throw new Error(`version must be an integer in [1, 2^32-1]: ${version}`);
  }
  return v;
}

/**
 * Pseudonym that replaces the customer identity on-chain.
 * pseudonym = keccak256(abi.encode(PSEUDONYM_DOMAIN, identitySalt, nationalId))
 */
function buildCustomerPseudonym(identitySalt, nationalId) {
  assertSalt(identitySalt, "identitySalt");
  const id = assertStringField(nationalId, "nationalId", { required: true });
  return ethers.keccak256(
    abiCoder.encode(["bytes32", "bytes32", "string"], [PSEUDONYM_DOMAIN, identitySalt, id])
  );
}

/**
 * Commitment over the whole snapshot bundle (assets, debts, warehouse, symbol, ...).
 * Nothing here is revealed on-chain; only this hash is.
 *
 * data = {
 *   nationalId,                        // required, non-empty string
 *   securitiesCode, symbol,            // optional strings; missing/null/undefined -> ""
 *   warehouseCode,
 *   totalAsset, totalDebt,             // decimal strings or BigInt (micro-units); default "0"
 *   periodEnd,                         // REQUIRED, valid yyyymmdd
 *   version                            // positive integer; default 1
 * }
 */
function buildSnapshotCommitment(snapshotSalt, data) {
  assertSalt(snapshotSalt, "snapshotSalt");
  if (data == null || typeof data !== "object") {
    throw new Error("snapshot data object is required");
  }

  const nationalId = assertStringField(data.nationalId, "nationalId", { required: true });
  const securitiesCode = assertStringField(data.securitiesCode, "securitiesCode");
  const symbol = assertStringField(data.symbol, "symbol");
  const warehouseCode = assertStringField(data.warehouseCode, "warehouseCode");
  const totalAsset = normalizeAmount(data.totalAsset ?? "0", "totalAsset");
  const totalDebt = normalizeAmount(data.totalDebt ?? "0", "totalDebt");
  if (data.periodEnd == null) {
    throw new Error("periodEnd is required (valid yyyymmdd)");
  }
  const periodEnd = assertPeriodEnd(data.periodEnd);
  const version = assertVersion(data.version);

  return ethers.keccak256(
    abiCoder.encode(
      ["bytes32", "bytes32", "string", "string", "string", "string", "uint256", "uint256", "uint64", "uint32"],
      [SNAPSHOT_DOMAIN, snapshotSalt, nationalId, securitiesCode, symbol, warehouseCode, totalAsset, totalDebt, periodEnd, version]
    )
  );
}

module.exports = {
  newSalt,
  buildCustomerPseudonym,
  buildSnapshotCommitment,
  normalizeAmount,
  isValidPeriodEnd,
  PSEUDONYM_DOMAIN,
  SNAPSHOT_DOMAIN,
  AMOUNT_SCALE,
  AMOUNT_DECIMALS
};