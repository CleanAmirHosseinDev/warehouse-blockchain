const { ethers } = require("ethers");

/**
 * Leaf schema V3 normalization for daily warehouse snapshots.
 *
 * LEAF TYPES (fixed order):
 *   leafDomain, salt, customerId, securitiesCode, warehouseCode,
 *   assetQuantity, assetUnit, debtAmountRial, businessDate
 *
 * Units:
 *   assetQuantity = integer count in the smallest unit for the security.
 *   assetUnit     = closed-list code (GRAM, KILOGRAM, ...).
 *   debtAmountRial = integer Iranian Rial (IRR). No decimals, no scaling.
 *   businessDate  = uint32 YYYYMMDD Gregorian (UTC business date).
 *
 * No floating point. Inputs are integer decimal strings only. There is no
 * implicit scale factor (the old 1e6 scaling is removed).
 */

const LEAF_DOMAIN = ethers.keccak256(ethers.toUtf8Bytes("WAREHOUSE_ASSET_LEAF_V3"));
const LEAF_DOMAIN_TEXT = "WAREHOUSE_ASSET_LEAF_V3";

const LEAF_TYPES = [
  "bytes32",
  "bytes32",
  "string",
  "string",
  "string",
  "uint256",
  "string",
  "uint256",
  "uint32"
];

const ASSET_UNITS = Object.freeze([
  "GRAM",
  "KILOGRAM",
  "TONNE",
  "OUNCE",
  "CARAT",
  "PIECE",
  "BALE",
  "LITRE",
  "SHEET",
  "BAR",
  "COIN"
]);

const MAX_UINT256 = (1n << 256n) - 1n;
const MAX_UINT32 = 0xffffffff;
const MAX_CODE_LENGTH = 64;
const BUSINESS_DATE_MIN = 19700101;
const BUSINESS_DATE_MAX = 20991231;

const STRICT_UINT = /^[0-9]+$/;
const CUSTOMER_ID = /^[0-9]{10}$/;
const CONTROL_OR_FORMAT = /\p{C}/u;
const WHITESPACE = /\s/u;

function normalizeCustomerId(value) {
  if (typeof value !== "string" || !CUSTOMER_ID.test(value)) {
    throw new Error("customerId must be a string of exactly 10 ASCII digits");
  }
  return value;
}

function normalizeCode(value, name) {
  if (typeof value !== "string") throw new Error(`${name} must be a string`);
  const s = value.trim().normalize("NFC");
  if (s.length === 0) throw new Error(`${name} is required`);
  if (s.length > MAX_CODE_LENGTH) throw new Error(`${name} exceeds max length ${MAX_CODE_LENGTH}`);
  if (CONTROL_OR_FORMAT.test(s)) throw new Error(`${name} must not contain control or format characters`);
  if (WHITESPACE.test(s)) throw new Error(`${name} must not contain whitespace`);
  return s;
}

function normalizeAssetUnit(value) {
  if (typeof value !== "string" || !ASSET_UNITS.includes(value)) {
    throw new Error(`assetUnit must be one of: ${ASSET_UNITS.join(", ")}`);
  }
  return value;
}

/**
 * Parses a non-negative integer decimal string to BigInt.
 * Rejects numbers, BigInts, signs, decimals, exponents, whitespace and > uint256.
 */
function normalizeUint(value, name) {
  if (typeof value !== "string" || !STRICT_UINT.test(value)) {
    throw new Error(`${name} must be a non-negative integer decimal string (no sign, decimal point, exponent or spaces)`);
  }
  const n = BigInt(value);
  if (n > MAX_UINT256) throw new Error(`${name} exceeds uint256`);
  return n;
}

function isValidBusinessDate(value) {
  if (typeof value !== "number" || !Number.isInteger(value)) return false;
  if (value < BUSINESS_DATE_MIN || value > BUSINESS_DATE_MAX) return false;
  const year = Math.floor(value / 10000);
  const month = Math.floor(value / 100) % 100;
  const day = value % 100;
  if (month < 1 || month > 12 || day < 1) return false;
  const leap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
  const daysInMonth = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  return day <= daysInMonth[month - 1];
}

function assertBusinessDate(value) {
  if (!isValidBusinessDate(value)) {
    throw new Error(`businessDate must be a valid Gregorian YYYYMMDD date in 1970-01-01..2099-12-31: ${value}`);
  }
  return value;
}

function assertVersion(value) {
  if (typeof value !== "number" || !Number.isInteger(value) || value < 1 || value > MAX_UINT32) {
    throw new Error(`version must be an integer in [1, 2^32-1]: ${value}`);
  }
  return value;
}

function assertSalt(value, name = "salt") {
  if (!ethers.isHexString(value, 32)) {
    throw new Error(`${name} must be a 32-byte hex string (0x + 64 hex chars)`);
  }
  return value;
}

/**
 * Normalizes one record for a snapshot date.
 * Required fields: customerId, securitiesCode, warehouseCode, assetQuantity,
 * assetUnit, debtAmountRial.
 */
function normalizeRecord(record, businessDate) {
  assertBusinessDate(businessDate);
  if (record === null || typeof record !== "object" || Array.isArray(record)) {
    throw new Error("record must be an object");
  }
  const customerId = normalizeCustomerId(record.customerId);
  const securitiesCode = normalizeCode(record.securitiesCode, "securitiesCode");
  const warehouseCode = normalizeCode(record.warehouseCode, "warehouseCode");
  const assetQuantity = normalizeUint(record.assetQuantity, "assetQuantity");
  const assetUnit = normalizeAssetUnit(record.assetUnit);
  const debtAmountRial = normalizeUint(record.debtAmountRial, "debtAmountRial");

  return {
    customerId,
    securitiesCode,
    warehouseCode,
    assetQuantity,
    assetUnit,
    debtAmountRial,
    businessDate
  };
}

/** Unique leaf key: customer + securities code + warehouse + business date. */
function leafKey(record) {
  return JSON.stringify([
    record.customerId,
    record.securitiesCode,
    record.warehouseCode,
    record.businessDate
  ]);
}

/** Values in the exact order of LEAF_TYPES. */
function leafValues(record, salt) {
  assertSalt(salt);
  return [
    LEAF_DOMAIN,
    salt,
    record.customerId,
    record.securitiesCode,
    record.warehouseCode,
    record.assetQuantity,
    record.assetUnit,
    record.debtAmountRial,
    record.businessDate
  ];
}

/** Converts a normalized record to the JSON form stored in a manifest. */
function toManifestRecord(record, salt) {
  return {
    customerId: record.customerId,
    securitiesCode: record.securitiesCode,
    warehouseCode: record.warehouseCode,
    assetQuantity: record.assetQuantity.toString(),
    assetUnit: record.assetUnit,
    debtAmountRial: record.debtAmountRial.toString(),
    businessDate: record.businessDate,
    salt
  };
}

/** Validates and normalizes a manifest record back to internal form. */
function fromManifestRecord(raw, businessDate) {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("manifest record must be an object");
  }
  if (raw.businessDate !== businessDate) {
    throw new Error(`manifest record businessDate ${raw.businessDate} does not match snapshot date ${businessDate}`);
  }
  const normalized = normalizeRecord(
    {
      customerId: raw.customerId,
      securitiesCode: raw.securitiesCode,
      warehouseCode: raw.warehouseCode,
      assetQuantity: raw.assetQuantity,
      assetUnit: raw.assetUnit,
      debtAmountRial: raw.debtAmountRial
    },
    businessDate
  );
  return { ...normalized, salt: assertSalt(raw.salt) };
}

module.exports = {
  LEAF_DOMAIN,
  LEAF_DOMAIN_TEXT,
  LEAF_TYPES,
  ASSET_UNITS,
  MAX_UINT256,
  BUSINESS_DATE_MIN,
  BUSINESS_DATE_MAX,
  normalizeCustomerId,
  normalizeCode,
  normalizeAssetUnit,
  normalizeUint,
  isValidBusinessDate,
  assertBusinessDate,
  assertVersion,
  assertSalt,
  normalizeRecord,
  leafKey,
  leafValues,
  toManifestRecord,
  fromManifestRecord
};
