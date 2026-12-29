/**
 * .NET CustomerAssetSnapshotRecord schema + canonical encoding.
 *
 * Authoritative sources (warehouse-management-server, Reporting.App — read-only):
 *   Dtos/CustomerAssetSnapshotRecord.cs
 *   Services/CanonicalRecordEncoder.cs
 *   Services/CustomerAssetSnapshotCryptoService.cs (ordering + duplicate policy)
 *
 * canonicalBytes() mirrors CanonicalRecordEncoder.Encode byte-for-byte:
 *   u8 encodingVersion(0x01), BE64 ids, length-prefixed UTF-8 strings
 *   (BE32 length, -1 = null), nullable-long flag byte (1/0 + BE64),
 *   BE32 ints, amount as the invariant "F6" string, BE32 businessDay.
 *
 * No floating point is used for financial or identity values anywhere:
 *   - int64 fields are decimal strings (validated against int64 range)
 *   - amounts are decimal strings with at most 6 fractional digits,
 *     normalized to canonical F6 by zero-padding only (never rounding);
 *     higher scales are rejected instead of silently rounded
 *   - ordering comparisons use scaled BigInt (amount * 10^6)
 *
 * sortRecords()/assertNoDuplicates() mirror
 * CustomerAssetSnapshotCryptoService.PrepareOrderedRecords:
 *   CustomerId -> WarehouseGroupId(??0) -> RecordKind -> WalletType ->
 *   WalletScope -> Amount -> CanonicalHash (ordinal).
 * Any two records with an equal CanonicalHash are duplicates and abort the
 * snapshot (Failed); they are never silently reordered or deduplicated.
 */

const { createHash } = require("crypto");

const ENCODING_VERSION = 1;

const RECORD_KIND = Object.freeze({ None: 0, Asset: 1, Debt: 2 });

const INT64_MIN = -(2n ** 63n);
const INT64_MAX = 2n ** 63n - 1n;
const INT32_MIN = -(2 ** 31);
const INT32_MAX = 2 ** 31 - 1;

const BUSINESS_DATE_MIN = 19700101;
const BUSINESS_DATE_MAX = 20991231;

const AMOUNT_INPUT_REGEX = /^-?\d+(?:\.\d{1,6})?$/;

function isHex32(value) {
  return typeof value === "string" && /^(0x)?[0-9a-fA-F]{64}$/.test(value);
}

function toPlainHex(value, name = "value") {
  if (typeof value !== "string") throw new Error(`${name} must be a hex string`);
  const plain = (value.startsWith("0x") || value.startsWith("0X") ? value.slice(2) : value).toLowerCase();
  if (!/^[0-9a-f]*$/.test(plain) || plain.length % 2 !== 0) throw new Error(`${name} is not valid hex`);
  return plain;
}

function assertInt32(value, name) {
  if (!Number.isInteger(value) || value < INT32_MIN || value > INT32_MAX) {
    throw new Error(`${name} must be an integer within int32 range: ${value}`);
  }
  return value;
}

/** Normalizes an int64 field to its canonical decimal string form. */
function normalizeInt64(value, name) {
  let text;
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) {
      throw new Error(`${name} exceeds the safe integer range; pass int64 values as decimal strings`);
    }
    text = String(value);
  } else if (typeof value === "string" && /^-?\d+$/.test(value.trim())) {
    text = value.trim();
  } else {
    throw new Error(`${name} must be an int64 decimal string`);
  }
  const big = BigInt(text);
  if (big < INT64_MIN || big > INT64_MAX) throw new Error(`${name} is out of int64 range`);
  return big.toString();
}

function normalizeNullableInt64(value, name) {
  if (value === null || value === undefined) return null;
  return normalizeInt64(value, name);
}

function normalizeNullableString(value, name) {
  if (value === null || value === undefined) return null;
  if (typeof value !== "string") throw new Error(`${name} must be a string or null`);
  return value;
}

/**
 * Normalizes a financial amount to canonical F6 ("^-?\d+\.\d{6}$").
 * Accepts decimal strings with at most 6 fractional digits and pads with
 * zeros ONLY (exact; no rounding). Rejects floats, exponents, signs on zero
 * is normalized away, and anything with more than 6 fractional digits
 * (that would require rounding, which this pipeline never does silently).
 */
function normalizeAmount(value, name = "amount") {
  if (typeof value !== "string" || !AMOUNT_INPUT_REGEX.test(value)) {
    throw new Error(
      `${name} must be a decimal string with at most 6 fractional digits (F6 canonical form); ` +
        "floats, exponents and higher scales are rejected"
    );
  }
  const [intRaw, fracRaw = ""] = value.split(".");
  const frac = fracRaw.padEnd(6, "0");
  const combined = (intRaw.replace("-", "") + frac).replace(/^0+(?=\d)/, "");
  if (/^0*$/.test(combined)) return "0.000000";
  const negative = intRaw.startsWith("-");
  const intPart = combined.slice(0, combined.length - 6) || "0";
  return `${negative ? "-" : ""}${intPart}.${frac}`;
}

/** Exact scaled-integer representation (amount * 10^6) for comparisons. */
function amountScaled(amountF6) {
  const negative = amountF6.startsWith("-");
  const unsigned = negative ? amountF6.slice(1) : amountF6;
  const [intPart, fracPart] = unsigned.split(".");
  const scaled = BigInt(intPart + fracPart);
  return negative ? -scaled : scaled;
}

function isGregorianDate(value) {
  const year = Math.floor(value / 10000);
  const month = Math.floor(value / 100) % 100;
  const day = value % 100;
  if (month < 1 || month > 12 || day < 1) return false;
  const leap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
  const daysInMonth = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  return day <= daysInMonth[month - 1];
}

function normalizeBusinessDay(value, name = "businessDay") {
  if (!Number.isInteger(value)) throw new Error(`${name} must be an integer yyyyMMdd`);
  if (value < BUSINESS_DATE_MIN || value > BUSINESS_DATE_MAX || !isGregorianDate(value)) {
    throw new Error(`${name} must be a valid Gregorian date within ${BUSINESS_DATE_MIN}..${BUSINESS_DATE_MAX}: ${value}`);
  }
  return value;
}

function normalizeRecordKind(value, name = "recordKind") {
  if (!Number.isInteger(value) || value < 0 || value > 2) {
    throw new Error(`${name} must be 0 (None), 1 (Asset) or 2 (Debt): ${value}`);
  }
  return value;
}

/**
 * Validates and normalizes one .NET snapshot record.
 * Returns a record with int64 fields as decimal strings, amount as canonical
 * F6, and all strings either null or string.
 */
function normalizeRecord(record, context = "record") {
  if (record === null || typeof record !== "object" || Array.isArray(record)) {
    throw new Error(`${context} must be an object`);
  }
  return {
    customerId: normalizeInt64(record.customerId, `${context}.customerId`),
    customerUniqueCode: normalizeInt64(record.customerUniqueCode, `${context}.customerUniqueCode`),
    customerDisplayCode: normalizeNullableString(record.customerDisplayCode, `${context}.customerDisplayCode`),
    customerDerivativesCode: normalizeNullableString(record.customerDerivativesCode, `${context}.customerDerivativesCode`),
    warehouseGroupId: normalizeNullableInt64(record.warehouseGroupId, `${context}.warehouseGroupId`),
    warehouseGroupName: normalizeNullableString(record.warehouseGroupName, `${context}.warehouseGroupName`),
    commodityId: normalizeNullableInt64(record.commodityId, `${context}.commodityId`),
    unitName: normalizeNullableString(record.unitName, `${context}.unitName`),
    recordKind: normalizeRecordKind(record.recordKind, `${context}.recordKind`),
    walletType: assertInt32(record.walletType, `${context}.walletType`),
    walletScope: assertInt32(record.walletScope, `${context}.walletScope`),
    amount: normalizeAmount(record.amount, `${context}.amount`),
    businessDay: normalizeBusinessDay(record.businessDay, `${context}.businessDay`)
  };
}

/** The record fields that participate in the canonical encoding (camelCase). */
function recordFields(rec) {
  return {
    customerId: rec.customerId,
    customerUniqueCode: rec.customerUniqueCode,
    customerDisplayCode: rec.customerDisplayCode,
    customerDerivativesCode: rec.customerDerivativesCode,
    warehouseGroupId: rec.warehouseGroupId,
    warehouseGroupName: rec.warehouseGroupName,
    commodityId: rec.commodityId,
    unitName: rec.unitName,
    recordKind: rec.recordKind,
    walletType: rec.walletType,
    walletScope: rec.walletScope,
    amount: rec.amount,
    businessDay: rec.businessDay
  };
}

function beInt64(value) {
  const buffer = Buffer.alloc(8);
  buffer.writeBigInt64BE(value, 0);
  return buffer;
}

function beInt32(value) {
  assertInt32(value, "integer field");
  const buffer = Buffer.alloc(4);
  buffer.writeInt32BE(value, 0);
  return buffer;
}

function nullableStringBytes(value) {
  if (value === null || value === undefined) return beInt32(-1);
  if (typeof value !== "string") throw new Error("string fields must be strings or null");
  const bytes = Buffer.from(value, "utf8");
  const header = beInt32(bytes.length);
  return Buffer.concat([header, bytes]);
}

function nullableInt64Bytes(value) {
  if (value === null || value === undefined) return Buffer.from([0]);
  return Buffer.concat([Buffer.from([1]), beInt64(BigInt(value))]);
}

/**
 * Mirrors CanonicalRecordEncoder.Encode exactly (EncodingVersion byte first,
 * big-endian integers, length-prefixed UTF-8 strings, F6 amount string).
 */
function canonicalBytes(rec) {
  return Buffer.concat([
    Buffer.from([ENCODING_VERSION]),
    beInt64(BigInt(rec.customerId)),
    beInt64(BigInt(rec.customerUniqueCode)),
    nullableStringBytes(rec.customerDisplayCode),
    nullableStringBytes(rec.customerDerivativesCode),
    nullableInt64Bytes(rec.warehouseGroupId),
    nullableStringBytes(rec.warehouseGroupName),
    nullableInt64Bytes(rec.commodityId),
    nullableStringBytes(rec.unitName),
    beInt32(rec.recordKind),
    beInt32(rec.walletType),
    beInt32(rec.walletScope),
    nullableStringBytes(rec.amount),
    beInt32(rec.businessDay)
  ]);
}

/** SHA-256 of the canonical bytes, lowercase hex (mirrors CanonicalHash). */
function canonicalHashHex(rec) {
  return createHash("sha256").update(canonicalBytes(rec)).digest("hex");
}

function compareBigInt(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** Mirrors CustomerAssetSnapshotCryptoService.PrepareOrderedRecords ordering. */
function compareRecords(a, b, canonicalHashA, canonicalHashB) {
  let result = compareBigInt(BigInt(a.customerId), BigInt(b.customerId));
  if (result !== 0) return result;
  result = compareBigInt(BigInt(a.warehouseGroupId ?? 0), BigInt(b.warehouseGroupId ?? 0));
  if (result !== 0) return result;
  result = a.recordKind - b.recordKind;
  if (result !== 0) return result;
  result = a.walletType - b.walletType;
  if (result !== 0) return result;
  result = a.walletScope - b.walletScope;
  if (result !== 0) return result;
  result = compareBigInt(amountScaled(a.amount), amountScaled(b.amount));
  if (result !== 0) return result;
  // CanonicalHash ordinal tie-breaker (lowercase fixed-width hex: code-unit
  // order equals byte order, matching StringComparer.Ordinal in .NET).
  return canonicalHashA < canonicalHashB ? -1 : canonicalHashA > canonicalHashB ? 1 : 0;
}

/** Normalizes, orders canonically, and returns { records, canonicalHashes }. */
function prepareOrderedRecords(records, context = "record") {
  const prepared = (Array.isArray(records) ? records : []).map((rec, i) => {
    const normalized = normalizeRecord(rec, `${context}[${i}]`);
    return { rec: normalized, hash: canonicalHashHex(normalized) };
  });
  prepared.sort((x, y) => compareRecords(x.rec, y.rec, x.hash, y.hash));
  return { records: prepared.map((p) => p.rec), canonicalHashes: prepared.map((p) => p.hash) };
}

/** Mirrors the CryptoService duplicate policy: equal CanonicalHash aborts. */
function assertNoDuplicateCanonicalRecords(canonicalHashes) {
  const seen = new Set();
  for (const hash of canonicalHashes) {
    if (seen.has(hash)) {
      throw new Error(
        `duplicate canonical record detected (CanonicalHash ${hash}); snapshot aborted — ` +
          "records are never silently reordered or deduplicated"
      );
    }
    seen.add(hash);
  }
}

module.exports = {
  ENCODING_VERSION,
  RECORD_KIND,
  BUSINESS_DATE_MIN,
  BUSINESS_DATE_MAX,
  isHex32,
  toPlainHex,
  normalizeInt64,
  normalizeNullableInt64,
  normalizeNullableString,
  normalizeAmount,
  amountScaled,
  normalizeBusinessDay,
  normalizeRecordKind,
  normalizeRecord,
  recordFields,
  canonicalBytes,
  canonicalHashHex,
  compareRecords,
  prepareOrderedRecords,
  assertNoDuplicateCanonicalRecords
};
