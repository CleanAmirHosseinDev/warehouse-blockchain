const { ethers } = require("ethers");

/**
 * Deterministic JSON canonicalization and manifest hashing.
 *
 * Canonical form (a strict subset of RFC 8785 / JCS):
 * - Object keys are sorted by UTF-16 code units (same as Array.prototype.sort
 *   on ASCII keys, and the RFC 8785 key order).
 * - No whitespace. Arrays keep their order.
 * - Strings use standard JSON escaping (JSON.stringify).
 * - Numbers must be safe integers; non-integers and non-finite values are
 *   rejected. Large integers are carried as decimal strings, never numbers.
 * - Object properties with value `undefined` are omitted.
 * - Supported types: object, array, string, safe integer number, boolean,
 *   null. Any other type is rejected.
 *
 * Node.js and .NET must produce identical canonical bytes. Golden test
 * vectors live in vectors/golden-vectors.json (see README).
 *
 * manifestHash = keccak256(UTF-8 bytes of canonical JSON of the manifest).
 */

const MAX_SAFE_INTEGER = Number.MAX_SAFE_INTEGER;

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
  return ethers.toUtf8Bytes(canonicalJson(manifest));
}

function manifestHash(manifest) {
  return ethers.keccak256(manifestBytes(manifest));
}

function parseKey(keyHex) {
  if (typeof keyHex !== "string" || !ethers.isHexString(keyHex, 32)) {
    throw new Error("backup encryption key must be a 32-byte hex string");
  }
  return Buffer.from(ethers.getBytes(keyHex));
}

module.exports = {
  canonicalJson,
  manifestBytes,
  manifestHash,
  parseKey
};
