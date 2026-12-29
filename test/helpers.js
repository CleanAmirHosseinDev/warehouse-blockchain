const fs = require("fs");
const os = require("os");
const path = require("path");
const { createHash } = require("crypto");

const DATE = 20261201;

/**
 * Synthetic .NET-shaped per-wallet records (F6 amount strings, int64 as
 * decimal strings). Mirrors the warehouse-management-server record schema.
 * Synthetic data only — never real customer information.
 */
function makeRecords() {
  return [
    {
      customerId: "612676", customerUniqueCode: "9876543210", customerDisplayCode: "C-100",
      customerDerivativesCode: "D-55", warehouseGroupId: "38", warehouseGroupName: "انبار مرکزی",
      commodityId: "7", unitName: "KILOGRAM", recordKind: 1, walletType: 1, walletScope: 0,
      amount: "1500.250000", businessDay: DATE
    },
    {
      customerId: "20006", customerUniqueCode: "1234567890", customerDisplayCode: "C-200",
      customerDerivativesCode: null, warehouseGroupId: "39", warehouseGroupName: "انبار مشهد",
      commodityId: "8", unitName: "GRAM", recordKind: 2, walletType: 2, walletScope: 1,
      amount: "-42039403810.500000", businessDay: DATE
    },
    {
      customerId: "30003", customerUniqueCode: "555", customerDisplayCode: "C-300",
      customerDerivativesCode: null, warehouseGroupId: null, warehouseGroupName: null,
      commodityId: null, unitName: null, recordKind: 0, walletType: 0, walletScope: 0,
      amount: "0.000000", businessDay: DATE
    },
    {
      customerId: "50005", customerUniqueCode: "1111111111", customerDisplayCode: "زعفران-درجه۱",
      customerDerivativesCode: null, warehouseGroupId: "41", warehouseGroupName: "انبار اصفهان",
      commodityId: "9", unitName: "PIECE", recordKind: 2, walletType: 3, walletScope: 0,
      amount: "-0.000001", businessDay: DATE
    },
    {
      customerId: "70007", customerUniqueCode: "3333333333", customerDisplayCode: "C-700 🌾",
      customerDerivativesCode: null, warehouseGroupId: "43", warehouseGroupName: "انبار شیراز",
      commodityId: "11", unitName: "GRAM", recordKind: 1, walletType: 5, walletScope: 2,
      amount: "0.000000", businessDay: DATE
    }
  ];
}

function counterSaltFn(start = 0) {
  let i = start;
  return () => "0x" + (++i).toString(16).padStart(64, "0");
}

function keySaltFn(rec) {
  const material = `${rec.customerId}|${rec.businessDay}|${rec.recordKind}|${rec.walletType}|${rec.walletScope}`;
  return "0x" + createHash("sha256").update(material, "utf8").digest("hex");
}

function tempDir(prefix = "wh-test-") {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function removeDir(dir) {
  fs.rmSync(dir, { recursive: true, force: true });
}

function clone(x) {
  return JSON.parse(JSON.stringify(x));
}

/** Deterministic golden vectors generated from the authoritative .NET sources. */
function loadVectors() {
  const p = path.join(__dirname, "..", "vectors", "dotnet-golden-vectors.json");
  if (!fs.existsSync(p)) {
    throw new Error(`golden vectors not found: ${p}. Regenerate with: npm run vectors:generate`);
  }
  return JSON.parse(fs.readFileSync(p, "utf8"));
}

/** Real .NET pipeline fixture (artifact JSON + AES-GCM envelope + synthetic key). */
function loadDotnetFixture() {
  const p = path.join(__dirname, "fixtures", "e2e-dotnet-fixture.json");
  if (!fs.existsSync(p)) {
    throw new Error(`.NET e2e fixture not found: ${p}. Regenerate with: npm run vectors:e2e`);
  }
  return JSON.parse(fs.readFileSync(p, "utf8"));
}

module.exports = {
  DATE,
  makeRecords,
  counterSaltFn,
  keySaltFn,
  tempDir,
  removeDir,
  clone,
  loadVectors,
  loadDotnetFixture
};
