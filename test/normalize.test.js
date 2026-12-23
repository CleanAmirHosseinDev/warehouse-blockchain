const { expect } = require("chai");
const { ethers } = require("ethers");
const {
  LEAF_DOMAIN,
  LEAF_DOMAIN_TEXT,
  LEAF_TYPES,
  ASSET_UNITS,
  MAX_UINT256,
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
} = require("../src/normalize");

const baseRecord = {
  customerId: "0000000001",
  securitiesCode: "SEC-1",
  warehouseCode: "WH-1",
  assetQuantity: "1500",
  assetUnit: "GRAM",
  debtAmountRial: "300000000"
};

describe("normalize (leaf schema V3, explicit integer units)", function () {
  it("pins the domain and leaf types", function () {
    expect(LEAF_DOMAIN).to.equal(ethers.keccak256(ethers.toUtf8Bytes(LEAF_DOMAIN_TEXT)));
    expect(LEAF_DOMAIN_TEXT).to.equal("WAREHOUSE_ASSET_LEAF_V3");
    expect(LEAF_TYPES).to.deep.equal([
      "bytes32",
      "bytes32",
      "string",
      "string",
      "string",
      "uint256",
      "string",
      "uint256",
      "uint32"
    ]);
    expect(ASSET_UNITS).to.include("GRAM");
    expect(Object.isFrozen(ASSET_UNITS)).to.equal(true);
  });

  describe("customerId", function () {
    it("accepts exactly 10 ASCII digits", function () {
      expect(normalizeCustomerId("0000000001")).to.equal("0000000001");
      expect(normalizeCustomerId("1234567890")).to.equal("1234567890");
    });

    it("rejects wrong length, non-digits, Persian digits, numbers and spaces", function () {
      for (const bad of ["123", "12345678901", "abcdefghij", "٠١٢٣٤٥٦٧٨٩", "12345 6789", " 0000000001", 1234567890, null]) {
        expect(() => normalizeCustomerId(bad)).to.throw(/10 ASCII digits/);
      }
    });
  });

  describe("codes (securitiesCode, warehouseCode)", function () {
    it("trims and NFC-normalizes while keeping Persian text", function () {
      expect(normalizeCode("  SEC-1  ", "code")).to.equal("SEC-1");
      expect(normalizeCode("زعفران-درجه۱", "code")).to.equal("زعفران-درجه۱");
      // Arabic letter alef with maddah decomposed -> composed by NFC
      expect(normalizeCode("\u0627\u0653", "code")).to.equal("\u0622");
    });

    it("rejects empty, non-string, too long, control, format and inner whitespace", function () {
      expect(() => normalizeCode("", "code")).to.throw(/required/);
      expect(() => normalizeCode("   ", "code")).to.throw(/required/);
      expect(() => normalizeCode(null, "code")).to.throw(/must be a string/);
      expect(() => normalizeCode("A".repeat(65), "code")).to.throw(/max length/);
      expect(() => normalizeCode("A\u0000B", "code")).to.throw(/control or format/);
      expect(() => normalizeCode("A\u200cB", "code")).to.throw(/control or format/);
      expect(() => normalizeCode("A B", "code")).to.throw(/whitespace/);
      expect(() => normalizeCode("A\nB", "code")).to.throw(/control or format|whitespace/);
    });
  });

  describe("assetUnit", function () {
    it("accepts only closed-list codes", function () {
      for (const unit of ASSET_UNITS) expect(normalizeAssetUnit(unit)).to.equal(unit);
      for (const bad of ["gram", "KG", "RIAL", "", "GRAM ", null, 1]) {
        expect(() => normalizeAssetUnit(bad)).to.throw(/assetUnit must be one of/);
      }
    });
  });

  describe("normalizeUint (exact integers, no scaling)", function () {
    it("parses non-negative integer decimal strings to BigInt", function () {
      expect(normalizeUint("0", "x")).to.equal(0n);
      expect(normalizeUint("1500", "x")).to.equal(1500n);
      expect(normalizeUint("007", "x")).to.equal(7n);
      expect(normalizeUint(MAX_UINT256.toString(), "x")).to.equal(MAX_UINT256);
    });

    it("rejects decimals, signs, exponents, spaces, numbers, BigInts and > uint256", function () {
      const bad = [
        "1.5",
        "1.000000",
        "-1",
        "+1",
        "1e3",
        " 1",
        "1 ",
        "",
        "abc",
        "١٢٣",
        1500,
        1500n,
        null,
        undefined,
        (MAX_UINT256 + 1n).toString()
      ];
      for (const value of bad) {
        expect(() => normalizeUint(value, "x")).to.throw(/non-negative integer decimal string|exceeds uint256/);
      }
    });
  });

  describe("businessDate", function () {
    it("accepts valid Gregorian dates including leap days", function () {
      for (const d of [19700101, 20261201, 19700228, 20000229, 20280229, 20991231]) {
        expect(isValidBusinessDate(d)).to.equal(true);
        expect(assertBusinessDate(d)).to.equal(d);
      }
    });

    it("rejects malformed, out-of-range and non-leap dates", function () {
      for (const d of [0, 19691231, 21000101, 20261301, 20260230, 20260229, 20260431, 20261200, 20010229, 20261201.5, "20261201", null, NaN]) {
        expect(isValidBusinessDate(d)).to.equal(false);
        expect(() => assertBusinessDate(d)).to.throw(/businessDate/);
      }
      // 30-day months and 31-day months are both exercised above.
      expect(isValidBusinessDate(20260430)).to.equal(true);
      expect(isValidBusinessDate(20260131)).to.equal(true);
    });
  });

  describe("version and salt", function () {
    it("accepts valid versions and rejects invalid ones", function () {
      expect(assertVersion(1)).to.equal(1);
      expect(assertVersion(0xffffffff)).to.equal(0xffffffff);
      for (const bad of [0, -1, 1.5, 0x100000000, "1", null]) {
        expect(() => assertVersion(bad)).to.throw(/version/);
      }
    });

    it("accepts 32-byte salts only", function () {
      const salt = "0x" + "11".repeat(32);
      expect(assertSalt(salt)).to.equal(salt);
      for (const bad of ["0x1234", "0x" + "11".repeat(31), "0x" + "zz".repeat(32), null, 5]) {
        expect(() => assertSalt(bad)).to.throw(/32-byte/);
      }
    });
  });

  describe("normalizeRecord", function () {
    it("normalizes a full record to explicit integers and units", function () {
      const rec = normalizeRecord(baseRecord, 20261201);
      expect(rec).to.deep.equal({
        customerId: "0000000001",
        securitiesCode: "SEC-1",
        warehouseCode: "WH-1",
        assetQuantity: 1500n,
        assetUnit: "GRAM",
        debtAmountRial: 300000000n,
        businessDate: 20261201
      });
      expect(baseRecord.assetQuantity).to.equal("1500"); // input not mutated
    });

    it("requires all fields and a valid date", function () {
      expect(() => normalizeRecord(baseRecord, 20261301)).to.throw(/businessDate/);
      expect(() => normalizeRecord(null, 20261201)).to.throw(/record must be an object/);
      expect(() => normalizeRecord([], 20261201)).to.throw(/record must be an object/);
      for (const field of ["customerId", "securitiesCode", "warehouseCode", "assetQuantity", "assetUnit", "debtAmountRial"]) {
        const copy = { ...baseRecord };
        delete copy[field];
        expect(() => normalizeRecord(copy, 20261201), field).to.throw();
      }
    });

    it("builds a unique key from customer, securities, warehouse and date", function () {
      const a = normalizeRecord(baseRecord, 20261201);
      const b = normalizeRecord({ ...baseRecord, warehouseCode: "WH-2" }, 20261201);
      const c = normalizeRecord({ ...baseRecord, securitiesCode: "SEC-2" }, 20261201);
      const d = normalizeRecord({ ...baseRecord, customerId: "0000000002" }, 20261201);
      const e = normalizeRecord(baseRecord, 20261202);
      const keys = new Set([a, b, c, d, e].map(leafKey));
      expect(keys.size).to.equal(5);
      expect(leafKey(a)).to.equal(leafKey(normalizeRecord(baseRecord, 20261201)));
    });

    it("produces leaf values in pinned type order", function () {
      const salt = "0x" + "22".repeat(32);
      const rec = normalizeRecord(baseRecord, 20261201);
      expect(leafValues(rec, salt)).to.deep.equal([
        LEAF_DOMAIN,
        salt,
        "0000000001",
        "SEC-1",
        "WH-1",
        1500n,
        "GRAM",
        300000000n,
        20261201
      ]);
      expect(() => leafValues(rec, "0x12")).to.throw(/32-byte/);
    });

    it("round-trips manifest records and rejects date mismatch", function () {
      const salts = "0x" + "33".repeat(32);
      const rec = normalizeRecord(baseRecord, 20261201);
      const json = toManifestRecord(rec, salts);
      expect(json.assetQuantity).to.equal("1500");
      expect(json.debtAmountRial).to.equal("300000000");
      const back = fromManifestRecord(json, 20261201);
      expect(back.assetQuantity).to.equal(1500n);
      expect(back.salt).to.equal(salts);
      expect(() => fromManifestRecord(json, 20261202)).to.throw(/does not match snapshot date/);
      expect(() => fromManifestRecord(null, 20261201)).to.throw(/manifest record/);
      expect(() => fromManifestRecord({ ...json, salt: "0x12" }, 20261201)).to.throw(/32-byte/);
    });
  });
});
