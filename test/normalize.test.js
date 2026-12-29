/**
 * Unit tests for the .NET canonical record schema, encoding, ordering and
 * duplicate policy (mirrors CanonicalRecordEncoder + CryptoService ordering).
 */
const { expect } = require("chai");
const { createHash } = require("crypto");
const {
  normalizeRecord,
  normalizeAmount,
  amountScaled,
  canonicalBytes,
  canonicalHashHex,
  prepareOrderedRecords,
  assertNoDuplicateCanonicalRecords,
  normalizeBusinessDay,
  ENCODING_VERSION,
  RECORD_KIND
} = require("../src/index");
const { makeRecords, DATE } = require("./helpers");

const baseRecord = () => ({
  customerId: "612676",
  customerUniqueCode: "9876543210",
  customerDisplayCode: "C-100",
  customerDerivativesCode: "D-55",
  warehouseGroupId: "38",
  warehouseGroupName: "WG",
  commodityId: "7",
  unitName: "KILOGRAM",
  recordKind: 1,
  walletType: 1,
  walletScope: 0,
  amount: "1500.250000",
  businessDay: DATE
});

describe(".NET canonical record schema and encoding", function () {
  describe("field normalization", function () {
    it("normalizes int64 fields to canonical decimal strings", function () {
      const rec = normalizeRecord(baseRecord());
      expect(rec.customerId).to.equal("612676");
      expect(rec.warehouseGroupId).to.equal("38");
      expect(rec.recordKind).to.equal(RECORD_KIND.Asset);
    });

    it("accepts int64 string boundaries (long.MinValue / long.MaxValue)", function () {
      const rec = normalizeRecord({
        ...baseRecord(),
        customerId: "-9223372036854775808",
        customerUniqueCode: "9223372036854775807"
      });
      expect(rec.customerId).to.equal("-9223372036854775808");
      expect(rec.customerUniqueCode).to.equal("9223372036854775807");
    });

    it("rejects unsafe integer numbers for int64 fields", function () {
      expect(() => normalizeRecord({ ...baseRecord(), customerId: Number.MAX_SAFE_INTEGER + 2 })).to.throw(/safe integer/);
    });

    it("rejects out-of-range int64 strings", function () {
      expect(() => normalizeRecord({ ...baseRecord(), customerId: "9223372036854775808" })).to.throw(/int64/);
    });

    it("treats undefined optional fields as null", function () {
      const rec = normalizeRecord({
        customerId: "1",
        customerUniqueCode: "2",
        customerDisplayCode: undefined,
        recordKind: 0,
        walletType: 0,
        walletScope: 0,
        amount: "0.000000",
        businessDay: DATE
      });
      expect(rec.customerDisplayCode).to.equal(null);
      expect(rec.warehouseGroupId).to.equal(null);
      expect(rec.unitName).to.equal(null);
    });

    it("rejects non-string, non-null string fields", function () {
      expect(() => normalizeRecord({ ...baseRecord(), customerDisplayCode: 5 })).to.throw(/string or null/);
    });

    it("validates recordKind (0/1/2 only)", function () {
      expect(() => normalizeRecord({ ...baseRecord(), recordKind: 3 })).to.throw(/recordKind/);
      expect(() => normalizeRecord({ ...baseRecord(), recordKind: "1" })).to.throw(/recordKind/);
    });

    it("validates walletType/walletScope within int32", function () {
      expect(() => normalizeRecord({ ...baseRecord(), walletType: 2 ** 31 })).to.throw(/int32/);
      expect(() => normalizeRecord({ ...baseRecord(), walletScope: -(2 ** 31) - 1 })).to.throw(/int32/);
    });
  });

  describe("amount F6 handling (no floats anywhere)", function () {
    it("pads fewer than 6 fractional digits with zeros (exact, no rounding)", function () {
      expect(normalizeAmount("1.5")).to.equal("1.500000");
      expect(normalizeAmount("-42.25")).to.equal("-42.250000");
      expect(normalizeAmount("0.000001")).to.equal("0.000001");
      expect(normalizeAmount("7")).to.equal("7.000000");
    });

    it("normalizes negative zero and leading-zero integers", function () {
      expect(normalizeAmount("-0.000000")).to.equal("0.000000");
      expect(normalizeAmount("-0")).to.equal("0.000000");
      expect(normalizeAmount("0001.5")).to.equal("1.500000");
    });

    it("rejects numbers (floats) outright", function () {
      expect(() => normalizeAmount(1.5)).to.throw(/decimal string/);
    });

    it("rejects exponents and signed integers without digits", function () {
      expect(() => normalizeAmount("1e3")).to.throw(/decimal string/);
      expect(() => normalizeAmount("+1.5")).to.throw(/decimal string/);
      expect(() => normalizeAmount(".5")).to.throw(/decimal string/);
    });

    it("rejects more than 6 fractional digits (never rounds silently)", function () {
      expect(() => normalizeAmount("1.0000005")).to.throw(/decimal string/);
    });

    it("amountScaled is the exact scaled BigInt", function () {
      expect(amountScaled("1.500000")).to.equal(1500000n);
      expect(amountScaled("-0.000001")).to.equal(-1n);
      expect(amountScaled("0.000000")).to.equal(0n);
      expect(amountScaled("9999999999999999.999999")).to.equal(9999999999999999999999n);
    });
  });

  describe("businessDay validation", function () {
    it("accepts real dates including window boundaries and Dec 31 (regression)", function () {
      expect(normalizeBusinessDay(19700101)).to.equal(19700101);
      expect(normalizeBusinessDay(20991231)).to.equal(20991231);
      expect(normalizeBusinessDay(20261231)).to.equal(20261231);
      expect(normalizeBusinessDay(20261130)).to.equal(20261130);
      expect(normalizeBusinessDay(20280229)).to.equal(20280229); // leap day
    });

    it("rejects invalid calendar dates", function () {
      for (const bad of [20261301, 20260230, 20260229, 20261131, 20260431, 20261200, 20260132]) {
        expect(() => normalizeBusinessDay(bad), `date ${bad}`).to.throw(/valid Gregorian date/);
      }
    });

    it("rejects out-of-window and non-integer values", function () {
      expect(() => normalizeBusinessDay(19700100)).to.throw();
      expect(() => normalizeBusinessDay(20991232)).to.throw();
      expect(() => normalizeBusinessDay(20261201.5)).to.throw();
      expect(() => normalizeBusinessDay("20261201")).to.throw();
    });
  });

  describe("canonical bytes layout", function () {
    // The .NET golden record: {1, 2, "A", null, null, null, null, null, Asset, 3, 1, 1.5, 20260101}
    const golden = {
      customerId: "1",
      customerUniqueCode: "2",
      customerDisplayCode: "A",
      customerDerivativesCode: null,
      warehouseGroupId: null,
      warehouseGroupName: null,
      commodityId: null,
      unitName: null,
      recordKind: 1,
      walletType: 3,
      walletScope: 1,
      amount: "1.5",
      businessDay: 20260101
    };

    it("starts with the encoding version byte 0x01 and is 64 bytes for the golden record", function () {
      const bytes = canonicalBytes(normalizeRecord(golden));
      expect(bytes.length).to.equal(64);
      expect(bytes[0]).to.equal(ENCODING_VERSION);
      expect(ENCODING_VERSION).to.equal(1);
    });

    it("encodes int64 fields big-endian", function () {
      const bytes = canonicalBytes(normalizeRecord(golden));
      expect(bytes.subarray(1, 9).toString("hex")).to.equal("0000000000000001");
      expect(bytes.subarray(9, 17).toString("hex")).to.equal("0000000000000002");
    });

    it("encodes strings length-prefixed and null strings as BE32 -1", function () {
      const bytes = canonicalBytes(normalizeRecord(golden));
      expect(bytes.subarray(17, 21).toString("hex")).to.equal("00000001");
      expect(bytes.subarray(21, 22).toString("utf8")).to.equal("A");
      expect(bytes.subarray(22, 26).toString("hex")).to.equal("ffffffff"); // DerivativesCode null
    });

    it("encodes nullable longs with a flag byte", function () {
      const bytes = canonicalBytes(normalizeRecord(golden));
      expect(bytes[26]).to.equal(0x00); // WarehouseGroupId null
      expect(bytes.subarray(27, 31).toString("hex")).to.equal("ffffffff"); // WarehouseGroupName null
      expect(bytes[31]).to.equal(0x00); // CommodityId null
      expect(bytes.subarray(32, 36).toString("hex")).to.equal("ffffffff"); // UnitName null
      const withWg = canonicalBytes(normalizeRecord({ ...golden, warehouseGroupId: "5" }));
      expect(withWg[26]).to.equal(0x01);
      expect(withWg.subarray(27, 35).toString("hex")).to.equal("0000000000000005");
    });

    it("encodes the amount as an F6 UTF-8 string with length prefix", function () {
      const bytes = canonicalBytes(normalizeRecord(golden));
      expect(bytes.subarray(48, 52).toString("hex")).to.equal("00000008");
      expect(bytes.subarray(52, 60).toString("utf8")).to.equal("1.500000");
    });

    it("encodes ints and businessDay big-endian at the tail", function () {
      const bytes = canonicalBytes(normalizeRecord(golden));
      expect(bytes.subarray(36, 40).toString("hex")).to.equal("00000001"); // RecordKind Asset
      expect(bytes.subarray(40, 44).toString("hex")).to.equal("00000003"); // WalletType
      expect(bytes.subarray(44, 48).toString("hex")).to.equal("00000001"); // WalletScope
      expect(bytes.subarray(60, 64).toString("hex")).to.equal("01352505"); // 20260101
    });

    it("is deterministic for identical records", function () {
      const a = canonicalBytes(normalizeRecord(baseRecord()));
      const b = canonicalBytes(normalizeRecord(baseRecord()));
      expect(a.equals(b)).to.equal(true);
      expect(canonicalHashHex(normalizeRecord(baseRecord()))).to.equal(canonicalHashHex(normalizeRecord(baseRecord())));
    });

    it("differs for records differing in any single field", function () {
      const base = canonicalBytes(normalizeRecord(baseRecord()));
      const mutations = [
        { customerDisplayCode: "C-101" },
        { customerDerivativesCode: null },
        { warehouseGroupId: null },
        { warehouseGroupName: "WG2" },
        { commodityId: null },
        { unitName: null },
        { recordKind: 2 },
        { walletType: 2 },
        { walletScope: 1 },
        { amount: "1500.250001" },
        { businessDay: DATE + 1 }
      ];
      for (const mutation of mutations) {
        const mutated = canonicalBytes(normalizeRecord({ ...baseRecord(), ...mutation }));
        expect(base.equals(mutated), JSON.stringify(mutation)).to.equal(false);
      }
    });

    it("distinguishes null from empty string in canonical bytes", function () {
      const nullBytes = canonicalBytes(normalizeRecord({ ...baseRecord(), customerDisplayCode: null }));
      const emptyBytes = canonicalBytes(normalizeRecord({ ...baseRecord(), customerDisplayCode: "" }));
      expect(nullBytes.equals(emptyBytes)).to.equal(false);
    });

    it("encodes unicode (Persian + emoji) as UTF-8 deterministically", function () {
      const rec = normalizeRecord({ ...baseRecord(), warehouseGroupName: "انبار مرکزی", customerDisplayCode: "C-700 🌾" });
      const bytes = canonicalBytes(rec);
      const expectedHash = createHash("sha256").update(bytes).digest("hex");
      expect(canonicalHashHex(rec)).to.equal(expectedHash);
      expect(bytes.toString("hex")).to.equal(bytes.toString("hex").toLowerCase());
    });
  });

  describe("ordering (mirrors CryptoService.PrepareOrderedRecords)", function () {
    it("sorts numerically by customerId (not lexicographically)", function () {
      const records = [
        { ...baseRecord(), customerId: "10" },
        { ...baseRecord(), customerId: "9" }
      ];
      const prepared = prepareOrderedRecords(records);
      expect(prepared.records.map((r) => r.customerId)).to.deep.equal(["9", "10"]);
    });

    it("applies the full key chain", function () {
      const records = [
        { ...baseRecord(), customerId: "2", amount: "5.000000" },
        { ...baseRecord(), customerId: "1", amount: "9.000000" },
        { ...baseRecord(), customerId: "1", amount: "1.000000" },
        { ...baseRecord(), customerId: "1", amount: "1.000000", recordKind: 2 },
        { ...baseRecord(), customerId: "1", amount: "1.000000", recordKind: 0 }
      ];
      const prepared = prepareOrderedRecords(records);
      const keys = prepared.records.map((r) => `${r.customerId}|${r.recordKind}|${r.amount}`);
      expect(keys).to.deep.equal([
        "1|0|1.000000",
        "1|1|1.000000",
        "1|1|9.000000",
        "1|2|1.000000",
        "2|1|5.000000"
      ]);
    });

    it("compares amounts exactly via scaled BigInt", function () {
      const records = [
        { ...baseRecord(), amount: "1.500001" },
        { ...baseRecord(), amount: "1.499999" },
        { ...baseRecord(), amount: "1.500000" }
      ];
      const prepared = prepareOrderedRecords(records);
      expect(prepared.records.map((r) => r.amount)).to.deep.equal(["1.499999", "1.500000", "1.500001"]);
    });

    it("uses the CanonicalHash ordinal as the final tie-breaker", function () {
      const a = normalizeRecord({ ...baseRecord(), unitName: "AAA" });
      const b = normalizeRecord({ ...baseRecord(), unitName: "BBB" });
      const hashA = canonicalHashHex(a);
      const hashB = canonicalHashHex(b);
      expect(hashA).to.not.equal(hashB);
      const prepared = prepareOrderedRecords([b, a]);
      const expectedFirst = hashA < hashB ? a : b;
      expect(canonicalHashHex(prepared.records[0])).to.equal(canonicalHashHex(expectedFirst));
    });

    it("is stable and independent of input order", function () {
      const records = makeRecords();
      const forward = prepareOrderedRecords(records);
      const backward = prepareOrderedRecords([...records].reverse());
      expect(forward.canonicalHashes).to.deep.equal(backward.canonicalHashes);
    });
  });

  describe("duplicate policy", function () {
    it("throws on duplicate canonical hashes", function () {
      const hash = canonicalHashHex(normalizeRecord(baseRecord()));
      expect(() => assertNoDuplicateCanonicalRecords([hash, hash])).to.throw(/duplicate canonical record/);
    });

    it("passes distinct records", function () {
      const hashes = makeRecords().map((r) => canonicalHashHex(normalizeRecord(r, "r")));
      expect(() => assertNoDuplicateCanonicalRecords(hashes)).to.not.throw();
    });

    it("prepareOrderedRecords exposes hashes for the duplicate check", function () {
      const prepared = prepareOrderedRecords([baseRecord(), baseRecord()]);
      expect(prepared.canonicalHashes[0]).to.equal(prepared.canonicalHashes[1]);
      expect(() => assertNoDuplicateCanonicalRecords(prepared.canonicalHashes)).to.throw();
    });
  });
});
