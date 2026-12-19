const { expect } = require("chai");
const { ethers } = require("ethers");
const {
  newSalt,
  buildCustomerPseudonym,
  buildSnapshotCommitment,
  normalizeAmount,
  isValidPeriodEnd,
  PSEUDONYM_DOMAIN,
  SNAPSHOT_DOMAIN
} = require("../src/commitment");

const sampleData = {
  nationalId: "0000000001",
  securitiesCode: "SEC-1",
  symbol: "SYM-1",
  warehouseCode: "WH-1",
  totalAsset: "1000.50",
  totalDebt: "200.25",
  periodEnd: 20261201,
  version: 1
};

describe("commitment.js (off-chain commitment engine)", function () {
  describe("newSalt", function () {
    it("produces a 32-byte hex string", function () {
      const salt = newSalt();
      expect(ethers.isHexString(salt, 32)).to.equal(true);
    });

    it("produces unique salts (cryptographically random)", function () {
      const salts = new Set();
      for (let i = 0; i < 100; i++) salts.add(newSalt());
      expect(salts.size).to.equal(100);
    });
  });

  describe("normalizeAmount", function () {
    it("scales decimal strings to fixed-point micro-units", function () {
      expect(normalizeAmount("1000.50")).to.equal(1000500000n);
      expect(normalizeAmount("0")).to.equal(0n);
      expect(normalizeAmount("0.000001")).to.equal(1n);
      expect(normalizeAmount("1500000.00")).to.equal(1500000000000n);
    });

    it("canonicalizes equivalent representations to the same value", function () {
      expect(normalizeAmount("1000.5")).to.equal(normalizeAmount("1000.50"));
      expect(normalizeAmount("1000.500000")).to.equal(normalizeAmount("1000.5"));
      expect(normalizeAmount("007.10")).to.equal(normalizeAmount("7.1"));
    });

    it("passes BigInts through and rejects negatives", function () {
      expect(normalizeAmount(123n)).to.equal(123n);
      expect(() => normalizeAmount(-1n)).to.throw(/negative/i);
    });

    it("rejects JS numbers (floats) outright", function () {
      expect(() => normalizeAmount(1000.5)).to.throw(/never a JS number/i);
    });

    it("rejects malformed input", function () {
      expect(() => normalizeAmount("abc")).to.throw();
      expect(() => normalizeAmount("")).to.throw();
      expect(() => normalizeAmount("-1")).to.throw();
      expect(() => normalizeAmount("1.2.3")).to.throw();
      expect(() => normalizeAmount("1.2345678")).to.throw(/more than 6 decimal places/i);
    });
  });

  describe("isValidPeriodEnd", function () {
    it("accepts valid yyyymmdd dates", function () {
      expect(isValidPeriodEnd(20261201)).to.equal(true);
      expect(isValidPeriodEnd(19700101)).to.equal(true);
      expect(isValidPeriodEnd(20991231)).to.equal(true);
      expect(isValidPeriodEnd(20280229)).to.equal(true); // leap year
    });

    it("rejects malformed or out-of-range dates", function () {
      expect(isValidPeriodEnd(0)).to.equal(false);
      expect(isValidPeriodEnd(19691231)).to.equal(false);
      expect(isValidPeriodEnd(21000101)).to.equal(false);
      expect(isValidPeriodEnd(20261301)).to.equal(false); // month 13
      expect(isValidPeriodEnd(20260230)).to.equal(false); // Feb 30
      expect(isValidPeriodEnd(20260229)).to.equal(false); // 2026 not a leap year
      expect(isValidPeriodEnd(20260431)).to.equal(false); // Apr 31
      expect(isValidPeriodEnd(20261200)).to.equal(false); // day 0
      expect(isValidPeriodEnd("abc")).to.equal(false);
    });
  });

  describe("buildCustomerPseudonym", function () {
    it("is deterministic for the same inputs", function () {
      const salt = newSalt();
      expect(buildCustomerPseudonym(salt, "0000000001")).to.equal(
        buildCustomerPseudonym(salt, "0000000001")
      );
    });

    it("differs when the identity salt differs (salt separation)", function () {
      const id = "0000000001";
      expect(buildCustomerPseudonym(newSalt(), id)).to.not.equal(
        buildCustomerPseudonym(newSalt(), id)
      );
    });

    it("differs when the national id differs", function () {
      const salt = newSalt();
      expect(buildCustomerPseudonym(salt, "0000000001")).to.not.equal(
        buildCustomerPseudonym(salt, "0000000002")
      );
    });

    it("matches the pinned encoding spec (domain + salt + id via abi.encode)", function () {
      const salt = newSalt();
      const expected = ethers.keccak256(
        ethers.AbiCoder.defaultAbiCoder().encode(["bytes32", "bytes32", "string"], [PSEUDONYM_DOMAIN, salt, "0000000001"])
      );
      expect(buildCustomerPseudonym(salt, "0000000001")).to.equal(expected);
    });

    it("rejects invalid salts and empty national ids", function () {
      expect(() => buildCustomerPseudonym("0x1234", "0000000001")).to.throw(/32-byte/);
      expect(() => buildCustomerPseudonym(newSalt(), "")).to.throw(/required/i);
      expect(() => buildCustomerPseudonym(newSalt(), null)).to.throw(/required/i);
    });
  });

  describe("buildSnapshotCommitment", function () {
    it("is deterministic for the same inputs", function () {
      const salt = newSalt();
      expect(buildSnapshotCommitment(salt, sampleData)).to.equal(
        buildSnapshotCommitment(salt, sampleData)
      );
    });

    it("canonicalizes equivalent amount representations to the same commitment", function () {
      const salt = newSalt();
      expect(buildSnapshotCommitment(salt, { ...sampleData, totalAsset: "1000.5" })).to.equal(
        buildSnapshotCommitment(salt, { ...sampleData, totalAsset: "1000.500000" })
      );
    });

    it("treats missing optional fields as empty strings", function () {
      const salt = newSalt();
      const withoutOptionals = {
        nationalId: "0000000001",
        totalAsset: "1",
        totalDebt: "0",
        periodEnd: 20261201,
        version: 1
      };
      const withEmptyOptionals = { ...withoutOptionals, securitiesCode: "", symbol: "", warehouseCode: "" };
      expect(buildSnapshotCommitment(salt, withoutOptionals)).to.equal(
        buildSnapshotCommitment(salt, withEmptyOptionals)
      );
    });

    it("defaults version to 1 and totalAsset/totalDebt to 0", function () {
      const salt = newSalt();
      const minimal = { nationalId: "0000000001", periodEnd: 20261201 };
      const explicit = { ...minimal, version: 1, totalAsset: "0", totalDebt: "0" };
      expect(buildSnapshotCommitment(salt, minimal)).to.equal(buildSnapshotCommitment(salt, explicit));
    });

    it("differs when the snapshot salt differs (salt separation)", function () {
      expect(buildSnapshotCommitment(newSalt(), sampleData)).to.not.equal(
        buildSnapshotCommitment(newSalt(), sampleData)
      );
    });

    it("does not collide with the pseudonym derivation (domain separation)", function () {
      const salt = newSalt();
      expect(buildSnapshotCommitment(salt, sampleData)).to.not.equal(
        buildCustomerPseudonym(salt, sampleData.nationalId)
      );
    });

    it("matches the pinned encoding spec (domain + salt + fields via abi.encode)", function () {
      const salt = newSalt();
      const expected = ethers.keccak256(
        ethers.AbiCoder.defaultAbiCoder().encode(
          ["bytes32", "bytes32", "string", "string", "string", "string", "uint256", "uint256", "uint64", "uint32"],
          [
            SNAPSHOT_DOMAIN,
            salt,
            "0000000001",
            "SEC-1",
            "SYM-1",
            "WH-1",
            1000500000n,
            200250000n,
            20261201,
            1
          ]
        )
      );
      expect(buildSnapshotCommitment(salt, sampleData)).to.equal(expected);
    });

    it("rejects invalid input", function () {
      const salt = newSalt();
      expect(() => buildSnapshotCommitment("0x1234", sampleData)).to.throw(/32-byte/);
      expect(() => buildSnapshotCommitment(salt, null)).to.throw(/required/i);
      expect(() => buildSnapshotCommitment(salt, { ...sampleData, nationalId: "" })).to.throw(/required/i);
      expect(() => buildSnapshotCommitment(salt, { ...sampleData, periodEnd: undefined })).to.throw(/periodEnd is required/i);
      expect(() => buildSnapshotCommitment(salt, { ...sampleData, periodEnd: 20261301 })).to.throw(/valid yyyymmdd/i);
      expect(() => buildSnapshotCommitment(salt, { ...sampleData, version: 0 })).to.throw(/version/i);
      expect(() => buildSnapshotCommitment(salt, { ...sampleData, totalAsset: 1000.5 })).to.throw(/never a JS number/i);
      expect(() => buildSnapshotCommitment(salt, { ...sampleData, totalAsset: "1.2345678" })).to.throw(/decimal places/i);
    });
  });
});