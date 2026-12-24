const fs = require("fs");
const os = require("os");
const path = require("path");
const { ethers } = require("ethers");

const DATE = 20261201;

function makeRecords(qty = "1500") {
  return [
    { customerId: "0000000002", securitiesCode: "SEC-B", warehouseCode: "WH-2", assetQuantity: "12", assetUnit: "KILOGRAM", debtAmountRial: "0" },
    { customerId: "0000000001", securitiesCode: "SEC-A", warehouseCode: "WH-1", assetQuantity: qty, assetUnit: "GRAM", debtAmountRial: "300000000" },
    { customerId: "0000000003", securitiesCode: "زعفران-درجه۱", warehouseCode: "WH-3", assetQuantity: "45", assetUnit: "PIECE", debtAmountRial: "12500000" }
  ];
}

function counterSaltFn(start = 0) {
  let i = start;
  return () => "0x" + (++i).toString(16).padStart(64, "0");
}

function keySaltFn(rec) {
  return ethers.keccak256(ethers.toUtf8Bytes(`${rec.customerId}|${rec.securitiesCode}|${rec.warehouseCode}|${rec.businessDate}`));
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

module.exports = { DATE, makeRecords, counterSaltFn, keySaltFn, tempDir, removeDir, clone };
