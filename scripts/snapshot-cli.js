/**
 * Snapshot CLI (local/tooling use).
 *
 *   build   --input records.json --date 20261201 --version 1 --key 0x...
 *           --out-dir dir [--out backup.enc.json] [--manifest manifest.json]
 *   publish --input records.json --date 20261201 --version 1 --key 0x...
 *           --dest dir1 --dest dir2 --immutable dir3
 *           --rpc http://127.0.0.1:8545 --contract 0x...
 *           (signer key from UPLOADER_PRIVATE_KEY env; never passed on argv)
 *   proof   --backup backup.enc.json --key 0x... --customer 0000000001
 *           --securities SEC-1 --warehouse WH-1 [--out proof.json]
 *   verify  --proof proof.json [--manifest manifest.json]
 *           [--root 0x...] [--manifest-hash 0x...]
 *           [--rpc ... --contract ...]
 *   recover --dest dir [--dest dir2 ...] --key 0x... [--rpc ... --contract ...]
 *   hash-manifest --manifest manifest.json
 *
 * File names inside a destination folder:
 *   manifest.json, backup.enc.json
 */

const fs = require("fs");
const path = require("path");
const { ethers } = require("ethers");
const {
  sealSnapshot,
  decryptBackup,
  createProof,
  verifyBundle,
  verifyOnChain,
  recoverSnapshot,
  publishSnapshot,
  manifestHash,
  DirectoryDestination,
  MANIFEST_FILE,
  BACKUP_FILE
} = require("../src/index");

const REGISTRY_ABI = [
  "function getRoot(uint32 businessDate, uint32 version) view returns (bytes32 root, bytes32 manifestHash, uint64 recordCount, uint64 publishedAt, address publisher)",
  "function latestVersion(uint32 businessDate) view returns (uint32)"
];

function parseArgs(argv) {
  const out = { multi: {} };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i].startsWith("--")) {
      const key = argv[i].slice(2);
      const next = argv[i + 1];
      let value = true;
      if (next !== undefined && !next.startsWith("--")) {
        value = next;
        i++;
      }
      if (key === "dest" || key === "dest-name") {
        if (!out.multi[key]) out.multi[key] = [];
        out.multi[key].push(value);
      } else {
        out[key] = value;
      }
    }
  }
  return out;
}

function need(args, name) {
  if (!args[name]) throw new Error(`--${name} is required`);
  return args[name];
}

function keyFrom(args) {
  const key = args.key || process.env.MANIFEST_ENCRYPTION_KEY || process.env.BACKUP_ENCRYPTION_KEY;
  if (!key) throw new Error("backup key is required: pass --key or set BACKUP_ENCRYPTION_KEY");
  return key;
}

function recordsFrom(file) {
  const input = JSON.parse(fs.readFileSync(file, "utf8"));
  return Array.isArray(input) ? input : input.records;
}

async function main() {
  const [command, ...rest] = process.argv.slice(2);
  const args = parseArgs(rest);

  if (command === "build") {
    const sealed = sealSnapshot({
      businessDate: Number(need(args, "date")),
      version: Number(args.version || "1"),
      records: recordsFrom(need(args, "input")),
      createdAt: args.createdat,
      keyHex: keyFrom(args)
    });
    const outDir = args["out-dir"];
    const backupPath = args.out || (outDir ? path.join(outDir, BACKUP_FILE) : null);
    const manifestPath = args.manifest || (outDir ? path.join(outDir, MANIFEST_FILE) : null);
    if (!backupPath || !manifestPath) throw new Error("pass --out-dir or both --out and --manifest");
    if (outDir) fs.mkdirSync(outDir, { recursive: true });
    fs.writeFileSync(manifestPath, sealed.manifestBytes);
    fs.writeFileSync(backupPath, sealed.envelopeBytes);
    const summary = {
      schema: sealed.manifest.schema,
      schemaVersion: sealed.manifest.schemaVersion,
      snapshotId: sealed.snapshotId,
      businessDate: sealed.manifest.businessDate,
      version: sealed.manifest.version,
      recordCount: sealed.manifest.recordCount,
      root: sealed.root,
      manifestHash: sealed.manifestHash,
      encryptedBackupHash: sealed.encryptedBackupHash
    };
    console.log(JSON.stringify(summary, null, 2));
    return;
  }

  if (command === "publish") {
    const destinations = (args.multi.dest || []).map(
      (dir, i) => new DirectoryDestination({ name: `dest-${i + 1}`, dir, immutable: false })
    );
    if (!args.immutable) throw new Error("--immutable <dir> is required");
    const immutableDestination = new DirectoryDestination({ name: "immutable", dir: args.immutable, immutable: true });

    const privateKey = process.env.UPLOADER_PRIVATE_KEY;
    if (!privateKey) throw new Error("UPLOADER_PRIVATE_KEY env is required to sign the publish transaction");
    const provider = new ethers.JsonRpcProvider(need(args, "rpc"));
    try {
      const signer = new ethers.Wallet(privateKey, provider);
      const registry = new ethers.Contract(need(args, "contract"), REGISTRY_ABI.concat([
        "function publishRoot(uint32 businessDate, uint32 version, bytes32 root, bytes32 manifestHash, uint64 recordCount)"
      ]), provider);
      const result = await publishSnapshot({
        businessDate: Number(need(args, "date")),
        version: Number(args.version || "1"),
        records: recordsFrom(need(args, "input")),
        keyHex: keyFrom(args),
        destinations,
        immutableDestination,
        registry,
        signer
      });
      // Never print plaintext snapshot data, salts, envelope ciphertext or the
      // full receipt. The summary carries public identifiers only.
      const output = {
        status: result.status,
        txHash: result.txHash,
        recovered: result.recovered,
        attempts: result.attempts,
        resumed: result.resumed,
        snapshotId: result.snapshotId,
        businessDate: result.businessDate,
        version: result.version,
        root: result.root,
        manifestHash: result.manifestHash,
        encryptedBackupHash: result.encryptedBackupHash,
        recordCount: result.recordCount,
        gasUsed: result.receipt && result.receipt.gasUsed ? result.receipt.gasUsed.toString() : undefined,
        stored: result.stored,
        verified: result.verified
      };
      console.log(JSON.stringify(output, null, 2));
    } finally {
      provider.destroy();
    }
    return;
  }

  if (command === "proof") {
    const envelope = JSON.parse(fs.readFileSync(need(args, "backup"), "utf8"));
    const data = decryptBackup(envelope, keyFrom(args));
    const proof = createProof(data, {
      customerId: need(args, "customer"),
      securitiesCode: need(args, "securities"),
      warehouseCode: need(args, "warehouse")
    });
    if (args.out) fs.writeFileSync(args.out, JSON.stringify(proof, null, 2));
    console.log(JSON.stringify(proof, null, 2));
    return;
  }

  if (command === "verify") {
    const proof = JSON.parse(fs.readFileSync(need(args, "proof"), "utf8"));
    const options = {};
    if (args.root) options.expectedRoot = args.root;
    if (args["manifest-hash"]) options.expectedManifestHash = args["manifest-hash"];
    if (args.manifest) options.manifest = JSON.parse(fs.readFileSync(args.manifest, "utf8"));

    let result;
    if (args.rpc && args.contract) {
      const provider = new ethers.JsonRpcProvider(args.rpc);
      try {
        const registry = new ethers.Contract(args.contract, REGISTRY_ABI.concat([
          "function verifyProof(uint32 businessDate, uint32 version, bytes32 leaf, bytes32[] proof) view returns (bool)"
        ]), provider);
        result = await verifyOnChain(proof, registry, options);
      } finally {
        provider.destroy();
      }
    } else {
      result = verifyBundle(proof, options);
    }
    console.log(JSON.stringify(result, null, 2));
    if (!result.valid) process.exitCode = 1;
    return;
  }

  if (command === "recover") {
    const destDirs = args.multi.dest || [];
    if (destDirs.length === 0) throw new Error("at least one --dest is required");
    const snapshotId = need(args, "snapshot");
    let provider;
    let registry;
    if (args.rpc && args.contract) {
      provider = new ethers.JsonRpcProvider(args.rpc);
      registry = new ethers.Contract(args.contract, REGISTRY_ABI, provider);
    }
    try {
      const copies = destDirs.map((dir, i) => {
        const dest = new DirectoryDestination({ name: `dest-${i + 1}`, dir });
        const copy = dest.get(snapshotId);
        return {
          name: dest.name,
          manifestBytes: copy[MANIFEST_FILE],
          backupBytes: copy[BACKUP_FILE]
        };
      });
      // All destination copies must be byte-identical before recovery.
      for (const copy of copies) {
        if (Buffer.compare(copy.manifestBytes, copies[0].manifestBytes) !== 0) {
          throw new Error(`manifest copy differs between destinations (${copy.name})`);
        }
        if (Buffer.compare(copy.backupBytes, copies[0].backupBytes) !== 0) {
          throw new Error(`backup copy differs between destinations (${copy.name})`);
        }
      }
      const manifest = JSON.parse(copies[0].manifestBytes.toString("utf8"));
      const result = await recoverSnapshot({
        envelope: copies[0].backupBytes.toString("utf8"),
        manifest,
        expectedManifestHash: args["manifest-hash"],
        keyHex: keyFrom(args),
        getOnChainRecord: registry ? (date, version) => registry.getRoot(date, version) : undefined
      });
      console.log(JSON.stringify(result, null, 2));
      if (!result.valid) process.exitCode = 1;
    } finally {
      if (provider) provider.destroy();
    }
    return;
  }

  if (command === "hash-manifest") {
    const manifest = JSON.parse(fs.readFileSync(need(args, "manifest"), "utf8"));
    console.log(manifestHash(manifest));
    return;
  }

  console.log("Commands: build | publish | proof | verify | recover | hash-manifest");
  console.log("See the header of scripts/snapshot-cli.js.");
  process.exitCode = 1;
}

main().catch((e) => {
  console.error(e.message || e);
  process.exitCode = 1;
});
