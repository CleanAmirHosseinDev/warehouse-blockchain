/**
 * Snapshot CLI (synthetic/local use; handles encrypted manifests).
 *
 *   build  --input records.json --date 20261201 --version 1 --out manifest.enc.json
 *          --key 0x... | MANIFEST_ENCRYPTION_KEY        [--summary summary.json]
 *   proof  --manifest manifest.enc.json --key 0x... --customer 0000000001
 *          --securities SEC-1 --warehouse WH-1 --out proof.json
 *   verify --proof proof.json [--manifest manifest.enc.json --key 0x...]
 *          [--root 0x...] [--manifest-hash 0x...]
 *          [--rpc http://127.0.0.1:8545 --contract 0x...]
 *
 * The encrypted manifest holds all leaves and salts. A proof output holds one leaf only.
 */
const fs = require("fs");
const { ethers } = require("ethers");
const {
  buildSnapshot,
  encryptManifest,
  decryptManifest,
  manifestHash,
  createProof,
  verifyBundle,
  verifyOnChain
} = require("../src/index");

const REGISTRY_ABI = [
  "function getRoot(uint32 businessDate, uint32 version) view returns (bytes32 root, bytes32 manifestHash, uint64 recordCount, uint64 publishedAt)",
  "function verifyProof(uint32 businessDate, uint32 version, bytes32 leaf, bytes32[] proof) view returns (bool)"
];

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    if (argv[i].startsWith("--")) {
      const key = argv[i].slice(2);
      const next = argv[i + 1];
      if (next === undefined || next.startsWith("--")) {
        out[key] = true;
      } else {
        out[key] = next;
        i++;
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
  const key = args.key || process.env.MANIFEST_ENCRYPTION_KEY;
  if (!key) throw new Error("manifest key is required: pass --key or set MANIFEST_ENCRYPTION_KEY");
  return key;
}

async function main() {
  const [command, ...rest] = process.argv.slice(2);
  const args = parseArgs(rest);

  if (command === "build") {
    const input = JSON.parse(fs.readFileSync(need(args, "input"), "utf8"));
    const businessDate = Number(need(args, "date"));
    const version = Number(args.version || "1");
    const records = Array.isArray(input) ? input : input.records;
    const built = buildSnapshot({ businessDate, version, records });
    const envelope = encryptManifest(built.manifest, keyFrom(args));
    fs.writeFileSync(need(args, "out"), envelope);
    const summary = {
      schema: built.manifest.schema,
      businessDate,
      version,
      recordCount: built.manifest.recordCount,
      root: built.root,
      manifestHash: built.manifestHash
    };
    if (args.summary) fs.writeFileSync(args.summary, JSON.stringify(summary, null, 2));
    console.log(JSON.stringify(summary, null, 2));
    return;
  }

  if (command === "proof") {
    const manifest = decryptManifest(fs.readFileSync(need(args, "manifest"), "utf8"), keyFrom(args));
    const proof = createProof(manifest, {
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
    let manifest;
    if (args.manifest) {
      manifest = decryptManifest(fs.readFileSync(args.manifest, "utf8"), keyFrom(args));
      options.manifest = manifest;
    }

    let result;
    if (args.rpc && args.contract) {
      const provider = new ethers.JsonRpcProvider(args.rpc);
      try {
        const registry = new ethers.Contract(args.contract, REGISTRY_ABI, provider);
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

  if (command === "hash-manifest") {
    const manifest = decryptManifest(fs.readFileSync(need(args, "manifest"), "utf8"), keyFrom(args));
    console.log(manifestHash(manifest));
    return;
  }

  console.log("Commands: build | proof | verify | hash-manifest");
  console.log("Run with --help style args; see the header of scripts/snapshot-cli.js.");
  process.exitCode = 1;
}

main().catch((e) => {
  console.error(e.message || e);
  process.exitCode = 1;
});
