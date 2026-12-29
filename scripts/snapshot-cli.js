/**
 * Snapshot CLI (local/tooling use, .NET-aligned protocol).
 *
 * Artifact selection (build/publish):
 *   --artifact <dotnet-artifact.json>   real .NET SnapshotArtifactDocument JSON
 *   --input <records.json>              raw .NET-shaped records (JS-built artifact,
 *                                       requires --date)
 *
 *   build     [--envelope <envelope.json>] [--out-dir dir | --manifest path]
 *             [--version 1] [--snapshot-id guid] [--createdat iso]
 *             Writes ONLY the public manifest.json. Never writes plaintext
 *             customer data (records/salts stay in memory or in .NET storage).
 *   publish   --dest dir1 --dest dir2 --immutable dir3
 *             --rpc <url> --contract <0x...> [--envelope <envelope.json>]
 *             Signs with UPLOADER_PRIVATE_KEY env (never passed on argv).
 *   proof     --envelope <envelope.json> --key 0x... --record-index N
 *             [--version V] [--out proof.json]
 *             Decrypts the .NET envelope (AES-256-GCM + AAD) and creates a
 *             single-leaf proof. A proof reveals exactly one record; handle
 *             the output accordingly.
 *   verify    --proof proof.json [--manifest path] [--root 0x...]
 *             [--manifest-hash 0x...] [--rpc <url> --contract <0x...>]
 *   recover   --dest dir [--dest dir2 ...] --key 0x... --snapshot <guid>
 *             [--manifest-hash 0x...] [--rpc <url> --contract <0x...>]
 *   hash-manifest --manifest manifest.json
 *
 * File names inside a destination folder:
 *   manifest.json, backup.enc.json (.NET envelope ciphertext copy)
 */

const fs = require("fs");
const path = require("path");
const { ethers } = require("ethers");
const {
  buildArtifact,
  parseDotnetArtifact,
  verifyArtifactIntegrity,
  createManifest,
  manifestHash,
  canonicalJson,
  publishSnapshot,
  createProof,
  verifyBundle,
  verifyOnChain,
  recoverSnapshot,
  decryptEnvelopeArtifact,
  parseDotnetEnvelope,
  verifyContentHash,
  contentHashOf,
  DirectoryDestination,
  MANIFEST_FILE,
  BACKUP_FILE
} = require("../src/index");

const REGISTRY_ABI = [
  "function getRoot(uint32 businessDate, uint32 version) view returns (bytes32 root, bytes32 manifestHash, uint64 recordCount, uint64 publishedAt, address publisher)",
  "function latestVersion(uint32 businessDate) view returns (uint32)",
  "function verifyProof(uint32 businessDate, uint32 version, bytes32 leaf, bytes32[] siblings, bool[] isLeft) view returns (bool)"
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
      if (key === "dest") {
        if (!out.multi[key]) out.multi[key] = [];
        out.multi[key].push(value);
      } else {
        out[key] = value;
      }
    }
  }
  return out;
}

function isValue(args, name) {
  return args[name] !== undefined && args[name] !== true;
}

function need(args, name) {
  if (!isValue(args, name)) throw new Error(`--${name} is required`);
  return args[name];
}

function keyFrom(args) {
  const key = args.key || process.env.BACKUP_ENCRYPTION_KEY;
  if (!key) throw new Error("backup key is required: pass --key or set BACKUP_ENCRYPTION_KEY");
  return key;
}

function recordsFrom(file) {
  const input = JSON.parse(fs.readFileSync(file, "utf8"));
  return Array.isArray(input) ? input : input.records;
}

function artifactFrom(args) {
  if (isValue(args, "artifact")) {
    const artifact = parseDotnetArtifact(fs.readFileSync(args.artifact, "utf8"));
    if (artifact.state !== "Finalized") {
      throw new Error(`only Finalized artifacts can be published (state: ${artifact.state})`);
    }
    return artifact;
  }
  if (!isValue(args, "input")) {
    throw new Error("pass --artifact <dotnet-artifact.json> or --input <records.json>");
  }
  return buildArtifact({
    businessDay: Number(need(args, "date")),
    records: recordsFrom(args.input),
    snapshotId: isValue(args, "snapshot-id") ? args["snapshot-id"] : undefined,
    createdAtUtc: isValue(args, "createdat") ? args.createdat : undefined
  });
}

function buildManifestFor(args, artifact) {
  const integrity = verifyArtifactIntegrity(artifact);
  if (!integrity.valid) throw new Error(`artifact failed integrity verification: ${integrity.error}`);
  let contentHash;
  if (isValue(args, "envelope")) {
    const parsed = parseDotnetEnvelope(fs.readFileSync(args.envelope, "utf8"));
    if (parsed.snapshotId.toLowerCase() !== String(artifact.snapshotId).toLowerCase()) {
      throw new Error("envelope SnapshotId does not match the artifact");
    }
    if (!verifyContentHash(parsed)) throw new Error("envelope content hash mismatch; the backup is corrupted");
    contentHash = contentHashOf(parsed);
  }
  const version = isValue(args, "version") ? Number(args.version) : 1;
  const manifest = createManifest({
    dotnetSnapshotId: artifact.snapshotId,
    businessDate: artifact.businessDay,
    version,
    recordCount: artifact.recordCount,
    merkleRoot: integrity.computedRoot,
    contentHash,
    encodingVersion: artifact.encodingVersion,
    createdAt: artifact.createdAtUtc
  });
  return { manifest, manifestHashValue: manifestHash(manifest), integrity };
}

async function main() {
  const [command, ...rest] = process.argv.slice(2);
  const args = parseArgs(rest);

  if (command === "build") {
    const artifact = artifactFrom(args);
    const { manifest, manifestHashValue, integrity } = buildManifestFor(args, artifact);
    const manifestPath = isValue(args, "manifest")
      ? args.manifest
      : isValue(args, "out-dir")
      ? path.join(args["out-dir"], MANIFEST_FILE)
      : null;
    if (!manifestPath) throw new Error("pass --out-dir or --manifest");
    fs.mkdirSync(path.dirname(path.resolve(manifestPath)), { recursive: true });
    fs.writeFileSync(manifestPath, canonicalJson(manifest));
    // Public summary only — never plaintext records or salts.
    console.log(
      JSON.stringify(
        {
          schema: manifest.schema,
          schemaVersion: manifest.schemaVersion,
          dotnetSnapshotId: manifest.dotnetSnapshotId,
          businessDate: manifest.businessDate,
          version: manifest.version,
          recordCount: manifest.recordCount,
          root: integrity.computedRoot,
          manifestHash: manifestHashValue,
          contentHash: manifest.contentHash
        },
        null,
        2
      )
    );
    return;
  }

  if (command === "publish") {
    const artifact = artifactFrom(args);
    let envelopeText = null;
    if (isValue(args, "envelope")) {
      envelopeText = fs.readFileSync(args.envelope, "utf8");
      const parsed = parseDotnetEnvelope(envelopeText);
      if (parsed.snapshotId.toLowerCase() !== String(artifact.snapshotId).toLowerCase()) {
        throw new Error("envelope SnapshotId does not match the artifact");
      }
    }
    const destinations = (args.multi.dest || []).map(
      (dir, i) => new DirectoryDestination({ name: `dest-${i + 1}`, dir, immutable: false })
    );
    if (!isValue(args, "immutable")) throw new Error("--immutable <dir> is required");
    const immutableDestination = new DirectoryDestination({ name: "immutable", dir: args.immutable, immutable: true });

    const privateKey = process.env.UPLOADER_PRIVATE_KEY;
    if (!privateKey) throw new Error("UPLOADER_PRIVATE_KEY env is required to sign the publish transaction");
    const provider = new ethers.JsonRpcProvider(need(args, "rpc"));
    try {
      const signer = new ethers.Wallet(privateKey, provider);
      const registry = new ethers.Contract(need(args, "contract"), REGISTRY_ABI, provider);
      const businessDate = isValue(args, "date") ? Number(args.date) : artifact.businessDay;
      const version = isValue(args, "version") ? Number(args.version) : 1;
      const result = await publishSnapshot({
        artifact,
        businessDate,
        version,
        envelope: envelopeText,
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
        dotnetSnapshotId: result.snapshotId,
        businessDate: result.businessDate,
        version: result.version,
        root: result.root,
        manifestHash: result.manifestHash,
        contentHash: result.contentHash,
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
    const envelopeText = fs.readFileSync(need(args, "envelope"), "utf8");
    const { plaintext } = decryptEnvelopeArtifact(envelopeText, keyFrom(args));
    const artifact = parseDotnetArtifact(plaintext);
    const recordIndex = Number(need(args, "record-index"));
    const bundle = createProof(artifact, recordIndex, {
      version: isValue(args, "version") ? Number(args.version) : undefined
    });
    if (isValue(args, "out")) fs.writeFileSync(args.out, JSON.stringify(bundle, null, 2));
    console.log(JSON.stringify(bundle, null, 2));
    return;
  }

  if (command === "verify") {
    const bundle = JSON.parse(fs.readFileSync(need(args, "proof"), "utf8"));
    const options = {};
    if (args.root) options.expectedRoot = args.root;
    if (args["manifest-hash"]) options.expectedManifestHash = args["manifest-hash"];
    if (args.manifest) options.manifest = JSON.parse(fs.readFileSync(args.manifest, "utf8"));

    let result;
    if (args.rpc && args.contract) {
      const provider = new ethers.JsonRpcProvider(args.rpc);
      try {
        const registry = new ethers.Contract(args.contract, REGISTRY_ABI, provider);
        result = await verifyOnChain(bundle, registry, options);
      } finally {
        provider.destroy();
      }
    } else {
      result = verifyBundle(bundle, options);
    }
    console.log(JSON.stringify(result, null, 2));
    if (!result.valid) process.exitCode = 1;
    return;
  }

  if (command === "recover") {
    const destDirs = args.multi.dest || [];
    if (destDirs.length === 0) throw new Error("at least one --dest is required");
    const snapshotId = need(args, "snapshot");
    const key = keyFrom(args);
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
      // All destination copies must be identical before recovery.
      for (const copy of copies) {
        if (Buffer.compare(copy.manifestBytes, copies[0].manifestBytes) !== 0) {
          throw new Error(`manifest copy differs between destinations (${copy.name})`);
        }
        const a = copy.backupBytes;
        const b = copies[0].backupBytes;
        if ((a === null) !== (b === null) || (a !== null && Buffer.compare(a, b) !== 0)) {
          throw new Error(`backup copy differs between destinations (${copy.name})`);
        }
      }
      if (copies[0].backupBytes === null) {
        throw new Error("stored copy has no encrypted envelope; full recovery requires the .NET backup binding");
      }
      const manifest = JSON.parse(copies[0].manifestBytes.toString("utf8"));
      const result = await recoverSnapshot({
        envelope: copies[0].backupBytes.toString("utf8"),
        manifest,
        expectedManifestHash: args["manifest-hash"],
        keyHex: key,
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
