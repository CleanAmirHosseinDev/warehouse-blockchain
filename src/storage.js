/**
 * Publication storage destinations (.NET-aligned protocol).
 *
 * A destination is any object with:
 *   name      - label for logs/reports
 *   describe() - returns a non-secret location string for logs
 *   put(snapshotId, files) - stores files map name -> Buffer; must not
 *                            overwrite existing different content
 *   get(snapshotId) - returns { "manifest.json": Buffer, "backup.enc.json": Buffer|null }
 *
 * DirectoryDestination is the reference adapter: it stores one folder per
 * .NET artifact (keyed by the artifact GUID) under a configured directory.
 * `immutable: true` marks a write-once destination (refuses to replace
 * different bytes; identical bytes are idempotent). Point different
 * destinations at different disks, servers or mounts. Object storage
 * (S3-compatible), WORM and offline adapters implement the same interface;
 * this Phase ships only the local adapter.
 *
 * Stored files:
 *   manifest.json    canonical JSON of the PUBLIC manifest (hash = manifestHash)
 *   backup.enc.json  the .NET encrypted envelope JSON as-is (ciphertext only).
 *                    The blockchain pipeline NEVER writes plaintext customer
 *                    data: backups are created and owned by .NET Phase 5
 *                    (CustomerAssetSnapshotBackupService); this pipeline only
 *                    stores and verifies the encrypted envelope copy.
 */

const fs = require("fs");
const path = require("path");
const { parseDotnetEnvelope, contentHashOf } = require("./backup");
const { manifestHash, canonicalJson } = require("./manifest");

const MANIFEST_FILE = "manifest.json";
const BACKUP_FILE = "backup.enc.json";

const GUID_REGEX = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

function snapshotFolder(dir, dotnetSnapshotId) {
  if (typeof dotnetSnapshotId !== "string" || !GUID_REGEX.test(dotnetSnapshotId)) {
    throw new Error("snapshotId must be the .NET artifact GUID string");
  }
  return path.join(dir, dotnetSnapshotId);
}

class DirectoryDestination {
  constructor({ name, dir, immutable = false }) {
    if (!name) throw new Error("destination name is required");
    if (!dir) throw new Error("destination directory is required");
    this.name = name;
    this.dir = path.resolve(dir);
    this.immutable = Boolean(immutable);
  }

  describe() {
    return `${this.name} (${this.dir}${this.immutable ? ", immutable" : ""})`;
  }

  put(snapshotId, files) {
    const folder = snapshotFolder(this.dir, snapshotId);
    fs.mkdirSync(folder, { recursive: true });
    for (const [fileName, bytes] of Object.entries(files)) {
      if (!Buffer.isBuffer(bytes)) throw new Error(`${fileName} must be a Buffer`);
      const target = path.join(folder, fileName);
      try {
        fs.writeFileSync(target, bytes, { flag: "wx" });
      } catch (e) {
        if (e.code !== "EEXIST") throw e;
        const existing = fs.readFileSync(target);
        if (Buffer.compare(existing, bytes) !== 0) {
          throw new Error(
            `${this.immutable ? "immutable destination" : "destination"} ${this.name} already has different ${fileName} for snapshot ${snapshotId}`
          );
        }
      }
    }
  }

  get(snapshotId) {
    const folder = snapshotFolder(this.dir, snapshotId);
    const manifestTarget = path.join(folder, MANIFEST_FILE);
    if (!fs.existsSync(manifestTarget)) {
      throw new Error(`manifest file missing in destination ${this.name}: ${MANIFEST_FILE}`);
    }
    const backupTarget = path.join(folder, BACKUP_FILE);
    return {
      [MANIFEST_FILE]: fs.readFileSync(manifestTarget),
      [BACKUP_FILE]: fs.existsSync(backupTarget) ? fs.readFileSync(backupTarget) : null
    };
  }
}

function destinationLocation(destination) {
  if (typeof destination.describe === "function") return String(destination.describe());
  return String(destination.name || "unknown");
}

/** Checks that destinations are present, distinct and include an immutable copy. */
function assertDestinations(destinations, immutableDestination) {
  if (!Array.isArray(destinations) || destinations.length < 2) {
    throw new Error("at least two independent storage destinations are required");
  }
  for (const d of destinations) {
    if (!d || typeof d.put !== "function" || typeof d.get !== "function") {
      throw new Error("each storage destination must provide put() and get()");
    }
  }
  if (!immutableDestination || typeof immutableDestination.put !== "function" || typeof immutableDestination.get !== "function") {
    throw new Error("an immutable or offline copy destination is required");
  }
  const locations = [...destinations, immutableDestination].map((d) => d.dir || destinationLocation(d));
  const unique = new Set(locations.map((loc) => String(loc).toLowerCase()));
  if (unique.size !== locations.length) {
    throw new Error("storage destinations must be distinct; each copy needs its own storage location");
  }
}

/**
 * Stores the manifest (and the .NET encrypted envelope copy, when present)
 * in every destination, then reads each copy back and verifies: manifest
 * bytes, manifest hash, and — when an envelope is stored — its ciphertext
 * content hash against manifest.contentHash. Throws on any failure; a failure
 * never deletes copies that were already written.
 */
function storeSnapshot({ destinations, immutableDestination, snapshotId, manifest, manifestHash: expectedManifestHash, envelopeBytes }) {
  assertDestinations(destinations, immutableDestination);

  const hasEnvelope = envelopeBytes !== undefined && envelopeBytes !== null;
  const hasContentHash = manifest.contentHash !== undefined && manifest.contentHash !== null;
  if (hasEnvelope !== hasContentHash) {
    throw new Error("envelope presence must match manifest.contentHash presence");
  }

  const manifestBytes = Buffer.from(canonicalJson(manifest), "utf8");
  const files = { [MANIFEST_FILE]: manifestBytes };
  if (hasEnvelope) {
    files[BACKUP_FILE] = Buffer.isBuffer(envelopeBytes) ? envelopeBytes : Buffer.from(String(envelopeBytes), "utf8");
  }

  const all = [...destinations, immutableDestination];
  const stored = [];
  for (const destination of all) {
    destination.put(snapshotId, files);
    stored.push(destinationLocation(destination));
  }

  const verified = [];
  for (const destination of all) {
    const copy = destination.get(snapshotId);
    const manifestCopy = Buffer.isBuffer(copy[MANIFEST_FILE]) ? copy[MANIFEST_FILE] : Buffer.from(copy[MANIFEST_FILE] || "");
    if (Buffer.compare(manifestCopy, manifestBytes) !== 0) {
      throw new Error(`manifest readback mismatch in destination ${destination.name}`);
    }
    const manifestObj = JSON.parse(manifestCopy.toString("utf8"));
    if (manifestHash(manifestObj) !== String(expectedManifestHash).toLowerCase()) {
      throw new Error(`manifest hash mismatch in destination ${destination.name}`);
    }
    if (hasEnvelope) {
      const backupCopy = copy[BACKUP_FILE];
      if (!Buffer.isBuffer(backupCopy)) throw new Error(`backup readback missing in destination ${destination.name}`);
      const envelope = parseDotnetEnvelope(backupCopy.toString("utf8"));
      if (contentHashOf(envelope) !== String(manifest.contentHash).toLowerCase()) {
        throw new Error(`backup ciphertext hash mismatch in destination ${destination.name}`);
      }
    }
    verified.push(destinationLocation(destination));
  }

  return { stored, verified };
}

/** Reads the manifest bytes and (optional) envelope bytes from one destination. */
function readSnapshotFromDestination(destination, snapshotId) {
  const copy = destination.get(snapshotId);
  return { manifestBytes: copy[MANIFEST_FILE], envelopeBytes: copy[BACKUP_FILE] };
}

module.exports = {
  MANIFEST_FILE,
  BACKUP_FILE,
  DirectoryDestination,
  assertDestinations,
  storeSnapshot,
  readSnapshotFromDestination,
  destinationLocation
};
