const fs = require("fs");
const path = require("path");
const { ethers } = require("ethers");
const { validateEnvelope, encryptedBackupHash } = require("./backup");
const { manifestHash } = require("./manifest");

/**
 * Backup storage destinations.
 *
 * A destination is any object with:
 *   name      - label for logs/reports
 *   describe() - returns a non-secret location string for logs
 *   put(snapshotId, files) - stores files map name -> Buffer; must not
 *                            overwrite existing different content
 *   get(snapshotId) - returns { "manifest.json": Buffer, "backup.enc.json": Buffer }
 *
 * DirectoryDestination is the reference adapter: it stores one folder per
 * snapshot under a configured directory. `immutable: true` marks a
 * write-once destination (the adapter refuses to replace different bytes).
 * Point different destinations to different disks, servers, or mounts.
 * Object storage (S3-compatible), WORM/immutable storage and offline copies
 * need separate adapters that implement the same interface; Phase 1 ships
 * only this local adapter.
 *
 * Stored files:
 *   manifest.json    canonical JSON of the public manifest (hash = manifestHash)
 *   backup.enc.json  canonical JSON of the encrypted backup envelope
 */

const MANIFEST_FILE = "manifest.json";
const BACKUP_FILE = "backup.enc.json";

function snapshotFolder(dir, snapshotId) {
  if (typeof snapshotId !== "string" || !ethers.isHexString(snapshotId, 32)) {
    throw new Error("snapshotId must be a 32-byte hex string");
  }
  return path.join(dir, snapshotId);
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
    const read = (fileName) => {
      const target = path.join(folder, fileName);
      if (!fs.existsSync(target)) {
        throw new Error(`backup file missing in destination ${this.name}: ${fileName}`);
      }
      return fs.readFileSync(target);
    };
    return {
      [MANIFEST_FILE]: read(MANIFEST_FILE),
      [BACKUP_FILE]: read(BACKUP_FILE)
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
    throw new Error("at least two independent backup destinations are required");
  }
  for (const d of destinations) {
    if (!d || typeof d.put !== "function" || typeof d.get !== "function") {
      throw new Error("each backup destination must provide put() and get()");
    }
  }
  if (!immutableDestination || typeof immutableDestination.put !== "function" || typeof immutableDestination.get !== "function") {
    throw new Error("an immutable or offline copy destination is required");
  }
  const locations = [...destinations, immutableDestination].map((d) => d.dir || destinationLocation(d));
  const unique = new Set(locations.map((loc) => String(loc).toLowerCase()));
  if (unique.size !== locations.length) {
    throw new Error("backup destinations must be distinct; each copy needs its own storage location");
  }
}

/**
 * Stores the manifest and encrypted backup in every destination, then reads
 * each copy back and verifies hashes. Throws if any destination fails. A
 * failure never deletes copies that were already written.
 */
function storeSnapshot({ destinations, immutableDestination, snapshotId, manifest, manifestHash: expectedManifestHash, envelopeBytes }) {
  assertDestinations(destinations, immutableDestination);

  const manifestBytes = Buffer.from(require("./manifest").canonicalJson(manifest), "utf8");
  const files = {
    [MANIFEST_FILE]: manifestBytes,
    [BACKUP_FILE]: Buffer.isBuffer(envelopeBytes) ? envelopeBytes : Buffer.from(envelopeBytes, "utf8")
  };

  const all = [...destinations, immutableDestination];
  const stored = [];
  for (const destination of all) {
    destination.put(snapshotId, files);
    stored.push(destinationLocation(destination));
  }

  // Verify every copy by reading it back. The manifest file and the backup
  // ciphertext hash must match before the root is allowed to be published.
  const verified = [];
  for (const destination of all) {
    const copy = destination.get(snapshotId);
    const manifestCopy = Buffer.isBuffer(copy[MANIFEST_FILE]) ? copy[MANIFEST_FILE] : Buffer.from(copy[MANIFEST_FILE] || "");
    const backupCopy = Buffer.isBuffer(copy[BACKUP_FILE]) ? copy[BACKUP_FILE] : Buffer.from(copy[BACKUP_FILE] || "");
    if (Buffer.compare(manifestCopy, manifestBytes) !== 0) {
      throw new Error(`manifest readback mismatch in destination ${destination.name}`);
    }
    const manifestObj = JSON.parse(manifestCopy.toString("utf8"));
    if (manifestHash(manifestObj).toLowerCase() !== expectedManifestHash.toLowerCase()) {
      throw new Error(`manifest hash mismatch in destination ${destination.name}`);
    }
    const envelope = validateEnvelope(backupCopy.toString("utf8")).envelope;
    if (encryptedBackupHash(envelope).toLowerCase() !== manifest.encryptedBackupHash.toLowerCase()) {
      throw new Error(`backup ciphertext hash mismatch in destination ${destination.name}`);
    }
    verified.push(destinationLocation(destination));
  }

  return { stored, verified };
}

/** Reads the manifest and backup bytes from one destination. */
function readSnapshotFromDestination(destination, snapshotId) {
  const copy = destination.get(snapshotId);
  const manifestBytes = Buffer.isBuffer(copy[MANIFEST_FILE]) ? copy[MANIFEST_FILE] : Buffer.from(copy[MANIFEST_FILE] || "");
  const backupBytes = Buffer.isBuffer(copy[BACKUP_FILE]) ? copy[BACKUP_FILE] : Buffer.from(copy[BACKUP_FILE] || "");
  return { manifestBytes, backupBytes };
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
