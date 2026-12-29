# Warehouse Blockchain — Phase 1 Release Candidate

Tamper-evident anchoring for daily customer asset and debt snapshots of a commodity warehouse (Iranian commodity exchange ecosystem), with an encrypted backup and full recovery workflow.

- **Source of truth:** Microsoft SQL Server + .NET backend (off-chain, future integration).
- **Chain layer:** independent, publicly verifiable proof that a historical snapshot existed and did not change.
- **Phase 1 status:** local (Hardhat / Anvil) complete and tested; Arbitrum Sepolia configuration ready; **nothing deployed**, no public transaction sent.
- **No production data on-chain.** Synthetic data only. This project is **not audited** and not production-secure.

## Phase 6/7 — .NET protocol synchronization (CURRENT)

> The authoritative protocol is the .NET implementation in
> `warehouse-management-server` (Reporting.App, Phases 1–5): SHA-256 hashing,
> ordered (non-commutative) Merkle pairs with `0x00`/`0x01` domain separators,
> odd-level last-node duplication, per-wallet .NET canonical records (F6
> decimal strings; int64 as decimal strings), GUID artifact identity +
> `(businessDate, version)` publication identity, SHA-256 manifest hash, and
> .NET AES-256-GCM encrypted backup envelopes. This repository's JavaScript
> pipeline and Solidity contracts are aligned to it; golden vectors are
> generated from the .NET sources by `dotnet/DotNetGoldenVectors`
> (`npm run vectors:generate`, fixture: `npm run vectors:e2e`).
> Full mapping: [`docs/protocol-mapping.md`](docs/protocol-mapping.md).
>
> Sections 4–6 below describe the **superseded** legacy V3/Keccak pipeline and
> are kept for history only (`vectors/golden-vectors.json` and
> `dotnet/CanonicalVectors` are legacy artifacts). The registry's `verifyProof`
> now takes `(businessDate, version, leaf, siblings[], isLeft[])` and uses the
> native Solidity `sha256` precompile; OpenZeppelin `MerkleProof` is no longer
> used. `npm run local:flow` runs on the Hardhat in-process network.

## Limits (read first)

- **A Merkle root is not a backup.** Hashes cannot recover deleted data. Recovery needs the encrypted backup packages, the manifest and the encryption key. Lost salts or lost keys make records unverifiable/unrecoverable.
- **Anchoring does not prove the data was correct when committed.** It proves a snapshot existed at a point in time and has not changed since.
- **A proof reveals the record it proves.** There is no zero-knowledge claim.
- **No public deployment was performed.** Deployment commands below are prepared and were rehearsed on a local Anvil chain only.

## 1. Implemented vs future

| Part | Status |
|---|---|
| `DailyRootRegistry` (non-upgradeable), roles, versioning, tests | Implemented, local only |
| Leaf normalization V3 (explicit integer units), Jalali/Gregorian conversion | Implemented |
| StandardMerkleTree `standard-v1` compatible tree, proofs | Implemented |
| Snapshot data + public manifest (`snapshotId`, `encryptedBackupHash`) | Implemented |
| Encrypted backup package: gzip -> AES-256-GCM, nonce, tag, hash binding | Implemented |
| Multiple independent storage destinations + immutable copy adapter | Implemented (local directory adapter) |
| Publish workflow: backup-first, verify readback, idempotent resume, retry | Implemented and tested |
| Recovery workflow: hash check, decrypt, rebuild tree, chain compare | Implemented and tested |
| Restore step | Interface + in-memory target (tests/local). SQL Server adapter is external |
| Cross-language canonicalization | Node.js + dependency-free .NET verifier, shared golden vectors |
| Arbitrum Sepolia deployment scripts | Prepared, chain-ID validated, **not executed publicly** |
| KMS/HSM, object storage/WORM/offline adapters, SQL Server + .NET service | **Not implemented** (interfaces documented) |
| Customer wallets, ZK, tokenization, mainnet | Out of scope for Phase 1 |

## 2. Architecture

```
SQL Server (future)
  -> Daily Snapshot Service (future)
  -> Snapshot Builder (src/snapshot.js): normalize, reject duplicate keys,
     fresh random 32-byte salt per leaf, sort by leaf key        [snapshot data]
        |                                    |
        v                                    v
  Compress (gzip) + AES-256-GCM        Merkle Tree (standard-v1)
  (src/backup.js)                       -> merkleRoot + proofs
        |                                    |
        v                                    v
  Encrypted backup package             Public manifest (no customer data):
  + encryptedBackupHash                snapshotId, businessDate, version,
        |                              recordCount, merkleRoot,
        v                              encryptedBackupHash, schemaVersion,
  Storage dest #1, #2, immutable       encryptionVersion, createdAt
  (src/storage.js)                           |
        |                                    v
        |                              manifestHash = keccak256(canonical JSON)
        |                                    |
        +-----------> Publish workflow (src/publisher.js) <----+
                          1. backups stored + readback verified
                          2. publishRoot(date, version, root,
                                         manifestHash, recordCount)
                          3. Arbitrum Sepolia -> Arbiscan event RootPublished
```

The blockchain stores only the root, manifest hash, count, timestamp, publisher and version metadata. Customer records, salts and encryption keys stay off-chain.

```
src/
  normalize.js   leaf schema V3, closed unit list, integer validation, NFC
  jalali.js      Jalali <-> Gregorian (display/input only)
  merkle.js      StandardMerkleTree standard-v1 compatible tree
  manifest.js    canonical JSON (RFC 8785 subset) + keccak256 manifest hash
  snapshot.js    snapshot builder, snapshotId, data/manifest shapes, rebuild
  backup.js      gzip + AES-256-GCM backup envelope, encryptedBackupHash
  storage.js     destination interface, DirectoryDestination, store+verify
  proof.js       createProof, verifyBundle, verifyOnChain (eth_call only)
  recovery.js    recoverSnapshot (separate checks), restoreSnapshot
  publisher.js   backup-first publish, idempotent resume, safe retry
scripts/
  deploy.js              Arbitrum Sepolia deploy + post-deploy role checks
  grant-uploader.js      admin grants UPLOADER_ROLE to second publisher
  validate-deployment.js read-only deployment validation
  local-flow.js          one-command Anvil end-to-end flow
  snapshot-cli.js        build | publish | proof | verify | recover | hash-manifest
  benchmark.js           tree + backup/recovery benchmark
  generate-vectors.js    regenerates vectors/golden-vectors.json
dotnet/CanonicalVectors/ dependency-free .NET verifier for golden vectors
vectors/golden-vectors.json shared golden test vectors
contracts/
  DailyRootRegistry.sol  the only production contract (non-upgradeable)
  test/LeafHasher.sol    TEST/REFERENCE ONLY, never deployed
```

Stack: Solidity 0.8.26 (viaIR, optimizer 200, cancun), OpenZeppelin Contracts 5.6.1, Hardhat 2.30, ethers 6.18, `@noble/hashes` 1.8 (keccak), `@openzeppelin/merkle-tree` 1.0.8 (dev only, compatibility tests), Anvil 1.3.2, Node 22, .NET 10 preview (verifier only), Slither 0.11.3.

## 3. Contract: `DailyRootRegistry`

One production contract. No upgradeability, no pause, no loops, no external calls.

| Item | Definition |
|---|---|
| Snapshot identifier | `(businessDate uint32 YYYYMMDD, version uint32)`; off-chain `snapshotId = keccak256(abi.encode(businessDate, version))` |
| Stored per snapshot | `root`, `manifestHash`, `recordCount`, `publishedAt`, `publisher` |
| Write | `publishRoot(businessDate, version, root, manifestHash, recordCount)` — `UPLOADER_ROLE` only |
| Version rule | `version == latestVersion[date] + 1` (no duplicates, gaps, replays, downgrades); all versions stay readable forever |
| Validation | real Gregorian date 1970-01-01..2099-12-31 (leap-aware); non-zero root/manifestHash; recordCount > 0 |
| Reads | `getRoot(date, version)`, `getLatestRoot(date)`, `latestVersion(date)`, `totalRoots()` |
| Public proof check | `verifyProof(date, version, leaf, proof)` view (`MerkleProof.verifyCalldata`) — use `eth_call` only |
| Event | `RootPublished(businessDate indexed, version indexed, root, manifestHash, recordCount, publishedAt, publisher indexed)` |
| Errors | `ZeroUploader`, `AdminEqualsUploader`, `AdminCannotBeUploader`, `InvalidBusinessDate`, `InvalidVersion(expected, got)`, `ZeroRoot`, `ZeroManifestHash`, `InvalidRecordCount`, `RootNotFound(date, version)`, OZ access errors |

### Access control

OpenZeppelin `AccessControlDefaultAdminRules`, constructor `(address admin, address uploader, uint48 initialAdminDelay)`.

- `admin` holds `DEFAULT_ADMIN_ROLE` only: manages `UPLOADER_ROLE`, starts/cancels/accepts delayed admin transfer. It **cannot publish**.
- `UPLOADER_ROLE` is held by the operational publishers (one or more). They publish and cannot manage roles.
- **Separation is enforced in `_grantRole`.** The admin cannot grant `UPLOADER_ROLE` to itself (`AdminCannotBeUploader`), and an account that holds `UPLOADER_ROLE` cannot receive `DEFAULT_ADMIN_ROLE` (including via `acceptDefaultAdminTransfer`) until the publisher role is revoked first.
- The deployer receives no role unless it is set as admin or uploader.
- Admin transfer is two-step with delay: `beginDefaultAdminTransfer` -> wait `defaultAdminDelay` -> `acceptDefaultAdminTransfer` by the new admin; `cancelDefaultAdminTransfer` cancels.
- Both operational operators are supported: admin grants `UPLOADER_ROLE` to the second publisher (`scripts/grant-uploader.js`). Tests cover two publishers publishing and the recorded `publisher` field.
- Trust model: Phase 1 has two trusted operators and one admin account. There is no multisig in the code. Production setup: admin = multisig or hardware wallet, publisher keys in KMS/HSM or dedicated signing hosts, two-step delayed admin transfer.

## 4. Leaf format, units and normalization

Leaf schema V3 (`LEAF_DOMAIN = keccak256("WAREHOUSE_ASSET_LEAF_V3")`):

| # | Field | Type | Rule |
|---|---|---|---|
| 1 | `leafDomain` | `bytes32` | `keccak256("WAREHOUSE_ASSET_LEAF_V3")` |
| 2 | `salt` | `bytes32` | fresh random 32 bytes per leaf per snapshot |
| 3 | `customerId` | `string` | exactly 10 ASCII digits |
| 4 | `securitiesCode` | `string` | trimmed, NFC, 1..64 chars, no whitespace/control/format chars |
| 5 | `warehouseCode` | `string` | same rules |
| 6 | `assetQuantity` | `uint256` | non-negative integer decimal string, smallest unit of `assetUnit` |
| 7 | `assetUnit` | `string` | closed list: `GRAM, KILOGRAM, TONNE, OUNCE, CARAT, PIECE, BALE, LITRE, SHEET, BAR, COIN` |
| 8 | `debtAmountRial` | `uint256` | non-negative integer decimal string, Iranian Rial, no scaling |
| 9 | `businessDate` | `uint32` | Gregorian `YYYYMMDD` (UTC) |

- No floats, no `1e6` scaling; all amounts are exact integers.
- Leaf key = `(customerId, securitiesCode, warehouseCode, businessDate)`; duplicates are rejected.
- Leaf hash = `keccak256(keccak256(abi.encode(types, values)))` (OpenZeppelin standard-v1).
- Node hash = `keccak256(min(a,b) || max(a,b))`; leaves sorted ascending; heap layout identical to `@openzeppelin/merkle-tree` (tested for sizes 1..100). Single leaf: root = leaf hash; empty tree is rejected.
- Jalali conversion is input/display only; it never enters a hash.

## 5. Snapshot data vs manifest and canonicalization

Two documents:

1. **Snapshot data (sensitive, only inside the encrypted backup):** `schema` (`warehouse-snapshot-backup-v4`), `schemaVersion` (`warehouse-snapshot-v4`), `snapshotId`, `leafDomain`, `leafTypes`, `businessDate`, `version`, `recordCount`, `merkleRoot`, `createdAt`, `records[]` (each with salt).
2. **Manifest (public, no customer data, no salts):**

```json
{
  "schema": "warehouse-snapshot-manifest-v4",
  "schemaVersion": "warehouse-snapshot-v4",
  "snapshotId": "0x...",
  "businessDate": 20261201,
  "version": 1,
  "recordCount": 3,
  "merkleRoot": "0x...",
  "encryptedBackupHash": "0x...",
  "encryptionVersion": 1,
  "createdAt": "2026-12-01T21:00:00.000Z"
}
```

**Canonical JSON** (project subset of RFC 8785 / JCS): object keys sorted by UTF-16 code units, no whitespace, arrays keep order, strings escaped with standard JSON escaping, numbers must be safe integers (large integers travel as decimal strings), `undefined` properties omitted. `manifestHash = keccak256(UTF-8(canonicalJson(manifest)))`. `encryptedBackupHash = keccak256(ciphertext bytes)`.

**Golden vectors:** `vectors/golden-vectors.json` contains fixed-salt/fixed-IV vectors for leaf hash, snapshot, envelope canonical JSON, manifest canonical JSON/hash, encryptedBackupHash, snapshotId and proof. `test/goldenVectors.test.js` checks Node.js; `dotnet/CanonicalVectors` is a dependency-free .NET verifier (canonical JSON, keccak256, ABI encoding) that checks the same file:

```
npm run vectors:dotnet
```

Result during this review: both Node.js (6 golden tests) and .NET (7 checks) pass.

## 6. Backup and recovery

### Backup package

- Pipeline: canonical JSON snapshot data -> **gzip compression** -> **AES-256-GCM** (12-byte random IV per encryption, 16-byte authentication tag) -> envelope:
  `{ envelopeVersion: 1, encryptionVersion: 1, algorithm: "aes-256-gcm", compression: "gzip", iv, tag, ciphertext(base64) }`.
- Envelope and manifest are stored as canonical JSON files per snapshot folder: `manifest.json`, `backup.enc.json`.
- The plaintext backup is never written to disk by these tools; only the encrypted envelope is stored.
- `encryptedBackupHash = keccak256(ciphertext)` is included in the manifest, so the on-chain `manifestHash` binds the chain record to the exact ciphertext.
- Authentication tag is verified on decrypt; wrong key or any tampering fails with a distinct error. IV is never reused (fresh random 96-bit nonce; injected IV exists only for golden vectors).
- **Key management:** code accepts a 32-byte key value. No KMS/HSM client is implemented (not faked). Production requirement: data-encryption key obtained from a KMS/HSM, wrapped by a separate key-encryption key; keys are never stored next to backups, never in Git, never passed on the command line (env is supported for local tooling only).

### Independent storage

Destination interface: `{ name, describe(), put(snapshotId, files), get(snapshotId) }`.

- `DirectoryDestination` is the shipped adapter. `immutable: true` gives write-once behavior (different content for an existing snapshot is refused; identical bytes are idempotent).
- The workflow requires **at least two independent destinations plus one immutable copy**, all at distinct locations (`assertDestinations`).
- Object storage (S3-compatible), WORM storage and offline media need separate adapters that implement the same interface. **They are not implemented in Phase 1.**
- Operational target is 3-2-1-1-0: 3 copies, 2 storage types/environments, 1 off-site, 1 immutable/offline, 0 unverified restore errors.

### Publish workflow (`src/publisher.js`)

1. Build snapshot; if a verified backup for the same `snapshotId` already exists in the first destination and matches the input records, reuse it exactly (idempotent resume).
2. Otherwise seal: build snapshot, compress + encrypt, build manifest.
3. Store manifest + backup in all destinations, then read every copy back and verify manifest hash and ciphertext hash.
4. Only then publish on-chain.

Failure handling (all tested): backup/encryption/storage/manifest failures stop before any transaction; a failed or timed-out transaction never deletes backups; retries re-read chain state and return `already-published` if the earlier attempt landed; partial-failure reruns reuse the stored backup (salts/root unchanged); a conflict (same version, different content) is rejected without touching backups.

### Recovery workflow (`src/recovery.js`)

Separate checks, reported independently:

1. Validate manifest shape.
2. Verify ciphertext hash equals `manifest.encryptedBackupHash`.
3. Decrypt (AES-256-GCM tag verification) and gunzip; obtain key via the configured key-management process.
4. Confirm decrypted payload belongs to the manifest (`snapshotId`, date, version, count, root, createdAt).
5. Rebuild the Merkle tree, compare local root with manifest root and record count.
6. Compare manifest hash with the expected/on-chain hash.
7. Compare with on-chain record: root, manifestHash, recordCount, snapshot identity.
8. Restore records via the target interface `{ restore(snapshotId, records), read(snapshotId) }`, then validate the restore (count, duplicate keys, field equality) as a separate `restoreSnapshot` result.

`MemoryRestoreTarget` is an in-memory target for tests/local validation only. **A SQL Server restore adapter is external and not implemented.** A successful Merkle check is never reported as a successful restore.

## 7. Security review

| Severity | Finding | Status |
|---|---|---|
| Medium | Event/record had no publishing account, so operator attribution was impossible | Fixed: `publisher` stored and emitted (indexed) |
| Medium | Admin could grant `UPLOADER_ROLE` to itself and break role separation; admin transfer to a publisher could merge roles | Fixed: `_grantRole` blocks both directions; tests added |
| Medium | Manifest did not bind the encrypted backup; no ciphertext hash; no compression before encryption; backup workflow/idempotency missing | Fixed: `encryptedBackupHash`, gzip before AES-GCM, backup-first workflow, resume/retry tests |
| Medium | CLI `publish` printed plaintext snapshot data and salts to stdout | Fixed: public summary output only |
| Low | Trade-off: version is `latestVersion + 1`, so two concurrent publishers cannot race; the loser must re-read and publish version+1 (expected daily operational model, no funds at risk) | Accepted, documented |
| Low | Old versions are not revoked on correction; consumers must select the version they trust (or latest) | Accepted, documented; all versions kept forever by requirement |
| Informational | Slither 0.11.3: 0 High, 0 Medium; 38 informational/low across OpenZeppelin libraries and test helper (timestamps in OZ admin rules, math patterns, pragma complexity, assembly in test helper) | Reviewed, accepted |
| Process | No independent audit, no KMS/HSM, no multisig, single-operator deployment rehearsal only; keys are env-based in scripts | **Unresolved** — required before production |

Checked and covered by tests: unauthorized publication, role escalation, revocation, invalid role combinations, duplicate/replayed/skipped versions, invalid roots/hashes/counts, tampered leaves/salts/proofs, manifest mismatch, backup hash mismatch, nonce reuse (fresh IV), wrong key/tag, canonicalization tampering, integer range/overflow (`uint256`, `uint32`, safe integers), reentrancy (no external calls), unsafe calls (none), event contents, network configuration (Arbitrum Sepolia only, chain-ID checked), private-key handling (env only, never logged).

## 8. Testing results

All checks were run on this Windows machine (see §9 for hardware):

| Check | Result |
|---|---|
| `npm test` (Hardhat) | **98 passing, 0 failing** |
| `npm run coverage` | `DailyRootRegistry.sol`: 100% statements, 100% functions, 100% lines, 87.5% branches |
| `npm run local:flow` (Anvil end-to-end) | **LOCAL FLOW: PASS** (see list below) |
| `npm run vectors:dotnet` | **DOTNET GOLDEN VECTORS: PASS** (7/7) |
| `npm run gas` | pass; see gas table below |
| `npm run bench` | pass; see §9 |
| Slither | 0 High, 0 Medium, 38 info/low |
| `npm audit --omit=dev` | 0 vulnerabilities (transitive dev-only advisories under `@openzeppelin/merkle-tree` are not in production runtime) |
| Deployment script rehearsal (Anvil localhost) | deploy -> role checks -> grant second uploader -> read-only validation: PASS |
| CLI smoke (Anvil localhost) | publish -> proof -> verify -> recover -> hash-manifest: `valid: true` |
| Public testnet deployment | **Not executed** (prohibited) |

Test files: `DailyRootRegistry.test.js` (roles, separation, publisher attribution, two publishers, versions, events, bounds), `merkle.test.js` (OZ compatibility, odd sizes, single leaf, tamper, determinism), `snapshot.test.js`, `backup.test.js` (compression, IV, tag, hash, destinations, immutable copy, storage failure), `proof.test.js`, `leafInterop.test.js` (JS/Solidity leaf equality, on-chain proofs, old versions), `e2e.test.js` (full workflow, recovery checks, idempotency, retry after chain/storage failure, timeout recovery, conflict, version gap, tamper/mismatch cases, restore failure), `goldenVectors.test.js`, `normalize.test.js`, `jalali.test.js`.

`npm run local:flow` prints PASS for: role separation; admin grants second publisher; 3 verified backup copies; on-chain record matches manifest and publisher; local proof; on-chain proof; single-leaf disclosure; tampered leaf rejected; encrypted backup recovers and matches on-chain root; manifest hash matches canonical manifest; restored records validate; duplicate submission idempotent; v2 correction by second operator; old v1 proof still verifies; v1 kept as history; replay rejected; stranger rejected.

## 9. Performance benchmark

Command: `npm run bench` (`node scripts/benchmark.js`); synthetic data. Environment: 13th Gen Intel Core i5-13500H (16 logical CPUs), 13.2 GB RAM, Windows 11 x64 (win32 10.0.26300), Node.js v22.16.0. No disk or network I/O included.

| Phase | Size | Result |
|---|---|---|
| Leaf hashing | 1,000,000 | 106,235 ms |
| Merkle tree build | 1,000,000 | 19,097 ms |
| Total tree | 1,000,000 | 125,332 ms; peak RSS 1,256.2 MB; proof length 20; proof verify 1 ms |
| Snapshot build (normalize + salts + sort + tree) | 100,000 | 13,426 ms |
| Seal (build + gzip + AES-256-GCM + manifest) | 100,000 | 14,356 ms (encryption part ~930 ms) |
| Ciphertext size | 100,000 | 5,081,614 bytes (compressed + encrypted) |
| Decrypt + gunzip | 100,000 | 742 ms |
| Full recovery verification (hash + decrypt + rebuild + root compare) | 100,000 | 13,389 ms |
| Proof creation | 100,000 | 12,740 ms; verify 2 ms; proof length 17 |
| In-memory restore + validation | 100,000 | 876 ms |
| Contract gas: `publishRoot` | — | min 128,407 / max 162,631 / avg 153,850 |
| Contract deployment gas | — | 1,323,083 (2.2% of block limit in Hardhat) |

One root transaction per day regardless of record count (100,000 records = 1 transaction). The 1,000,000-record tree benchmark is feasible in this environment; the backup/recovery phase was measured at 100,000 records (the 1M full snapshot plus backup was not measured; extrapolation is not claimed).

## 10. Deployment — Arbitrum Sepolia only

| Item | Value |
|---|---|
| Network | Arbitrum Sepolia Testnet |
| Chain ID | 421614 (validated from the RPC before any transaction) |
| RPC | `https://sepolia-rollup.arbitrum.io/rpc` |
| Explorer | `https://sepolia.arbiscan.io/` |
| Contract | `DailyRootRegistry` (non-upgradeable) |
| Constructor arguments | `(address admin, address uploader, uint48 initialAdminDelay)` |
| Compiler | solc 0.8.26, optimizer 200, viaIR, evmVersion cancun |

Required `.env` values (placeholders only in `.env.example`; `.env` is gitignored): `ARBITRUM_SEPOLIA_RPC_URL`, `DEPLOYER_PRIVATE_KEY`, `ADMIN_ADDRESS`, `UPLOADER_ADDRESS`, `UPLOADER2_ADDRESS` (optional second publisher), `ADMIN_TRANSFER_DELAY`, `ARBISCAN_API_KEY`, `CONTRACT_ADDRESS`, `ADMIN_PRIVATE_KEY` (role grant only), `UPLOADER_PRIVATE_KEY` (publishing only), `BACKUP_ENCRYPTION_KEY` (local only; production must use KMS/HSM).

Roles:
- **Admin** (`ADMIN_ADDRESS`): manages roles; must not publish.
- **Uploader 1** (`UPLOADER_ADDRESS`): publisher.
- **Uploader 2** (`UPLOADER2_ADDRESS`): second publisher; granted by admin after deploy.
- Deployer: pays gas, receives no role.

Exact commands (prepared, **not executed against a public network**):

```bash
# 1. Deploy (validates network name, chainId 421614, addresses, roles, bytecode)
npm run deploy:arbitrumSepolia

# 2. Verify source
npx hardhat verify --network arbitrumSepolia <CONTRACT_ADDRESS> "<ADMIN_ADDRESS>" "<UPLOADER_ADDRESS>" <DELAY_SECONDS>

# 3. Grant second publisher (run by the admin wallet)
ADMIN_PRIVATE_KEY=... npm run grant-uploader -- --network arbitrumSepolia --contract <CONTRACT_ADDRESS> --account <UPLOADER2_ADDRESS>

# 4. Read-only validation (bytecode, admin, publishers, separation)
CONTRACT_ADDRESS=<CONTRACT_ADDRESS> ADMIN_ADDRESS=<ADMIN_ADDRESS> \
UPLOADER_ADDRESS=<UPLOADER_ADDRESS> UPLOADER2_ADDRESS=<UPLOADER2_ADDRESS> \
npm run validate:deploy -- --network arbitrumSepolia

# 5. Test publication with synthetic data only (backup-first, 2 destinations + immutable)
UPLOADER_PRIVATE_KEY=... BACKUP_ENCRYPTION_KEY=... npm run snapshot:publish -- \
  --input <synthetic-records.json> --date <YYYYMMDD> --version 1 \
  --dest <dir1> --dest <dir2> --immutable <dir3> \
  --rpc https://sepolia-rollup.arbitrum.io/rpc --contract <CONTRACT_ADDRESS>

# 6. Read back the published snapshot and confirm the transaction on Arbiscan
npm run validate:deploy -- --network arbitrumSepolia --date <YYYYMMDD> --version 1
```

Post-deploy validation must confirm: bytecode exists, `defaultAdmin` is the admin, admin has `DEFAULT_ADMIN_ROLE` and no `UPLOADER_ROLE`, each publisher has `UPLOADER_ROLE` and no `DEFAULT_ADMIN_ROLE`, the test publication is readable, and the transaction is visible at `https://sepolia.arbiscan.io/tx/<TX_HASH>`. No transaction hash or contract address exists yet because no public deployment was performed.

Local rehearsal (executed, not public): `anvil --port 8545` then `npm run deploy:local`, `grant-uploader`, `validate:deploy` with `--network localhost` — all checks passed.

## 11. Remaining manual actions

1. Legal/sanctions review before any public-chain use.
2. Create the admin, uploader and second-uploader wallets (admin as multisig/hardware wallet); fund the deployer for Arbitrum Sepolia gas.
3. Human review of this release candidate, then explicit approval to deploy.
4. Run the deployment + verification + gate commands in §10 on Arbitrum Sepolia and record the contract address and transaction hashes.
5. Production key management: KMS/HSM for the backup encryption key (DEK/KEK separation) and for signing keys; remove env-based production keys.
6. Implement and test real independent storage adapters (object storage, WORM/immutable storage, offline copy) implementing the destination interface.
7. Implement and test the SQL Server restore adapter implementing `{ restore, read }` and integrate the daily snapshot service (.NET) using the golden vectors.
8. Independent security audit before mainnet or real customer data.
9. Verify a real restore from off-site/immutable copies (3-2-1-1-0: zero unverified restore errors).

## 12. Commands summary

```bash
npm test                  # 98 tests
npm run coverage          # contract coverage
npm run local:flow        # Anvil full end-to-end flow
npm run gas               # gas report
npm run bench             # performance benchmark
npm run vectors:dotnet    # .NET golden-vector verification
npm run snapshot:build    # seal snapshot -> manifest.json + backup.enc.json
npm run snapshot:publish  # backup-first publish to Arbitrum Sepolia
npm run snapshot:proof    # create a single-leaf proof from an encrypted backup
npm run snapshot:verify   # verify a proof locally or on-chain (eth_call)
npm run snapshot:recover  # verify and recover from stored copies
```
