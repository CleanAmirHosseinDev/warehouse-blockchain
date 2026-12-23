# Warehouse Blockchain — Daily Merkle Root Registry

Tamper-evident anchoring for daily customer asset and debt snapshots of a commodity warehouse (Iranian commodity exchange ecosystem).

- **Source of truth:** Microsoft SQL Server + .NET backend (off-chain, future integration).
- **Chain layer:** independent, tamper-evident proof that a historical snapshot existed and did not change.
- **Current phase:** local (Anvil, Hardhat) complete; testnet configuration prepared, **not deployed**.
- **No production data on-chain.** Synthetic data only. This project is **not audited** and not production-secure.

## Limits (read first)

- **Hashes cannot recover deleted data.** Recovery needs independent, encrypted, off-site backups of records, salts and manifests. Lost salts mean records can no longer be verified.
- **Anchoring does not prove the data was correct when committed.** It proves a snapshot existed at a point in time and has not changed since. Garbage in, garbage anchored.
- **No zero-knowledge claim.** A proof reveals the record it proves. It does not hide the value from the verifier.

## 1. Implemented vs future

| Part | Status |
|---|---|
| `DailyRootRegistry` contract, roles, versioning, tests | Implemented, local only |
| Leaf normalization (explicit integer units), Jalali/Gregorian conversion | Implemented |
| StandardMerkleTree `standard-v1` compatible tree, snapshots, proofs | Implemented |
| Encrypted manifest (AES-256-GCM), CLI (build/proof/verify) | Implemented |
| Anvil one-command flow, 1,000,000-record benchmark | Implemented |
| Gas report, coverage, Slither, dependency audit | Implemented (results in §9) |
| Testnet deployment (Sepolia / Arbitrum Sepolia / Base Sepolia / Optimism Sepolia) | Config only, **not deployed** |
| SQL Server + .NET daily service | **Design only** (§11) |
| L2 mainnet deployment | **Design only** (§10, §12) |
| Layer 2 / mainnet / monitoring infrastructure | **Future** |

## 2. Architecture

```
warehouse-blockchain/
├── contracts/
│   ├── DailyRootRegistry.sol      # the only production contract
│   └── test/LeafHasher.sol        # TEST/REFERENCE ONLY, never deployed
├── src/
│   ├── normalize.js               # leaf schema V3, units, validation, NFC
│   ├── jalali.js                  # Jalali <-> Gregorian (display/input only)
│   ├── merkle.js                  # StandardMerkleTree standard-v1 compatible
│   ├── manifest.js                # canonical JSON hash + AES-256-GCM envelope
│   ├── snapshot.js                # snapshot builder, duplicate-key rejection
│   ├── proof.js                   # createProof, verifyBundle, verifyOnChain
│   └── index.js
├── scripts/
│   ├── deploy.js                  # deploy with separate admin/uploader env
│   ├── local-flow.js              # one-command Anvil end-to-end flow
│   ├── snapshot-cli.js            # build / proof / verify / hash-manifest
│   ├── benchmark.js               # 1,000,000 synthetic leaves (time + memory)
│   └── gas-report.js              # REPORT_GAS=1 hardhat test
├── test/                          # 71 tests (JS units, contract, interop)
├── hardhat.config.js              # solc 0.8.26, testnet configs, gas reporter
├── .env.example
├── README.md                      # English
└── README.fa.md                   # Persian
```

Data flow:

```
SQL Server daily result (future)
  -> .NET snapshot builder: normalize, reject duplicate leaf keys, fresh salt per leaf
  -> StandardMerkleTree standard-v1 -> root, recordCount
  -> encrypted manifest (records + salts) + manifestHash = keccak256(canonical JSON)
  -> uploader wallet: publishRoot(businessDate, version, root, manifestHash, recordCount)
  -> chain stores root record forever (all versions)
  -> proof bundle for one customer (one leaf + salt + sibling hashes)
  -> customer / regulator / exchange verifies against on-chain root
```

Stack: Solidity 0.8.26 (viaIR, optimizer 200, cancun), OpenZeppelin Contracts 5.6.1, Hardhat 2.30, ethers 6.18, `@noble/hashes` 1.8 (keccak), `@openzeppelin/merkle-tree` 1.0.8 (dev dependency only, compatibility tests), Anvil/Foundry 1.3.2, Node 22, Slither 0.11.3.

## 3. Contract: `DailyRootRegistry`

One contract. No upgradeability, no pause, no loops, no external calls.

| Item | Definition |
|---|---|
| Stored per root | `root`, `manifestHash`, `recordCount`, `publishedAt` |
| Key | `businessDate` (uint32 `YYYYMMDD`, Gregorian UTC) + `version` (uint32, starts at 1) |
| Write | `publishRoot(businessDate, version, root, manifestHash, recordCount)` — `UPLOADER_ROLE` only |
| Version rule | `version == latestVersion[date] + 1` (no gaps, replays, duplicates, downgrades) |
| Validation | real Gregorian date 1970-01-01..2099-12-31 (leap-aware); root/manifestHash non-zero; recordCount > 0 |
| State reads | `getRoot(date, version)`, `getLatestRoot(date)`, `latestVersion(date)`, `totalRoots()` |
| Public proof check | `verifyProof(date, version, leaf, proof)` view (`MerkleProof.verifyCalldata`) |
| Events | `RootPublished(businessDate indexed, version indexed, root, manifestHash, recordCount, publishedAt)` |
| Errors | `ZeroUploader`, `AdminEqualsUploader`, `InvalidBusinessDate`, `InvalidVersion(expected, got)`, `ZeroRoot`, `ZeroManifestHash`, `InvalidRecordCount`, `RootNotFound(date, version)`, OZ access errors |

**Access control** — OpenZeppelin `AccessControlDefaultAdminRules`:

- Constructor `(address admin, address uploader, uint48 initialAdminDelay)`. Rejects zero uploader and `admin == uploader`. Base class rejects zero admin.
- `admin` holds `DEFAULT_ADMIN_ROLE` only; it grants/revokes `UPLOADER_ROLE` and starts admin transfer. It cannot publish.
- `uploader` holds `UPLOADER_ROLE` only; it publishes. It cannot manage roles.
- Deployer gets no role unless it is set as admin or uploader.
- Admin transfer is two steps with a delay: `beginDefaultAdminTransfer(newAdmin)` -> wait `defaultAdminDelay` -> `acceptDefaultAdminTransfer()` by the new admin. `cancelDefaultAdminTransfer()` cancels a pending transfer.
- Production recommendation: admin = multisig, uploader = service key in HSM/KMS. Not implemented on-chain; operational decision.

**Old contract removed:** `CustomerAssetRegistry` (per-customer latest snapshot) is replaced. Git history keeps it at `f0b96dd`.

| Capability | Old `CustomerAssetRegistry` | New `DailyRootRegistry` |
|---|---|---|
| Unit | one snapshot per customer tx, batch ≤ 100 | one root per business date + version |
| State | latest per pseudonym (overwritten) | all versions per date kept forever |
| Scale | 100,000/day = 1,000 batch txs | 100,000/day = 1 tx |
| Public reads | `getLatestSnapshot(pseudonym)` | `getRoot`, `getLatestRoot`, `latestVersion`, `totalRoots` |
| Proof check | none | `verifyProof` view |
| Roles | deployer gets admin + uploader; one-step admin | roles set separately; two-step delayed admin |
| Privacy | pseudonym per customer on-chain (linkable if salt reused) | no pseudonym, no customer data; fresh salt per leaf |
| Events | `SnapshotSubmitted` | `RootPublished` |

Removed: per-customer snapshot lookup/commitment, `submitSnapshot`, `submitSnapshotBatch`, pseudonym/identity-salt model, old `src/commitment.js` and tests. Breaking changes: new event schema, new leaf format, per-date root versions, verification needs record + salt + proof. No migration of old state; testnet only, no production data.

## 4. Leaf format, units and normalization

Leaf schema V3 (`LEAF_DOMAIN = keccak256("WAREHOUSE_ASSET_LEAF_V3")`):

| # | Field | Type | Rule |
|---|---|---|---|
| 1 | `leafDomain` | `bytes32` | `keccak256("WAREHOUSE_ASSET_LEAF_V3")` |
| 2 | `salt` | `bytes32` | fresh random 32 bytes per leaf |
| 3 | `customerId` | `string` | exactly 10 ASCII digits (national ID, off-chain only) |
| 4 | `securitiesCode` | `string` | NFC, trimmed, 1..64 chars, no control/format chars, no inner whitespace |
| 5 | `warehouseCode` | `string` | same rules as `securitiesCode` |
| 6 | `assetQuantity` | `uint256` | integer count in the smallest unit for the security |
| 7 | `assetUnit` | `string` | closed list: `GRAM, KILOGRAM, TONNE, OUNCE, CARAT, PIECE, BALE, LITRE, SHEET, BAR, COIN` |
| 8 | `debtAmountRial` | `uint256` | integer Iranian Rial (IRR), no decimals |
| 9 | `businessDate` | `uint32` | `YYYYMMDD` Gregorian UTC, equals root date |

- **Units are explicit.** Asset is physical quantity (integer + closed unit code). Debt is integer Rial. **No `1e6` scaling, no false precision, no floating point.** Inputs are integer decimal strings only (`"1500"`); numbers, decimals, signs, exponents, spaces and values above `2^256-1` are rejected. SQL decimal-to-integer conversion is the backend's job and must check for lost digits.
- **Unique leaf key:** `(customerId, securitiesCode, warehouseCode, businessDate)`. Duplicates are rejected by the builder before hashing. On-chain duplicate detection is impossible without revealing leaves.
- **Text:** UTF-8, Unicode NFC. Persian characters are allowed in codes. Arabic/Persian Yeh/Kaf are **not** merged (would merge different codes). ZWNJ and control/format characters are rejected in codes.
- **Dates:** chain and leaf use Gregorian `YYYYMMDD` only. Jalali conversion (`src/jalali.js`) is for input/display only and never enters a hash. Business timezone (e.g. Asia/Tehran) is a backend convention; the chain stores a date.
- **Leaf hash (OpenZeppelin StandardMerkleTree `standard-v1`):** `keccak256(keccak256(abi.encode(types, values)))`. Double hashing blocks the 64-byte second-preimage/allocation ambiguity; `abi.encode` gives unambiguous field boundaries. Node hash: `keccak256(sorted(a,b))`. Tree layout matches `@openzeppelin/merkle-tree` exactly (tested root and proof equality for sizes 1..100 and against Solidity `LeafHasher` + `MerkleProof`).
- **Salts:** `crypto.randomBytes(32)` per leaf, never reused. The plaintext manifest (all records + salts) is encrypted with AES-256-GCM using a 32-byte key from KMS/HSM. `manifestHash = keccak256(UTF-8 bytes of canonical JSON)` is stored on-chain. Back up encrypted manifests and keys separately; losing a salt loses verification of that record.

## 5. Privacy and proof disclosure

**Public on-chain:** business date, root version, root, manifest hash, record count, publish timestamp, uploader address, total root count, events. This reveals that a root exists for a date, the daily record count, and that a correction (version 2+) was published. It does not reveal any customer, code, quantity, debt, salt or leaf hash.

**A proof bundle contains exactly one leaf:** `customerId`, `securitiesCode`, `warehouseCode`, `assetQuantity`, `assetUnit`, `debtAmountRial`, `businessDate`, its `salt`, `leafHash`, the Merkle proof (sibling hashes, ~17 for 100,000 records, 20 for 1,000,000), root, date, version, recordCount. It never contains the manifest or other records.

**What a verifier learns:** that the disclosed record is in the tree with that root, and the tree size (already public). Sibling hashes reveal nothing about other customers. Fresh salts make different dates and different leaves unlinkable on-chain.

**Who sees what:**
- **Customer:** own record, own salt, own proof. Nothing about other customers.
- **Regulator / exchange:** only the specific customer record + proof they are entitled to verify, through an access-controlled channel. No manifest, no other leaves, no other salts.
- **Public:** roots and counts only.

**Rules:** never send a whole manifest or multiple leaves to a verifier; do not send real proofs or leaf hashes in on-chain transactions (calldata is public) — verify off-chain against `getRoot`, or call `verifyProof` as `eth_call`; an RPC provider still sees read requests. A leaked salt exposes one record only; losing a salt loses that record's verification. Record count, dates, correction versions and publish times cannot be hidden without padding (not implemented).

## 6. Security model and limitations

| Topic | Position |
|---|---|
| Data on-chain | only root, manifest hash, count, date, version, timestamp. No PII, no financial data, no salts. |
| Trust | uploader is trusted to submit correct snapshots; chain proves existence/integrity, not correctness. |
| Keys | admin and uploader separated; two-step delayed admin transfer. Production: multisig + HSM/KMS. Lost admin key can be replaced only via the two-step flow; a lost uploader key can be replaced by admin. |
| Replay | version must equal latest + 1 per date. Old roots never overwritten. |
| DoS | constant gas, no loops, no external calls, no ETH handling. `verifyProof` is view and costs only calldata. |
| Dependencies | OpenZeppelin 5.6.1, ethers 6.18, @noble/hashes 1.8. `npm audit --omit=dev`: 0 vulnerabilities. Dev-only `@openzeppelin/merkle-tree` has transitive moderate advisories; it is not shipped in runtime code. |
| Upgradeability | none. Immutable contract; new schema = new contract + new domain tag. |
| Salts | encrypted manifest, separate key backup; no on-chain hashing helper with salts (only test-only `LeafHasher`, never deployed). |
| Remaining risks | compromised uploader key can anchor wrong snapshots (detectable, not preventable on-chain); metadata leak (counts/dates/versions); lost salts/keys = unverifiable records; RPC/legal access constraints (§11). |

## 7. Installation and local use

Requirements: Node 22, npm 10, Anvil (Foundry) for the local flow.

```bash
npm install
npm run compile
npm test
```

One-command local flow (starts Anvil on 127.0.0.1:8547, deploys, builds v1, publishes, proves, verifies, builds corrected v2, publishes, verifies v1 still valid, checks replay and unauthorized call):

```bash
npm run local:flow
```

Manual Anvil flow:

```bash
npm run node:local                      # terminal 1: anvil --port 8545
# terminal 2: set ADMIN_ADDRESS and UPLOADER_ADDRESS in .env
npm run deploy:local
```

Snapshot CLI (encrypted manifest; `--key` or `MANIFEST_ENCRYPTION_KEY`):

```bash
# records.json: array of {customerId, securitiesCode, warehouseCode, assetQuantity, assetUnit, debtAmountRial}
npm run snapshot:build -- --input records.json --date 20261201 --version 1 --out manifest.enc.json --key 0x...
npm run snapshot:proof -- --manifest manifest.enc.json --key 0x... --customer 0000000001 --securities SEC-A --warehouse WH-1 --out proof.json
npm run snapshot:verify -- --proof proof.json --manifest manifest.enc.json --key 0x... --root 0x... --manifest-hash 0x...
# optional on-chain check (view calls only) against a local node:
npm run snapshot:verify -- --proof proof.json --rpc http://127.0.0.1:8545 --contract 0x... --manifest manifest.enc.json --key 0x...
```

Verification example (JS API):

```js
const { buildSnapshot, createProof, verifyOnChain } = require("./src");
const { manifest, root, manifestHash } = buildSnapshot({ businessDate: 20261201, version: 1, records });
await registry.connect(uploader).publishRoot(20261201, 1, root, manifestHash, manifest.recordCount);
const proof = createProof(manifest, { customerId, securitiesCode, warehouseCode });
const result = await verifyOnChain(proof, registry, { manifest, expectedManifestHash: manifestHash });
// result.valid === true; proof for an old version still verifies with that version's root
```

## 8. Tests and checks (actual results)

- `npm test`: **71 passing** (normalize, Jalali, Merkle vs OpenZeppelin, snapshot/manifest/encryption, proofs, JS↔Solidity leaf/proof interop, contract roles/versioning/errors/events/admin delay/verifyProof/old versions).
- `npm run coverage`: `DailyRootRegistry.sol` **100% lines, 100% statements, 100% functions, 86.36% branches** (uncovered branches are date-validation boundaries).
- `npm run local:flow`: all checks PASS (Anvil deployment, separated roles, v1 publish gas 140,089, proof local + on-chain, tamper rejection, v2 publish gas 105,889, v1 still valid, replay rejected, stranger rejected).
- 1,000,000-record benchmark (`node --max-old-space-size=6144 scripts/benchmark.js --records 1000000`): 1,000,000 synthetic leaves with fresh salts; leaf hashing **115,969 ms**, tree build **22,230 ms**, total **138,199 ms**; proof length 20; peak RSS **1,259.8 MB** (heap after tree 239.1 MB). Synthetic data only; includes salt generation and hashing.
- `npm run gas` (`REPORT_GAS=1`): `publishRoot` min **105,877**, max **140,089**, avg **128,671** gas (18 calls). Old contract measured before removal: `submitSnapshot` **95,308**; `submitSnapshotBatch(100)` **5,046,898** (**50,468**/item).
- Slither 0.11.3 with local solc 0.8.26 (`slither . --solc <solc-0.8.26>`): **no High or Medium findings**. 38 results total, all informational/low: OZ `Math` library patterns, assembly/test-only helper, pragma complexity `>=0.8.26 <0.9.0`, and `block-timestamp` in `publishRoot` (intentional: `publishedAt`). Test-only `LeafHasher` is never deployed.
- `npm audit --omit=dev`: **0 vulnerabilities**. Full audit lists moderate transitive advisories under the dev-only `@openzeppelin/merkle-tree` dependency.
- Foundry fuzz suite: not added (Hardhat coverage + interop tests already cover the contract; `forge` solc download was not verified). No claim is made that it ran.

### Gas/cost comparison

| Method | Gas per 100,000 records/day | Relative |
|---|---|---|
| Old: one tx per customer | 95,308 × 100,000 = 9,530,800,000 | 73,900× |
| Old: batches of 100 | 5,046,898 × 1,000 = 5,046,898,000 | 39,100× |
| New: one daily root | ~128,671 (measured avg, fixed) | 1× |
| New: 1,000,000 records/day | still ~128,671 (one tx) | constant |

At 1 gwei, 100,000 records/day costs ~9.53 ETH (old single) or ~5.05 ETH (old batches) vs ~0.000129 ETH (daily root). At 0.01 gwei on an L2 it is ~0.046 ETH vs ~0.0000013 ETH. The daily root cost does not grow with record count.

## 9. Testnet configuration (prepared, not deployed)

Networks configured in `hardhat.config.js`: `sepolia`, `arbitrumSepolia` (421614), `baseSepolia` (84532), `optimisticSepolia` (11155420). Env variables in `.env.example`: RPC URLs for each, `DEPLOYER_PRIVATE_KEY` (throwaway gas wallet, no role), `ADMIN_ADDRESS`, `UPLOADER_ADDRESS`, `ADMIN_TRANSFER_DELAY` (default 172800), explorer API keys.

Steps (after your approval and legal review):

1. Copy `.env.example` to `.env`, fill RPC + keys. Use a throwaway wallet with test funds only.
2. Check that the chosen testnet is still supported and that RPC access is allowed from your jurisdiction.
3. `npx hardhat run scripts/deploy.js --network arbitrumSepolia` (or another configured network).
4. Verify: `npx hardhat verify --network arbitrumSepolia <ADDRESS> "<ADMIN>" "<UPLOADER>" <DELAY>`.
5. Grant nothing else: uploader publishes, admin manages roles.
6. Re-check roles on-chain with `hasRole`. Never put real data on a testnet.

**Not deployed by this work. No testnet or mainnet transactions were sent.**

## 10. Network and sanctions assessment (for legal review — not legal advice)

Operator is in Iran. This section flags blockers; it does **not** propose any way around restrictions.

- **Sanctions:** Iran is subject to broad US sanctions (OFAC) and related restrictions. Most major RPC providers, block explorers, faucets and wallet infrastructure are US-linked and their terms restrict use from sanctioned jurisdictions, may geoblock, and may suspend accounts. Ethereum L2s (Arbitrum, Optimism, Base) have US-linked foundations/companies; Base is a Coinbase product. Tooling sources (npm, GitHub, Foundry binaries) may also restrict access. **Legal review is a mandatory blocker before using any public RPC, testnet faucet, exchange, or mainnet funds.** Do not attempt to bypass restrictions.
- **Testnets:** Sepolia, Arbitrum Sepolia, Base Sepolia and Optimism Sepolia are configured from public documentation only. Testnet longevity is not guaranteed; re-check status before use. Faucets usually need a mainnet balance or account and may block access.
- **Availability:** public RPC endpoints are free but rate-limited and not suitable for production; paid providers require KYC/ToS that may exclude Iran. Any mainnet use also needs a funded wallet, which touches sanctions and exchange rules.

**L2 comparison (for the chain option):**

| Option | Cost | Security / DA | Maturity | Integration | Access constraints | Notes |
|---|---|---|---|---|---|---|
| Arbitrum One | low (L1 DA + L2 fee) |fault proofs, Ethereum DA | high, large TVL | excellent EVM tooling, Hardhat support | US-linked foundation; ToS/sanctions may block | Best tooling and track record |
| OP Mainnet | low | fault proofs, Ethereum DA | high | excellent, OP Stack | US-linked Optimism Foundation | Similar to Arbitrum |
| Base | low | OP Stack, Ethereum DA (Coinbase-operated sequencer) | high growth | excellent | Coinbase/US ToS, centralization concerns | Higher regulatory/centralization exposure |
| Polygon PoS | low | smaller validator set / different DA assumptions | mature | good | US/India-linked | Weaker security assumptions than rollups |
| Signed roots + RFC 3161 trusted timestamp / WORM backup | very low | no public chain; relies on timestamp authority + storage | mature standard | simple HTTP/TSA, no wallet | TSA/cloud access may also be restricted | No public verifiability, but simplest and avoids chain risk |
| Permissioned chain (e.g. Besu) | medium ops cost | consortium trust model | mature enterprise | requires infrastructure | still needs hosting/network access | Not trust-minimised; more operations |

**Recommendation:** **Arbitrum One** for the on-chain option, **only if legal counsel approves** use of the network and an accessible RPC provider. It has the strongest combination of low cost, Ethereum-level data availability, maturity and EVM tooling. If legal review blocks public L2 access, do **not** use a public chain; fall back to **signed daily roots + RFC 3161 timestamping + encrypted off-site WORM backups**, which needs no cryptocurrency or public RPC. Permissioned chains are not recommended at this scale (extra operations, weaker trust guarantee).

## 11. SQL Server + .NET integration (design only — not implemented)

Keep it to three parts: **SQL Server, one .NET worker service, the chain**. No Kafka, Kubernetes or microservices.

1. **Detect that the daily calculation is finished** — not only a clock window. The existing 21:00–08:00 window is configurable (`BusinessDate`, `WindowStart`, `WindowEnd`, timezone `Asia/Tehran`). The source job writes a completion row (`DailyCalcCompleted(BusinessDate, RunId, CompletedAt, RowCount)`) in the same transaction as its final data. The service starts when both the window condition and the completion row are present (or when the completion signal arrives). It does not rely on polling a clock alone.
2. **Consistent reads** — read the day's rows inside one `SNAPSHOT` (or `REPEATABLE READ`) transaction; record the source max `RowVersion`/timestamp; freeze the extract. Never read while the calculation job is still writing. Recompute only from a frozen extract.
3. **Snapshot date and version** — `SnapshotRuns(BusinessDate, Version, Status, SourceExtractHash, ManifestHash, Root, RecordCount, TxHash, BlockNumber, BlockHash, PublishedAt, Attempts, LastError)` with unique key `(BusinessDate, Version)`. Determine version = on-chain `latestVersion(date) + 1`; if the extract hash equals the current version's manifest, do nothing (idempotent). Old versions remain.
4. **Build and save snapshot** — build manifest (sorted by leaf key, fresh salts), encrypt with KMS/HSM key, write encrypted manifest to off-site storage, persist manifest hash and file reference in `SnapshotRuns` before submitting. Duplicate leaf key aborts the run and alerts.
5. **Submit root** — `.NET` service signs with the uploader key (HSM/KMS preferred, separated from admin). Before sending, read `latestVersion(date)`; if it changed, re-evaluate (never overwrite). Submit `publishRoot`; store `TxHash` immediately after broadcast.
6. **Confirm finality** — wait for receipt and block; on L2 wait for the confirmation depth and, if policy requires, L1 finality of the batch. Store `BlockNumber`, `BlockHash`, `publishedAt`. Mark `Finalized`. On-chain root must equal the manifest root and `manifestHash`; a mismatch is a critical alert.
7. **Safe retries / duplicates** — a retry reloads `SnapshotRuns` by `(BusinessDate, Version)`: if a tx hash exists, check its status on-chain instead of sending again; if pending, wait or replace only with the same version/root; never send two different roots for the same version. Unique constraints + row locks prevent two workers building the same version. A version mismatch from chain means re-read state and rebuild as the next version.
8. **Alerting** — missing root after cutoff, failed/unauthorized tx, version conflict, manifest hash/root mismatch, finality timeout, record count anomaly, backup/decryption failure, RPC errors. One alert channel with severity levels.
9. **Disaster recovery** — encrypted off-site backups of SQL data, encrypted manifests (all salts), encryption keys separately, wallet/HSM recovery material. Test restore regularly: restoring DB without manifests/salts is not enough. Losing salts makes records unverifiable; hashes cannot restore deleted data. Document RPO/RTO; chain roots can be re-read, off-chain data must be restored from backup.

## 12. Roadmap and mainnet readiness

- **Done:** local Anvil flow, contract, off-chain tools, tests, benchmark, gas report, READMEs.
- **Next:** legal/sanctions review; testnet dry run (no real data); .NET service design review.
- **Later (approx. 6 months):** L2 mainnet.

**Mainnet readiness checklist (not all done):**

- [ ] Independent smart contract audit + fixes + re-audit
- [ ] Legal and sanctions approval for network, RPC provider, wallet and data residency
- [ ] Production key management: admin multisig, uploader key in HSM/KMS, tested two-step transfer, backup keys
- [ ] Monitoring and alerting (root missing, version conflict, finality, mismatch), on-call runbook
- [ ] Backup/restore drill proving manifests, salts, keys and DB can be restored
- [ ] Testnet dry run with synthetic data and full verification by all three verifier groups
- [ ] RPC redundancy (at least two providers/allowed paths), rate limits, reorg/finality policy
- [ ] Re-run tests, coverage ≥ 95%, Slither (no high/medium), dependency audit, gas report
- [ ] Source verification on explorer, contract address + ABI + deployment record
- [ ] Incident response plan (compromised uploader, admin loss, wrong snapshot correction procedure)
- [ ] Explicit written approval from the owner before any mainnet deployment
- [ ] Confirm no real customer data on testnet; production data handling and retention policy approved

**This project is not audited and not production-secure. No mainnet deployment.**
