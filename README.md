# Warehouse Blockchain — Customer Asset/Balance Registry (V2, testnet phase)

انبار: لایه‌ی «لنگر روی زنجیره» برای اثبات وجود/یکپارچگی دیتای دارایی و موجودی مشتریان —
بدون نشاندن هیچ داده‌ی شخصی یا مالی به‌صورت plaintext روی بلاکچین.

The warehouse team anchors **cryptographic commitments** (salted keccak256 hashes) of
customer asset/balance snapshots on an Ethereum L2 (target: **Arbitrum Sepolia**), so that:

- Customers/brokers can be assured their data snapshot exists immutably on-chain — by
  verifying the hash, never by reading data on-chain.
- Customers and brokers do NOT interact with the blockchain directly (by design, this phase).
- Only the warehouse backend (an `UPLOADER_ROLE` wallet) submits snapshots.

**Current phase: TESTNET ONLY** (synthetic/test data). Mainnet strategy is intentionally
deferred (see Roadmap). This is NOT a security-audited system; passing tests ≠ audited.

## 1. Architecture

```
warehouse-blockchain/
├── contracts/
│   ├── CustomerAssetRegistry.sol      # the on-chain registry (OpenZeppelin AccessControl)
│   └── test/
│       └── CommitmentHasher.sol       # TEST/REFERENCE ONLY: proves JS and Solidity
│                                      # commitment encodings are byte-identical
├── scripts/
│   ├── deploy.js                      # deploy to localhost / sepolia / arbitrum-sepolia
│   └── submit-demo.js                 # end-to-end demo: hash → submit → read back → verify
├── src/
│   └── commitment.js                  # OFF-CHAIN commitment engine (schema V2)
├── test/
│   ├── commitment.test.js             # pure-JS unit tests (encoding, validation, salts)
│   ├── CustomerAssetRegistry.test.js  # contract behavior + access control + batching
│   └── commitmentInterop.test.js      # JavaScript <-> Solidity hash equality tests
├── hardhat.config.js                  # solc 0.8.26, viaIR, cancun; networks below
├── .env.example                       # copy to .env (gitignored) for testnet keys/RPCs
└── README.md
```

Design principles for this phase: **simple, explicit, gas-conscious, no upgradeability,
no new dependencies.** One contract, one role, one hash spec, everything else off-chain.

## 2. What goes on-chain vs off-chain

| Data | Where |
|---|---|
| `customerPseudonym` = keccak256(domain, identitySalt, nationalId) | on-chain (mapping key) |
| `dataCommitment` = keccak256(domain, snapshotSalt, full bundle) | on-chain |
| `periodEnd` (yyyymmdd), `version`, `submittedAt`, events, `snapshotCount` | on-chain (non-sensitive metadata) |
| Real national id, names, phones, addresses | **off-chain only** (warehouse DB) |
| Real amounts (assets, debts), warehouse/securities details | **off-chain only** (inside the hash preimage) |
| identitySalt / snapshotSalt | **off-chain only** (revealed only at verification time) |

The registry stores **only the latest snapshot per pseudonym**. Full history lives in
`SnapshotSubmitted` events (indexable off-chain) and in the warehouse DB.

## 3. Commitment generation (schema V2)

Implemented in `src/commitment.js`, mirrored by `contracts/test/CommitmentHasher.sol`
(test-only reference). The two are proven byte-identical by
`test/commitmentInterop.test.js` — if you change one, the interop tests fail.

```
pseudonym  = keccak256(abi.encode(PSEUDONYM_DOMAIN, identitySalt, nationalId))
commitment = keccak256(abi.encode(SNAPSHOT_DOMAIN, snapshotSalt,
               nationalId, securitiesCode, symbol, warehouseCode,
               totalAsset, totalDebt, periodEnd, version))

PSEUDONYM_DOMAIN = keccak256("WAREHOUSE_PSEUDONYM_V2")
SNAPSHOT_DOMAIN  = keccak256("WAREHOUSE_SNAPSHOT_V2")
```

Key decisions:

- **`abi.encode`, not `abi.encodePacked`.** Packed encoding concatenates dynamic
  (string) fields with no delimiters: `("ab","c")` and `("a","bc")` produce identical
  bytes — a real ambiguity/collision class. `abi.encode` pads every item to a 32-byte
  word and length-prefixes dynamic data, so the encoding is unambiguous and identical
  to Solidity's.
- **Domain separation.** Each purpose (pseudonym vs snapshot) carries its own domain
  tag, so the same salt+id can never produce the same hash across purposes, and future
  schema changes get a new tag instead of colliding with old data.
- **Schema versioning.** The tags embed `V2`. Any change to the field list, types, or
  order MUST bump the tag (V3, ...) — old commitments stay verifiable forever.
- **Financial values are fixed-point integers, never floats.** `totalAsset`/`totalDebt`
  are decimal strings (`"1500.00"`) canonicalized by `normalizeAmount()` to BigInt
  micro-units (scaled by 1e6). `"1000.5"`, `"1000.50"` and `"1000.500000"` hash
  identically; values with >6 decimals, negatives, or JS `number` inputs are rejected.
- **Explicit empty/missing handling.** Missing optional fields (`securitiesCode`,
  `symbol`, `warehouseCode`) become `""`; missing `periodEnd` is a hard error;
  `version` defaults to 1; amounts default to `"0"`.
- **Stable field order.** The order above is part of the spec; changing it changes
  every hash.

### Hashing algorithm & NIST notes

- **Keccak-256 is used deliberately.** It is the Ethereum-native hash (EVM, addresses,
  events, and this registry). Do not "upgrade" it to NIST SHA3-256 or SHA-256 for
  compliance optics: FIPS 202 re-padded Keccak and changed the standard, and swapping
  algorithms would invalidate every stored commitment while buying nothing here.
- Standards considered (see also §8 limitations): **FIPS 180-4** (SHA-2), **FIPS 202**
  (SHA-3/SHAKE), **SP 800-185** (cSHAKE), **FIPS 203/204/205** (ML-KEM/ML-DSA/SLH-DSA).
  This project makes **no NIST-compliance claim**; Keccak-256 (pre-NIST-202 variant) is
  the Ethereum convention. Post-quantum signatures (ML-DSA etc.) are irrelevant to
  hashing commitments and are explicitly OUT of scope for this phase. The design keeps
  migration possible: the hash is a pure function of a versioned, domain-separated
  encoding, so a future schema can change algorithms without breaking old records.
- Salts come from `crypto.randomBytes(32)` (CSPRNG), never from math.random or timestamps.

## 4. Salt management

- **Two salt purposes, kept separate:** `identitySalt` (pseudonym) and `snapshotSalt`
  (data commitment). Never reuse one salt for both.
- Salts are random 32-byte secrets stored **off-chain only** (warehouse DB,
  access-controlled, backed up). A salt on-chain next to its hash defeats the purpose;
  a salt in calldata/logs would too — there is deliberately **no on-chain hashing
  helper** that accepts salts (see `CustomerAssetRegistry` NatSpec).
- **Privacy/correlation trade-off (read this):** national IDs are low-entropy
  (~10 digits, check-digit constrained). With a secret random salt they cannot be
  brute-forced. BUT if the *same* `identitySalt` is reused across periods, the same
  pseudonym appears in every snapshot of that customer → records are linkable
  (correlation). Options:
  - *Stable pseudonym* (reuse identitySalt): easy audits/"my snapshots" lookups, but
    cross-period correlation is possible by anyone watching the chain.
  - *Per-record salt* (rotate identitySalt each period): unlinkable on-chain, but
    verifying "all snapshots of customer X" requires the DB to map each period's
    pseudonym back to the customer.
  This phase recommends: stable identitySalt per customer for simplicity, and the
  limitation is documented here and in the contract. Revisit before real data.

## 5. Access control

- OpenZeppelin 5.x `AccessControl` (standard, widely audited).
- `DEFAULT_ADMIN_ROLE`: granted to the deployer; the only role that can
  grant/revoke `UPLOADER_ROLE`.
- `UPLOADER_ROLE`: the warehouse backend wallet; the only role that can call
  `submitSnapshot` / `submitSnapshotBatch`.
- Reads (`getLatestSnapshot`, `snapshotCount`) are **public** so anyone can verify
  independently — stored data is hashes only, so this leaks nothing.
- Why NOT `AccessControlDefaultAdminRules` (two-step admin)? Evaluated and deferred:
  it protects against *instantaneous* admin transfers, which matters for hot admin
  keys; in this phase the admin is a cold deployer wallet and simplicity wins.
  **Known limitation:** losing the admin key permanently locks role management
  (registry becomes write-locked; recovery = redeploy). Revisit with
  key management (multisig/HSM) before mainnet.

## 6. Snapshot versioning & validation rules (enforced on-chain)

- `periodEnd` must be a real yyyymmdd calendar date in [1970-01-01, 2099-12-31],
  leap-year aware (`InvalidPeriodEnd`). Future periods are NOT rejected on-chain
  (yyyymmdd-vs-timestamp comparison needs calendar arithmetic — not worth the
  complexity/gas); "no future periods" is a backend convention.
- `version` must be ≥ 1 (`InvalidVersion`) and **strictly increasing** per pseudonym
  (`VersionNotIncreasing`) — no duplicates, no downgrades, no overwrites with stale data.
- Re-submitting the **same commitment** for the same pseudonym is rejected
  (`DuplicateCommitment`) — no no-op writes. (Commitments include period+version, so
  an identical commitment can only be a pure duplicate.)
- `submitSnapshotBatch` (≤ `MAX_BATCH_SIZE` = 100 items) applies the same rules per
  item and is **atomic**: one bad item reverts the whole batch.
- Zero pseudonym / zero commitment are rejected (`ZeroPseudonym`, `ZeroCommitment`).
- Every stored snapshot emits `SnapshotSubmitted(pseudonym, commitment, periodEnd,
  version, timestamp, snapshotCount)`; `snapshotCount` is a monotonic counter for
  off-chain monitoring.

## 7. Verification process

Verification is an **off-chain** operation (by design — see §4):

1. The warehouse DB holds, per customer record: fields + `identitySalt` + `snapshotSalt`.
2. To verify a snapshot: recompute `buildCustomerPseudonym(...)` and
   `buildSnapshotCommitment(...)` with `src/commitment.js`.
3. Compare with the on-chain values (`getLatestSnapshot(pseudonym)` or the historical
   event). Match = the snapshot existed on-chain, unaltered, at `submittedAt`.
4. `scripts/submit-demo.js` demonstrates the full loop (and `test/` pins the encoding
   against a Solidity reference implementation).

## 8. Security model & known limitations

| Rule / limitation | Why |
|---|---|
| **NO plaintext PII or financial data on-chain — ever.** | Chains are public and permanent; Arbitrum data is published to Ethereum L1 forever. |
| **Salt everything; salts stay off-chain.** | Low-entropy national IDs are brute-forceable without a secret salt. |
| **Never call an on-chain hashing function with real salts.** | Calldata is public; a public salt enables offline brute-forcing of the ID. Verification is off-chain only. |
| **Role-based writes** (`UPLOADER_ROLE` = backend wallet only). | Customers/brokers never touch the chain this phase. |
| **Synthetic test data only** until the privacy design is finalized. | Real customer data must never reach a testnet by accident. |
| **Amounts canonicalized to BigInt micro-units**, never floats. | Float precision would break hash reproducibility. |
| Pseudonym correlation across periods is possible with a reused identity salt (§4). | Accepted for this phase; documented, not solved. |
| Admin key loss bricks role management (§5). | Accepted for testnet; needs multisig/HSM before mainnet. |
| Only the LATEST snapshot is stored; history = events + DB. | Keeps the contract small; indexers must consume events for full history. |
| Uploader is trusted to submit *correct* commitments. | The chain proves existence/integrity, not business correctness. |
| **No audit has been performed.** Tests pass; that is not an audit. | Experimental testnet project. |

## 9. Local development & tests

```powershell
npm install

# compile + full test suite (50 tests: JS units, contract behavior, JS<->Solidity interop)
npm run compile
npm test

# optional: full end-to-end demo against a local node
npm run node:local      # terminal 1
npm run deploy:local    # terminal 2
npm run demo:local      # terminal 2 — hashes → submit → batch → read back → verify
```

Note: `npm test` runs everything under `test/`. Tests use synthetic data only.

### Toolchain / offline compilation note

- Hardhat 2.x + `@nomicfoundation/hardhat-toolbox`, ethers v6, OpenZeppelin Contracts 5.x.
- Solidity **0.8.26** with `viaIR: true`, EVM target **cancun**, optimizer on.
  The project spec targets 0.8.28; this environment cannot download solc binaries
  (binaries.soliditylang.org unreachable), so the build uses the **0.8.26 wasm
  compiler from the npm `solc` package, whose tarball sha512 was verified against
  `package-lock.json`**. The pragma is `>=0.8.26 <0.9.0`, so 0.8.28 compiles unchanged
  once a network with compiler-download access is available (then bump the config back).
- `contracts/test/CommitmentHasher.sol` is compiled but is a test/reference utility —
  it is never deployed by `scripts/deploy.js`.

## 10. Arbitrum Sepolia deployment

1. Copy `.env.example` → `.env`, fill in:
   - `ARBITRUM_SEPOLIA_RPC_URL` (or `SEPOLIA_RPC_URL`)
   - `DEPLOYER_PRIVATE_KEY` — a **dedicated throwaway wallet** with test funds only
2. Fund it:
   - Arbitrum Sepolia: https://faucet.quicknode.com/arbitrum/sepolia
   - Sepolia: https://sepoliafaucet.com
3. Deploy:
   ```powershell
   npx hardhat run scripts/deploy.js --network arbitrum-sepolia
   ```
4. Save the contract address + network — verification/queries use it.
5. Grant `UPLOADER_ROLE` to the backend wallet (from the admin/deployer wallet) if it
   is a different address; the deploy script does NOT do this automatically.

Never commit `.env`. Never reuse a wallet that holds real assets.

## 11. Roadmap

- **Now (this phase):** local node + Arbitrum Sepolia, synthetic data, pipeline health.
- **Next:** connect the warehouse backup pipeline (customer-assets / customer-debt) to
  compute commitments automatically and submit via the backend uploader wallet
  (`submitSnapshotBatch` is ready for this). Decide the identity-salt rotation policy
  (§4) before any real data.
- **Later:** verification UI/service for customers & brokers (hash re-check; possibly
  ZK proofs to verify without revealing salts/fields).
- **Scalability (Merkle):** for millions of records, keep the current per-customer
  registry for auditability and ADD a periodic Merkle batching layer: leaf =
  `keccak256(abi.encode(pseudonym, commitment, periodEnd, version))`, root anchored
  on-chain per batch, with inclusion proofs served off-chain. Not implemented now —
  the current design (events + counters) already supports an indexer, and a Merkle
  system without a concrete scale requirement would be unnecessary complexity.
- **Future:** mainnet decision (cost model, key management/HSM or multisig, monitoring,
  external audit, `AccessControlDefaultAdminRules` or governance, upgradeability vs
  immutability policy) — intentionally undecided for now.
- **Crypto agility:** if standards ever require it (e.g. a NIST-defined hash or
  post-quantum signature scheme for a future off-chain attestation layer), introduce a
  new domain tag (V3+) and keep old commitments verifiable; do not mutate V2 in place.