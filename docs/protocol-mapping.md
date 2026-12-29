# Protocol Mapping — .NET (authoritative) ↔ Blockchain (JS + Solidity)

Status: Phase 6/7 synchronization. The .NET implementation in
`warehouse-management-server` (Reporting.App, Phases 1–5) is the **source of truth**.
The blockchain pipeline (JavaScript modules + Solidity contracts + golden vectors) is
adapted to it. The .NET side is not modified.

Authoritative .NET sources (read directly, not from memory):

| Protocol element | Authoritative .NET file |
|---|---|
| Canonical record encoding | `IME.WarehouseManagement.Reporting.App/Services/CanonicalRecordEncoder.cs` |
| Leaf/parent hashing, domain separators, hex rules | `.../Services/SnapshotHasher.cs` |
| Ordered Merkle tree, odd-node duplication, proof semantics | `.../Services/SnapshotMerkleTree.cs` |
| Orchestration: ordering, tie-breaker, duplicate policy, salts, states | `.../Services/CustomerAssetSnapshotCryptoService.cs` |
| Artifact integrity verification | `.../Services/SnapshotArtifactVerifier.cs` |
| Encryption envelope (AES-256-GCM + AAD) | `.../Services/AesGcmSnapshotArtifactCipher.cs` |
| Key provider / KeyId derivation | `.../Services/FileSnapshotEncryptionKeyProvider.cs` |
| Backup export/restore rules | `.../Services/CustomerAssetSnapshotBackupService.cs` |
| Record schema | `.../Dtos/CustomerAssetSnapshotRecord.cs`, `Enums/SnapshotRecordKind.cs` |
| Artifact/envelope schemas | `.../Dtos/SnapshotArtifactDocument.cs`, `SnapshotArtifactRecord.cs`, `SnapshotArtifactEnvelope.cs` |

## 1. Hash protocol (single source of truth: .NET)

- Hash algorithm: **SHA-256** (32-byte raw digests; lowercase hex at boundaries only).
- Leaf: `SHA256(0x00 || salt[32] || canonicalRecord)` — `SnapshotHasher.LeafHash`.
- Parent: `SHA256(0x01 || left[32] || right[32])` — **ordered, non-commutative**.
- Domain separators: leaf `0x00`, parent `0x01` (single leading byte).
- Tree layout: levels built bottom-up; **odd level: last node duplicated as its own right
  sibling** (`right = current[i]` when no sibling exists) — `SnapshotMerkleTree.BuildLevels`.
- Root: empty leaf set → 32 zero bytes (`EmptyRoot`); single leaf → the leaf itself;
  otherwise top-of-levels[0].
- Proof: bottom-up steps; each step = `{ Hash: siblingHex (lowercase), IsLeft }` where
  `IsLeft = true` means **the current/computed node is the LEFT child**:
  - `IsLeft=true`:  `current = ParentHash(current, sibling)`
  - `IsLeft=false`: `current = ParentHash(sibling, current)`
  (`SnapshotMerkleTree.GenerateProof` / `VerifyProof`, lines 44–77.)
  Odd-tail node: sibling = the node itself (duplicated), `IsLeft=true`.
- Verification: recompute upward, compare to root with constant-time-free byte equality
  (`SequenceEqual`).

**Consequence:** OpenZeppelin `MerkleProof` (Keccak-256, sorted/commutative pairs) is
incompatible and is removed from `DailyRootRegistry`. OZ's own docs state non-commutative
trees are unsupported. The registry uses a custom ordered SHA-256 verifier via the native
`sha256` precompile. Keccak is not used for any Merkle leaf/parent hashing anywhere.

## 2. Canonical record encoding (byte-exact mirror)

`CanonicalRecordEncoder.Encode` — version byte first, all integers big-endian,
strings length-prefixed UTF-8 (`-1` = null), decimals as invariant `"F6"` strings:

| # | Field | Type / encoding | Null representation |
|---|---|---|---|
| 1 | EncodingVersion | u8, constant `0x01` | — |
| 2 | CustomerId | i64 BE (8 bytes) | — |
| 3 | CustomerUniqueCode | i64 BE | — |
| 4 | CustomerDisplayCode | i32 BE byte-length + UTF-8 | i32 BE `-1` |
| 5 | CustomerDerivativesCode | i32 BE length + UTF-8 | i32 BE `-1` |
| 6 | WarehouseGroupId | u8 flag (1/0) + i64 BE if flag=1 | flag `0x00` |
| 7 | WarehouseGroupName | i32 BE length + UTF-8 | i32 BE `-1` |
| 8 | CommodityId | u8 flag + i64 BE | flag `0x00` |
| 9 | UnitName | i32 BE length + UTF-8 | i32 BE `-1` |
| 10 | RecordKind | i32 BE (`0=None, 1=Asset, 2=Debt`) | — |
| 11 | WalletType | i32 BE (enum int) | — |
| 12 | WalletScope | i32 BE (enum int) | — |
| 13 | Amount | i32 BE length + UTF-8 of `Amount.ToString("F6", InvariantCulture)` — always present, exactly 6 fractional digits | — |
| 14 | BusinessDay | i32 BE (`yyyyMMdd`) | — |

JS rules (no floats anywhere for financial values):
- `int64` fields travel as decimal **strings**; validated against int64 range; encoded with
  `writeBigInt64BE`.
- `Amount` is a canonical F6 **string** matching `^-?\d+\.\d{6}$` (rejects `-0.000000`,
  exponents, >6 fractional digits — no silent rounding is ever performed).
- Numeric comparisons (ordering) use scaled BigInt (`amount × 10^6`), never float.

## 3. Record identity, ordering, duplicates (mirror of CryptoService)

- Ordering (`CustomerAssetSnapshotCryptoService.PrepareOrderedRecords`):
  `CustomerId → WarehouseGroupId(??0) → RecordKind → WalletType → WalletScope → Amount → CanonicalHash (ordinal)`.
  `CanonicalHash = SHA256(canonicalBytes)` (lowercase hex) is the total-order tie-breaker.
- Duplicates: any two records with equal `CanonicalHash` → snapshot **aborts**
  (artifact state `Failed`, exception). Never silently reordered or deduplicated.
- Salts: production = fresh 32-byte `RandomNumberGenerator` salt per record, persisted with
  the artifact in `Pending` state; resume reuses persisted salts (idempotent root).
  Test vectors only use deterministic salts (documented in the vectors file).
- States: `Pending → Finalized` (immutable) / `Failed`. `ResumeAsync` reuses salts.

## 4. Identity conventions (kept distinct, per mission §6)

| Identity | Value | Where |
|---|---|---|
| .NET artifact identity | `SnapshotId` — GUID v4 string, generated per snapshot creation | .NET artifact JSON; envelope AAD; manifest field `dotnetSnapshotId`; destination folder key |
| Blockchain publication identity | `(businessDate uint32 yyyymmdd, version uint32)` — version starts at 1 per date, sequential (`latestVersion+1`), append-only | `DailyRootRegistry` mappings |

- The legacy blockchain-side `snapshotId = keccak256(abi.encode(businessDate, version))`
  convention is **retired**: it existed to name backups in the superseded V3/keccak
  pipeline. The contract never stored it; publication identity remains the contract's
  natural key `(businessDate, version)`. The GUID is never re-encoded or altered.
- Association rule: one .NET artifact (GUID) ↔ one manifest ↔ one on-chain
  `(businessDate, version)` entry. Re-publishing a different root for the same
  `(businessDate, version)` is impossible (contract version rule + publisher conflict
  detection).

## 5. Manifest and backup binding (mirror of .NET Phase 5)

The blockchain pipeline does **not** create its own backup format and never writes
plaintext customer data. The .NET artifacts remain authoritative:

- .NET artifact document (`SnapshotArtifactDocument`, PascalCase JSON): `SnapshotId,
  BusinessDay, State, SchemaVersion ("1.0"), EncodingVersion (1), HashAlgorithm
  ("SHA-256"), MerkleAlgorithmVersion (1), RootHash, LeafCount, RecordCount, CreatedAtUtc,
  FinalizedAtUtc, Records[]` with per-record `Salt, CanonicalHash, LeafHash,
  Proof[{Hash, IsLeft}]`.
- .NET encrypted envelope (`SnapshotArtifactEnvelope`): `FormatVersion=1,
  Algorithm="AES-256-GCM", KeyId, SnapshotId, ContentHash=SHA256(ciphertext),
  Nonce(12B hex), Ciphertext(hex), AuthenticationTag(16B hex)`.
- **AAD-authenticated fields** (inside GCM): `FormatVersion`, `Algorithm`, `KeyId`,
  `SnapshotId` — encoded as BE32(version) ‖ BE32len+UTF8(algorithm) ‖ BE32len+UTF8(keyId)
  ‖ BE32len+UTF8(snapshotId) (`AesGcmSnapshotArtifactCipher.BuildAdditionalAuthenticatedData`).
- **Manifest-bound fields** (public, hashed with SHA-256 over canonical JSON):
  `schema, schemaVersion, encodingVersion, dotnetSnapshotId, businessDate, version,
  recordCount, merkleRoot, contentHash (when a .NET backup is referenced),
  hashAlgorithm, merkleAlgorithmVersion, createdAt`.
- `manifestHash = SHA-256(UTF-8(canonicalJson(manifest)))`. Canonical JSON = the existing
  RFC 8785 subset (keys sorted by UTF-16 code units, no whitespace, safe integers only,
  standard string escaping) — unchanged from the legacy pipeline; only the hash algorithm
  changed keccak→SHA-256 to keep one hash standard.
- `ContentHash` is an integrity binding (manifest ↔ exact ciphertext). It does **not**
  replace AES-GCM authentication: decryption still requires the correct key and the GCM
  tag + AAD must verify. Both checks run; both are reported separately in recovery.
- The JS `backup.js` module is now a .NET-envelope adapter (validate structure, verify
  ContentHash, decrypt with AAD rebuild). No gzip (the .NET envelope has none), no
  plaintext output, no key generation.

## 6. Proof verification on-chain (custom ordered SHA-256 verifier)

`DailyRootRegistry.verifyProof(businessDate, version, leaf, siblings[], isLeft[])` — view:

```
current = leaf
for i in 0..siblings.length:
    require isLeft.length == siblings.length (else invalid)
    current = isLeft[i]
        ? sha256(0x01 || current  || siblings[i])
        : sha256(0x01 || siblings[i] || current)
return current == storedRoot
```

- Uses Solidity's native `sha256` (precompile). No OZ `MerkleProof`. No sorted pairs.
- Orientation was verified against `SnapshotMerkleTree.VerifyProof` (.NET lines 62–77)
  and pinned by golden vectors in both directions.
- Privacy: `verifyProof` is view-only (`eth_call`). Even `eth_call` calldata is visible to
  the RPC provider — never pass real customer leaves/salts in any transaction; proofs are
  verified off-chain or via `eth_call` against a node you trust. The contract stores no
  customer data, salts, leaf hashes or proofs (only root + manifestHash + counts).
- `LeafHasher.sol` (contracts/test/, never deployed by `scripts/deploy.js`) mirrors the
  .NET leaf/parent hashing for cross-language tests:
  `hashLeaf(salt, canonical) = sha256(0x00 || salt || canonical)`,
  `hashParent(l, r) = sha256(0x01 || l || r)`.

## 7. Data model — per-wallet .NET records (no aggregation)

Blockchain-side records are the .NET `CustomerAssetSnapshotRecord` shape, per wallet:
`RecordKind` distinguishes `Asset(1)` / `Debt(2)` / `None(0)`; debt amounts are stored
signed (extraction negates the balance); `None` records (customers without wallets) are
kept; no `securitiesCode`/`warehouseCode` fields are invented; no customer-identity
reformatting; no field of the canonical record is dropped. The contract receives only the
already-computed root + publication metadata.

Known interop constraint (documented, not silently fixed): .NET artifact JSON serializes
`int64` and `decimal` as JSON **numbers**. Values beyond 2^53 (int64) or beyond float64
precision lose fidelity when parsed by a JSON number parser. The JS pipeline therefore
consumes amounts/ids as **strings**: the vector generator emits F6 amount strings and
string ids; the artifact parser extracts raw numeric tokens as text (no float round-trip).
Changing .NET serialization is out of scope (.NET is authoritative and unchanged).

## 8. Cross-language golden vectors

`vectors/dotnet-golden-vectors.json` — generated by `dotnet/DotNetGoldenVectors` which
**compiles the authoritative .NET source files directly** (Compile Include links; the .NET
repo is not modified or rebuilt). Deterministic fixed salts (test-only). Coverage:
canonical bytes (incl. null-vs-empty, Unicode/Persian/emoji, int64 boundaries, F6
boundary amounts), leaf hashes, parent hash, roots and proofs for tree sizes
0,1,2,3,4,5,9 (odd levels), empty-root behavior, single-leaf root=leaf, odd-duplication
identity `root3 = P(P(l0,l1), P(l2,l2))`, tamper rejections, and a cross-check that
reproduces the .NET test-suite constants (leaf `a441d630…`, root `7f2d2c11…`) to guard
against link drift.

The same vectors are asserted by: JS tests (`test/goldenVectors.test.js`,
`test/merkle.test.js`), Solidity tests (`test/leafInterop.test.js` via `LeafHasher` +
registry `verifyProof`), and the end-to-end test (JS recomputes the .NET root from the
fixture, publishes it on a local chain, verifies a valid proof on-chain and rejects a
modified one).

## 9. Mismatch inventory (audit → resolution)

| # | Mismatch found (old blockchain impl) | Resolution |
|---|---|---|
| 1 | Keccak-256 vs SHA-256 | SHA-256 everywhere; OZ MerkleProof removed from registry |
| 2 | Sorted/commutative pairs vs ordered pairs | Ordered `0x01‖L‖R`; custom verifier with `isLeft[]` |
| 3 | Leaves sorted ascending + OZ heap vs insertion order + odd duplication | .NET order (business-key sort + CanonicalHash tie-break) + duplicate-last-node |
| 4 | Proof = siblings only vs `{Hash, IsLeft}` steps | `{Hash, IsLeft}` end-to-end |
| 5 | V3 leaf schema (securitiesCode/warehouseCode/int quantities/Rial) vs .NET 13-field wallet-level schema | .NET schema adopted verbatim; V3 fields removed; no invented fields |
| 6 | 1e6-scaling removal / integer-only amounts vs decimal F6 | F6 canonical strings; BigInt comparisons; no floats |
| 7 | Duplicate leaf-key rejection vs CanonicalHash duplicate abort | CanonicalHash duplicate → abort (Failed), mirroring .NET |
| 8 | keccak-derived `snapshotId` vs GUID artifact id + (date,version) publication | GUID kept as artifact identity; keccak id retired; manifest binds both |
| 9 | gzip+AES JS backup vs .NET AES-GCM envelope (AAD, KeyId, ContentHash) | JS becomes .NET-envelope adapter; no plaintext; no second manifest format |
| 10 | manifestHash keccak vs single-hash-standard | manifestHash = SHA-256 over unchanged canonical JSON |
| 11 | `LeafHasher.sol` V3 double-keccak | Rewritten to .NET leaf/parent SHA-256 (test-only, never deployed) |
| 12 | Empty tree rejected in JS vs .NET EmptyRoot allowed | JS mirrors .NET (empty root = 32 zero bytes); contract still requires `recordCount > 0` to publish (unchanged) |

## 10. What does NOT change

- .NET Phases 1–5 (authoritative, untouched).
- `DailyRootRegistry`: roles (`DEFAULT_ADMIN_ROLE` / `UPLOADER_ROLE`), `_grantRole`
  separation, two-step delayed admin transfer, business-date validation, sequential
  versioning, append-only storage, events, errors, non-upgradability, no external calls.
- Canonical JSON rules (RFC 8785 subset), storage destinations model, publish workflow
  semantics (backup-first, readback verification, idempotent resume, conflict rejection,
  safe retry), recovery as separate reported checks.
- Deployment target restrictions (Arbitrum Sepolia / localhost only; nothing deployed).
