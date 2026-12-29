// DotNetGoldenVectors — cross-language golden-vector generator for the .NET-aligned
// Merkle protocol.
//
// The AUTHORITATIVE protocol implementation (CanonicalRecordEncoder, SnapshotHasher,
// SnapshotMerkleTree, CustomerAssetSnapshotCryptoService, SnapshotArtifactSerializer,
// AesGcmSnapshotArtifactCipher, FileSnapshotEncryptionKeyProvider and their DTOs) is
// compiled DIRECTLY from the sibling warehouse-management-server repository via
// <Compile Include> links in the csproj. The .NET repository is never modified.
//
// Modes:
//   vectors [outPath]  Deterministic golden vectors (fixed test salts, fixed records).
//                      Covers: canonical encoding (null-vs-empty, Unicode, int64 and
//                      F6 boundaries), leaf/parent hashes, ordered Merkle roots and
//                      proofs for tree sizes 0,1,2,3,4,5,9 (odd levels), empty-root
//                      behavior, odd-node duplication identity, tamper rejections,
//                      the sorted-order comparator, and a runtime cross-check against
//                      the constants pinned by the .NET test suite (link-drift guard).
//   e2e [outPath]      Runs the REAL CustomerAssetSnapshotCryptoService (stubbed
//                      extraction + in-memory artifact store + NullLogger, shuffled
//                      input records, random production-style salts) and emits the
//                      real artifact JSON + real AES-256-GCM envelope JSON for
//                      end-to-end JS/Solidity integration tests.
//
// All records/salts/keys in generated files are SYNTHETIC test data. Never use test
// salts or the fixed test key in production.
//
// Exit codes: 0 = success, 2 = .NET cross-check drift (linked sources no longer match
// the constants pinned by the .NET test suite), 1 = other failure.

using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using IME.WarehouseManagement.Reporting.App.Dtos;
using IME.WarehouseManagement.Reporting.App.Enums;
using IME.WarehouseManagement.Reporting.App.Services;
using IME.WarehouseManagement.Reporting.App.Services.Abstractions;
using Microsoft.Extensions.Logging.Abstractions;

const int BusinessDay = 20261201;
const string SchemaVersion = "1.0";

var mode = args.Length > 0 ? args[0].ToLowerInvariant() : "both";
var vectorsPath = args.Length > 1 ? args[1] : Path.Combine("vectors", "dotnet-golden-vectors.json");
var e2ePath = args.Length > 2 ? args[2] : Path.Combine("test", "fixtures", "e2e-dotnet-fixture.json");
if (mode == "both" && args.Length > 1)
{
    vectorsPath = args[1];
    e2ePath = args[2];
}

try
{
    switch (mode)
    {
        case "vectors":
            GenerateVectors(vectorsPath);
            break;
        case "e2e":
            GenerateE2eFixture(e2ePath);
            break;
        case "both":
            GenerateVectors(vectorsPath);
            GenerateE2eFixture(e2ePath);
            break;
        default:
            Console.Error.WriteLine("Usage: DotNetGoldenVectors [vectors|e2e|both] [vectorsOut] [e2eOut]");
            return 1;
    }
    return 0;
}
catch (Exception ex)
{
    Console.Error.WriteLine("GENERATE FAILED: " + ex);
    return 1;
}

// ---------------------------------------------------------------------------
// Mode 1: deterministic golden vectors
// ---------------------------------------------------------------------------
static void GenerateVectors(string outPath)
{
    var master = BuildMasterRecords(); // r0..r8
    var masterLabels = master.Select((_, i) => "r" + i).ToArray();

    // Link-drift guard: reproduce the constants pinned by the .NET test suite
    // (SnapshotGoldenVectorTests) using the linked authoritative code.
    var goldenRecord = new CustomerAssetSnapshotRecord
    {
        CustomerId = 1,
        CustomerUniqueCode = 2,
        CustomerDisplayCode = "A",
        CustomerDerivativesCode = null,
        WarehouseGroupId = null,
        WarehouseGroupName = null,
        CommodityId = null,
        UnitName = null,
        RecordKind = SnapshotRecordKind.Asset,
        WalletType = 3,
        WalletScope = 1,
        Amount = 1.5m,
        BusinessDay = 20260101
    };
    var goldenCanonical = CanonicalRecordEncoder.Encode(goldenRecord);
    var saltAb = FilledSalt(0xAB);
    var saltCd = FilledSalt(0xCD);
    var leafAb = SnapshotHasher.ToHex(SnapshotHasher.LeafHash(saltAb, goldenCanonical));
    var leafCd = SnapshotHasher.ToHex(SnapshotHasher.LeafHash(saltCd, goldenCanonical));
    var parentAbCd = SnapshotHasher.ToHex(SnapshotHasher.ParentHash(
        SnapshotHasher.FromHex(leafAb), SnapshotHasher.FromHex(leafCd)));
    var rootTwoLeaves = SnapshotHasher.ToHex(SnapshotMerkleTree.BuildRoot(new List<byte[]>
    {
        SnapshotHasher.FromHex(leafAb),
        SnapshotHasher.FromHex(leafCd)
    }));
    const string ExpectedLeafAb = "a441d630c97f870e63a722573be3519c06fcb8a67b0d8515e130f757bfc62d03";
    const string ExpectedLeafCd = "e41cfff08b12330843f574caea4f8ee74fa2c3e3150a8df12a4620857db9b6ca";
    const string ExpectedRootTwo = "7f2d2c1156f93ed2ac5ecdca4f2290930d46bb10808c6fd6a806e99d8770f9b2";
    if (leafAb != ExpectedLeafAb || leafCd != ExpectedLeafCd || parentAbCd != ExpectedRootTwo || rootTwoLeaves != ExpectedRootTwo)
    {
        Console.Error.WriteLine(
            $"CROSS-CHECK DRIFT: linked .NET sources no longer reproduce the constants pinned by the .NET test suite." +
            $" leafAb={leafAb} leafCd={leafCd} parent={parentAbCd} root={rootTwoLeaves}");
        Environment.Exit(2);
    }

    // Canonical encoding section (includes edge cases).
    var edges = BuildEdgeRecords();
    var canonicalEncoding = new List<object>();
    void AddCanonical(string label, CustomerAssetSnapshotRecord rec)
    {
        var canonical = CanonicalRecordEncoder.Encode(rec);
        canonicalEncoding.Add(new
        {
            label,
            canonicalHex = SnapshotHasher.ToHex(canonical),
            canonicalHash = SnapshotHasher.ToHex(SHA256.HashData(canonical))
        });
    }
    for (var i = 0; i < master.Length; i++) AddCanonical(masterLabels[i], master[i]);
    foreach (var (label, rec) in edges) AddCanonical(label, rec);
    AddCanonical("netTestGolden", goldenRecord);

    // Tree vectors for sizes 0,1,2,3,4,5,9 (records taken in natural order r0..rn-1;
    // hashing order is the record sequence given — the production sort is pinned
    // separately in sortedOrderCrossCheck).
    var trees = new List<object>();
    byte[][] lastLeafAb = null;
    byte[][] lastLeafCd = null;
    foreach (var size in new[] { 0, 1, 2, 3, 4, 5, 9 })
    {
        var records = master.Take(size).ToList();
        var salts = new List<byte[]>();
        var canonicals = new List<byte[]>();
        var leaves = new List<byte[]>();
        for (var i = 0; i < records.Count; i++)
        {
            var salt = DeterministicSalt(BusinessDay, i);
            var canonical = CanonicalRecordEncoder.Encode(records[i]);
            salts.Add(salt);
            canonicals.Add(canonical);
            leaves.Add(SnapshotHasher.LeafHash(salt, canonical));
        }

        var root = leaves.Count == 0 ? SnapshotHasher.EmptyRoot : SnapshotMerkleTree.BuildRoot(leaves);
        var levels = leaves.Count == 0 ? null : SnapshotMerkleTree.BuildLevels(leaves);
        var rootHex = SnapshotHasher.ToHex(root);

        var proofs = new List<object>();
        if (levels != null)
        {
            for (var i = 0; i < leaves.Count; i++)
            {
                var steps = SnapshotMerkleTree.GenerateProof(levels, i);
                proofs.Add(new { recordIndex = i, steps = steps.Select(s => new { hash = s.Hash, isLeft = s.IsLeft }) });
            }
        }

        var verifyAll = true;
        if (levels != null)
        {
            for (var i = 0; i < leaves.Count; i++)
            {
                var steps = SnapshotMerkleTree.GenerateProof(levels, i).Select(s => s).ToList();
                if (!SnapshotMerkleTree.VerifyProof(leaves[i], steps, root)) verifyAll = false;
            }
        }

        // Tamper probes (sizes >= 2): flip a sibling byte, and flip IsLeft on a
        // non-duplicated step of leaf 0. Both must fail verification.
        var tamperSiblingFlipped = (bool?)null;
        var tamperIsLeftFlipped = (bool?)null;
        if (levels != null && leaves.Count >= 2)
        {
            var steps0 = SnapshotMerkleTree.GenerateProof(levels, 0);
            var tamperedSteps = steps0.Select(s => new MerkleProofStepDto { Hash = s.Hash, IsLeft = s.IsLeft }).ToList();
            var sib = SnapshotHasher.FromHex(tamperedSteps[0].Hash);
            sib[0] ^= 0xFF;
            tamperedSteps[0] = new MerkleProofStepDto { Hash = SnapshotHasher.ToHex(sib), IsLeft = tamperedSteps[0].IsLeft };
            tamperSiblingFlipped = SnapshotMerkleTree.VerifyProof(leaves[0], tamperedSteps, root);

            var flippedLeft = steps0.Select(s => new MerkleProofStepDto { Hash = s.Hash, IsLeft = !s.IsLeft }).ToList();
            tamperIsLeftFlipped = SnapshotMerkleTree.VerifyProof(leaves[0], flippedLeft, root);
        }

        // Odd-duplication identity for size 3: root == P(P(l0,l1), P(l2,l2)).
        var oddDuplicationHolds = (bool?)null;
        if (size == 3)
        {
            var p01 = SnapshotHasher.ParentHash(leaves[0], leaves[1]);
            var p22 = SnapshotHasher.ParentHash(leaves[2], leaves[2]);
            var identityRoot = SnapshotHasher.ParentHash(p01, p22);
            oddDuplicationHolds = SnapshotHasher.ToHex(identityRoot) == rootHex;
        }

        trees.Add(new
        {
            size,
            businessDay = BusinessDay,
            recordLabels = master.Take(size).Select((_, i) => masterLabels[i]).ToArray(),
            salts = salts.Select(SnapshotHasher.ToHex).ToArray(),
            canonicalHex = canonicals.Select(SnapshotHasher.ToHex).ToArray(),
            leafHashes = leaves.Select(SnapshotHasher.ToHex).ToArray(),
            root = rootHex,
            proofs,
            verifyAll,
            tamperSiblingFlipped,
            tamperIsLeftFlipped,
            oddDuplicationHolds
        });

        if (size == 2)
        {
            lastLeafAb = new[] { leaves[0] };
            lastLeafCd = new[] { leaves[1] };
        }
    }

    // Parent-hash vector from the size-2 tree.
    var parentVector = new
    {
        left = SnapshotHasher.ToHex(lastLeafAb[0]),
        right = SnapshotHasher.ToHex(lastLeafCd[0]),
        parent = SnapshotHasher.ToHex(SnapshotHasher.ParentHash(lastLeafAb[0], lastLeafCd[0]))
    };

    // Sorted-order cross-check: mirror of CustomerAssetSnapshotCryptoService
    // .PrepareOrderedRecords over a fixed shuffled input. Cross-validated against
    // the real service in e2e mode.
    var inputOrder = new[] { 4, 0, 7, 2, 8, 1, 5, 3, 6 };
    var prepared = inputOrder
        .Select(idx => (idx, rec: master[idx], hash: SnapshotHasher.ToHex(SHA256.HashData(CanonicalRecordEncoder.Encode(master[idx])))))
        .ToList();
    var sortedOrder = prepared
        .OrderBy(p => p.rec.CustomerId)
        .ThenBy(p => p.rec.WarehouseGroupId ?? 0)
        .ThenBy(p => p.rec.RecordKind)
        .ThenBy(p => p.rec.WalletType)
        .ThenBy(p => p.rec.WalletScope)
        .ThenBy(p => p.rec.Amount)
        .ThenBy(p => p.hash, StringComparer.Ordinal)
        .Select(p => p.idx)
        .ToList();

    var recordsJson = new List<object>();
    for (var i = 0; i < master.Length; i++) recordsJson.Add(RecordToJson(masterLabels[i], master[i]));
    foreach (var (label, rec) in edges) recordsJson.Add(RecordToJson(label, rec));
    recordsJson.Add(RecordToJson("netTestGolden", goldenRecord));

    var vectors = new Dictionary<string, object>
    {
        ["note"] =
            "Golden vectors for the .NET-aligned protocol. Generated by dotnet/DotNetGoldenVectors which compiles the " +
            "authoritative warehouse-management-server sources directly (Compile links; the .NET repo is not modified). " +
            "All hashes are SHA-256, lowercase hex, raw 32-byte digests. Leaf=SHA256(0x00||salt||canonical), " +
            "Parent=SHA256(0x01||left||right), odd levels duplicate the last node. Proofs are bottom-up {hash,isLeft} " +
            "steps where isLeft=true means the computed node is the LEFT child. Salts here are deterministic TEST salts " +
            "(sha256(utf8('dotnet-vector-salt|'+businessDay+'|'+recordIndex))) — never use test salts in production. " +
            "int64 fields are emitted as decimal strings; amounts are canonical F6 strings. No customer data: synthetic only.",
        ["generator"] = "DotNetGoldenVectors (links authoritative .NET sources)",
        ["encodingVersion"] = CanonicalRecordEncoder.EncodingVersion,
        ["hashAlgorithm"] = "SHA-256",
        ["merkleAlgorithmVersion"] = 1,
        ["hexCase"] = "lowercase",
        ["saltRule"] = "sha256(utf8('dotnet-vector-salt|' + businessDay + '|' + recordIndex))",
        ["emptyRoot"] = SnapshotHasher.ToHex(SnapshotHasher.EmptyRoot),
        ["crossCheckNetTestConstants"] = new
        {
            status = "matched",
            leafSaltAb = leafAb,
            leafSaltCd = leafCd,
            parentAbCd = parentAbCd,
            rootTwoLeaves
        },
        ["records"] = recordsJson,
        ["canonicalEncoding"] = canonicalEncoding,
        ["trees"] = trees,
        ["parentHashVector"] = parentVector,
        ["sortedOrderCrossCheck"] = new
        {
            note = "Mirror of CustomerAssetSnapshotCryptoService.PrepareOrderedRecords; cross-validated against the real service in e2e mode.",
            inputOrder,
            expectedSortedOrder = sortedOrder
        }
    };

    WriteJson(outPath, vectors);
    Console.WriteLine($"Wrote {outPath}");
    Console.WriteLine($"trees: {trees.Count}, records: {recordsJson.Count}, canonical sections: {canonicalEncoding.Count}");
    Console.WriteLine($"cross-check vs .NET test constants: MATCHED");
    Console.WriteLine($"emptyRoot: {SnapshotHasher.ToHex(SnapshotHasher.EmptyRoot)}");
}

// ---------------------------------------------------------------------------
// Mode 2: real-pipeline e2e fixture
// ---------------------------------------------------------------------------
static void GenerateE2eFixture(string outPath)
{
    var master = BuildMasterRecords();
    // Fixed shuffle so the REAL CryptoService ordering (PrepareOrderedRecords) is exercised.
    var shuffledOrder = new[] { 4, 0, 7, 2, 8, 1, 5, 3, 6 };
    var shuffled = shuffledOrder.Select(i => master[i]).ToList();

    var snapshot = new CustomerAssetSnapshot
    {
        SnapshotId = "3fa85f64-5717-4562-b3fc-2c963f66afa6",
        BusinessDay = BusinessDay,
        CreatedAtUtc = new DateTime(2026, 12, 1, 21, 0, 0, DateTimeKind.Utc),
        TotalRecordCount = shuffled.Count,
        SchemaVersion = SchemaVersion,
        Records = shuffled,
        Validation = null
    };

    var snapshotService = new StubSnapshotService(snapshot);
    var artifactStore = new StubArtifactStore();
    var cryptoService = new CustomerAssetSnapshotCryptoService(
        snapshotService, artifactStore, NullLogger<CustomerAssetSnapshotCryptoService>.Instance);

    var result = cryptoService.CreateAndFinalizeAsync(0, CancellationToken.None).GetAwaiter().GetResult();
    var document = artifactStore.LoadAsync(result.SnapshotId, CancellationToken.None).GetAwaiter().GetResult()
        ?? throw new InvalidOperationException("artifact not found in stub store");
    if (document.State != SnapshotState.Finalized.ToString())
        throw new InvalidOperationException($"unexpected state {document.State}");

    var artifactJson = Encoding.UTF8.GetString(SnapshotArtifactSerializer.Serialize(document));

    // Real .NET cipher + real key provider with a fixed SYNTHETIC test key.
    var key = FilledSalt(0x33);
    var keyId = FileSnapshotEncryptionKeyProvider.DeriveKeyId(key);
    var keyDir = Path.Combine(Path.GetTempPath(), "dotnet-golden-vectors-keys");
    Directory.CreateDirectory(keyDir);
    var keyFilePath = Path.Combine(keyDir, keyId + ".json");
    File.WriteAllText(keyFilePath, JsonSerializer.Serialize(new
    {
        ActiveKeyId = keyId,
        Keys = new Dictionary<string, byte[]> { [keyId] = key }
    }));
    var cipher = new AesGcmSnapshotArtifactCipher(new FileSnapshotEncryptionKeyProvider(keyFilePath));
    var envelope = cipher.Encrypt(document);
    var envelopeJson = Encoding.UTF8.GetString(cipher.SerializeEnvelope(envelope));

    var fixture = new Dictionary<string, object>
    {
        ["note"] =
            "End-to-end fixture produced by the REAL CustomerAssetSnapshotCryptoService (stubbed extraction + in-memory " +
            "artifact store + NullLogger; shuffled input; random production-style salts). Synthetic data only. Regenerate " +
            "with: dotnet run --project dotnet/DotNetGoldenVectors -- e2e test/fixtures/e2e-dotnet-fixture.json",
        ["businessDate"] = document.BusinessDay,
        ["dotnetSnapshotId"] = document.SnapshotId,
        ["schemaVersion"] = document.SchemaVersion,
        ["encodingVersion"] = document.EncodingVersion,
        ["hashAlgorithm"] = document.HashAlgorithm,
        ["merkleAlgorithmVersion"] = document.MerkleAlgorithmVersion,
        ["recordCount"] = document.RecordCount,
        ["leafCount"] = document.LeafCount,
        ["state"] = document.State,
        ["rootHash"] = document.RootHash,
        ["createdAtUtc"] = document.CreatedAtUtc.ToString("O", CultureInfo.InvariantCulture),
        ["finalizedAtUtc"] = document.FinalizedAtUtc?.ToString("O", CultureInfo.InvariantCulture),
        ["keyHex"] = "0x" + SnapshotHasher.ToHex(key),
        ["keyId"] = keyId,
        ["shuffledInputOrder"] = shuffledOrder,
        ["artifactJson"] = artifactJson,
        ["envelopeJson"] = envelopeJson
    };

    WriteJson(outPath, fixture);
    Console.WriteLine($"Wrote {outPath}");
    Console.WriteLine($"snapshotId: {document.SnapshotId}");
    Console.WriteLine($"recordCount: {document.RecordCount}");
    Console.WriteLine($"rootHash: {document.RootHash}");
    Console.WriteLine($"keyId: {keyId}");
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
static CustomerAssetSnapshotRecord[] BuildMasterRecords() => new[]
{
    // r0: Asset, full fields, Persian warehouse name.
    new CustomerAssetSnapshotRecord
    {
        CustomerId = 612676, CustomerUniqueCode = 9876543210, CustomerDisplayCode = "C-100",
        CustomerDerivativesCode = "D-55", WarehouseGroupId = 38, WarehouseGroupName = "انبار مرکزی",
        CommodityId = 7, UnitName = "KILOGRAM", RecordKind = SnapshotRecordKind.Asset,
        WalletType = 1, WalletScope = 0, Amount = 1500.250000m, BusinessDay = BusinessDay
    },
    // r1: Debt, large negative amount, null derivatives code.
    new CustomerAssetSnapshotRecord
    {
        CustomerId = 20006, CustomerUniqueCode = 1234567890, CustomerDisplayCode = "C-200",
        CustomerDerivativesCode = null, WarehouseGroupId = 39, WarehouseGroupName = "انبار مشهد",
        CommodityId = 8, UnitName = "GRAM", RecordKind = SnapshotRecordKind.Debt,
        WalletType = 2, WalletScope = 1, Amount = -42039403810.500000m, BusinessDay = BusinessDay
    },
    // r2: None (customer without wallets): all wallet fields null/zero.
    new CustomerAssetSnapshotRecord
    {
        CustomerId = 30003, CustomerUniqueCode = 555, CustomerDisplayCode = "C-300",
        CustomerDerivativesCode = null, WarehouseGroupId = null, WarehouseGroupName = null,
        CommodityId = null, UnitName = null, RecordKind = SnapshotRecordKind.None,
        WalletType = 0, WalletScope = 0, Amount = 0.000000m, BusinessDay = BusinessDay
    },
    // r3: Asset minimal: nulls everywhere, smallest positive amount, max enum-ish ints.
    new CustomerAssetSnapshotRecord
    {
        CustomerId = 40004, CustomerUniqueCode = 9999999999, CustomerDisplayCode = null,
        CustomerDerivativesCode = null, WarehouseGroupId = null, WarehouseGroupName = null,
        CommodityId = null, UnitName = null, RecordKind = SnapshotRecordKind.Asset,
        WalletType = 7, WalletScope = 2, Amount = 0.000001m, BusinessDay = BusinessDay
    },
    // r4: Debt with Persian display code and smallest negative amount.
    new CustomerAssetSnapshotRecord
    {
        CustomerId = 50005, CustomerUniqueCode = 1111111111, CustomerDisplayCode = "زعفران-درجه۱",
        CustomerDerivativesCode = null, WarehouseGroupId = 41, WarehouseGroupName = "انبار اصفهان",
        CommodityId = 9, UnitName = "PIECE", RecordKind = SnapshotRecordKind.Debt,
        WalletType = 3, WalletScope = 0, Amount = -0.000001m, BusinessDay = BusinessDay
    },
    // r5: Asset at decimal(22,6) magnitude boundary.
    new CustomerAssetSnapshotRecord
    {
        CustomerId = 60006, CustomerUniqueCode = 2222222222, CustomerDisplayCode = "C-600",
        CustomerDerivativesCode = "D-600", WarehouseGroupId = 42, WarehouseGroupName = "انبار تبریز",
        CommodityId = 10, UnitName = "TONNE", RecordKind = SnapshotRecordKind.Asset,
        WalletType = 4, WalletScope = 1, Amount = 9999999999999999.999999m, BusinessDay = BusinessDay
    },
    // r6: Asset, zero amount, emoji (4-byte UTF-8) in display code.
    new CustomerAssetSnapshotRecord
    {
        CustomerId = 70007, CustomerUniqueCode = 3333333333, CustomerDisplayCode = "C-700 🌾",
        CustomerDerivativesCode = null, WarehouseGroupId = 43, WarehouseGroupName = "انبار شیراز",
        CommodityId = 11, UnitName = "GRAM", RecordKind = SnapshotRecordKind.Asset,
        WalletType = 5, WalletScope = 2, Amount = 0.000000m, BusinessDay = BusinessDay
    },
    // r7: Debt, mid-size negative amount.
    new CustomerAssetSnapshotRecord
    {
        CustomerId = 80008, CustomerUniqueCode = 4444444444, CustomerDisplayCode = "C-800",
        CustomerDerivativesCode = null, WarehouseGroupId = 44, WarehouseGroupName = "انبار قم",
        CommodityId = 12, UnitName = "KILOGRAM", RecordKind = SnapshotRecordKind.Debt,
        WalletType = 5, WalletScope = 1, Amount = -12500000.250000m, BusinessDay = BusinessDay
    },
    // r8: Asset with EMPTY (not null) strings — null-vs-empty encoding distinction.
    new CustomerAssetSnapshotRecord
    {
        CustomerId = 90009, CustomerUniqueCode = 6666666666, CustomerDisplayCode = "",
        CustomerDerivativesCode = null, WarehouseGroupId = 45, WarehouseGroupName = "",
        CommodityId = 13, UnitName = "BAR", RecordKind = SnapshotRecordKind.Asset,
        WalletType = 6, WalletScope = 0, Amount = 250000.500000m, BusinessDay = BusinessDay
    }
};

static (string, CustomerAssetSnapshotRecord)[] BuildEdgeRecords() => new[]
{
    // e0: int64 boundaries + earliest business date.
    ("e0", new CustomerAssetSnapshotRecord
    {
        CustomerId = long.MinValue, CustomerUniqueCode = long.MaxValue, CustomerDisplayCode = "E-0",
        CustomerDerivativesCode = null, WarehouseGroupId = null, WarehouseGroupName = null,
        CommodityId = null, UnitName = null, RecordKind = SnapshotRecordKind.Asset,
        WalletType = 0, WalletScope = 0, Amount = 0.000000m, BusinessDay = 19700101
    }),
    // e1: max customer id + latest business date + smallest negative amount.
    ("e1", new CustomerAssetSnapshotRecord
    {
        CustomerId = long.MaxValue, CustomerUniqueCode = 0, CustomerDisplayCode = null,
        CustomerDerivativesCode = null, WarehouseGroupId = 1, WarehouseGroupName = null,
        CommodityId = null, UnitName = null, RecordKind = SnapshotRecordKind.Debt,
        WalletType = 1, WalletScope = 1, Amount = -0.000001m, BusinessDay = 20991231
    }),
    // e2a/e2b: identical except DisplayCode null vs empty string.
    ("e2a", new CustomerAssetSnapshotRecord
    {
        CustomerId = 1, CustomerUniqueCode = 1, CustomerDisplayCode = null,
        CustomerDerivativesCode = null, WarehouseGroupId = null, WarehouseGroupName = null,
        CommodityId = null, UnitName = null, RecordKind = SnapshotRecordKind.None,
        WalletType = 0, WalletScope = 0, Amount = 0.000000m, BusinessDay = BusinessDay
    }),
    ("e2b", new CustomerAssetSnapshotRecord
    {
        CustomerId = 1, CustomerUniqueCode = 1, CustomerDisplayCode = "",
        CustomerDerivativesCode = null, WarehouseGroupId = null, WarehouseGroupName = null,
        CommodityId = null, UnitName = null, RecordKind = SnapshotRecordKind.None,
        WalletType = 0, WalletScope = 0, Amount = 0.000000m, BusinessDay = BusinessDay
    })
};

static byte[] FilledSalt(byte value)
{
    var salt = new byte[SnapshotHasher.SaltSizeInBytes];
    Array.Fill(salt, value);
    return salt;
}

static byte[] DeterministicSalt(int businessDay, int recordIndex) =>
    SHA256.HashData(Encoding.UTF8.GetBytes($"dotnet-vector-salt|{businessDay.ToString(CultureInfo.InvariantCulture)}|{recordIndex.ToString(CultureInfo.InvariantCulture)}"));

static object RecordToJson(string label, CustomerAssetSnapshotRecord rec) => new Dictionary<string, object>
{
    ["label"] = label,
    ["customerId"] = rec.CustomerId.ToString(CultureInfo.InvariantCulture),
    ["customerUniqueCode"] = rec.CustomerUniqueCode.ToString(CultureInfo.InvariantCulture),
    ["customerDisplayCode"] = rec.CustomerDisplayCode,
    ["customerDerivativesCode"] = rec.CustomerDerivativesCode,
    ["warehouseGroupId"] = rec.WarehouseGroupId?.ToString(CultureInfo.InvariantCulture),
    ["warehouseGroupName"] = rec.WarehouseGroupName,
    ["commodityId"] = rec.CommodityId?.ToString(CultureInfo.InvariantCulture),
    ["unitName"] = rec.UnitName,
    ["recordKind"] = (int)rec.RecordKind,
    ["walletType"] = rec.WalletType,
    ["walletScope"] = rec.WalletScope,
    ["amount"] = rec.Amount.ToString("F6", CultureInfo.InvariantCulture),
    ["businessDay"] = rec.BusinessDay
};

static void WriteJson(string path, object payload)
{
    var dir = Path.GetDirectoryName(Path.GetFullPath(path));
    if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
    File.WriteAllText(path, JsonSerializer.Serialize(payload, new JsonSerializerOptions
    {
        WriteIndented = true,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    }) + "\n");
}

// ---------------------------------------------------------------------------
// Stubs for the real-crypto e2e mode (extraction and storage are external
// infrastructure; the crypto/orchestration under test is the REAL .NET code).
// ---------------------------------------------------------------------------
sealed class StubSnapshotService : ICustomerAssetSnapshotService
{
    private readonly CustomerAssetSnapshot _snapshot;
    public StubSnapshotService(CustomerAssetSnapshot snapshot) => _snapshot = snapshot;
    public Task<CustomerAssetSnapshot> CreateSnapshotAsync(int maxRecords, CancellationToken cancellationToken)
        => Task.FromResult(_snapshot);
}

sealed class StubArtifactStore : ICustomerAssetSnapshotArtifactStore
{
    public Dictionary<string, SnapshotArtifactDocument> Documents { get; } = new();
    public Task<SnapshotArtifactDocument> LoadAsync(string snapshotId, CancellationToken cancellationToken)
        => Task.FromResult(Documents.TryGetValue(snapshotId, out var doc) ? doc : null);
    public Task SaveAsync(SnapshotArtifactDocument document, CancellationToken cancellationToken)
    {
        Documents[document.SnapshotId] = document;
        return Task.CompletedTask;
    }
    public Task SaveNewAsync(SnapshotArtifactDocument document, CancellationToken cancellationToken)
    {
        if (Documents.ContainsKey(document.SnapshotId))
            throw new InvalidOperationException("artifact already exists");
        Documents[document.SnapshotId] = document;
        return Task.CompletedTask;
    }
    public string ResolveArtifactPath(string snapshotId) => "/virtual/" + snapshotId + ".json";
}
