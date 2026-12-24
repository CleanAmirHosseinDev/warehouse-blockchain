// Dependency-free .NET reference verifier for vectors/golden-vectors.json.
// Verifies that a .NET implementation produces the same canonical JSON bytes
// and the same keccak256 hashes as the Node.js implementation.
//
// Canonical JSON subset of RFC 8785:
//   - object keys sorted by UTF-16 code units (string.CompareOrdinal)
//   - no whitespace
//   - safe integers only (no fractions/exponents)
//   - standard JSON string escaping
//
// Usage: dotnet run --project dotnet/CanonicalVectors -- vectors/golden-vectors.json

using System.Buffers.Binary;
using System.Globalization;
using System.Numerics;
using System.Text;
using System.Text.Json;

string vectorsPath = args.Length > 0 ? args[0] : "vectors/golden-vectors.json";
using var doc = JsonDocument.Parse(File.ReadAllText(vectorsPath));
JsonElement root = doc.RootElement;

var results = new List<(string Name, bool Ok)>();
void Check(string name, bool ok)
{
    results.Add((name, ok));
    Console.WriteLine($"{(ok ? "PASS" : "FAIL")}  {name}");
}

// 1. Manifest canonical bytes and manifestHash.
JsonElement manifest = root.GetProperty("manifest").GetProperty("manifest");
string manifestCanonical = root.GetProperty("manifest").GetProperty("canonicalJson").GetString()!;
string manifestHash = root.GetProperty("manifest").GetProperty("manifestHash").GetString()!;
string computedCanonical = CanonicalJson(manifest);
Check("manifest canonical JSON bytes", computedCanonical == manifestCanonical);
string computedManifestHash = Hex(Keccak256.Hash(Encoding.UTF8.GetBytes(computedCanonical)));
Check("manifestHash = keccak256(canonical manifest)", computedManifestHash == manifestHash);

// 2. Envelope canonical bytes and encryptedBackupHash = keccak256(ciphertext).
JsonElement envelope = root.GetProperty("backup").GetProperty("envelope");
string envelopeCanonical = root.GetProperty("backup").GetProperty("envelopeCanonicalJson").GetString()!;
string encryptedBackupHash = root.GetProperty("backup").GetProperty("encryptedBackupHash").GetString()!;
Check("envelope canonical JSON bytes", CanonicalJson(envelope) == envelopeCanonical);
byte[] ciphertext = Convert.FromBase64String(envelope.GetProperty("ciphertext").GetString()!);
Check("encryptedBackupHash = keccak256(ciphertext)", Hex(Keccak256.Hash(ciphertext)) == encryptedBackupHash);

// 3. Leaf hash: keccak256(keccak256(abi.encode(types, values))).
JsonElement leaf = root.GetProperty("leaf");
string[] types = leaf.GetProperty("types").EnumerateArray().Select(e => e.GetString()!).ToArray();
string[] values = leaf.GetProperty("values").EnumerateArray().Select(e => e.GetString()!).ToArray();
string leafHash = leaf.GetProperty("leafHash").GetString()!;
byte[] abi = AbiEncode(types, values);
string computedLeafHash = Hex(Keccak256.Hash(Keccak256.Hash(abi)));
Check("leafHash = keccak256(keccak256(abi.encode(types, values)))", computedLeafHash == leafHash);

// 4. snapshotId = keccak256(abi.encode(uint32 businessDate, uint32 version)).
uint businessDate = manifest.GetProperty("businessDate").GetUInt32();
uint version = manifest.GetProperty("version").GetUInt32();
string snapshotId = manifest.GetProperty("snapshotId").GetString()!;
byte[] idInput = new byte[64];
BinaryPrimitives.WriteUInt32BigEndian(idInput.AsSpan(28, 4), businessDate);
BinaryPrimitives.WriteUInt32BigEndian(idInput.AsSpan(60, 4), version);
Check("snapshotId = keccak256(abi.encode(businessDate, version))", Hex(Keccak256.Hash(idInput)) == snapshotId);

// 5. Keccak-256 self check (empty input).
Check("keccak256('') known vector", Hex(Keccak256.Hash(Array.Empty<byte>())) == "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");

int failed = results.Count(r => !r.Ok);
Console.WriteLine(failed == 0 ? "DOTNET GOLDEN VECTORS: PASS" : $"DOTNET GOLDEN VECTORS: FAIL ({failed} failed)");
return failed == 0 ? 0 : 1;

static string Hex(byte[] bytes) => "0x" + Convert.ToHexString(bytes).ToLowerInvariant();

static string CanonicalJson(JsonElement el)
{
    switch (el.ValueKind)
    {
        case JsonValueKind.Null:
            return "null";
        case JsonValueKind.True:
            return "true";
        case JsonValueKind.False:
            return "false";
        case JsonValueKind.String:
            return EscapeString(el.GetString()!);
        case JsonValueKind.Number:
            if (el.TryGetInt64(out long intValue)) return intValue.ToString(CultureInfo.InvariantCulture);
            throw new InvalidOperationException("canonical JSON allows only safe integers");
        case JsonValueKind.Array:
            return "[" + string.Join(",", el.EnumerateArray().Select(CanonicalJson)) + "]";
        case JsonValueKind.Object:
            var props = el.EnumerateObject().OrderBy(p => p.Name, StringComparer.Ordinal);
            return "{" + string.Join(",", props.Select(p => EscapeString(p.Name) + ":" + CanonicalJson(p.Value))) + "}";
        default:
            throw new InvalidOperationException($"unsupported JSON kind {el.ValueKind}");
    }
}

static string EscapeString(string s)
{
    var sb = new StringBuilder(s.Length + 2);
    sb.Append('"');
    foreach (char c in s)
    {
        switch (c)
        {
            case '"': sb.Append("\\\""); break;
            case '\\': sb.Append("\\\\"); break;
            case '\b': sb.Append("\\b"); break;
            case '\f': sb.Append("\\f"); break;
            case '\n': sb.Append("\\n"); break;
            case '\r': sb.Append("\\r"); break;
            case '\t': sb.Append("\\t"); break;
            default:
                if (c < 0x20) sb.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                else sb.Append(c);
                break;
        }
    }
    sb.Append('"');
    return sb.ToString();
}

static byte[] AbiEncode(string[] types, string[] values)
{
    int n = types.Length;
    if (values.Length != n) throw new ArgumentException("types/values length mismatch");
    byte[][] head = new byte[n][];
    byte[][] tail = new byte[n][];
    int headSize = n * 32;
    int offset = headSize;

    for (int i = 0; i < n; i++)
    {
        string t = types[i];
        if (t == "bytes32")
        {
            byte[] b = Convert.FromHexString(values[i].StartsWith("0x") ? values[i][2..] : values[i]);
            if (b.Length != 32) throw new ArgumentException("bytes32 must be 32 bytes");
            head[i] = b;
        }
        else if (t == "uint256" || t == "uint32")
        {
            BigInteger v = BigInteger.Parse(values[i], CultureInfo.InvariantCulture);
            if (v.Sign < 0) throw new ArgumentException("negative integer");
            if (t == "uint32" && v > uint.MaxValue) throw new ArgumentException("uint32 overflow");
            if (v > (BigInteger.One << 256) - 1) throw new ArgumentException("uint256 overflow");
            head[i] = UintWord(v);
        }
        else if (t == "string")
        {
            byte[] utf8 = Encoding.UTF8.GetBytes(values[i]);
            head[i] = UintWord(new BigInteger(offset));
            int padded = ((utf8.Length + 31) / 32) * 32;
            byte[] part = new byte[32 + padded];
            UintWord(new BigInteger(utf8.Length)).CopyTo(part, 0);
            utf8.CopyTo(part, 32);
            tail[i] = part;
            offset += part.Length;
        }
        else
        {
            throw new ArgumentException($"unsupported ABI type {t}");
        }
    }

    using var ms = new MemoryStream();
    foreach (byte[] h in head) ms.Write(h);
    foreach (byte[]? t in tail) if (t != null) ms.Write(t);
    return ms.ToArray();
}

static byte[] UintWord(BigInteger value)
{
    byte[] word = new byte[32];
    BigInteger v = value;
    for (int i = 31; i >= 0; i--)
    {
        word[i] = (byte)(v & 0xff);
        v >>= 8;
    }
    return word;
}

internal static class Keccak256
{
    private static readonly ulong[] RC =
    {
        0x0000000000000001UL, 0x0000000000008082UL, 0x800000000000808aUL, 0x8000000080008000UL,
        0x000000000000808bUL, 0x0000000080000001UL, 0x8000000080008081UL, 0x8000000000008009UL,
        0x000000000000008aUL, 0x0000000000000088UL, 0x0000000080008009UL, 0x000000008000000aUL,
        0x000000008000808bUL, 0x800000000000008bUL, 0x8000000000008089UL, 0x8000000000008003UL,
        0x8000000000008002UL, 0x8000000000000080UL, 0x000000000000800aUL, 0x800000008000000aUL,
        0x8000000080008081UL, 0x8000000000008080UL, 0x0000000080000001UL, 0x8000000080008008UL
    };

    private static readonly int[] ROTC =
    {
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44
    };

    private static readonly int[] PILN =
    {
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1
    };

    private static ulong RotL(ulong x, int s) => (x << s) | (x >> (64 - s));

    private static void KeccakF(ulong[] st)
    {
        ulong[] bc = new ulong[5];
        for (int round = 0; round < 24; round++)
        {
            for (int i = 0; i < 5; i++) bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
            for (int i = 0; i < 5; i++)
            {
                ulong t = bc[(i + 4) % 5] ^ RotL(bc[(i + 1) % 5], 1);
                for (int j = 0; j < 25; j += 5) st[j + i] ^= t;
            }
            ulong t2 = st[1];
            for (int i = 0; i < 24; i++)
            {
                int j = PILN[i];
                bc[0] = st[j];
                st[j] = RotL(t2, ROTC[i]);
                t2 = bc[0];
            }
            for (int j = 0; j < 25; j += 5)
            {
                for (int i = 0; i < 5; i++) bc[i] = st[j + i];
                for (int i = 0; i < 5; i++) st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
            }
            st[0] ^= RC[round];
        }
    }

    public static byte[] Hash(byte[] input)
    {
        const int rate = 136; // 1088 bits for keccak-256
        ulong[] st = new ulong[25];
        int offset = 0;
        while (input.Length - offset >= rate)
        {
            for (int i = 0; i < rate / 8; i++)
                st[i] ^= BinaryPrimitives.ReadUInt64LittleEndian(input.AsSpan(offset + i * 8, 8));
            KeccakF(st);
            offset += rate;
        }
        byte[] block = new byte[rate];
        int rem = input.Length - offset;
        Array.Copy(input, offset, block, 0, rem);
        block[rem] ^= 0x01;          // Keccak padding (not SHA3 0x06)
        block[rate - 1] ^= 0x80;
        for (int i = 0; i < rate / 8; i++)
            st[i] ^= BinaryPrimitives.ReadUInt64LittleEndian(block.AsSpan(i * 8, 8));
        KeccakF(st);
        byte[] output = new byte[32];
        for (int i = 0; i < 4; i++)
            BinaryPrimitives.WriteUInt64LittleEndian(output.AsSpan(i * 8, 8), st[i]);
        return output;
    }
}
