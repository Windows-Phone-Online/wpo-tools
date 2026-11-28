using System.Buffers.Binary;
using System.IO.Compression;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Text;

namespace WPO.Boot;

public sealed record UefiBsNvReport(
    String Path,
    Int32 Bytes,
    String Sha256,
    Boolean SecureBootDisabled,
    Boolean CurrentPolicyShadowed);

public static class UefiBsNvShadow
{
    public const Int32 ExpectedPartitionBytes = 262144;
    private const Int32 Var2PrimaryOffset = 0x010400;
    private const Int32 Var2MirrorOffset = 0x020400;
    private const Int32 CompressedHeaderBytes = 37;

    private static ReadOnlySpan<Byte> MsSecureBootPolicyGuidBytes =>
    [
        0xBD, 0x9A, 0xFA, 0x77, 0x59, 0x03, 0x32, 0x4D,
        0xBD, 0x60, 0x28, 0xF4, 0xE7, 0x8F, 0x78, 0x4B
    ];

    private static ReadOnlySpan<Byte> EfiGlobalVariableGuidBytes =>
    [
        0x61, 0xDF, 0xE4, 0x8B, 0xCA, 0x93, 0xD2, 0x11,
        0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C
    ];

    public static Byte[] ExtractBaseSbPartitionFromWpInternals(String wpInternalsExecutablePath)
    {
        String full = Path.GetFullPath(wpInternalsExecutablePath);
        String? dir = Path.GetDirectoryName(full);
        String dllCandidate = String.IsNullOrEmpty(dir)
            ? full
            : Path.Combine(dir, Path.GetFileNameWithoutExtension(full) + ".dll");
        String assemblyPath = File.Exists(dllCandidate) ? dllCandidate : full;

        using FileStream fs = File.OpenRead(assemblyPath);
        using PEReader pe = new PEReader(fs);
        if (!pe.HasMetadata)
            throw new InvalidDataException($"'{assemblyPath}' does not contain .NET metadata.");

        MetadataReader mr = pe.GetMetadataReader();
        PEMemoryBlock resDir = pe.GetSectionData(pe.PEHeaders.CorHeader!.ResourcesDirectory.RelativeVirtualAddress);
        ReadOnlySpan<Byte> resSpan = resDir.GetContent().AsSpan();

        foreach (ManifestResourceHandle handle in mr.ManifestResources)
        {
            ManifestResource resource = mr.GetManifestResource(handle);
            String name = mr.GetString(resource.Name);
            if (!String.Equals(name, "WPinternals.SB", StringComparison.Ordinal) &&
                !String.Equals(name, "WPinternals.Assets.SB", StringComparison.Ordinal))
            {
                continue;
            }

            Int32 offset = checked((Int32)resource.Offset);
            Int32 len = BinaryPrimitives.ReadInt32LittleEndian(resSpan[offset..]);
            ReadOnlySpan<Byte> compressed = resSpan.Slice(offset + 4, len);
            return DecompressWpInternalsPartition(compressed);
        }

        throw new InvalidDataException($"Embedded WPinternals.SB resource was not found in '{assemblyPath}'.");
    }

    public static Byte[] DecompressWpInternalsPartition(ReadOnlySpan<Byte> compressed)
    {
        ReadOnlySpan<Byte> magic =
        [
            0xFF, (Byte)'C', (Byte)'o', (Byte)'m', (Byte)'p', (Byte)'r', (Byte)'e', (Byte)'s',
            (Byte)'s', (Byte)'e', (Byte)'d', (Byte)'P', (Byte)'a', (Byte)'r', (Byte)'t', (Byte)'i',
            (Byte)'t', (Byte)'i', (Byte)'o', (Byte)'n', 0x00
        ];
        if (compressed.Length <= CompressedHeaderBytes || !compressed[..magic.Length].SequenceEqual(magic))
            throw new InvalidDataException("Invalid WPInternals CompressedPartition header.");

        Int32 headerSize = BinaryPrimitives.ReadInt32LittleEndian(compressed[25..]);
        UInt64 uncompressedLen = BinaryPrimitives.ReadUInt64LittleEndian(compressed[29..]);
        if (headerSize < CompressedHeaderBytes || headerSize >= compressed.Length || uncompressedLen != ExpectedPartitionBytes)
            throw new InvalidDataException($"Unexpected WPInternals SB partition metadata (header={headerSize}, len={uncompressedLen}).");

        using MemoryStream input = new MemoryStream(compressed[headerSize..].ToArray());
        using GZipStream gz = new GZipStream(input, CompressionMode.Decompress);
        using MemoryStream output = new MemoryStream(ExpectedPartitionBytes);
        gz.CopyTo(output);
        Byte[] raw = output.ToArray();
        if (raw.Length != ExpectedPartitionBytes)
            throw new InvalidDataException($"Decompressed SB partition length {raw.Length} != {ExpectedPartitionBytes}.");
        return raw;
    }

    public static Byte[] AppendCurrentPolicyShadow(ReadOnlySpan<Byte> baseSbPartition)
    {
        if (baseSbPartition.Length != ExpectedPartitionBytes)
            throw new InvalidDataException($"Expected {ExpectedPartitionBytes}-byte UEFI_BS_NV image (got {baseSbPartition.Length}).");

        Byte[] patched = baseSbPartition.ToArray();
        PatchVar2Table(patched.AsSpan(Var2PrimaryOffset, 0xFC00));
        PatchVar2Table(patched.AsSpan(Var2MirrorOffset, 0xFC00));
        return patched;
    }

    public static UefiBsNvReport StageCurrentPolicyShadow(String wpInternalsExecutablePath, String destinationPath)
    {
        Byte[] baseSb = ExtractBaseSbPartitionFromWpInternals(wpInternalsExecutablePath);
        Byte[] shadowed = AppendCurrentPolicyShadow(baseSb);
        String output = Path.GetFullPath(destinationPath);
        String? parent = Path.GetDirectoryName(output);
        if (!String.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
        File.WriteAllBytes(output, shadowed);
        UefiBsNvReport report = Inspect(output);
        if (!report.SecureBootDisabled || !report.CurrentPolicyShadowed)
            throw new InvalidDataException($"Staged UEFI_BS_NV shadow failed verification: {report}");
        return report;
    }

    public static UefiBsNvReport Inspect(String nvImagePath)
    {
        String full = Path.GetFullPath(nvImagePath);
        Byte[] image = File.ReadAllBytes(full);
        Boolean primarySb = HasVar2Entry(image.AsSpan(Var2PrimaryOffset, 0xFC00), EfiGlobalVariableGuidBytes, "SecureBoot", [0x00]);
        Boolean mirrorSb = HasVar2Entry(image.AsSpan(Var2MirrorOffset, 0xFC00), EfiGlobalVariableGuidBytes, "SecureBoot", [0x00]);
        Boolean primaryCp = HasVar2Entry(image.AsSpan(Var2PrimaryOffset, 0xFC00), MsSecureBootPolicyGuidBytes, "CurrentPolicy", [0x00]);
        Boolean mirrorCp = HasVar2Entry(image.AsSpan(Var2MirrorOffset, 0xFC00), MsSecureBootPolicyGuidBytes, "CurrentPolicy", [0x00]);

        return new UefiBsNvReport(
            full,
            image.Length,
            Convert.ToHexString(SHA256.HashData(image)),
            primarySb && mirrorSb,
            primaryCp && mirrorCp);
    }

    private static void PatchVar2Table(Span<Byte> var2)
    {
        if (!var2[..4].SequenceEqual("VAR2"u8))
            throw new InvalidDataException("Expected Qualcomm VAR2 header in UEFI_BS_NV.");
        UInt32 usedSize = BinaryPrimitives.ReadUInt32LittleEndian(var2[8..]);
        UInt32 maxSize = BinaryPrimitives.ReadUInt32LittleEndian(var2[12..]);
        UInt32 attributes = BinaryPrimitives.ReadUInt32LittleEndian(var2[16..]);
        if (attributes != 3U)
            throw new InvalidDataException($"Expected VAR2 table attributes 0x00000003 (got 0x{attributes:X8}).");
        if (usedSize < 0x14U || usedSize > maxSize || usedSize > (UInt32)var2.Length)
            throw new InvalidDataException($"Invalid VAR2 used size 0x{usedSize:X}.");

        if (HasVar2Entry(var2, MsSecureBootPolicyGuidBytes, "CurrentPolicy", [0x00]))
            return;

        // Build 1-byte CurrentPolicy = 0x00 entry (triggers BlSecureBootLoadPolicy DataSize <= 1 bypass
        // in unmodified Microsoft-signed bootarm.efi when SecureBoot == 0).
        // VAR2 entry format: [u32 entrySize][u32 dataSize][u16 nameBytes][UTF-16LE name + NUL][align4][data][align4]
        Byte[] nameBytes = Encoding.Unicode.GetBytes("CurrentPolicy\0");
        Int32 dataOffset = Align4(10 + nameBytes.Length); // 10 + 28 = 38 -> 40 (0x28)
        Int32 entrySize = Align4(dataOffset + 1);          // 40 + 1 = 41 -> 44 (0x2C)
        Byte[] entry = new Byte[entrySize];
        BinaryPrimitives.WriteUInt32LittleEndian(entry.AsSpan(0), (UInt32)entrySize);
        BinaryPrimitives.WriteUInt32LittleEndian(entry.AsSpan(4), 1U);
        BinaryPrimitives.WriteUInt16LittleEndian(entry.AsSpan(8), (UInt16)nameBytes.Length);
        nameBytes.CopyTo(entry.AsSpan(10));
        entry[dataOffset] = 0x00;

        // Locate existing MsSecureBootPolicyGuid bucket and splice the entry at its end, shifting any trailing buckets.
        Int32 cursor = 0x14;
        Int32 targetBucketStart = -1;
        UInt32 targetBucketSize = 0U;
        while (cursor < (Int32)usedSize)
        {
            UInt32 bucketSize = BinaryPrimitives.ReadUInt32LittleEndian(var2[cursor..]);
            if (bucketSize < 20U || cursor + (Int32)bucketSize > (Int32)usedSize)
                throw new InvalidDataException($"Corrupt VAR2 GUID bucket at 0x{cursor:X}.");
            if (var2.Slice(cursor + 4, 16).SequenceEqual(MsSecureBootPolicyGuidBytes))
            {
                targetBucketStart = cursor;
                targetBucketSize = bucketSize;
                break;
            }
            cursor += (Int32)bucketSize;
        }

        if (targetBucketStart < 0)
            throw new InvalidDataException("Expected Microsoft Secure Boot Policy GUID bucket (77fa9abd-...) in WPinternals.SB.");

        Int32 newUsedSize = checked((Int32)usedSize + entrySize);
        if (newUsedSize > (Int32)maxSize || newUsedSize > var2.Length)
            throw new InvalidDataException("VAR2 table has insufficient space for CurrentPolicy shadow entry.");

        Int32 insertPos = targetBucketStart + (Int32)targetBucketSize;
        Int32 trailingBytes = (Int32)usedSize - insertPos;
        if (trailingBytes > 0)
        {
            var2.Slice(insertPos, trailingBytes).CopyTo(var2.Slice(insertPos + entrySize, trailingBytes));
        }

        entry.CopyTo(var2.Slice(insertPos, entrySize));
        BinaryPrimitives.WriteUInt32LittleEndian(var2[targetBucketStart..], targetBucketSize + (UInt32)entrySize);
        BinaryPrimitives.WriteUInt32LittleEndian(var2[8..], (UInt32)newUsedSize);
    }

    private static Boolean HasVar2Entry(
        ReadOnlySpan<Byte> var2,
        ReadOnlySpan<Byte> targetGuid,
        String targetName,
        ReadOnlySpan<Byte> expectedData)
    {
        if (var2.Length < 0x14 || !var2[..4].SequenceEqual("VAR2"u8))
            return false;
        UInt32 usedSize = BinaryPrimitives.ReadUInt32LittleEndian(var2[8..]);
        if (usedSize < 0x14U || usedSize > (UInt32)var2.Length)
            return false;

        Byte[] expectedNameBytes = Encoding.Unicode.GetBytes(targetName + "\0");
        Int32 cursor = 0x14;
        while (cursor < (Int32)usedSize)
        {
            UInt32 bucketSize = BinaryPrimitives.ReadUInt32LittleEndian(var2[cursor..]);
            if (bucketSize < 20U || cursor + (Int32)bucketSize > (Int32)usedSize)
                return false;

            if (var2.Slice(cursor + 4, 16).SequenceEqual(targetGuid))
            {
                Int32 entryPos = cursor + 20;
                Int32 bucketEnd = cursor + (Int32)bucketSize;
                while (entryPos + 10 <= bucketEnd)
                {
                    // Note: WPinternals.SB sets bit 8 (0x0100) on SecureBoot's low header word to prevent GetNextVariableName loops;
                    // the low byte holds the entry size for compact entries (< 256 bytes).
                    UInt32 rawSizeWord = BinaryPrimitives.ReadUInt32LittleEndian(var2[entryPos..]);
                    Int32 entrySize = (Int32)(rawSizeWord & 0x00FFU);
                    if (entrySize < 10 || entryPos + entrySize > bucketEnd)
                        return false;

                    UInt32 dataSize = BinaryPrimitives.ReadUInt32LittleEndian(var2[(entryPos + 4)..]);
                    UInt16 nameLen = BinaryPrimitives.ReadUInt16LittleEndian(var2[(entryPos + 8)..]);
                    Int32 dataOff = Align4(10 + nameLen);
                    if (10 + nameLen <= entrySize &&
                        dataOff + (Int32)dataSize <= entrySize &&
                        nameLen == expectedNameBytes.Length &&
                        var2.Slice(entryPos + 10, nameLen).SequenceEqual(expectedNameBytes) &&
                        dataSize == (UInt32)expectedData.Length &&
                        var2.Slice(entryPos + dataOff, (Int32)dataSize).SequenceEqual(expectedData))
                    {
                        return true;
                    }

                    entryPos += entrySize;
                }
            }

            cursor += (Int32)bucketSize;
        }

        return false;
    }

    private static Int32 Align4(Int32 value) => (value + 3) & ~3;
}
