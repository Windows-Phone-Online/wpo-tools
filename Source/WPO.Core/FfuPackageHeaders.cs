using System.Buffers.Binary;
using System.Text;
using System.Text.RegularExpressions;

namespace WPO.Core;

public sealed record FfuPackageHeaders(
    String FilePath,
    Int32 ChunkBytes,
    String PlatformId,
    UInt32 UpdateType,
    Byte[] SecurityHeader,
    Byte[] ImageHeader,
    Byte[] StoreHeader,
    Int64 HeaderBytes,
    Int64 PayloadBytes,
    Int64 TotalPayloadChunks,
    Int64 TotalFileBytes,
    String? ManifestFirmwareVersion)
{
    public Byte[] ReadCombinedHeaders()
    {
        Byte[] combined = new Byte[checked((Int32)HeaderBytes)];
        Buffer.BlockCopy(SecurityHeader, 0, combined, 0, SecurityHeader.Length);
        Buffer.BlockCopy(ImageHeader, 0, combined, SecurityHeader.Length, ImageHeader.Length);
        Buffer.BlockCopy(StoreHeader, 0, combined, SecurityHeader.Length + ImageHeader.Length, StoreHeader.Length);
        return combined;
    }

    public static FfuPackageHeaders Read(String path)
    {
        String fullPath = Path.GetFullPath(path);
        using FileStream stream = File.OpenRead(fullPath);
        return Read(stream, fullPath);
    }

    public static FfuPackageHeaders Read(FileStream stream, String filePath)
    {
        stream.Position = 0;
        Byte[] shortSec = new Byte[32];
        stream.ReadExactly(shortSec);

        UInt32 secStructSize = BinaryPrimitives.ReadUInt32LittleEndian(shortSec.AsSpan(0, 4));
        if (secStructSize != 32U || !shortSec.AsSpan(4, 12).SequenceEqual("SignedImage "u8))
        {
            throw new InvalidDataException("Expected a Lumia v1 signed FFU (SignedImage header).");
        }

        Int32 chunkKb = BinaryPrimitives.ReadInt32LittleEndian(shortSec.AsSpan(16, 4));
        Int32 chunkBytes = checked(chunkKb * 1024);
        if (chunkBytes is < 4096 or > 4 * 1024 * 1024)
        {
            throw new InvalidDataException($"Unsupported FFU chunk size {chunkBytes}.");
        }

        UInt32 catalogSize = BinaryPrimitives.ReadUInt32LittleEndian(shortSec.AsSpan(24, 4));
        UInt32 hashTableSize = BinaryPrimitives.ReadUInt32LittleEndian(shortSec.AsSpan(28, 4));
        Int64 secAligned = AlignUp(checked((Int64)secStructSize + catalogSize + hashTableSize), chunkBytes);
        if (secAligned <= 0 || secAligned > stream.Length)
        {
            throw new InvalidDataException("FFU security header exceeds file length.");
        }

        Byte[] securityHeader = new Byte[checked((Int32)secAligned)];
        stream.Position = 0;
        stream.ReadExactly(securityHeader);

        Byte[] shortImg = new Byte[28];
        stream.ReadExactly(shortImg);
        UInt32 imgStructSize = BinaryPrimitives.ReadUInt32LittleEndian(shortImg.AsSpan(0, 4));
        if (imgStructSize != 24U || !shortImg.AsSpan(4, 12).SequenceEqual("ImageFlash  "u8))
        {
            throw new InvalidDataException("Unsupported FFU ImageFlash header.");
        }

        UInt32 manifestSize = BinaryPrimitives.ReadUInt32LittleEndian(shortImg.AsSpan(16, 4));
        Int64 imgAligned = AlignUp(checked((Int64)imgStructSize + manifestSize), chunkBytes);
        if (imgAligned <= 0 || secAligned + imgAligned > stream.Length)
        {
            throw new InvalidDataException("FFU image header exceeds file length.");
        }

        Byte[] imageHeader = new Byte[checked((Int32)imgAligned)];
        stream.Position = secAligned;
        stream.ReadExactly(imageHeader);

        String manifestText = Encoding.ASCII.GetString(imageHeader, checked((Int32)imgStructSize), checked((Int32)manifestSize));
        String? manifestFw = TryExtractManifestSetting(manifestText, "FirmwareVersion")
            ?? TryExtractManifestSetting(manifestText, "OSVersion");

        Byte[] shortStore = new Byte[248];
        stream.ReadExactly(shortStore);
        UInt32 updateType = BinaryPrimitives.ReadUInt32LittleEndian(shortStore.AsSpan(0, 4));
        String platformId = Encoding.ASCII.GetString(shortStore, 12, 192).TrimEnd('\0', ' ');
        Int32 writeDescriptorCount = BinaryPrimitives.ReadInt32LittleEndian(shortStore.AsSpan(208, 4));
        UInt32 writeDescriptorLength = BinaryPrimitives.ReadUInt32LittleEndian(shortStore.AsSpan(212, 4));
        UInt32 validateDescriptorLength = BinaryPrimitives.ReadUInt32LittleEndian(shortStore.AsSpan(220, 4));

        Int64 storeAligned = AlignUp(checked(248L + writeDescriptorLength + validateDescriptorLength), chunkBytes);
        if (storeAligned <= 0 || secAligned + imgAligned + storeAligned > stream.Length)
        {
            throw new InvalidDataException("FFU store header exceeds file length.");
        }

        Byte[] storeHeader = new Byte[checked((Int32)storeAligned)];
        stream.Position = secAligned + imgAligned;
        stream.ReadExactly(storeHeader);

        Int64 totalPayloadChunks = CountWriteDescriptorChunks(
            storeHeader,
            checked((Int32)(248U + validateDescriptorLength)),
            writeDescriptorCount,
            checked((Int32)writeDescriptorLength));

        Int64 headerBytes = checked(secAligned + imgAligned + storeAligned);
        Int64 payloadBytes = checked(totalPayloadChunks * chunkBytes);
        Int64 expectedTotal = checked(headerBytes + payloadBytes);
        if (expectedTotal != stream.Length)
        {
            throw new InvalidDataException(
                $"FFU total size mismatch: expected {expectedTotal:N0} bytes (header {headerBytes:N0} + payload {payloadBytes:N0}), actual {stream.Length:N0}.");
        }

        return new FfuPackageHeaders(
            filePath,
            chunkBytes,
            platformId,
            updateType,
            securityHeader,
            imageHeader,
            storeHeader,
            headerBytes,
            payloadBytes,
            totalPayloadChunks,
            stream.Length,
            manifestFw);
    }

    private static Int64 CountWriteDescriptorChunks(
        Byte[] storeHeader,
        Int32 tableOffset,
        Int32 descriptorCount,
        Int32 tableLength)
    {
        if (descriptorCount < 0 || tableOffset + tableLength > storeHeader.Length)
        {
            throw new InvalidDataException("Invalid FFU write descriptor table bounds.");
        }

        Int32 pos = tableOffset;
        Int32 end = tableOffset + tableLength;
        Int64 chunks = 0;
        for (Int32 index = 0; index < descriptorCount; index++)
        {
            if (pos + 8 > end)
            {
                throw new InvalidDataException("Truncated FFU write descriptor.");
            }
            UInt32 locationCount = BinaryPrimitives.ReadUInt32LittleEndian(storeHeader.AsSpan(pos, 4));
            UInt32 chunkCount = BinaryPrimitives.ReadUInt32LittleEndian(storeHeader.AsSpan(pos + 4, 4));
            Int64 advance = checked(8L + (Int64)locationCount * 8L);
            if (pos + advance > end)
            {
                throw new InvalidDataException("FFU write descriptor locations exceed table length.");
            }
            pos = checked((Int32)(pos + advance));
            chunks = checked(chunks + chunkCount);
        }

        return chunks;
    }

    private static String? TryExtractManifestSetting(String manifest, String key)
    {
        Match match = Regex.Match(manifest, @"(?im)^[ \t]*" + Regex.Escape(key) + @"[ \t]*=[ \t]*([^\r\n]+)$");
        return match.Success ? match.Groups[1].Value.Trim() : null;
    }

    private static Int64 AlignUp(Int64 value, Int32 unit) =>
        checked((value + unit - 1L) / unit * unit);
}
