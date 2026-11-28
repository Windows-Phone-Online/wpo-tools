using System.Buffers.Binary;
using System.IO.Compression;
using System.IO.Hashing;
using System.Security.Cryptography;
using System.Text;

namespace WPO.Firmware;

public sealed record RegistryValueMatch(Int32 LineNumber, String[] RawLines);

public sealed record RegistrySectionMatch(String Key, Int32 LineNumber, RegistryValueMatch[] Values);

public sealed record RegistrySearchReport(String SourcePath, Boolean GzipCompressed, Int64 SourceBytes,
    String SourceSha256, Int32 ExpandedBytes, String ExpandedSha256, RegistrySectionMatch[] Sections);

public static class RegistryFiles
{
    private const Int32 MaximumBytes = 16 * 1024 * 1024;
    private static readonly UnicodeEncoding Encoding = new UnicodeEncoding(false, false, true);

    public static RegistrySearchReport Search(String path, String searchText)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(searchText);
        String sourcePath = Path.GetFullPath(path);
        using FileStream file = File.OpenRead(sourcePath);
        if (file.Length > MaximumBytes) throw new InvalidDataException("Registry input exceeds the 16 MiB limit.");
        Byte[] stored = new Byte[checked((Int32)file.Length)];
        file.ReadExactly(stored);
        Boolean gzip = stored.Length >= 2 && stored[0] == 0x1F && stored[1] == 0x8B;
        Byte[] expanded = gzip ? Expand(stored) : stored;
        if (expanded.Length < 2 || expanded[0] != 0xFF || expanded[1] != 0xFE)
            throw new InvalidDataException("Expected a UTF-16LE registry export with a byte order mark.");

        String content;
        try { content = Encoding.GetString(expanded, 2, expanded.Length - 2); }
        catch (DecoderFallbackException error) { throw new InvalidDataException("Invalid UTF-16LE registry export.", error); }
        if (content.Contains('\0')) throw new InvalidDataException("Unexpected NUL in registry text.");

        String sourceHash = Convert.ToHexString(SHA256.HashData(stored));
        String expandedHash = gzip ? Convert.ToHexString(SHA256.HashData(expanded)) : sourceHash;
        return new RegistrySearchReport(sourcePath, gzip, stored.Length, sourceHash, expanded.Length,
            expandedHash, FindSections(content, searchText));
    }

    private static Byte[] Expand(Byte[] stored)
    {
        if (stored.Length < 18) throw new InvalidDataException("Incomplete gzip header or trailer.");
        using MemoryStream source = new MemoryStream(stored, false);
        using GZipStream gzip = new GZipStream(source, CompressionMode.Decompress);
        using MemoryStream output = new MemoryStream();
        Byte[] buffer = new Byte[64 * 1024];
        Int32 count;
        while ((count = gzip.Read(buffer)) > 0)
        {
            if (output.Length + count > MaximumBytes)
                throw new InvalidDataException("Expanded registry exceeds the 16 MiB limit.");
            output.Write(buffer, 0, count);
        }

        Byte[] expanded = output.ToArray();
        UInt32 expectedCrc = BinaryPrimitives.ReadUInt32LittleEndian(stored.AsSpan(stored.Length - 8));
        UInt32 expectedLength = BinaryPrimitives.ReadUInt32LittleEndian(stored.AsSpan(stored.Length - 4));
        if (expectedLength != expanded.Length || expectedCrc != Crc32.HashToUInt32(expanded))
            throw new InvalidDataException("The single-member gzip trailer does not match the registry bytes.");
        return expanded;
    }

    private static RegistrySectionMatch[] FindSections(String content, String searchText)
    {
        using StringReader reader = new StringReader(content);
        if (reader.ReadLine() != "Windows Registry Editor Version 5.00")
            throw new InvalidDataException("Expected a Windows Registry Editor Version 5.00 export.");

        List<RegistrySectionMatch> matches = new List<RegistrySectionMatch>();
        List<RegistryValueMatch> values = new List<RegistryValueMatch>();
        Int32 lineNumber = 1;
        Int32 keyLine = 0;
        String? key = null;
        Boolean keyMatches = false;
        String? line;
        while ((line = reader.ReadLine()) != null)
        {
            lineNumber++;
            String trimmed = line.Trim();
            if (trimmed.Length == 0 || trimmed.StartsWith(';')) continue;
            if (trimmed.StartsWith('['))
            {
                if (trimmed.Length < 3 || !trimmed.EndsWith(']'))
                    throw new InvalidDataException($"Malformed section at line {lineNumber}.");
                FinishSection();
                key = trimmed[1..^1];
                keyLine = lineNumber;
                keyMatches = key.Contains(searchText, StringComparison.OrdinalIgnoreCase);
                continue;
            }

            if (key == null || !(trimmed.StartsWith('"') || trimmed.StartsWith("@=", StringComparison.Ordinal)))
                throw new InvalidDataException($"Expected a registry value at line {lineNumber}.");
            Int32 start = lineNumber;
            List<String> raw = new List<String> { line };
            while (raw[^1].TrimEnd().EndsWith('\\'))
            {
                raw.Add(reader.ReadLine() ?? throw new InvalidDataException($"Incomplete continuation at line {lineNumber}."));
                lineNumber++;
            }
            if (keyMatches || raw.Any(part => part.Contains(searchText, StringComparison.OrdinalIgnoreCase)))
                values.Add(new RegistryValueMatch(start, raw.ToArray()));
        }
        FinishSection();
        return matches.ToArray();

        void FinishSection()
        {
            if (key != null && (keyMatches || values.Count > 0))
                matches.Add(new RegistrySectionMatch(key, keyLine, values.ToArray()));
            values.Clear();
        }
    }
}
