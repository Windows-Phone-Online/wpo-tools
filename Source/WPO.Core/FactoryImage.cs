using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace WPO.Core;

public sealed record FactoryImageReport(Int64 Length, String Sha256, Int32 VerifiedChunks, Int32 ChunkBytes,
    String Signer, String CertificateSha256, Boolean WindowsTrust, String[] ChainStatus);

public static class FactoryImage
{
    // Lumia v1 FFU uses a PKCS#7 catalog over a SHA-256 chunk table.
    public static FactoryImageReport Inspect(String path)
    {
        using FileStream source = File.OpenRead(path);
        return Inspect(source);
    }

    internal static FactoryImageReport Inspect(FileStream source)
    {
        source.Position = 0;
        using BinaryReader input = new BinaryReader(source, Encoding.ASCII, true);
        if (input.ReadInt32() != 32 || !input.ReadBytes(12).AsSpan().SequenceEqual("SignedImage "u8))
            throw new InvalidDataException("Expected a Lumia v1 signed FFU.");
        Int32 chunk = checked(input.ReadInt32() * 1024);
        if (chunk is < 4096 or > 4 * 1024 * 1024 || input.ReadUInt32() != 0x800C)
            throw new InvalidDataException("Unsupported FFU chunk size or hash algorithm.");
        Int32 catalogSize = input.ReadInt32();
        Int32 hashesSize = input.ReadInt32();
        if (catalogSize is <= 0 or > 1024 * 1024 || hashesSize is <= 0 or > 64 * 1024 * 1024 || hashesSize % 32 != 0)
            throw new InvalidDataException("Invalid FFU security header lengths.");
        Byte[] catalog = new Byte[catalogSize];
        Byte[] hashes = new Byte[hashesSize];
        source.ReadExactly(catalog);
        source.ReadExactly(hashes);
        SignedCms signature = new SignedCms();
        signature.Decode(catalog);
        signature.CheckSignature(verifySignatureOnly: true);
        if (signature.ContentInfo.ContentType.Value != "1.3.6.1.4.1.311.10.1" || signature.SignerInfos.Count != 1)
            throw new InvalidDataException("Expected one catalog signer.");
        CheckCatalog(signature.ContentInfo.Content, hashes);

        source.Position = (source.Position + chunk - 1) / chunk * chunk;
        Int32 count = hashes.Length / 32;
        if (source.Length - source.Position != (Int64)count * chunk) throw new InvalidDataException("FFU size differs from chunk table.");
        Byte[] buffer = new Byte[chunk];
        Span<Byte> digest = stackalloc Byte[32];
        for (Int32 index = 0; index < count; index++)
        {
            source.ReadExactly(buffer);
            SHA256.HashData(buffer, digest);
            if (!digest.SequenceEqual(hashes.AsSpan(index * 32, 32)))
                throw new InvalidDataException($"FFU chunk {index} failed its signed digest.");
        }

        X509Certificate2 signer = signature.SignerInfos[0].Certificate ?? throw new InvalidDataException("Missing signer certificate.");
        using X509Chain chain = new X509Chain();
        chain.ChainPolicy.ExtraStore.AddRange(signature.Certificates);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.Offline;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        Boolean trusted = chain.Build(signer);
        source.Position = 0;
        return new FactoryImageReport(source.Length, Convert.ToHexString(SHA256.HashData(source)), count, chunk,
            signer.Subject, signer.GetCertHashString(HashAlgorithmName.SHA256), trusted,
            chain.ChainStatus.Select(s => s.Status.ToString()).ToArray());
    }

    private static void CheckCatalog(Byte[] content, Byte[] hashes)
    {
        AsnReader ctl = new AsnReader(content, AsnEncodingRules.BER).ReadSequence();
        ctl.ReadSequence();    // Usage identifiers
        ctl.ReadOctetString(); // List identifier
        ctl.ReadUtcTime();
        ctl.ReadSequence();    // Catalog subject algorithm
        AsnReader entries = ctl.ReadSequence();
        AsnReader entry = entries.ReadSequence();
        entries.ThrowIfNotEmpty();
        if (Encoding.Unicode.GetString(entry.ReadOctetString()) != "HashTable.blob\0")
            throw new InvalidDataException("Unexpected catalog member.");
        AsnReader attributes = entry.ReadSetOf(true);
        while (attributes.HasData)
        {
            AsnReader attribute = attributes.ReadSequence();
            if (attribute.ReadObjectIdentifier() != "1.3.6.1.4.1.311.2.1.4") continue;
            AsnReader indirect = attribute.ReadSetOf(true).ReadSequence();
            indirect.ReadSequence();
            AsnReader digest = indirect.ReadSequence();
            if (digest.ReadSequence().ReadObjectIdentifier() != "1.3.14.3.2.26" ||
                !digest.ReadOctetString().AsSpan().SequenceEqual(SHA1.HashData(hashes)))
                throw new InvalidDataException("Chunk table differs from the signed catalog member.");
            return;
        }
        throw new InvalidDataException("No signed chunk-table digest in catalog.");
    }
}

