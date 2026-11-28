using System.Security.Cryptography;
using System.Text.Json;

namespace WPO.Core;

public sealed record DeviceLayout(String Model, String ProductCode, Partition[] Partitions);
public sealed record PartitionFileVerification(Guid DiskId, Partition Partition, Int64 Bytes, String Sha256, Boolean? ExpectedHashMatched);
public sealed record CaptureManifest(Int32 Format, DateTimeOffset CapturedUtc, DeviceLayout Device,
    PartitionTable Disk, String Sha256);

public static class DiskCapture
{
    public static JsonSerializerOptions Json { get; } = new JsonSerializerOptions
    {
        WriteIndented = true,
        RespectRequiredConstructorParameters = true,
        RespectNullableAnnotations = true
    };

    public static CaptureManifest Create(Stream source, Int64 size, Int32 sector, DeviceLayout device, String output)
    {
        PartitionTable table = PartitionTable.Read(source, size, sector);
        if (!SameLayout(device.Partitions, table.Partitions))
            throw new InvalidDataException("The source GPT differs from the handset observation.");
        String destination = Path.GetFullPath(output);
        if (Directory.Exists(destination) || File.Exists(destination)) throw new IOException("Destination already exists.");
        String parent = Path.GetDirectoryName(destination) ?? throw new IOException("Choose a capture directory below the volume root.");
        Directory.CreateDirectory(parent);
        DriveInfo volume = new DriveInfo(Path.GetPathRoot(parent) ?? throw new IOException("Missing destination root."));
        if (volume.AvailableFreeSpace < size + 1024L * 1024)
            throw new IOException($"The destination needs {size:N0} bytes plus space for the manifest.");
        String stage = destination + "." + Guid.NewGuid().ToString("N") + ".partial";
        Directory.CreateDirectory(stage);
        try
        {
            String digest;
            using (FileStream image = new FileStream(Path.Combine(stage, "disk.img"), FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                source.Position = 0;
                digest = Transfer(source, size, image);
                image.Flush(true);
            }
            source.Position = 0;
            if (Transfer(source, size) != digest) throw new IOException("The source changed between reads.");
            CaptureManifest manifest = new CaptureManifest(1, DateTimeOffset.UtcNow, device, table, digest);
            File.WriteAllText(Path.Combine(stage, "capture.json"), JsonSerializer.Serialize(manifest, Json));
            Verify(stage);
            Directory.Move(stage, destination);
            return manifest;
        }
        finally
        {
            if (Directory.Exists(stage))
            {
                File.Delete(Path.Combine(stage, "disk.img"));
                File.Delete(Path.Combine(stage, "capture.json"));
                Directory.Delete(stage);
            }
        }
    }

    public static CaptureManifest Verify(String directory)
    {
        using FileStream image = File.OpenRead(Path.Combine(directory, "disk.img"));
        return Verify(directory, image);
    }

    private static CaptureManifest Verify(String directory, FileStream image)
    {
        String json = File.ReadAllText(Path.Combine(directory, "capture.json"));
        CaptureManifest manifest = JsonSerializer.Deserialize<CaptureManifest>(json, Json) ?? throw new InvalidDataException("Missing manifest.");
        if (manifest.Format != 1 || image.Length != manifest.Disk.Length) throw new InvalidDataException("Invalid capture format or length.");
        PartitionTable table = PartitionTable.Read(image, image.Length, manifest.Disk.SectorSize);
        if (table.DiskId != manifest.Disk.DiskId || !SameLayout(table.Partitions, manifest.Disk.Partitions) ||
            !SameLayout(table.Partitions, manifest.Device.Partitions))
            throw new InvalidDataException("Saved GPT differs from capture manifest.");
        image.Position = 0;
        if (Transfer(image, image.Length) != manifest.Sha256) throw new InvalidDataException("Image digest mismatch.");
        return manifest;
    }

    public static PartitionFileVerification VerifyPartition(String primaryGpt, String name, String path, String? expectedSha256 = null)
    {
        if (expectedSha256 != null && (expectedSha256.Length != 64 || !expectedSha256.All(Uri.IsHexDigit)))
            throw new InvalidDataException("Expected SHA-256 must contain 64 hexadecimal digits.");
        using FileStream snapshot = File.OpenRead(primaryGpt);
        PartitionTable table = PartitionTable.ReadPrimarySnapshot(snapshot);
        Partition part = table.FindPartition(name);
        Int64 bytes = checked((part.LastSector - part.FirstSector + 1) * table.SectorSize);
        using FileStream image = File.OpenRead(path);
        if (image.Length != bytes) throw new InvalidDataException($"The GPT specifies {bytes} bytes for {part.Name}. The image has {image.Length} bytes.");
        String digest = Transfer(image, bytes);
        if (expectedSha256 != null && !String.Equals(digest, expectedSha256, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException($"The recorded digest differs from the image SHA-256 {digest}.");
        return new PartitionFileVerification(table.DiskId, part, bytes, digest, expectedSha256 == null ? null : true);
    }

    public static String Extract(String directory, String name, String destination)
    {
        using FileStream image = File.OpenRead(Path.Combine(directory, "disk.img"));
        CaptureManifest manifest = Verify(directory, image);
        Partition part = manifest.Disk.FindPartition(name);
        image.Position = checked(part.FirstSector * manifest.Disk.SectorSize);
        String stage = Path.GetFullPath(destination) + "." + Guid.NewGuid().ToString("N") + ".partial";
        try
        {
            String hash;
            using (FileStream file = new FileStream(stage, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                hash = Transfer(image, checked((part.LastSector - part.FirstSector + 1) * manifest.Disk.SectorSize), file);
                file.Flush(true);
            }
            File.Move(stage, destination);
            return hash;
        }
        finally { File.Delete(stage); }
    }

    private static Boolean SameLayout(Partition[] left, Partition[] right) =>
        left.OrderBy(p => p.FirstSector).SequenceEqual(right.OrderBy(p => p.FirstSector));

    private static String Transfer(Stream source, Int64 remaining, Stream? destination = null)
    {
        using IncrementalHash digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        Byte[] buffer = new Byte[4 * 1024 * 1024];
        while (remaining > 0)
        {
            Int32 length = (Int32)Math.Min(remaining, buffer.Length);
            source.ReadExactly(buffer, 0, length);
            digest.AppendData(buffer, 0, length);
            destination?.Write(buffer, 0, length);
            remaining -= length;
        }
        return Convert.ToHexString(digest.GetHashAndReset());
    }
}

