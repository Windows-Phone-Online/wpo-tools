using System.Runtime.Versioning;
using System.Security.Cryptography;
using WPO.Core;
using WPO.Devices.Lumia1520;
using WPO.Windows;

namespace WPO.Servicing;

public sealed record PartitionWriteResult(
    UInt32 DiskNumber,
    Guid DiskId,
    Partition Partition,
    Int64 Bytes,
    String Sha256,
    Boolean ReadBackVerified);

public static class LumiaBackup
{
    public static CaptureManifest Capture(String tool, DeviceLayout observation, String destination)
    {
        LumiaDevice.ValidateObservation(observation);
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("Live Lumia capture currently requires Windows and Microsoft THOR2.");
        }

        using DeviceSession session = DeviceSession.Open();
        return RecoveryTool.Backup(tool, observation, Lumia1520Board.Platform, Lumia1520Board.NormalUsbId, destination);
    }

    public static PartitionWriteResult WritePartition(
        String primaryGptPath,
        String partitionName,
        String imagePath,
        UInt32 usbDiskNumber)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Direct USB Mass Storage partition write currently requires Windows.");
        return WritePartitionWindows(primaryGptPath, partitionName, imagePath, usbDiskNumber);
    }

    [SupportedOSPlatform("windows")]
    private static PartitionWriteResult WritePartitionWindows(
        String primaryGptPath,
        String partitionName,
        String imagePath,
        UInt32 usbDiskNumber)
    {
        PartitionFileVerification expected = DiskCapture.VerifyPartition(primaryGptPath, partitionName, imagePath);
        UsbDisk disk = WindowsStorage.GetUsbDisks().SingleOrDefault(candidate => candidate.Number == usbDiskNumber)
            ?? throw new IOException($"Disk {usbDiskNumber} is not an eligible external USB disk.");

        using FileStream target = WindowsStorage.OpenReadWrite(disk);
        PartitionTable liveTable = PartitionTable.Read(target, disk.Length, disk.SectorSize);
        if (liveTable.DiskId != expected.DiskId)
            throw new InvalidDataException($"USB disk {usbDiskNumber} DiskId {liveTable.DiskId} does not match GPT snapshot {expected.DiskId}.");

        Partition livePart = liveTable.Partitions.SingleOrDefault(
                part => String.Equals(part.Name, expected.Partition.Name, StringComparison.OrdinalIgnoreCase))
            ?? throw new InvalidDataException($"Partition {expected.Partition.Name} was not found in live GPT.");
        if (livePart != expected.Partition)
            throw new InvalidDataException($"Live partition {livePart.Name} ({livePart.FirstSector}..{livePart.LastSector}) differs from snapshot.");

        Int64 byteOffset = checked(livePart.FirstSector * disk.SectorSize);
        Byte[] buffer = new Byte[4 * 1024 * 1024];

        target.Position = byteOffset;
        using (FileStream source = File.OpenRead(Path.GetFullPath(imagePath)))
        {
            Int64 remaining = expected.Bytes;
            while (remaining > 0)
            {
                Int32 chunk = (Int32)Math.Min(remaining, buffer.Length);
                source.ReadExactly(buffer.AsSpan(0, chunk));
                target.Write(buffer.AsSpan(0, chunk));
                remaining -= chunk;
            }
        }
        target.Flush(flushToDisk: true);

        // Read back from physical disk and verify SHA-256
        target.Position = byteOffset;
        using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        Int64 toVerify = expected.Bytes;
        while (toVerify > 0)
        {
            Int32 chunk = (Int32)Math.Min(toVerify, buffer.Length);
            target.ReadExactly(buffer.AsSpan(0, chunk));
            hash.AppendData(buffer, 0, chunk);
            toVerify -= chunk;
        }
        String actualSha = Convert.ToHexString(hash.GetHashAndReset());
        if (!String.Equals(actualSha, expected.Sha256, StringComparison.OrdinalIgnoreCase))
            throw new IOException($"Read-back SHA-256 mismatch after writing {livePart.Name}: expected {expected.Sha256}, read {actualSha}.");

        return new PartitionWriteResult(usbDiskNumber, liveTable.DiskId, livePart, expected.Bytes, actualSha, true);
    }
}
