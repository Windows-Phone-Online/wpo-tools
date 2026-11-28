using WPO.Core;

namespace WPO.Firmware;

public sealed record FirmwareReport(Int64 Length, String Sha256, Int32 VerifiedChunks, Int32 ChunkBytes,
    String Signer, String CertificateSha256, Boolean HostTrust, String[] ChainStatus);

public sealed record ExportedPartition(String Name, String Path, String Sha256);

public static class FirmwareFiles
{
    public static FirmwareReport Inspect(String path)
    {
        FactoryImageReport result = FactoryImage.Inspect(path);
        return new FirmwareReport(result.Length, result.Sha256, result.VerifiedChunks, result.ChunkBytes,
            result.Signer, result.CertificateSha256, result.WindowsTrust, result.ChainStatus);
    }

    public static PartitionTable ReadPrimaryGpt(String path)
    {
        using FileStream source = File.OpenRead(path);
        return PartitionTable.ReadPrimarySnapshot(source);
    }

    public static PartitionTable ReadFactoryLayout(String path)
    {
        using FactoryDisk disk = new FactoryDisk(path);
        return disk.Layout;
    }

    public static ExportedPartition Extract(String path, String partition, String output)
    {
        using FactoryDisk disk = new FactoryDisk(path);
        return new ExportedPartition(partition, Path.GetFullPath(output), disk.Extract(partition, output));
    }
}
