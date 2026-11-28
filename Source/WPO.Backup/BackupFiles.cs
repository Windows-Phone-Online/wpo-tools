using WPO.Core;

namespace WPO.Backup;

public sealed record ExportedPartition(String Name, String Path, String Sha256);

public static class BackupFiles
{
    public static CaptureManifest Verify(String directory) => DiskCapture.Verify(directory);

    public static PartitionFileVerification VerifyPartition(String primaryGpt, String name, String path,
        String? expectedSha256 = null) => DiskCapture.VerifyPartition(primaryGpt, name, path, expectedSha256);

    public static ExportedPartition Extract(String directory, String name, String destination)
    {
        String digest = DiskCapture.Extract(directory, name, destination);
        return new ExportedPartition(name, Path.GetFullPath(destination), digest);
    }
}
