using System.Globalization;
using System.Text.Json;
using WPO.Core;
using WPO.Backup;
using WPO.Boot;
using WPO.CommandLine;
using WPO.Servicing;

namespace WPO.Tools.Backup;

internal static class Program
{
    private const String Help = """
        WPO-Backup
          verify <capture-directory>
          verify-partition <primary-gpt> <partition> <image> [expected-sha256]
          extract <capture-directory> <partition> <new-file>
          write-partition <primary-gpt> <partition> <image> <usb-disk-number>
          capture-fastboot <new-directory>
          live <thor2.exe> <observation.json> <new-directory>

        capture-fastboot streams and double-verifies the entire raw eMMC over native USB Fastboot on Windows and Linux.
        """;

    private static Int32 Main(String[] args) => CommandHost.Run(args, Help, Execute);

    private static Object Execute(String[] args) => args switch
    {
        ["verify", String directory] => BackupFiles.Verify(directory),
        ["verify-partition", String gpt, String name, String image] =>
            BackupFiles.VerifyPartition(gpt, name, image),
        ["verify-partition", String gpt, String name, String image, String digest] =>
            BackupFiles.VerifyPartition(gpt, name, image, digest),
        ["extract", String directory, String name, String destination] =>
            BackupFiles.Extract(directory, name, destination),
        ["write-partition", String gpt, String name, String image, String diskNum] =>
            LumiaBackup.WritePartition(gpt, name, image, UInt32.Parse(diskNum, CultureInfo.InvariantCulture)),
        ["capture-fastboot", String destination] => FastbootClient.CaptureFullEmmc(destination),
        ["live", String tool, String observation, String destination] => Capture(tool, observation, destination),
        _ => throw new ArgumentException(Help)
    };

    private static CaptureManifest Capture(String tool, String observation, String destination)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Live Lumia THOR2 USB capture currently requires Windows.");

        DeviceLayout layout = JsonSerializer.Deserialize<DeviceLayout>(File.ReadAllText(observation), DiskCapture.Json)
            ?? throw new InvalidDataException("Missing device observation.");
        return LumiaBackup.Capture(tool, layout, destination);
    }
}
