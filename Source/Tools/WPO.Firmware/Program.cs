using WPO.CommandLine;
using WPO.Firmware;

namespace WPO.Tools.Firmware;

internal static class Program
{
    private const String Help = """
        WPO-Firmware | Windows Phone Online

        WPO-Firmware inspect <stock-v1.ffu>
        WPO-Firmware layout <stock-v1.ffu>
        WPO-Firmware extract <stock-v1.ffu> <partition> <new-image>
        WPO-Firmware primary-gpt <34-sector-gpt.bin>
        WPO-Firmware registry <stock-registry-file> <search-text>
            Search section names and raw value lines in a UTF-16LE REGEDIT5 export, gzip or expanded.
            A matching section includes all its values. Comments are skipped. Both size limits are 16 MiB.
        """;

    public static Int32 Main(String[] args) => CommandHost.Run(args, Help, command => command switch
    {
        ["inspect", String image] => FirmwareFiles.Inspect(image),
        ["layout", String image] => FirmwareFiles.ReadFactoryLayout(image),
        ["extract", String image, String partition, String output] => FirmwareFiles.Extract(image, partition, output),
        ["primary-gpt", String path] => FirmwareFiles.ReadPrimaryGpt(path),
        ["registry", String path, String term] => RegistryFiles.Search(path, term),
        _ => throw new ArgumentException("Use --help for the supported WPO-Firmware commands.")
    });
}
