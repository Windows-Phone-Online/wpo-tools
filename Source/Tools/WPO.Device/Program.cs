using System.Text.Json;
using WPO.Core;
using WPO.CommandLine;
using WPO.Servicing;

namespace WPO.Tools.Device;

internal static class Program
{
    private const String Help = """
        WPO-Device profile [model] Show the factory profile for RM-940 (default) or any registered device.
        WPO-Device profiles       List all registered Windows Phone device modules on any host.
        WPO-Device discover       List the Lumia USB modes reported by Windows, Linux or macOS.
        WPO-Device probe      List current Windows USB interfaces and external USB disks.
        WPO-Device info       Read the handset in its current normal, Nokia service or Microsoft FFU mode.
        WPO-Device observe <thor2.exe> <new-observation.json>
        WPO-Device set-mode <thor2.exe> <boot-manager|flash|phone-info|normal>
        WPO-Device export-gpt <observation.json> <new-primary-gpt.bin>

        Live service operations require Windows. Observe starts with the RM-940 in normal mode and requests
        normal mode again after reading its product and partition information. Export-gpt reads the primary
        partition table in Nokia Boot Manager and checks it against the observation. New output paths are required.
        """;

    public static Int32 Main(String[] arguments)
    {
        return CommandHost.Run(arguments, Help, Execute);
    }

    private static Object Execute(String[] arguments) => arguments switch
    {
        ["profile"] => LumiaDevice.Profile,
        ["profile", String model] => DeviceRegistry.ToServiceProfile(DeviceRegistry.Resolve(model)),
        ["profiles"] => DeviceRegistry.AllDescriptors(),
        ["discover"] => UsbModeDiscovery.Discover(),
        ["probe"] => LumiaDevice.Probe(),
        ["info"] => LumiaDevice.Inspect(),
        ["observe", String tool, String destination] => LumiaDevice.Observe(tool, destination),
        ["set-mode", String tool, String mode] => LumiaDevice.SetMode(tool, ParseMode(mode)),
        ["export-gpt", String observation, String destination] => ExportPrimaryGpt(observation, destination),
        _ => throw new ArgumentException("See WPO-Device --help for available commands.")
    };

    private static LumiaServiceMode ParseMode(String mode) => mode switch
    {
        "boot-manager" => LumiaServiceMode.BootManager,
        "flash" => LumiaServiceMode.Flash,
        "phone-info" => LumiaServiceMode.PhoneInfo,
        "normal" => LumiaServiceMode.Normal,
        _ => throw new ArgumentException("Expected boot-manager, flash, phone-info or normal.")
    };

    private static PrimaryGptSnapshot ExportPrimaryGpt(String observation, String destination)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("Reading the live Lumia primary GPT currently requires Windows.");
        }
        using FileStream source = File.OpenRead(observation);
        DeviceLayout layout = JsonSerializer.Deserialize<DeviceLayout>(source, DiskCapture.Json)
            ?? throw new InvalidDataException("Missing device observation.");
        return LumiaDevice.ExportPrimaryGpt(layout, destination);
    }
}
