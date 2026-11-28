using System.Runtime.Versioning;
using System.Text.Json;
using WPO.Core;
using WPO.Devices.Lumia1520;
using WPO.Windows;

namespace WPO.Servicing;

public sealed record DeviceProfile(String Name, String Model, String Platform, String ProductCode,
    String ManufacturerModel, String SoftwareVersion, String StockFfuSha256);

public sealed record ExternalUsbDisk(UInt32 Number, String Name, Int64 Bytes, Int32 SectorBytes, Boolean IsProtected);

public sealed record UsbProbe(String[] NormalModeFunctions, String[] NokiaServiceFunctions,
    String[] MicrosoftFfuFunctions, ExternalUsbDisk[] ExternalUsbDisks);

public static class LumiaDevice
{
    public static DeviceProfile Profile { get; } = new DeviceProfile("Nokia Lumia 1520", Lumia1520Board.Model,
        Lumia1520Board.Platform, Lumia1520Board.FactoryProductCode, Lumia1520Board.FactoryNormalModel,
        Lumia1520Board.FactorySoftwareVersion, Lumia1520Board.FactorySha256);

    public static DeviceLayout Observe(String tool)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("A live Lumia observation requires Microsoft THOR2 on Windows.");
        }

        using DeviceSession session = DeviceSession.Open();
        if (!WindowsStorage.FindUsbFunctions(Lumia1520Board.NormalUsbId).Contains("Lumia 1520 (RM-940)"))
        {
            throw new IOException("Connect an RM-940 in normal mode.");
        }
        return Lumia1520Board.ReadObservation(RecoveryTool.Observe(tool));
    }

    public static DeviceLayout Observe(String tool, String destination)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("A live Lumia observation requires Microsoft THOR2 on Windows.");
        }

        String path = Path.GetFullPath(destination);
        if (Path.Exists(path)) throw new IOException("Observation destination already exists.");
        String temporary = path + "." + Guid.NewGuid().ToString("N") + ".partial";
        FileStream output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        try
        {
            DeviceLayout observation;
            using (output)
            {
                observation = Observe(tool);
                JsonSerializer.Serialize(output, observation, DiskCapture.Json);
                output.Flush(true);
            }
            File.Move(temporary, path);
            return observation;
        }
        finally { File.Delete(temporary); }
    }

    public static ModeRequest SetMode(String tool, LumiaServiceMode mode)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("Changing Lumia service mode requires Microsoft THOR2 on Windows.");
        }

        String target = mode switch
        {
            LumiaServiceMode.BootManager => "boot-manager",
            LumiaServiceMode.Flash => "flash",
            LumiaServiceMode.PhoneInfo => "phone-info",
            LumiaServiceMode.Normal => "normal",
            _ => throw new ArgumentOutOfRangeException(nameof(mode))
        };
        using DeviceSession session = DeviceSession.Open();
        RecoveryTool.SetMode(tool, target);
        return new ModeRequest(mode);
    }

    public static PrimaryGptSnapshot ExportPrimaryGpt(DeviceLayout observation, String destination)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("Reading the live Lumia primary GPT currently requires Windows.");
        }

        ValidateObservation(observation);
        String path = Path.GetFullPath(destination);
        if (Path.Exists(path)) throw new IOException("Primary GPT destination already exists.");
        using DeviceSession session = DeviceSession.Open();
        GptSnapshotReport snapshot = NokiaService.ExportGpt(observation, path);
        return new PrimaryGptSnapshot(path, snapshot.Bytes, snapshot.Sha256, snapshot.Partitions, snapshot.DiskBytes);
    }

    internal static void ValidateObservation(DeviceLayout observation)
    {
        ArgumentNullException.ThrowIfNull(observation);
        if (observation.Model != Lumia1520Board.Model || String.IsNullOrWhiteSpace(observation.ProductCode)
            || observation.Partitions is not { Length: > 0 }
            || observation.Partitions.Any(partition => partition is null || String.IsNullOrWhiteSpace(partition.Name)
                || partition.FirstSector < 1 || partition.LastSector < partition.FirstSector))
        {
            throw new InvalidDataException("Expected a valid RM-940 partition observation.");
        }
    }

    public static UsbProbe Probe()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("Live Lumia USB discovery currently requires Windows.");
        }

        using DeviceSession session = DeviceSession.Open();
        ExternalUsbDisk[] disks = WindowsStorage.GetUsbDisks().Select(DescribeDisk).ToArray();
        return new UsbProbe(WindowsStorage.FindUsbFunctions(Lumia1520Board.NormalUsbId),
            WindowsStorage.FindUsbFunctions(Lumia1520Board.NokiaServiceUsbId),
            WindowsStorage.FindUsbFunctions(Lumia1520Board.MicrosoftFfuUsbId), disks);
    }

    public static DeviceInformation Inspect()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("Reading live Lumia device information currently requires Windows.");
        }

        using DeviceSession session = DeviceSession.Open();
        Boolean normal = WindowsStorage.FindUsbFunctions(Lumia1520Board.NormalUsbId).Length > 0;
        Boolean service = WindowsStorage.FindUsbFunctions(Lumia1520Board.NokiaServiceUsbId).Length > 0;
        Boolean ffu = WindowsStorage.FindUsbFunctions(Lumia1520Board.MicrosoftFfuUsbId).Length > 0;
        String[] fastboot = WindowsStorage.FindUsbFunctions(Lumia1520Board.FastbootUsbId);
        String[] linux = WindowsStorage.FindUsbFunctions(Lumia1520Board.LinuxGadgetUsbId);

        return (normal, service, ffu, fastboot.Length > 0, linux.Length > 0) switch
        {
            (true, false, false, false, false) => new NormalModeInformation(NokiaNormal.Inspect().Select(DescribeProperty).ToArray()),
            (false, true, false, false, false) => InspectService(),
            (false, false, true, false, false) => InspectFfu(),
            (false, false, false, true, false) => new FastbootInformation(Lumia1520Board.FastbootUsbId, fastboot),
            (false, false, false, false, true) => new LinuxGadgetInformation(Lumia1520Board.LinuxGadgetUsbId, linux),
            (false, false, false, false, false) => throw new IOException("No supported Lumia USB interface is present."),
            _ => throw new IOException("Multiple Lumia USB modes are present. Connect one handset in a stable mode.")
        };
    }

    [SupportedOSPlatform("windows")]
    private static ExternalUsbDisk DescribeDisk(UsbDisk disk) =>
        new ExternalUsbDisk(disk.Number, disk.Name, disk.Length, disk.SectorSize, disk.IsProtected);

    [SupportedOSPlatform("windows")]
    private static DeviceProperty DescribeProperty(NokiaProperty property) =>
        new DeviceProperty(property.Name, property.Value, property.DeviceError);

    [SupportedOSPlatform("windows")]
    private static NokiaServiceInformation InspectService()
    {
        NokiaVersion version = NokiaService.Inspect();
        ProductIdentity? product = null;
        FirmwareIdentity? firmware = null;
        if (version.ApplicationId == 3)
        {
            NokiaProduct identity = NokiaService.ReadProduct();
            product = new ProductIdentity(identity.Model, identity.ProductCode, identity.HardwareId);
        }
        if (version.ApplicationId == 2)
        {
            NokiaFirmware identity = NokiaService.ReadFirmware();
            firmware = new FirmwareIdentity(identity.Version, identity.RootKeySha256);
        }

        NokiaSecurity? security = version.Security;
        BootSecurity? bootSecurity = security is null ? null : new BootSecurity(security.Version,
            security.SecureFfuEnabled, security.Authenticated, security.RdcPresent, security.UefiSecureBootEnabled);
        return new NokiaServiceInformation(version.ApplicationId, version.Application, version.Protocol,
            version.Implementation, version.Platform, version.TransferBytes, version.WriteBufferBytes, version.EmmcSectors,
            version.SdSectors, version.SecureFfuProtocolMask, version.SubblockIds, bootSecurity, product, firmware);
    }

    [SupportedOSPlatform("windows")]
    private static FfuInformation InspectFfu()
    {
        FfuReport report = FfuDiagnostics.Inspect();
        FfuQueryResult query = report.DiskInfo;
        FfuGeometry? geometry = query.Geometry;
        DiskGeometry? disk = geometry is null ? null : new DiskGeometry(geometry.TransferBytes,
            geometry.SectorBytes, geometry.LastSector);
        return new FfuInformation(report.Platform, report.ProtocolVersion, report.FastFlash,
            report.CompatibilityFastFlash, report.BulkIn, report.BulkOut, report.AdvertisedCommands,
            new DiskQuery(query.Status, query.ReceivedBytes, query.WindowsError, disk));
    }
}
