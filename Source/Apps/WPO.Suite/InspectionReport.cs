using System.Globalization;
using WPO.Core;
using WPO.Backup;
using WPO.Boot;
using WPO.Firmware;
using WPO.Linux;
using WPO.Servicing;

namespace WPO.Suite;

public sealed record ReportField(String Label, String Value);

public sealed record PartitionRow(String Name, String First, String Last);

internal sealed record InspectionReport(String Title, String Status, ReportField[] Fields, PartitionRow[] Partitions)
{
    internal static InspectionReport FromFirmware(String path)
    {
        FirmwareReport report = FirmwareFiles.Inspect(path);
        ReportField[] fields =
        [
            new ReportField("File size", Bytes(report.Length)),
            new ReportField("Verified chunks", report.VerifiedChunks.ToString("N0", CultureInfo.CurrentCulture)),
            new ReportField("Chunk size", Bytes(report.ChunkBytes)),
            new ReportField("File SHA-256", report.Sha256),
            new ReportField("Catalog signer", report.Signer),
            new ReportField("Certificate SHA-256", report.CertificateSha256),
            new ReportField("Host certificate trust", report.HostTrust ? "Trusted by this computer" : "Trust could not be established on this computer")
        ];
        if (report.ChainStatus.Length > 0)
            fields = [.. fields, new ReportField("Certificate chain", String.Join(Environment.NewLine, report.ChainStatus))];

        return new InspectionReport("Factory image", "Catalog signature and chunk hashes verified.", fields, []);
    }

    internal static InspectionReport FromPrimaryGpt(String path)
    {
        PartitionTable table = FirmwareFiles.ReadPrimaryGpt(path);
        ReportField[] fields =
        [
            new ReportField("Disk ID", table.DiskId.ToString()),
            new ReportField("Declared disk size", Bytes(table.Length)),
            new ReportField("Sector size", Bytes(table.SectorSize)),
            new ReportField("Partition count", table.Partitions.Length.ToString("N0", CultureInfo.CurrentCulture))
        ];
        return new InspectionReport("Primary GPT", "Primary header and partition-entry checksums verified.", fields, DescribePartitions(table));
    }

    internal static InspectionReport FromCapture(String directory)
    {
        CaptureManifest capture = BackupFiles.Verify(directory);
        ReportField[] fields =
        [
            new ReportField("Device model", capture.Device.Model),
            new ReportField("Product code", capture.Device.ProductCode),
            new ReportField("Captured (UTC)", capture.CapturedUtc.UtcDateTime.ToString("u", CultureInfo.InvariantCulture)),
            new ReportField("Disk ID", capture.Disk.DiskId.ToString()),
            new ReportField("Image size", Bytes(capture.Disk.Length)),
            new ReportField("Image SHA-256", capture.Sha256),
            new ReportField("Partition count", capture.Disk.Partitions.Length.ToString("N0", CultureInfo.CurrentCulture))
        ];
        return new InspectionReport("Verified capture", "Image digest and partition layout match the saved manifest.",
            fields, DescribePartitions(capture.Disk));
    }

    internal static InspectionReport FromBootImage(String path)
    {
        AndroidBootImageReport report = AndroidBootImage.Inspect(path);
        ReportField[] fields =
        [
            new ReportField("File size", Bytes(report.Bytes)),
            new ReportField("File SHA-256", report.Sha256),
            new ReportField("Image name", report.Name),
            new ReportField("Kernel load", String.Format(CultureInfo.InvariantCulture, "0x{0:X8} ({1})", report.KernelLoadAddress, Bytes(report.ZImageBytes))),
            new ReportField("DTB tags load", String.Format(CultureInfo.InvariantCulture, "0x{0:X8} ({1})", report.TagsLoadAddress, Bytes(report.AppendedDeviceTree.TotalBytes))),
            new ReportField("Ramdisk load", String.Format(CultureInfo.InvariantCulture, "0x{0:X8} ({1})", report.RamdiskLoadAddress, Bytes(report.RamdiskSize))),
            new ReportField("DTB model", report.AppendedDeviceTree.Model),
            new ReportField("DTB SHA-256", report.AppendedDeviceTree.Sha256),
            new ReportField("SDC1 eMMC status", report.AppendedDeviceTree.Sdhc1Status ?? "Unknown"),
            new ReportField("Command line", report.CommandLine),
            new ReportField("RM-940 preflight", report.Rm940ChecksPassed ? "All RM-940 safety checks passed" : "Preflight checks failed"),
            new ReportField("Checks", String.Join(Environment.NewLine, report.Checks))
        ];
        return new InspectionReport("Linux boot image",
            report.Rm940ChecksPassed ? "Android boot image, zImage, appended DTB and RM-940 safety checks verified." : "One or more RM-940 preflight checks failed.",
            fields, []);
    }

    internal static InspectionReport FromEfiesp(String path)
    {
        EfiespBootReport report = EfiespDualBoot.Inspect(path);
        ReportField[] fields =
        [
            new ReportField("File size", Bytes(report.Bytes)),
            new ReportField("File SHA-256", report.Sha256),
            new ReportField("Split unlocked layout", Flag(report.SplitUnlockedLayout)),
            new ReportField("BootShim installed", Flag(report.BootShimPresent)),
            new ReportField("BootShim SHA-256", report.BootShimSha256 ?? "Not present"),
            new ReportField("lk1st ELF installed", Flag(report.Lk1stPresent)),
            new ReportField("lk1st SHA-256", report.Lk1stSha256 ?? "Not present"),
            new ReportField("Default boot target", report.DefaultObjectGuid),
            new ReportField("Startup sequence", report.StartupSequenceGuid),
            new ReportField("Volume Up (FFU)", report.VolumeUpGuid),
            new ReportField("Volume Down (OS)", report.VolumeDownGuid),
            new ReportField("FFU recovery intact", Flag(report.VolumeUpFfuPreserved)),
            new ReportField("Dual-boot ready", Flag(report.DualBootConfigured))
        ];
        return new InspectionReport("EFIESP boot partition",
            report.DualBootConfigured ? "BootShim + lk1st dual-boot and Volume Up FFU recovery verified." : "Stock or non-dual-boot EFIESP configuration.",
            fields, []);
    }

    internal static InspectionReport FromDevice()
    {
        DeviceInformation device = LumiaDevice.Inspect();
        List<ReportField> fields = new List<ReportField> { new ReportField("Connection mode", device.Mode) };
        switch (device)
        {
            case NormalModeInformation normal:
                foreach (DeviceProperty property in normal.Properties)
                {
                    String value = property.Value ?? (property.DeviceError is Int32 error
                        ? String.Format(CultureInfo.InvariantCulture, "Device error 0x{0:X8}", error)
                        : "Unavailable");
                    fields.Add(new ReportField(property.Name, value));
                }
                break;
            case NokiaServiceInformation service:
                fields.Add(new ReportField("Application", service.Application));
                fields.Add(new ReportField("Protocol", service.Protocol));
                fields.Add(new ReportField("Implementation", service.Implementation));
                if (service.Platform is String platform) fields.Add(new ReportField("Platform", platform));
                if (service.Product is ProductIdentity product)
                {
                    fields.Add(new ReportField("Model", product.Model));
                    fields.Add(new ReportField("Product code", product.ProductCode));
                    fields.Add(new ReportField("Hardware ID", product.HardwareId));
                }
                if (service.Firmware is FirmwareIdentity firmware)
                {
                    fields.Add(new ReportField("Firmware version", firmware.Version));
                    fields.Add(new ReportField("Root key SHA-256", firmware.RootKeySha256));
                }
                if (service.Security is BootSecurity security) fields.AddRange(SecurityFields(security));
                break;
            case FfuInformation ffu:
                fields.Add(new ReportField("Platform", ffu.Platform));
                fields.Add(new ReportField("Protocol version", ffu.ProtocolVersion.ToString(CultureInfo.CurrentCulture)));
                fields.Add(new ReportField("Disk query", ffu.DiskInfo.Status));
                if (ffu.DiskInfo.Geometry is DiskGeometry geometry)
                {
                    fields.Add(new ReportField("Sector size", Bytes(geometry.SectorBytes)));
                    fields.Add(new ReportField("Last sector", geometry.LastSector.ToString("N0", CultureInfo.CurrentCulture)));
                }
                break;
            case FastbootInformation fastboot:
                fields.Add(new ReportField("Hardware ID", fastboot.HardwareId));
                fields.Add(new ReportField("USB functions", String.Join(Environment.NewLine, fastboot.UsbFunctions)));
                break;
            case LinuxGadgetInformation linux:
                fields.Add(new ReportField("Hardware ID", linux.HardwareId));
                fields.Add(new ReportField("USB functions", String.Join(Environment.NewLine, linux.UsbFunctions)));
                break;
        }
        return new InspectionReport("USB device information", "Read from the connected Lumia.", fields.ToArray(), []);
    }

    internal static InspectionReport FromBootObservation(String path)
    {
        BootPolicyReport report = BootPolicy.ReadObservation(path);
        List<ReportField> fields = new List<ReportField>
        {
            new ReportField("Connection mode", report.Mode),
            new ReportField("Matched profile", report.MatchedProfile ?? "Unknown")
        };
        if (report.ObservedModel is String model) fields.Add(new ReportField("Device model", model));
        if (report.ObservedProductCode is String product) fields.Add(new ReportField("Product code", product));
        if (report.ObservedPlatform is String platform) fields.Add(new ReportField("Platform", platform));
        fields.AddRange(SecurityFields(report.Security));
        fields.Add(new ReportField("Owner-unlocked state", Flag(report.OwnerUnlocked)));
        fields.Add(new ReportField("Manufacturer unlock", Procedure(report.OwnerUnlock)));
        fields.Add(new ReportField("Manufacturer relock", Procedure(report.OwnerRelock)));
        if (report.Source.Sha256 is String digest) fields.Add(new ReportField("File SHA-256", digest));
        return new InspectionReport("Boot policy", report.SecurityEvidence, fields.ToArray(), []);
    }

    private static ReportField[] SecurityFields(BootSecurity? security) =>
    [
        new ReportField("Security block version", security?.Version.ToString(CultureInfo.CurrentCulture) ?? "Unknown"),
        new ReportField("Secure FFU enabled", Flag(security?.SecureFfuEnabled)),
        new ReportField("UEFI Secure Boot enabled", Flag(security?.UefiSecureBootEnabled)),
        new ReportField("Service authenticated", Flag(security?.Authenticated)),
        new ReportField("RDC present", Flag(security?.RdcPresent))
    ];

    private static String Flag(Boolean? value) => value switch { true => "Yes", false => "No", null => "Unknown" };

    private static String Procedure(OwnerTransitionEvidence evidence) =>
        evidence == OwnerTransitionEvidence.NoPublishedManufacturerProcedureForProfile ? "No published procedure for this profile" : "Unknown";

    private static PartitionRow[] DescribePartitions(PartitionTable table)
    {
        return table.Partitions
            .Select(partition => new PartitionRow(
                String.IsNullOrEmpty(partition.Name) ? "(unnamed)" : partition.Name,
                partition.FirstSector.ToString("N0", CultureInfo.CurrentCulture),
                partition.LastSector.ToString("N0", CultureInfo.CurrentCulture)))
            .ToArray();
    }

    private static String Bytes(Int64 length) => String.Format(CultureInfo.CurrentCulture, "{0:N0} bytes", length);
}
