using System.Globalization;
using System.Text.RegularExpressions;
using WPO.Core;

namespace WPO.Devices.Lumia1520;

public sealed class Lumia1520Module : IDeviceModule
{
    public static Lumia1520Module Instance { get; } = new Lumia1520Module();

    public static DeviceDescriptor Profile { get; } = new DeviceDescriptor(
        "Nokia Lumia 1520",
        Lumia1520Board.Model,
        "bandit",
        Lumia1520Board.FactoryProductCode,
        Lumia1520Board.Platform,
        Lumia1520Board.FactoryNormalModel,
        "Qualcomm MSM8974",
        "ARMv7-A",
        BootSecuritySpec.LumiaSpecB,
        Lumia1520Board.FactorySoftwareVersion,
        Lumia1520Board.FactorySha256,
        0x0FF00000U,
        ["DPP", "PLAT", "EFIESP", "MainOS", "Data"],
        Lumia1520Linux.Board);

    public DeviceDescriptor Descriptor => Profile;
}

public static class Lumia1520Board
{
    public const String Model = "RM-940";
    public const String Platform = "Nokia.MSM8974.P6081_ATT.2.2";
    public const String FactoryProductCode = "059T5X8";
    public const String FactoryNormalModel = "RM-940_nam_att_200";
    public const String FactorySoftwareVersion = "02540.00019.14484.37028";
    public const String FactorySha256 = "525D32C682B6E9AC127020E76200A81CBF0C7E777CDB8C466392B085E275107B";
    public const String NormalUsbId = "VID_0421&PID_0661";
    public const String NokiaServiceUsbId = "VID_0421&PID_0714";
    public const String MicrosoftFfuUsbId = "VID_045E&PID_062A";
    public const String FastbootUsbId = "VID_18D1&PID_4EE0";
    public const String LegacyFastbootUsbId = "VID_18D1&PID_D00D";
    public const String LinuxGadgetUsbId = "VID_1D6B&PID_0104";
    public const String QualcommEmergencyUsbId = "VID_05C6&PID_9008";

    public static DeviceLayout ReadObservation(String text)
    {
        String model = Regex.Match(text, @"(?m)^TYPE: *([^\s]+)").Groups[1].Value;
        String product = Regex.Match(text, @"(?m)^CTR: *([A-Z0-9]{7})\s*$").Groups[1].Value;
        if (model != Model || product.Length == 0) throw new InvalidDataException("Expected RM-940 product information.");
        Match table = Regex.Match(text, @"(?s)-- GPT STARTs--(.*?)-- GPT ENDs --");
        if (!table.Success) throw new InvalidDataException("Missing complete handset partition report.");
        MatchCollection rows = Regex.Matches(table.Groups[1].Value,
            @"name:\s*(\S+)[^\n]*\n[^\n]*startLBA:\s*(\d+)[^\n]*\n[^\n]*endLBA:\s*(\d+)");
        Partition[] parts = rows.Select(row => new Partition(row.Groups[1].Value,
            Int64.Parse(row.Groups[2].Value, CultureInfo.InvariantCulture),
            Int64.Parse(row.Groups[3].Value, CultureInfo.InvariantCulture))).ToArray();
        if (parts.Length != Regex.Matches(table.Groups[1].Value, @"\bname:").Count)
            throw new InvalidDataException("Incomplete partition report.");
        String[] required = ["DPP", "PLAT", "EFIESP", "MainOS", "Data"];
        if (!required.All(name => parts.Count(part => part.Name == name) == 1))
            throw new InvalidDataException("Missing expected RM-940 partitions.");
        return new DeviceLayout(model, product, parts);
    }
}

