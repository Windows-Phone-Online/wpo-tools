using System.Globalization;
using System.Text.RegularExpressions;

namespace WPO.Core;

public enum BootSecuritySpec
{
    LumiaSpecA,
    LumiaSpecB
}

public sealed record DeviceDescriptor(
    String Name,
    String Model,
    String Codename,
    String ProductCode,
    String Platform,
    String ManufacturerModel,
    String Soc,
    String Architecture,
    BootSecuritySpec SecuritySpec,
    String StockSoftwareVersion,
    String StockFfuSha256,
    UInt32 Lk1stLoadAddress,
    String[] RequiredPartitions,
    LinuxBoard LinuxBoard)
{
    public DeviceLayout ParseThor2Observation(String text)
    {
        String model = Regex.Match(text, @"(?m)^TYPE: *([^\s]+)").Groups[1].Value;
        String product = Regex.Match(text, @"(?m)^CTR: *([A-Z0-9]{7})\s*$").Groups[1].Value;
        if (!String.Equals(model, Model, StringComparison.OrdinalIgnoreCase) || product.Length == 0)
            throw new InvalidDataException($"Expected {Model} product information.");
        Match table = Regex.Match(text, @"(?s)-- GPT STARTs--(.*?)-- GPT ENDs --");
        if (!table.Success) throw new InvalidDataException("Missing complete handset partition report.");
        MatchCollection rows = Regex.Matches(table.Groups[1].Value,
            @"name:\s*(\S+)[^\n]*\n[^\n]*startLBA:\s*(\d+)[^\n]*\n[^\n]*endLBA:\s*(\d+)");
        Partition[] parts = rows.Select(row => new Partition(row.Groups[1].Value,
            Int64.Parse(row.Groups[2].Value, CultureInfo.InvariantCulture),
            Int64.Parse(row.Groups[3].Value, CultureInfo.InvariantCulture))).ToArray();
        if (parts.Length != Regex.Matches(table.Groups[1].Value, @"\bname:").Count)
            throw new InvalidDataException("Incomplete partition report.");
        if (!RequiredPartitions.All(name => parts.Count(part => part.Name == name) == 1))
            throw new InvalidDataException($"Missing expected {Model} partitions.");
        return new DeviceLayout(model, product, parts);
    }
}

public interface IDeviceModule
{
    DeviceDescriptor Descriptor { get; }
}
