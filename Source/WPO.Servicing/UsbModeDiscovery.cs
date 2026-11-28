using System.Diagnostics;
using System.Globalization;
using System.Xml;
using System.Xml.Linq;
using WPO.Devices.Lumia1520;
using WPO.Windows;

namespace WPO.Servicing;

public sealed record UsbMode(String Mode, String HardwareId);

public static class UsbModeDiscovery
{
    private static readonly UsbMode[] KnownModes =
    [
        new UsbMode("Normal", Lumia1520Board.NormalUsbId),
        new UsbMode("Nokia service", Lumia1520Board.NokiaServiceUsbId),
        new UsbMode("Microsoft FFU", Lumia1520Board.MicrosoftFfuUsbId),
        new UsbMode("Fastboot", Lumia1520Board.FastbootUsbId),
        new UsbMode("Fastboot", Lumia1520Board.LegacyFastbootUsbId),
        new UsbMode("Linux gadget", Lumia1520Board.LinuxGadgetUsbId),
        new UsbMode("Qualcomm emergency", Lumia1520Board.QualcommEmergencyUsbId)
    ];

    public static UsbMode[] Discover()
    {
        if (OperatingSystem.IsWindows())
        {
            List<UsbMode> present = new List<UsbMode>();
            foreach (UsbMode mode in KnownModes)
            {
                if (WindowsStorage.FindUsbFunctions(mode.HardwareId).Length > 0) present.Add(mode);
            }
            return present.ToArray();
        }
        if (OperatingSystem.IsLinux()) return ReadLinuxBus("/sys/bus/usb/devices");
        if (OperatingSystem.IsMacOS()) return ReadMacUsb();
        throw new PlatformNotSupportedException("USB discovery supports Windows, Linux and macOS.");
    }

    public static UsbMode[] ReadLinuxBus(String directory)
    {
        HashSet<String> present = new HashSet<String>(StringComparer.OrdinalIgnoreCase);
        foreach (String device in Directory.EnumerateDirectories(directory))
        {
            try
            {
                String vendor = File.ReadAllText(Path.Combine(device, "idVendor")).Trim();
                String product = File.ReadAllText(Path.Combine(device, "idProduct")).Trim();
                present.Add($"VID_{vendor}&PID_{product}");
            }
            catch (FileNotFoundException) { } // Interface directories have no device identifiers.
            catch (DirectoryNotFoundException) { } // A device can disconnect during enumeration.
        }
        return KnownModes.Where(mode => present.Contains(mode.HardwareId)).ToArray();
    }

    private static UsbMode[] ReadMacUsb()
    {
        ProcessStartInfo start = new ProcessStartInfo("/usr/sbin/ioreg")
        {
            ArgumentList = { "-a", "-l", "-p", "IOUSB" },
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        using Process process = Process.Start(start) ?? throw new IOException("Could not query the I/O Registry.");
        Task<String> error = process.StandardError.ReadToEndAsync();
        UsbMode[] modes = ReadMacRegistry(process.StandardOutput.BaseStream);
        process.WaitForExit();
        String diagnostic = error.GetAwaiter().GetResult();
        if (process.ExitCode != 0) throw new IOException($"ioreg returned {process.ExitCode}. {diagnostic.Trim()}");
        return modes;
    }

    public static UsbMode[] ReadMacRegistry(Stream registry)
    {
        XmlReaderSettings settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Ignore, XmlResolver = null };
        using XmlReader reader = XmlReader.Create(registry, settings);
        XDocument document = XDocument.Load(reader);
        if (document.Root?.Name != "plist" || document.Root.Elements().SingleOrDefault() is not XElement tree)
            throw new InvalidDataException("Expected an I/O Registry property list.");
        HashSet<String> present = new HashSet<String>(StringComparer.OrdinalIgnoreCase);
        if (tree.Name == "dict") ReadRegistryEntry(tree, present);
        else if (tree.Name == "array")
        {
            foreach (XElement entry in tree.Elements("dict")) ReadRegistryEntry(entry, present);
        }
        else throw new InvalidDataException("Expected an I/O Registry dictionary or array.");
        return KnownModes.Where(mode => present.Contains(mode.HardwareId)).ToArray();
    }

    private static void ReadRegistryEntry(XElement entry, HashSet<String> present)
    {
        UInt16? vendor = null;
        UInt16? product = null;
        foreach (XElement key in entry.Elements("key"))
        {
            if (key.NextNode is not XElement value) continue;
            if (key.Value == "IORegistryEntryChildren" && value.Name == "array")
            {
                foreach (XElement child in value.Elements("dict")) ReadRegistryEntry(child, present);
            }
            if (value.Name != "integer" || !UInt16.TryParse(value.Value, NumberStyles.None,
                CultureInfo.InvariantCulture, out UInt16 number)) continue;
            if (key.Value == "idVendor") vendor = number;
            if (key.Value == "idProduct") product = number;
        }
        if (vendor.HasValue && product.HasValue)
            present.Add($"VID_{vendor.Value:X4}&PID_{product.Value:X4}");
    }
}
