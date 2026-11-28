using System.Text;
using WPO.Servicing;

namespace WPO.SelfTest;

internal static class UsbDiscoveryChecks
{
    internal static void Run()
    {
        DirectoryInfo bus = Directory.CreateTempSubdirectory("WPO-Usb-Test-");
        try
        {
            String phone = bus.CreateSubdirectory("1-2").FullName;
            File.WriteAllText(Path.Combine(phone, "idVendor"), "0421\n");
            File.WriteAllText(Path.Combine(phone, "idProduct"), "0661\n");
            bus.CreateSubdirectory("interface-without-device-ids");
            if (UsbModeDiscovery.ReadLinuxBus(bus.FullName) is not [{ Mode: "Normal" }])
                throw new InvalidDataException("Linux discovery did not report the matching device.");
        }
        finally { bus.Delete(true); }

        const String Registry = """
            <?xml version="1.0"?>
            <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
            <plist version="1.0"><dict>
              <key>IORegistryEntryChildren</key><array>
                <dict><key>idVendor</key><integer>1118</integer><key>idProduct</key><integer>1578</integer></dict>
                <dict><key>idVendor</key><integer>1118</integer><key>idProduct</key><integer>1578</integer></dict>
                <dict><key>idVendor</key><integer>1057</integer></dict>
                <dict><key>idProduct</key><integer>1633</integer></dict>
              </array>
              <key>SomeOtherProperty</key><dict>
                <key>idVendor</key><integer>1057</integer><key>idProduct</key><integer>1812</integer>
              </dict>
            </dict></plist>
            """;
        using MemoryStream xml = new MemoryStream(Encoding.UTF8.GetBytes(Registry));
        if (UsbModeDiscovery.ReadMacRegistry(xml) is not [{ Mode: "Microsoft FFU" }])
            throw new InvalidDataException("Expected one FFU mode from the macOS registry entries.");
        Console.WriteLine("Passed Linux sysfs and macOS I/O Registry discovery fixture checks.");
    }
}
