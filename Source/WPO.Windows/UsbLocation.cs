using System.Globalization;
using System.Management;
using System.Text.RegularExpressions;

namespace WPO.Windows;

public static class UsbLocation
{
    private sealed record Node(String? Parent, String? Service, String[] CompatibleIds, String[] Paths);

    public static String[] ForNormalPhone(String hardwareId)
    {
        if (!Regex.IsMatch(hardwareId, @"\AVID_[0-9A-F]{4}&PID_[0-9A-F]{4}\z", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant))
            throw new IOException("Expected the vendor and product ID of a physical USB phone.");
        String prefix = @"USB\" + hardwareId + @"\";
        // An exact component boundary excludes the composite device's MI_xx interfaces.
        String[] phones = Ids("SELECT PNPDeviceID FROM Win32_PnPEntity WHERE Present=TRUE AND PNPDeviceID LIKE 'USB%'")
            .Where(id => id.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)).ToArray();
        if (phones.Length != 1) throw new IOException("Expected one physical normal-mode handset.");
        return PhysicalPaths(ReadNode(phones[0]));
    }

    public static String[] ForDisk(UInt32 diskNumber)
    {
        String[] disks = Ids("SELECT PNPDeviceID FROM Win32_DiskDrive WHERE Index=" + diskNumber.ToString(CultureInfo.InvariantCulture));
        if (disks.Length != 1) throw new IOException("Could not identify one PnP node for the selected disk.");
        String id = disks[0];
        for (Int32 depth = 0; depth < 12; depth++)
        {
            Node node = ReadNode(id);
            String[] parts = id.Split('\\');
            if (parts.Length != 3) break;
            if (parts[0].Equals("USB", StringComparison.OrdinalIgnoreCase))
            {
                Match usb = Regex.Match(parts[1], @"\A(VID_[0-9A-F]{4}&PID_[0-9A-F]{4})(&MI_[0-9A-F]{2})?\z",
                    RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
                if (!usb.Success || !IsStorageTransport(node)) break;
                if (!usb.Groups[2].Success) return PhysicalPaths(node);
                // An interface's direct composite parent must have the same VID/PID.
                String prefix = @"USB\" + usb.Groups[1].Value + @"\";
                if (node.Parent?.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) != true) break;
                return PhysicalPaths(ReadNode(node.Parent));
            }
            if (node.Parent is null || !new String[] { "USBSTOR", "SCSI", "STORAGE" }.Contains(parts[0], StringComparer.OrdinalIgnoreCase)) break;
            id = node.Parent;
        }
        throw new IOException("Could not trace the disk to a physical USB mass-storage device.");
    }

    private static Boolean IsStorageTransport(Node node) =>
        String.Equals(node.Service, "USBSTOR", StringComparison.OrdinalIgnoreCase) ||
        String.Equals(node.Service, "UASPStor", StringComparison.OrdinalIgnoreCase) ||
        node.CompatibleIds.Any(id => id.Contains("Class_08", StringComparison.OrdinalIgnoreCase));

    private static String[] PhysicalPaths(Node node)
    {
        if (node.Service?.StartsWith("USBHUB", StringComparison.OrdinalIgnoreCase) == true ||
            node.CompatibleIds.Any(id => id.Contains("Class_09", StringComparison.OrdinalIgnoreCase)))
            throw new IOException("The physical USB node is a hub.");
        String[] paths = node.Paths.Where(path => path.Contains("#USBROOT(", StringComparison.OrdinalIgnoreCase) &&
            Regex.IsMatch(path, @"#USB\([0-9]+\)\z", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant))
            .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (paths.Length == 0) throw new IOException("Windows did not identify a physical USB port.");
        return paths;
    }

    private static String[] Ids(String query)
    {
        List<String> ids = new List<String>();
        using ManagementObjectSearcher search = new ManagementObjectSearcher(query);
        using ManagementObjectCollection results = search.Get();
        foreach (ManagementObject item in results)
        {
            using (item)
                if (item["PNPDeviceID"] is String id) ids.Add(id);
        }
        return ids.ToArray();
    }

    private static Node ReadNode(String id)
    {
        String escaped = id.Replace("\\", "\\\\").Replace("\"", "\\\"");
        using ManagementObject item = new ManagementObject($"Win32_PnPEntity.DeviceID=\"{escaped}\"");
        using ManagementBaseObject arguments = item.GetMethodParameters("GetDeviceProperties");
        // Canonical property names from the Windows SDK's shared/devpkey.h.
        arguments["devicePropertyKeys"] = new String[] { "DEVPKEY_Device_Parent", "DEVPKEY_Device_Service",
            "DEVPKEY_Device_CompatibleIds", "DEVPKEY_Device_LocationPaths" };
        using ManagementBaseObject result = item.InvokeMethod("GetDeviceProperties", arguments, null);
        if (result["ReturnValue"] is not UInt32 status || status != 0 || result["deviceProperties"] is not ManagementBaseObject[] properties)
            throw new IOException("Could not read the Windows PnP device properties.");
        String? parent = null;
        String? service = null;
        String[] compatible = [];
        String[] paths = [];
        foreach (ManagementBaseObject property in properties)
        {
            using (property)
            {
                // DEVPROP_TYPE_EMPTY has no Data field on its WMI representation.
                if (property["Type"] is not UInt32 type || type == 0) continue;
                switch (property["KeyName"])
                {
                    case "DEVPKEY_Device_Parent": parent = property["Data"] as String; break;
                    case "DEVPKEY_Device_Service": service = property["Data"] as String; break;
                    case "DEVPKEY_Device_CompatibleIds": compatible = property["Data"] as String[] ?? []; break;
                    case "DEVPKEY_Device_LocationPaths": paths = property["Data"] as String[] ?? []; break;
                }
            }
        }
        return new Node(parent, service, compatible, paths);
    }
}
