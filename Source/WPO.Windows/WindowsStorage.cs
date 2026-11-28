using System.ComponentModel;
using System.Management;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace WPO.Windows;

public sealed record UsbDisk(UInt32 Number, String Name, String Path, Int64 Length, Int32 SectorSize, Boolean IsProtected);

public static class WindowsStorage
{
    public static UsbDisk[] GetUsbDisks()
    {
        const String Query = "SELECT Number,FriendlyName,Path,Size,LogicalSectorSize,IsBoot,IsSystem,IsOffline,IsReadOnly FROM MSFT_Disk WHERE BusType=7";
        using ManagementObjectSearcher search = new ManagementObjectSearcher(@"root\Microsoft\Windows\Storage", Query);
        using ManagementObjectCollection results = search.Get();
        List<UsbDisk> disks = new List<UsbDisk>();
        foreach (ManagementObject item in results)
        {
            using (item)
            {
                if (item["IsBoot"] is not false || item["IsSystem"] is not false) continue;
                disks.Add(new UsbDisk((UInt32)item["Number"], (String)item["FriendlyName"], (String)item["Path"],
                    checked((Int64)(UInt64)item["Size"]), checked((Int32)(UInt32)item["LogicalSectorSize"]),
                    item["IsOffline"] is true || item["IsReadOnly"] is true));
            }
        }
        return disks.ToArray();
    }

    public static void SetUsbDiskProtection(UInt32 diskNumber, Boolean offline, Boolean readOnly)
    {
        String query = $"SELECT * FROM MSFT_Disk WHERE BusType=7 AND Number={diskNumber}";
        using ManagementObjectSearcher search = new ManagementObjectSearcher(@"root\Microsoft\Windows\Storage", query);
        using ManagementObjectCollection results = search.Get();
        Boolean found = false;
        foreach (ManagementObject disk in results)
        {
            using (disk)
            {
                if (disk["IsBoot"] is not false || disk["IsSystem"] is not false)
                    throw new IOException("Refusing to modify boot or system disk attributes.");
                found = true;
                Boolean currentlyOffline = disk["IsOffline"] is true;
                if (offline && !currentlyOffline)
                    disk.InvokeMethod("Offline", null);
                else if (!offline && currentlyOffline)
                    disk.InvokeMethod("Online", null);

                ManagementBaseObject attrs = disk.GetMethodParameters("SetAttributes");
                attrs["IsReadOnly"] = readOnly;
                disk.InvokeMethod("SetAttributes", attrs, null);
            }
        }
        if (!found)
            throw new IOException($"External USB disk {diskNumber} was not found.");
    }

    public static String[] FindUsbFunctions(String hardwareId)
    {
        using ManagementObjectSearcher search = new ManagementObjectSearcher(
            "SELECT Name,PNPDeviceID FROM Win32_PnPEntity WHERE Present=TRUE");
        using ManagementObjectCollection results = search.Get();
        HashSet<String> names = new HashSet<String>(StringComparer.OrdinalIgnoreCase);
        foreach (ManagementObject item in results)
        {
            using (item)
            {
                if (item["PNPDeviceID"] is String id && id.StartsWith(@"USB\" + hardwareId, StringComparison.OrdinalIgnoreCase)
                    && item["Name"] is String name) names.Add(name);
            }
        }
        return names.Order().ToArray();
    }

    public static FileStream Open(UsbDisk disk)
    {
        if (!disk.IsProtected) throw new IOException("Take the identified handset disk offline or mark it read-only in Windows before capture.");
        SafeFileHandle handle = CreateFile(disk.Path, 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            VerifyHandle(handle, disk);
            return new FileStream(handle, FileAccess.Read, 1, false);
        }
        catch { handle.Dispose(); throw; }
    }

    public static FileStream OpenReadWrite(UsbDisk disk)
    {
        if (!disk.IsProtected)
            throw new IOException("Take the identified handset USB disk offline in Windows before writing a raw partition.");
        SafeFileHandle handle = CreateFile(disk.Path, 0xC0000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            VerifyHandle(handle, disk);
            return new FileStream(handle, FileAccess.ReadWrite, 1, false);
        }
        catch { handle.Dispose(); throw; }
    }

    private static void VerifyHandle(SafeFileHandle handle, UsbDisk disk)
    {
        Byte[] identity = Query(handle, 0x2D1080, 12); // IOCTL_STORAGE_GET_DEVICE_NUMBER
        Byte[] geometry = Query(handle, 0x7405C, 8);  // IOCTL_DISK_GET_LENGTH_INFO
        if (BitConverter.ToUInt32(identity) != 7 || BitConverter.ToUInt32(identity, 4) != disk.Number ||
            BitConverter.ToInt64(geometry) != disk.Length)
            throw new IOException("Disk changed after enumeration.");
    }

    private static Byte[] Query(SafeFileHandle handle, UInt32 code, Int32 size)
    {
        Byte[] result = new Byte[size];
        if (!DeviceIoControl(handle, code, IntPtr.Zero, 0, result, size, out Int32 written, IntPtr.Zero))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        if (written != size) throw new IOException("Incomplete storage descriptor.");
        return result;
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(String path, UInt32 access, UInt32 share, IntPtr security,
        UInt32 creation, UInt32 flags, IntPtr template);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern Boolean DeviceIoControl(SafeFileHandle handle, UInt32 code, IntPtr input, Int32 inputSize,
        [Out] Byte[] output, Int32 size, out Int32 returned, IntPtr overlapped);
}

