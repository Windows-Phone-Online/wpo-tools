using System.Globalization;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using WPO.Core;
using WPO.Windows;

namespace WPO.Servicing;

public static class CrossPlatformUsb
{
    public static IBulkUsbChannel? TryOpenNokiaNormal()
    {
        if (OperatingSystem.IsWindows()) return WindowsUsbTransport.TryOpenNokiaNormal();
        if (OperatingSystem.IsLinux())
        {
            return LinuxUsbDevFs.TryOpen(0x0421, 0x0661, preferredInterface: 3)
                ?? LinuxUsbDevFs.TryOpen(0x045E, 0x0A00, preferredInterface: 3);
        }
        return null;
    }

    public static IBulkUsbChannel? TryOpenNokiaService()
    {
        if (OperatingSystem.IsWindows()) return WindowsUsbTransport.TryOpenNokiaService();
        if (OperatingSystem.IsLinux())
        {
            return LinuxUsbDevFs.TryOpen(0x0421, 0x0714, preferredInterface: 0)
                ?? LinuxUsbDevFs.TryOpen(0x045E, 0x0A02, preferredInterface: 0);
        }
        return null;
    }

    public static IBulkUsbChannel? TryOpenMicrosoftFfu()
    {
        if (OperatingSystem.IsWindows()) return WindowsUsbTransport.TryOpenMicrosoftFfu();
        if (OperatingSystem.IsLinux()) return LinuxUsbDevFs.TryOpen(0x045E, 0x062A, preferredInterface: 0);
        return null;
    }

    public static IBulkUsbChannel? TryOpenQualcommEmergency()
    {
        if (OperatingSystem.IsWindows()) return WindowsUsbTransport.TryOpenQualcommEmergency();
        if (OperatingSystem.IsLinux()) return LinuxUsbDevFs.TryOpen(0x05C6, 0x9008, preferredInterface: 0);
        return null;
    }

    public static IBulkUsbChannel? TryOpenFastboot()
    {
        if (OperatingSystem.IsWindows()) return WindowsUsbTransport.TryOpenFastboot();
        if (OperatingSystem.IsLinux())
        {
            return LinuxUsbDevFs.TryOpen(0x18D1, 0x4EE0, preferredInterface: 0)
                ?? LinuxUsbDevFs.TryOpen(0x18D1, 0xD00D, preferredInterface: 0);
        }
        return null;
    }

    public static IBulkUsbChannel? TryOpenWpoBootloader()
    {
        if (OperatingSystem.IsWindows()) return WindowsUsbTransport.TryOpenWpoBootloader();
        if (OperatingSystem.IsLinux()) return LinuxUsbDevFs.TryOpen(0x1209, 0x5750, preferredInterface: 0);
        return null;
    }

    public static Stream? TryOpenLinuxGadgetSerial()
    {
        if (OperatingSystem.IsWindows())
        {
            String? port = WindowsUsbTransport.FindLinuxGadgetComPort();
            return port != null ? WindowsUsbTransport.OpenSerialStream(port, 115200) : null;
        }
        if (OperatingSystem.IsLinux())
        {
            String? acm = Directory.Exists("/dev")
                ? Directory.EnumerateFiles("/dev", "ttyACM*").Order(StringComparer.Ordinal).FirstOrDefault()
                : null;
            return acm != null ? new FileStream(acm, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite) : null;
        }
        if (OperatingSystem.IsMacOS())
        {
            String? cu = Directory.Exists("/dev")
                ? Directory.EnumerateFiles("/dev", "cu.usbmodem*").Order(StringComparer.Ordinal).FirstOrDefault()
                : null;
            return cu != null ? new FileStream(cu, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite) : null;
        }
        return null;
    }

    private static class LinuxUsbDevFs
    {
        private const UInt64 UsbDevFsClaimInterface = 0x8004550FUL;
        private const UInt64 UsbDevFsReleaseInterface = 0x80045510UL;
        private const UInt64 UsbDevFsBulk = 0xC0185502UL;

        public static IBulkUsbChannel? TryOpen(UInt16 vendorId, UInt16 productId, Int32 preferredInterface)
        {
            const String SysBus = "/sys/bus/usb/devices";
            if (!Directory.Exists(SysBus)) return null;
            foreach (String dir in Directory.EnumerateDirectories(SysBus))
            {
                try
                {
                    String vFile = Path.Combine(dir, "idVendor");
                    String pFile = Path.Combine(dir, "idProduct");
                    String bFile = Path.Combine(dir, "busnum");
                    String dFile = Path.Combine(dir, "devnum");
                    if (!File.Exists(vFile) || !File.Exists(pFile) || !File.Exists(bFile) || !File.Exists(dFile))
                        continue;

                    UInt16 vid = UInt16.Parse(File.ReadAllText(vFile).Trim(), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                    UInt16 pid = UInt16.Parse(File.ReadAllText(pFile).Trim(), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                    if (vid != vendorId || pid != productId) continue;

                    Int32 bus = Int32.Parse(File.ReadAllText(bFile).Trim(), CultureInfo.InvariantCulture);
                    Int32 dev = Int32.Parse(File.ReadAllText(dFile).Trim(), CultureInfo.InvariantCulture);
                    Byte[] descriptors = File.ReadAllBytes(Path.Combine(dir, "descriptors"));
                    (Byte InEp, Byte OutEp)? eps = FindBulkEndpoints(descriptors, preferredInterface);
                    if (eps == null) continue;

                    String nodePath = String.Format(CultureInfo.InvariantCulture, "/dev/bus/usb/{0:D3}/{1:D3}", bus, dev);
                    return new UsbDevFsChannel(nodePath, preferredInterface, eps.Value.InEp, eps.Value.OutEp);
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
            return null;
        }

        private static (Byte InEp, Byte OutEp)? FindBulkEndpoints(ReadOnlySpan<Byte> descriptors, Int32 targetInterface)
        {
            Int32 pos = 0;
            Int32 currentIf = -1;
            Byte? epIn = null;
            Byte? epOut = null;
            while (pos + 2 <= descriptors.Length)
            {
                Byte len = descriptors[pos];
                Byte type = descriptors[pos + 1];
                if (len < 2 || pos + len > descriptors.Length) break;
                if (type == 4 && len >= 9)
                {
                    currentIf = descriptors[pos + 2];
                }
                else if (type == 5 && len >= 7 && currentIf == targetInterface && (descriptors[pos + 3] & 0x03) == 2)
                {
                    Byte addr = descriptors[pos + 2];
                    if ((addr & 0x80) != 0) epIn ??= addr;
                    else epOut ??= addr;
                }
                pos += len;
            }
            return epIn != null && epOut != null ? (epIn.Value, epOut.Value) : null;
        }

        private sealed class UsbDevFsChannel : IBulkUsbChannel
        {
            private readonly FileStream _file;
            private readonly Int32 _interfaceNumber;
            private readonly Byte _inEp;
            private readonly Byte _outEp;
            private UInt32 _timeoutMs = 5000U;

            public UsbDevFsChannel(String devNode, Int32 interfaceNumber, Byte inEp, Byte outEp)
            {
                _file = new FileStream(devNode, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
                _interfaceNumber = interfaceNumber;
                _inEp = inEp;
                _outEp = outEp;
                Int32 iface = interfaceNumber;
                if (IoctlInt(_file.SafeFileHandle, UsbDevFsClaimInterface, ref iface) != 0)
                {
                    _file.Dispose();
                    throw new IOException($"Failed to claim Linux USB interface {interfaceNumber} on {devNode}.");
                }
            }

            public void SetTimeout(Int32 milliseconds) =>
                _timeoutMs = checked((UInt32)Math.Max(50, milliseconds));

            public void Send(ReadOnlySpan<Byte> data)
            {
                Int32 offset = 0;
                while (offset < data.Length || data.Length == 0)
                {
                    Int32 chunkLen = Math.Min(16384, data.Length - offset);
                    Byte[] buf = data.Slice(offset, chunkLen).ToArray();
                    GCHandle pin = GCHandle.Alloc(buf, GCHandleType.Pinned);
                    try
                    {
                        BulkTransfer xfer = new BulkTransfer
                        {
                            Ep = _outEp,
                            Len = (UInt32)chunkLen,
                            Timeout = _timeoutMs,
                            Data = pin.AddrOfPinnedObject()
                        };
                        Int32 rc = IoctlBulk(_file.SafeFileHandle, UsbDevFsBulk, ref xfer);
                        if (rc < 0) throw new IOException($"Linux USB bulk write failed with {Marshal.GetLastPInvokeError()}.");
                        if (data.Length == 0) break;
                        offset += rc;
                    }
                    finally
                    {
                        pin.Free();
                    }
                }
            }

            public Int32 Receive(Span<Byte> buffer)
            {
                Int32 maxLen = Math.Min(16384, buffer.Length);
                Byte[] buf = new Byte[maxLen];
                GCHandle pin = GCHandle.Alloc(buf, GCHandleType.Pinned);
                try
                {
                    BulkTransfer xfer = new BulkTransfer
                    {
                        Ep = _inEp,
                        Len = (UInt32)maxLen,
                        Timeout = _timeoutMs,
                        Data = pin.AddrOfPinnedObject()
                    };
                    Int32 rc = IoctlBulk(_file.SafeFileHandle, UsbDevFsBulk, ref xfer);
                    if (rc < 0) throw new IOException($"Linux USB bulk read failed with {Marshal.GetLastPInvokeError()}.");
                    buf.AsSpan(0, rc).CopyTo(buffer);
                    return rc;
                }
                finally
                {
                    pin.Free();
                }
            }

            public void Dispose()
            {
                Int32 iface = _interfaceNumber;
                IoctlInt(_file.SafeFileHandle, UsbDevFsReleaseInterface, ref iface);
                _file.Dispose();
            }

            [StructLayout(LayoutKind.Sequential)]
            private struct BulkTransfer
            {
                public UInt32 Ep;
                public UInt32 Len;
                public UInt32 Timeout;
                public IntPtr Data;
            }

            [DllImport("libc", EntryPoint = "ioctl", SetLastError = true)]
            private static extern Int32 IoctlInt(SafeFileHandle fd, UInt64 request, ref Int32 arg);

            [DllImport("libc", EntryPoint = "ioctl", SetLastError = true)]
            private static extern Int32 IoctlBulk(SafeFileHandle fd, UInt64 request, ref BulkTransfer arg);
        }
    }
}
