using System.ComponentModel;
using System.Management;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;
using WPO.Core;

namespace WPO.Windows;

public static class WindowsUsbTransport
{
    private static readonly Guid NokiaNormalInterface = new Guid("7eaff726-34cc-4204-b09d-f95471b873cf");
    private static readonly Guid NokiaFlashInterface = new Guid("9e3bd5f7-9690-4fcc-8810-3e2650cd6ecc");
    private static readonly Guid MicrosoftFfuInterface = new Guid("82809dd0-51f5-11e1-b86c-0800200c9a66");
    private static readonly Guid LumiaEmergencyInterface = new Guid("71de994d-8b7c-43db-a27e-2ae7cd579a0c");
    private static readonly Guid AndroidFastbootInterface = new Guid("f72fe0d4-cbcb-407d-8814-9ed673d0dd6b");
    private static readonly Guid WpoBootloaderInterface = new Guid("7a5b9d1e-4c2f-4e8a-9b3c-1f6e8a2d4c5e");
    private static readonly Guid UsbDeviceInterface = new Guid("a5dcbf10-6530-11d2-901f-00c04fb951ed");

    public static IBulkUsbChannel? TryOpenNokiaNormal() =>
        TryOpenWinUsb(NokiaNormalInterface, "VID_0421&PID_0661&MI_03")
        ?? TryOpenWinUsb(NokiaNormalInterface, "VID_045E&PID_0A00&MI_03")
        ?? TryOpenWinUsb(NokiaNormalInterface, "VID_045E&PID_0A00");

    public static IBulkUsbChannel? TryOpenNokiaService() =>
        TryOpenWinUsb(NokiaFlashInterface, "VID_0421&PID_0714")
        ?? TryOpenWinUsb(NokiaFlashInterface, "VID_045E&PID_0A02");

    public static IBulkUsbChannel? TryOpenMicrosoftFfu() =>
        TryOpenWinUsb(MicrosoftFfuInterface, "VID_045E&PID_062A")
        ?? TryOpenWinUsb(UsbDeviceInterface, "VID_045E&PID_062A");

    public static IBulkUsbChannel? TryOpenQualcommEmergency()
    {
        IBulkUsbChannel? winUsb = TryOpenWinUsb(LumiaEmergencyInterface, "VID_05C6&PID_9008")
            ?? TryOpenWinUsb(UsbDeviceInterface, "VID_05C6&PID_9008");
        if (winUsb != null) return winUsb;

        String? comPort = FindComPortByHardwareId("VID_05C6&PID_9008");
        return comPort != null ? new Win32SerialChannel(comPort, 115200) : null;
    }

    public static IBulkUsbChannel? TryOpenFastboot() =>
        TryOpenWinUsb(AndroidFastbootInterface, "VID_18D1&PID_4EE0")
        ?? TryOpenWinUsb(AndroidFastbootInterface, "VID_18D1&PID_D00D")
        ?? TryOpenWinUsb(UsbDeviceInterface, "VID_18D1&PID_4EE0")
        ?? TryOpenWinUsb(UsbDeviceInterface, "VID_18D1&PID_D00D");

    public static IBulkUsbChannel? TryOpenWpoBootloader() =>
        TryOpenWinUsb(WpoBootloaderInterface, "VID_1209&PID_5750")
        ?? TryOpenWinUsb(UsbDeviceInterface, "VID_1209&PID_5750");

    public static String? FindLinuxGadgetComPort() =>
        FindComPortByHardwareId("VID_1D6B&PID_0104");

    public static Stream OpenSerialStream(String comPortName, Int32 baudRate = 115200) =>
        new Win32SerialStream(comPortName, baudRate);

    private static IBulkUsbChannel? TryOpenWinUsb(Guid interfaceGuid, String hardwarePrefix)
    {
        String[] paths = EnumerateInterfacePaths(interfaceGuid, hardwarePrefix);
        if (paths.Length == 0) return null;
        try
        {
            return new WinUsbBulkChannel(paths[0]);
        }
        catch (Win32Exception)
        {
            return null;
        }
        catch (IOException)
        {
            return null;
        }
    }

    private static String[] EnumerateInterfacePaths(Guid interfaceGuid, String hardwarePrefix)
    {
        UInt32 cr = CM_Get_Device_Interface_List_SizeW(out UInt32 size, ref interfaceGuid, null, 0);
        if (cr != 0 || size == 0) return [];
        Char[] list = new Char[checked((Int32)size)];
        if (CM_Get_Device_Interface_ListW(ref interfaceGuid, null, list, size, 0) != 0) return [];
        return new String(list)
            .Split('\0', StringSplitOptions.RemoveEmptyEntries)
            .Where(path => path.Contains(hardwarePrefix, StringComparison.OrdinalIgnoreCase))
            .ToArray();
    }

    private static String? FindComPortByHardwareId(String hardwareId)
    {
        using ManagementObjectSearcher searcher = new ManagementObjectSearcher(
            "SELECT Name,PNPDeviceID FROM Win32_PnPEntity WHERE Present=TRUE");
        using ManagementObjectCollection items = searcher.Get();
        foreach (ManagementObject item in items)
        {
            using (item)
            {
                if (item["PNPDeviceID"] is not String pnp ||
                    !pnp.Contains(hardwareId, StringComparison.OrdinalIgnoreCase) ||
                    item["Name"] is not String name)
                {
                    continue;
                }
                Match m = Regex.Match(name, @"\((COM\d+)\)", RegexOptions.IgnoreCase);
                if (m.Success) return m.Groups[1].Value.ToUpperInvariant();
            }
        }
        return null;
    }

    private sealed class WinUsbBulkChannel : IBulkUsbChannel
    {
        private readonly SafeFileHandle _device;
        private IntPtr _usb;
        private readonly Byte _inPipe;
        private readonly Byte _outPipe;

        public WinUsbBulkChannel(String devicePath)
        {
            _device = CreateFileW(devicePath, 0xC0000000U, 3U, IntPtr.Zero, 3U, 0x40000000U, IntPtr.Zero);
            try
            {
                if (_device.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
                if (!WinUsb_Initialize(_device, out _usb)) throw new Win32Exception(Marshal.GetLastWin32Error());
                Byte[] descriptor = new Byte[9];
                if (!WinUsb_QueryInterfaceSettings(_usb, 0, descriptor))
                    throw new Win32Exception(Marshal.GetLastWin32Error());

                Byte? foundIn = null;
                Byte? foundOut = null;
                for (Byte index = 0; index < descriptor[4]; index++)
                {
                    if (!WinUsb_QueryPipe(_usb, 0, index, out Pipe pipe))
                        throw new Win32Exception(Marshal.GetLastWin32Error());
                    if (pipe.Type != 2) continue;
                    if ((pipe.Id & 0x80) != 0) foundIn ??= pipe.Id;
                    else foundOut ??= pipe.Id;
                }
                if (foundIn == null || foundOut == null)
                    throw new InvalidDataException("USB interface does not expose bulk IN and OUT endpoints.");

                _inPipe = foundIn.Value;
                _outPipe = foundOut.Value;
                SetTimeout(5000);
            }
            catch
            {
                Dispose();
                throw;
            }
        }

        public void SetTimeout(Int32 milliseconds)
        {
            UInt32 ms = checked((UInt32)Math.Max(50, milliseconds));
            WinUsb_SetPipePolicy(_usb, _inPipe, 3U, 4U, ref ms);
            WinUsb_SetPipePolicy(_usb, _outPipe, 3U, 4U, ref ms);
        }

        public void Send(ReadOnlySpan<Byte> data)
        {
            Int32 offset = 0;
            Byte[] chunk = new Byte[Math.Min(Math.Max(data.Length, 1), 1024 * 1024)];
            if (data.Length == 0)
            {
                if (!WinUsb_WritePipe(_usb, _outPipe, [], 0U, out UInt32 _, IntPtr.Zero))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                return;
            }
            while (offset < data.Length)
            {
                Int32 take = Math.Min(chunk.Length, data.Length - offset);
                data.Slice(offset, take).CopyTo(chunk);
                if (!WinUsb_WritePipe(_usb, _outPipe, chunk, (UInt32)take, out UInt32 written, IntPtr.Zero))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                if (written == 0) throw new IOException("Zero-byte WinUSB bulk write.");
                offset += checked((Int32)written);
            }
        }

        public Int32 Receive(Span<Byte> buffer)
        {
            Byte[] temp = new Byte[buffer.Length];
            if (!WinUsb_ReadPipe(_usb, _inPipe, temp, (UInt32)temp.Length, out UInt32 read, IntPtr.Zero))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            Int32 count = checked((Int32)read);
            temp.AsSpan(0, count).CopyTo(buffer);
            return count;
        }

        public void Dispose()
        {
            if (_usb != IntPtr.Zero)
            {
                WinUsb_Free(_usb);
                _usb = IntPtr.Zero;
            }
            _device.Dispose();
        }
    }

    private sealed class Win32SerialChannel : IBulkUsbChannel
    {
        private readonly Win32SerialStream _stream;

        public Win32SerialChannel(String portName, Int32 baudRate)
        {
            _stream = new Win32SerialStream(portName, baudRate);
        }

        public void Send(ReadOnlySpan<Byte> data)
        {
            _stream.Write(data);
            _stream.Flush();
        }

        public Int32 Receive(Span<Byte> buffer) => _stream.Read(buffer);

        public void SetTimeout(Int32 milliseconds) => _stream.SetTimeouts(milliseconds);

        public void Dispose() => _stream.Dispose();
    }

    private sealed class Win32SerialStream : Stream
    {
        private readonly SafeFileHandle _handle;

        public Win32SerialStream(String portName, Int32 baudRate)
        {
            String devicePath = portName.StartsWith(@"\\.\", StringComparison.Ordinal) ? portName : @"\\.\" + portName;
            _handle = CreateFileW(devicePath, 0xC0000000U, 0U, IntPtr.Zero, 3U, 0U, IntPtr.Zero);
            if (_handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
            try
            {
                Dcb dcb = new Dcb { DCBlength = (UInt32)Marshal.SizeOf<Dcb>() };
                if (!GetCommState(_handle, ref dcb)) throw new Win32Exception(Marshal.GetLastWin32Error());
                dcb.BaudRate = (UInt32)baudRate;
                dcb.ByteSize = 8;
                dcb.Parity = 0;
                dcb.StopBits = 0;
                dcb.Flags = 0x00000001U; // fBinary
                if (!SetCommState(_handle, ref dcb)) throw new Win32Exception(Marshal.GetLastWin32Error());
                EscapeCommFunction(_handle, 5U); // SETDTR
                EscapeCommFunction(_handle, 3U); // SETRTS
                SetTimeouts(2000);
            }
            catch
            {
                _handle.Dispose();
                throw;
            }
        }

        public void SetTimeouts(Int32 ms)
        {
            CommTimeouts timeouts = new CommTimeouts
            {
                ReadIntervalTimeout = 50U,
                ReadTotalTimeoutMultiplier = 0U,
                ReadTotalTimeoutConstant = (UInt32)Math.Max(50, ms),
                WriteTotalTimeoutMultiplier = 0U,
                WriteTotalTimeoutConstant = (UInt32)Math.Max(500, ms)
            };
            SetCommTimeouts(_handle, ref timeouts);
        }

        public override Boolean CanRead => true;
        public override Boolean CanSeek => false;
        public override Boolean CanWrite => true;
        public override Int64 Length => throw new NotSupportedException();
        public override Int64 Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override Int32 Read(Byte[] buffer, Int32 offset, Int32 count) =>
            Read(buffer.AsSpan(offset, count));

        public override Int32 Read(Span<Byte> buffer)
        {
            Byte[] tmp = new Byte[buffer.Length];
            if (!ReadFile(_handle, tmp, (UInt32)tmp.Length, out UInt32 read, IntPtr.Zero))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            Int32 n = checked((Int32)read);
            tmp.AsSpan(0, n).CopyTo(buffer);
            return n;
        }

        public override void Write(Byte[] buffer, Int32 offset, Int32 count) =>
            Write(buffer.AsSpan(offset, count));

        public override void Write(ReadOnlySpan<Byte> buffer)
        {
            Byte[] tmp = buffer.ToArray();
            if (!WriteFile(_handle, tmp, (UInt32)tmp.Length, out UInt32 written, IntPtr.Zero))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            if (written != tmp.Length) throw new IOException("Short serial write.");
        }

        public override void Flush() => FlushFileBuffers(_handle);
        public override Int64 Seek(Int64 offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(Int64 value) => throw new NotSupportedException();

        protected override void Dispose(Boolean disposing)
        {
            if (disposing) _handle.Dispose();
            base.Dispose(disposing);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Pipe { public Int32 Type; public Byte Id; public UInt16 MaximumPacketSize; public Byte Interval; }

    [StructLayout(LayoutKind.Sequential)]
    private struct Dcb
    {
        public UInt32 DCBlength;
        public UInt32 BaudRate;
        public UInt32 Flags;
        public UInt16 wReserved;
        public UInt16 XonLim;
        public UInt16 XoffLim;
        public Byte ByteSize;
        public Byte Parity;
        public Byte StopBits;
        public Byte XonChar;
        public Byte XoffChar;
        public Byte ErrorChar;
        public Byte EofChar;
        public Byte EvtChar;
        public UInt16 wReserved1;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CommTimeouts
    {
        public UInt32 ReadIntervalTimeout;
        public UInt32 ReadTotalTimeoutMultiplier;
        public UInt32 ReadTotalTimeoutConstant;
        public UInt32 WriteTotalTimeoutMultiplier;
        public UInt32 WriteTotalTimeoutConstant;
    }

    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern UInt32 CM_Get_Device_Interface_List_SizeW(out UInt32 size, ref Guid id, String? deviceId, UInt32 flags);
    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern UInt32 CM_Get_Device_Interface_ListW(ref Guid id, String? deviceId, [Out] Char[] list, UInt32 length, UInt32 flags);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(String path, UInt32 access, UInt32 share, IntPtr security,
        UInt32 disposition, UInt32 flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern Boolean ReadFile(SafeFileHandle handle, [Out] Byte[] buffer, UInt32 count, out UInt32 read, IntPtr overlapped);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern Boolean WriteFile(SafeFileHandle handle, Byte[] buffer, UInt32 count, out UInt32 written, IntPtr overlapped);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern Boolean FlushFileBuffers(SafeFileHandle handle);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern Boolean GetCommState(SafeFileHandle handle, ref Dcb dcb);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern Boolean SetCommState(SafeFileHandle handle, ref Dcb dcb);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern Boolean SetCommTimeouts(SafeFileHandle handle, ref CommTimeouts timeouts);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern Boolean EscapeCommFunction(SafeFileHandle handle, UInt32 func);
    [DllImport("winusb.dll", SetLastError = true)]
    private static extern Boolean WinUsb_Initialize(SafeFileHandle device, out IntPtr usb);
    [DllImport("winusb.dll")]
    private static extern Boolean WinUsb_Free(IntPtr usb);
    [DllImport("winusb.dll", SetLastError = true)]
    private static extern Boolean WinUsb_QueryInterfaceSettings(IntPtr usb, Byte setting, [Out] Byte[] descriptor);
    [DllImport("winusb.dll", SetLastError = true)]
    private static extern Boolean WinUsb_QueryPipe(IntPtr usb, Byte setting, Byte index, out Pipe pipe);
    [DllImport("winusb.dll", SetLastError = true)]
    private static extern Boolean WinUsb_SetPipePolicy(IntPtr usb, Byte pipe, UInt32 policy, UInt32 length, ref UInt32 value);
    [DllImport("winusb.dll", SetLastError = true)]
    private static extern Boolean WinUsb_WritePipe(IntPtr usb, Byte pipe, Byte[] data, UInt32 length, out UInt32 sent, IntPtr overlapped);
    [DllImport("winusb.dll", SetLastError = true)]
    private static extern Boolean WinUsb_ReadPipe(IntPtr usb, Byte pipe, [Out] Byte[] data, UInt32 length, out UInt32 read, IntPtr overlapped);
}
