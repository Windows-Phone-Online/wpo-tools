using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace WPO.Windows;

internal sealed class PhoneUsbConnection : IDisposable
{
    private readonly SafeFileHandle device;
    private IntPtr usb;
    public Byte Input { get; }
    public Byte Output { get; }

    internal PhoneUsbConnection(Guid interfaceId, String hardwareId)
    {
        CheckConfig(CM_Get_Device_Interface_List_SizeW(out UInt32 size, ref interfaceId, null, 0));
        Char[] list = new Char[checked((Int32)size)];
        CheckConfig(CM_Get_Device_Interface_ListW(ref interfaceId, null, list, size, 0));
        String[] paths = new String(list).Split('\0', StringSplitOptions.RemoveEmptyEntries)
            .Where(path => path.StartsWith(@"\\?\usb#" + hardwareId + "#", StringComparison.OrdinalIgnoreCase)).ToArray();
        if (paths.Length != 1) throw new IOException($"Expected one {hardwareId} interface, found {paths.Length}.");
        device = CreateFileW(paths[0], 0xC0000000, 3, IntPtr.Zero, 3, 0x40000000, IntPtr.Zero);
        try
        {
            if (device.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
            Check(WinUsb_Initialize(device, out usb), "Open WinUSB interface");
            Byte[] descriptor = new Byte[9];
            Check(WinUsb_QueryInterfaceSettings(usb, 0, descriptor), "Read USB interface descriptor");
            List<Byte> inputs = new List<Byte>();
            List<Byte> outputs = new List<Byte>();
            for (Byte index = 0; index < descriptor[4]; index++)
            {
                Check(WinUsb_QueryPipe(usb, 0, index, out Pipe pipe), "Read endpoint descriptor");
                if (pipe.Type == 2)
                {
                    List<Byte> group = (pipe.Id & 0x80) != 0 ? inputs : outputs;
                    group.Add(pipe.Id);
                }
            }
            if (inputs.Count != 1 || outputs.Count != 1) throw new InvalidDataException("Ambiguous bulk endpoints.");
            Input = inputs[0];
            Output = outputs[0];
            UInt32 timeout = 2000;
            Check(WinUsb_SetPipePolicy(usb, Input, 3, 4, ref timeout), "Set input timeout");
            Check(WinUsb_SetPipePolicy(usb, Output, 3, 4, ref timeout), "Set output timeout");
        }
        catch { Dispose(); throw; }
    }

    internal void Send(Byte command) => Send([command]);

    internal void Send(Byte[] request)
    {
        Check(WinUsb_WritePipe(usb, Output, request, checked((UInt32)request.Length), out UInt32 sent, IntPtr.Zero), "Send USB request");
        if (sent != request.Length) throw new IOException("Incomplete USB command transfer.");
    }

    internal Int32 Receive(Byte[] buffer)
    {
        Check(WinUsb_ReadPipe(usb, Input, buffer, checked((UInt32)buffer.Length), out UInt32 read, IntPtr.Zero),
            "Receive USB reply");
        if (read == 0) throw new EndOfStreamException("Empty USB transfer.");
        return checked((Int32)read);
    }

    public void Dispose()
    {
        if (usb != IntPtr.Zero) { WinUsb_Free(usb); usb = IntPtr.Zero; }
        device.Dispose();
    }

    private static void CheckConfig(UInt32 result)
    {
        if (result != 0) throw new IOException($"Windows device enumeration failed with CONFIGRET 0x{result:X}.");
    }

    private static void Check(Boolean success, String operation)
    {
        if (success) return;
        Int32 error = Marshal.GetLastWin32Error();
        throw new Win32Exception(error, $"{operation}: {new Win32Exception(error).Message}");
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Pipe { public Int32 Type; public Byte Id; public UInt16 MaximumPacketSize; public Byte Interval; }

    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern UInt32 CM_Get_Device_Interface_List_SizeW(out UInt32 size, ref Guid id, String? deviceId, UInt32 flags);
    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern UInt32 CM_Get_Device_Interface_ListW(ref Guid id, String? deviceId, [Out] Char[] list, UInt32 length, UInt32 flags);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(String path, UInt32 access, UInt32 share, IntPtr security,
        UInt32 disposition, UInt32 flags, IntPtr template);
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
