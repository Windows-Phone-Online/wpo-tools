using System.Globalization;
using System.Text;
using WPO.Core;
using WPO.Devices.Lumia1520;
using WPO.Linux;
using WPO.Servicing;

namespace WPO.Boot;

public sealed record FastbootResponse(
    String Status,
    String Message,
    String[] InfoLines,
    String TextOutput);

public static class FastbootClient
{
    public static FastbootResponse GetVarAll()
    {
        using IBulkUsbChannel usb = OpenFastbootOrThrow();
        return ExecuteCommand(usb, "getvar:all");
    }

    public static String GetVar(String variable)
    {
        using IBulkUsbChannel usb = OpenFastbootOrThrow();
        return ExecuteCommand(usb, "getvar:" + variable).Message;
    }

    public static FastbootResponse OemLog()
    {
        using IBulkUsbChannel usb = OpenFastbootOrThrow();
        return ExecuteCommand(usb, "oem log");
    }

    public static FastbootResponse BootRm940(String bootImagePath)
    {
        AndroidBootImageReport report = AndroidBootImage.Inspect(bootImagePath);
        if (!report.Rm940ChecksPassed)
            throw new InvalidDataException("Refusing to fastboot boot an image that failed RM-940 safety checks.");

        Byte[] image = File.ReadAllBytes(report.Path);
        using IBulkUsbChannel usb = OpenFastbootOrThrow();
        DownloadBuffer(usb, image);
        return ExecuteCommand(usb, "boot");
    }

    public static FastbootResponse Flash(String partition, String imagePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(partition);
        if (partition.Equals("DPP", StringComparison.OrdinalIgnoreCase) ||
            partition.StartsWith("MODEM_FS", StringComparison.OrdinalIgnoreCase) ||
            partition.Equals("SBL1", StringComparison.OrdinalIgnoreCase) ||
            partition.Equals("SBL2", StringComparison.OrdinalIgnoreCase) ||
            partition.Equals("SBL3", StringComparison.OrdinalIgnoreCase) ||
            partition.Equals("TZ", StringComparison.OrdinalIgnoreCase) ||
            partition.Equals("RPM", StringComparison.OrdinalIgnoreCase) ||
            partition.Equals("UEFI", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException($"Refusing to overwrite critical calibration or boot-chain partition '{partition}' over fastboot.");
        }

        String fullImage = Path.GetFullPath(imagePath);
        using FileStream file = File.OpenRead(fullImage);
        using IBulkUsbChannel usb = OpenFastbootOrThrow();
        Int64 maxDownload = QueryMaxDownloadBytes(usb);
        if (file.Length <= maxDownload)
        {
            Byte[] all = new Byte[checked((Int32)file.Length)];
            file.ReadExactly(all);
            DownloadBuffer(usb, all);
            return ExecuteCommand(usb, "flash:" + partition);
        }
        throw new InvalidDataException(
            $"Image length {file.Length:N0} exceeds lk1st max-download-size {maxDownload:N0}. Keep Data image <= {maxDownload:N0} bytes.");
    }

    public static FastbootResponse Reboot()
    {
        using IBulkUsbChannel usb = OpenFastbootOrThrow();
        return ExecuteCommand(usb, "reboot");
    }

    public static CaptureManifest CaptureFullEmmc(String destinationDirectory)
    {
        using IBulkUsbChannel usb = OpenFastbootOrThrow();
        usb.SetTimeout(30000);

        String capText = ExecuteCommand(usb, "getvar:mmc-capacity").Message.Trim();
        Int64 capacity = capText.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
            ? Int64.Parse(capText[2..], NumberStyles.HexNumber, CultureInfo.InvariantCulture)
            : Int64.Parse(capText, CultureInfo.InvariantCulture);

        if (capacity <= 0 || (capacity % 512) != 0)
            throw new InvalidDataException($"Invalid eMMC capacity '{capText}' reported by lk1st.");

        Byte[] gptSnapshot = FetchRange(usb, "mmc", 0UL, 34 * 512);
        PartitionTable primaryTable = PartitionTable.ReadPrimarySnapshot(gptSnapshot);
        DeviceLayout layout = new DeviceLayout(Lumia1520Board.Model, Lumia1520Board.FactoryProductCode, primaryTable.Partitions);

        using FastbootMmcStream stream = new FastbootMmcStream(usb, capacity);
        return DiskCapture.Create(stream, capacity, 512, layout, destinationDirectory);
    }

    internal static IBulkUsbChannel OpenFastbootOrThrow() =>
        CrossPlatformUsb.TryOpenFastboot()
        ?? throw new IOException("No lk1st Fastboot USB device (18D1:4EE0 / 18D1:D00D) is currently connected.");

    internal static FastbootResponse ExecuteCommand(IBulkUsbChannel usb, String command)
    {
        usb.Send(Encoding.ASCII.GetBytes(command));
        return ReadStatusLoop(usb);
    }

    internal static void DownloadBuffer(IBulkUsbChannel usb, ReadOnlySpan<Byte> payload)
    {
        usb.SetTimeout(30000);
        String cmd = String.Format(CultureInfo.InvariantCulture, "download:{0:x8}", payload.Length);
        usb.Send(Encoding.ASCII.GetBytes(cmd));

        Byte[] reply = new Byte[256];
        Int32 n = usb.Receive(reply);
        String header = Encoding.ASCII.GetString(reply, 0, n);
        if (!header.StartsWith("DATA", StringComparison.Ordinal))
            throw new IOException($"Fastboot download rejected: {header}");

        Int32 offset = 0;
        const Int32 Chunk = 1024 * 1024;
        while (offset < payload.Length)
        {
            Int32 len = Math.Min(Chunk, payload.Length - offset);
            usb.Send(payload.Slice(offset, len));
            offset += len;
        }

        FastbootResponse finalResp = ReadStatusLoop(usb);
        if (finalResp.Status != "OKAY")
            throw new IOException($"Fastboot download failed: {finalResp.Message}");
    }

    internal static Byte[] FetchRange(IBulkUsbChannel usb, String target, UInt64 offset, Int32 byteLength)
    {
        String cmd = String.Format(CultureInfo.InvariantCulture, "fetch:{0}:0x{1:x}:0x{2:x}", target, offset, byteLength);
        usb.Send(Encoding.ASCII.GetBytes(cmd));

        List<String> info = new List<String>();
        StringBuilder text = new StringBuilder();
        Byte[] pkt = new Byte[65536];
        Int32 declaredBytes = -1;
        Byte[]? output = null;
        Int32 received = 0;

        while (true)
        {
            Int32 n = usb.Receive(pkt);
            if (n >= 4 && declaredBytes < 0)
            {
                String prefix = Encoding.ASCII.GetString(pkt, 0, 4);
                if (prefix == "INFO")
                {
                    info.Add(Encoding.UTF8.GetString(pkt, 4, n - 4));
                    continue;
                }
                if (prefix == "TEXT")
                {
                    text.Append(Encoding.UTF8.GetString(pkt, 4, n - 4));
                    continue;
                }
                if (prefix == "FAIL")
                {
                    throw new IOException("Fastboot fetch FAIL: " + Encoding.UTF8.GetString(pkt, 4, n - 4));
                }
                if (prefix == "DATA" && n >= 12)
                {
                    String hexLen = Encoding.ASCII.GetString(pkt, 4, 8);
                    declaredBytes = Int32.Parse(hexLen, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                    if (declaredBytes != byteLength)
                        throw new InvalidDataException($"Fastboot fetch returned {declaredBytes} bytes instead of {byteLength}.");
                    output = new Byte[declaredBytes];
                    Int32 extra = n - 12;
                    if (extra > 0)
                    {
                        pkt.AsSpan(12, extra).CopyTo(output);
                        received += extra;
                    }
                    break;
                }
            }
            throw new InvalidDataException("Unexpected packet while waiting for Fastboot DATA header.");
        }

        Byte[] result = output ?? throw new InvalidDataException("Missing Fastboot DATA allocation.");
        Byte[] bulkBuf = new Byte[Math.Min(1024 * 1024, Math.Max(65536, declaredBytes))];
        while (received < declaredBytes)
        {
            Int32 want = Math.Min(bulkBuf.Length, declaredBytes - received);
            Int32 got = usb.Receive(bulkBuf.AsSpan(0, want));
            if (got <= 0) throw new EndOfStreamException("Unexpected EOF during Fastboot fetch payload.");
            bulkBuf.AsSpan(0, got).CopyTo(result.AsSpan(received));
            received += got;
        }

        FastbootResponse tail = ReadStatusLoop(usb);
        if (tail.Status != "OKAY")
            throw new IOException($"Fastboot fetch did not finish with OKAY: {tail.Message}");
        return result;
    }

    private static Int64 QueryMaxDownloadBytes(IBulkUsbChannel usb)
    {
        String raw = ExecuteCommand(usb, "getvar:max-download-size").Message.Trim();
        if (raw.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            return Int64.Parse(raw[2..], NumberStyles.HexNumber, CultureInfo.InvariantCulture);
        return Int64.Parse(raw, CultureInfo.InvariantCulture);
    }

    private static FastbootResponse ReadStatusLoop(IBulkUsbChannel usb)
    {
        List<String> info = new List<String>();
        StringBuilder text = new StringBuilder();
        Byte[] buf = new Byte[4096];
        while (true)
        {
            Int32 n = usb.Receive(buf);
            if (n < 4) throw new InvalidDataException("Short Fastboot status packet.");
            String tag = Encoding.ASCII.GetString(buf, 0, 4);
            String body = Encoding.UTF8.GetString(buf, 4, n - 4);
            if (tag == "INFO")
            {
                info.Add(body);
                continue;
            }
            if (tag == "TEXT")
            {
                text.Append(body);
                continue;
            }
            if (tag == "OKAY")
                return new FastbootResponse("OKAY", body, info.ToArray(), text.ToString());
            if (tag == "FAIL")
                throw new IOException($"Fastboot FAIL: {body}");
            throw new InvalidDataException($"Unexpected Fastboot status prefix '{tag}'.");
        }
    }

    private sealed class FastbootMmcStream : Stream
    {
        private const Int32 WindowBytes = 32 * 1024 * 1024;
        private readonly IBulkUsbChannel _usb;
        private readonly Int64 _length;
        private Int64 _position;
        private Int64 _windowStart = -1;
        private Byte[] _window = [];

        public FastbootMmcStream(IBulkUsbChannel usb, Int64 length)
        {
            _usb = usb;
            _length = length;
        }

        public override Boolean CanRead => true;
        public override Boolean CanSeek => true;
        public override Boolean CanWrite => false;
        public override Int64 Length => _length;
        public override Int64 Position
        {
            get => _position;
            set
            {
                if (value < 0 || value > _length) throw new ArgumentOutOfRangeException(nameof(value));
                _position = value;
            }
        }

        public override Int32 Read(Byte[] buffer, Int32 offset, Int32 count) =>
            Read(buffer.AsSpan(offset, count));

        public override Int32 Read(Span<Byte> buffer)
        {
            if (_position >= _length || buffer.Length == 0) return 0;
            Int32 totalRead = 0;
            while (totalRead < buffer.Length && _position < _length)
            {
                if (_windowStart < 0 || _position < _windowStart || _position >= _windowStart + _window.Length)
                {
                    Int64 alignedStart = (_position / 512L) * 512L;
                    Int32 fetchLen = (Int32)Math.Min(WindowBytes, _length - alignedStart);
                    _window = FetchRange(_usb, "mmc", (UInt64)alignedStart, fetchLen);
                    _windowStart = alignedStart;
                }

                Int32 winOffset = checked((Int32)(_position - _windowStart));
                Int32 avail = Math.Min(buffer.Length - totalRead, _window.Length - winOffset);
                _window.AsSpan(winOffset, avail).CopyTo(buffer.Slice(totalRead, avail));
                _position += avail;
                totalRead += avail;
            }
            return totalRead;
        }

        public override Int64 Seek(Int64 offset, SeekOrigin origin)
        {
            Int64 next = origin switch
            {
                SeekOrigin.Begin => offset,
                SeekOrigin.Current => _position + offset,
                SeekOrigin.End => _length + offset,
                _ => throw new ArgumentOutOfRangeException(nameof(origin))
            };
            Position = next;
            return _position;
        }

        public override void Flush() { }
        public override void SetLength(Int64 value) => throw new NotSupportedException();
        public override void Write(Byte[] buffer, Int32 offset, Int32 count) => throw new NotSupportedException();
    }
}
