using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using WPO.Core;
using WPO.Servicing;

namespace WPO.Boot;

public sealed record WpoUsbResponse(
    String Status,
    String Message,
    Dictionary<String, String> Fields);

public sealed record WpoReadPartitionReport(
    String Partition,
    UInt64 Offset,
    UInt32 BytesRead,
    String OutputPath,
    String Sha256);

/// <summary>
/// Pure first-party host client for WPO-Bootloader.efi over inbox WinUSB / Linux usbdevfs
/// (VID 0x1209, PID 0x5750, GUID {7A5B9D1E-4C2F-4E8A-9B3C-1F6E8A2D4C5E}).
/// Zero third-party drivers and zero third-party bootloaders required.
/// </summary>
public static class WpoUsbBootClient
{
    private const Int32 TransferChunkBytes = 65536;

    public static WpoUsbResponse ReadInfo()
    {
        using IBulkUsbChannel usb = OpenOrThrow();
        usb.SetTimeout(10000);
        usb.Send("INFO"u8);
        String reply = ReadTextReply(usb);
        if (!reply.StartsWith("OKAY", StringComparison.Ordinal))
            throw new IOException($"WPO-Bootloader INFO failed: {reply}");

        String body = reply[4..];
        Dictionary<String, String> fields = new Dictionary<String, String>(StringComparer.OrdinalIgnoreCase);
        foreach (String rawLine in body.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            String line = rawLine.Trim();
            Int32 eq = line.IndexOf('=');
            if (eq > 0)
                fields[line[..eq]] = line[(eq + 1)..];
        }
        return new WpoUsbResponse("OKAY", body, fields);
    }

    public static WpoUsbResponse BootRam(
        String zImagePath,
        String dtbPath,
        String? initramfsPath,
        String cmdline)
    {
        Byte[] zImage = File.ReadAllBytes(Path.GetFullPath(zImagePath));
        Byte[] dtb = File.ReadAllBytes(Path.GetFullPath(dtbPath));
        Byte[] initrd = String.IsNullOrWhiteSpace(initramfsPath)
            ? []
            : File.ReadAllBytes(Path.GetFullPath(initramfsPath));

        String cleanCmd = String.IsNullOrWhiteSpace(cmdline)
            ? "console=tty0 console=ttyGS0,115200 clk_ignore_unused pd_ignore_unused nosmp maxcpus=1 cpuidle.off=1 loglevel=7 panic=15"
            : cmdline.Trim();

        UInt32 total = checked((UInt32)(zImage.Length + dtb.Length + initrd.Length));
        String cmd = String.Format(
            CultureInfo.InvariantCulture,
            "BOOT:{0}:{1}:{2}:{3}",
            zImage.Length,
            dtb.Length,
            initrd.Length,
            cleanCmd);

        using IBulkUsbChannel usb = OpenOrThrow();
        usb.SetTimeout(30000);
        usb.Send(Encoding.ASCII.GetBytes(cmd));

        String ack = ReadTextReply(usb);
        if (!ack.StartsWith("DATA", StringComparison.Ordinal))
            throw new IOException($"WPO-Bootloader rejected BOOT command: {ack}");

        Byte[] combined = new Byte[total];
        Buffer.BlockCopy(zImage, 0, combined, 0, zImage.Length);
        Buffer.BlockCopy(dtb, 0, combined, zImage.Length, dtb.Length);
        if (initrd.Length > 0)
            Buffer.BlockCopy(initrd, 0, combined, zImage.Length + dtb.Length, initrd.Length);

        SendChunked(usb, combined);
        String done = ReadTextReply(usb);
        if (!done.StartsWith("OKAY", StringComparison.Ordinal))
            throw new IOException($"WPO-Bootloader RAM boot failed: {done}");

        return new WpoUsbResponse("OKAY", $"RAM-booted {total:N0} bytes via WPO-Bootloader.efi", []);
    }

    public static WpoUsbResponse FlashData(String ext2ImagePath)
    {
        Byte[] image = File.ReadAllBytes(Path.GetFullPath(ext2ImagePath));
        if (image.Length == 0 || (image.Length % 512) != 0)
            throw new InvalidDataException("Data image must be a non-empty multiple of 512 bytes.");

        String cmd = String.Format(CultureInfo.InvariantCulture, "FLASH:Data:{0}", image.Length);
        using IBulkUsbChannel usb = OpenOrThrow();
        usb.SetTimeout(60000);
        usb.Send(Encoding.ASCII.GetBytes(cmd));

        String ack = ReadTextReply(usb);
        if (!ack.StartsWith("DATA", StringComparison.Ordinal))
            throw new IOException($"WPO-Bootloader rejected FLASH:Data: {ack}");

        SendChunked(usb, image);
        String done = ReadTextReply(usb);
        if (!done.StartsWith("OKAY", StringComparison.Ordinal))
            throw new IOException($"WPO-Bootloader FLASH:Data failed: {done}");

        return new WpoUsbResponse("OKAY", $"Flashed {image.Length:N0} bytes to Data partition via WPO-Bootloader.efi", []);
    }

    public static WpoReadPartitionReport ReadPartition(
        String partitionName,
        UInt64 byteOffset,
        UInt32 length,
        String outputPath)
    {
        if (String.IsNullOrWhiteSpace(partitionName))
            throw new ArgumentException("Partition name is required.", nameof(partitionName));
        if (length == 0U)
            throw new ArgumentException("Length must be > 0.", nameof(length));

        String cmd = String.Format(
            CultureInfo.InvariantCulture,
            "READ:{0}:{1}:{2}",
            partitionName.Trim(),
            byteOffset,
            length);

        using IBulkUsbChannel usb = OpenOrThrow();
        usb.SetTimeout(60000);
        usb.Send(Encoding.ASCII.GetBytes(cmd));

        String ack = ReadTextReply(usb);
        if (!ack.StartsWith("DATA", StringComparison.Ordinal))
            throw new IOException($"WPO-Bootloader rejected READ: {ack}");

        String fullOut = Path.GetFullPath(outputPath);
        String? dir = Path.GetDirectoryName(fullOut);
        if (!String.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);

        Byte[] chunk = new Byte[TransferChunkBytes];
        UInt32 remaining = length;
        using IncrementalHash hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using (FileStream fs = new FileStream(fullOut, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            while (remaining > 0U)
            {
                Int32 want = (Int32)Math.Min(remaining, (UInt32)chunk.Length);
                Int32 got = usb.Receive(chunk.AsSpan(0, want));
                if (got <= 0)
                    throw new IOException($"Unexpected USB EOF with {remaining} bytes remaining.");
                fs.Write(chunk, 0, got);
                hasher.AppendData(chunk, 0, got);
                remaining -= (UInt32)got;
            }
            fs.Flush(flushToDisk: true);
        }

        String done = ReadTextReply(usb);
        if (!done.StartsWith("OKAY", StringComparison.Ordinal))
            throw new IOException($"WPO-Bootloader READ completion failed: {done}");

        return new WpoReadPartitionReport(
            partitionName.Trim(),
            byteOffset,
            length,
            fullOut,
            Convert.ToHexString(hasher.GetHashAndReset()));
    }

    public static WpoUsbResponse Reboot()
    {
        using IBulkUsbChannel usb = OpenOrThrow();
        usb.SetTimeout(5000);
        usb.Send("REBOOT"u8);
        String reply = ReadTextReply(usb);
        return new WpoUsbResponse(reply.StartsWith("OKAY", StringComparison.Ordinal) ? "OKAY" : "FAIL", reply, []);
    }

    private static IBulkUsbChannel OpenOrThrow() =>
        CrossPlatformUsb.TryOpenWpoBootloader()
        ?? throw new IOException("No WPO-Bootloader USB device (1209:5750) is currently connected.");

    private static void SendChunked(IBulkUsbChannel usb, ReadOnlySpan<Byte> data)
    {
        Int32 pos = 0;
        while (pos < data.Length)
        {
            Int32 take = Math.Min(TransferChunkBytes, data.Length - pos);
            usb.Send(data.Slice(pos, take));
            pos += take;
        }
    }

    private static String ReadTextReply(IBulkUsbChannel usb)
    {
        Byte[] buf = new Byte[4096];
        Int32 n = usb.Receive(buf);
        if (n <= 0)
            throw new IOException("No reply received from WPO-Bootloader over USB.");
        return Encoding.ASCII.GetString(buf, 0, n).TrimEnd('\0');
    }
}
