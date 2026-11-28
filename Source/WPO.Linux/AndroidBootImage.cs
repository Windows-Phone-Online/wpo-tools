using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace WPO.Linux;

public sealed record AndroidBootImageReport(
    String Path,
    Int64 Bytes,
    String Sha256,
    UInt32 PageSize,
    UInt32 KernelSize,
    UInt32 KernelLoadAddress,
    UInt32 RamdiskSize,
    UInt32 RamdiskLoadAddress,
    UInt32 SecondSize,
    UInt32 TagsLoadAddress,
    String Name,
    String CommandLine,
    Int32 ZImageBytes,
    DeviceTreeReport AppendedDeviceTree,
    Boolean Rm940ChecksPassed,
    String[] Checks);

public static class AndroidBootImage
{
    public const String DefaultRm940CommandLine =
        "console=tty0 console=ttyGS0,115200 clk_ignore_unused pd_ignore_unused nosmp maxcpus=1 cpuidle.off=1 loglevel=7 panic=15";

    private const UInt32 Rm940PageSize = 2048U;
    private const UInt32 Rm940KernelAddress = 0x10008000U;
    private const UInt32 Rm940RamdiskAddress = 0x14000000U;
    private const UInt32 Rm940SecondAddress = 0x10F00000U;
    private const UInt32 Rm940TagsAddress = 0x13E00000U;
    private const UInt32 ArmZImageMagic = 0x016F2818U;
    private const UInt32 FdtMagic = 0xD00DFEEDU;

    public static AndroidBootImageReport BuildRm940(
        String kernelPath,
        String dtbPath,
        String initramfsPath,
        String destination,
        String? commandLine = null)
    {
        String output = Path.GetFullPath(destination);
        if (Path.Exists(output)) throw new IOException("Choose a new Android boot image path.");

        Byte[] kernel = File.ReadAllBytes(Path.GetFullPath(kernelPath));
        Byte[] dtb = File.ReadAllBytes(Path.GetFullPath(dtbPath));
        Byte[] ramdisk = File.ReadAllBytes(Path.GetFullPath(initramfsPath));
        String cmdline = String.IsNullOrWhiteSpace(commandLine) ? DefaultRm940CommandLine : commandLine.Trim();

        ValidateArmZImage(kernel);
        DeviceTreeReport fdt = DeviceTreeBlob.Inspect(dtb);
        if (fdt.TotalBytes != dtb.Length)
            dtb = dtb[..fdt.TotalBytes];
        if (!fdt.NonOverlappingReservations)
            throw new InvalidDataException("Refusing to pack a DTB with overlapping reserved-memory regions.");
        if (ramdisk.Length < 18 || ramdisk[0] != 0x1F || ramdisk[1] != 0x8B)
            throw new InvalidDataException("Expected a gzip-compressed initramfs archive.");
        if (Encoding.ASCII.GetByteCount(cmdline) >= 512)
            throw new InvalidDataException("Android v0 boot image command line must be shorter than 512 bytes.");

        Byte[] kernelPlusDtb = new Byte[checked(kernel.Length + dtb.Length)];
        kernel.CopyTo(kernelPlusDtb, 0);
        dtb.CopyTo(kernelPlusDtb, kernel.Length);

        Byte[] header = new Byte[Rm940PageSize];
        "ANDROID!"u8.CopyTo(header);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(8), checked((UInt32)kernelPlusDtb.Length));
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(12), Rm940KernelAddress);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(16), checked((UInt32)ramdisk.Length));
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(20), Rm940RamdiskAddress);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(24), 0U);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(28), Rm940SecondAddress);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(32), Rm940TagsAddress);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(36), Rm940PageSize);
        Encoding.ASCII.GetBytes("WPO-RM940").CopyTo(header.AsSpan(48, 16));
        Encoding.ASCII.GetBytes(cmdline).CopyTo(header.AsSpan(64, 512));

        using (IncrementalHash idHash = IncrementalHash.CreateHash(HashAlgorithmName.SHA1))
        {
            Byte[] lenBuf = new Byte[4];
            idHash.AppendData(kernelPlusDtb);
            BinaryPrimitives.WriteUInt32LittleEndian(lenBuf, (UInt32)kernelPlusDtb.Length);
            idHash.AppendData(lenBuf);
            idHash.AppendData(ramdisk);
            BinaryPrimitives.WriteUInt32LittleEndian(lenBuf, (UInt32)ramdisk.Length);
            idHash.AppendData(lenBuf);
            BinaryPrimitives.WriteUInt32LittleEndian(lenBuf, 0U);
            idHash.AppendData(lenBuf);
            idHash.GetHashAndReset().CopyTo(header.AsSpan(576, 32));
        }

        String? parent = Path.GetDirectoryName(output);
        if (!String.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
        String stage = output + "." + Guid.NewGuid().ToString("N") + ".partial";
        try
        {
            using (FileStream stream = new FileStream(stage, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                stream.Write(header);
                WriteAligned(stream, kernelPlusDtb, (Int32)Rm940PageSize);
                WriteAligned(stream, ramdisk, (Int32)Rm940PageSize);
                stream.Flush(flushToDisk: true);
            }
            AndroidBootImageReport verified = Inspect(stage);
            if (!verified.Rm940ChecksPassed)
                throw new InvalidDataException("Constructed boot image failed RM-940 preflight verification.");
            File.Move(stage, output);
            return verified with { Path = output };
        }
        finally
        {
            File.Delete(stage);
        }
    }

    public static AndroidBootImageReport Inspect(String bootImagePath)
    {
        String fullPath = Path.GetFullPath(bootImagePath);
        Byte[] image = File.ReadAllBytes(fullPath);
        if (image.Length < 2048 || !image.AsSpan(0, 8).SequenceEqual("ANDROID!"u8))
            throw new InvalidDataException("Expected an Android v0 boot image (ANDROID!).");

        UInt32 kernelSize = BinaryPrimitives.ReadUInt32LittleEndian(image.AsSpan(8));
        UInt32 kernelAddr = BinaryPrimitives.ReadUInt32LittleEndian(image.AsSpan(12));
        UInt32 ramdiskSize = BinaryPrimitives.ReadUInt32LittleEndian(image.AsSpan(16));
        UInt32 ramdiskAddr = BinaryPrimitives.ReadUInt32LittleEndian(image.AsSpan(20));
        UInt32 secondSize = BinaryPrimitives.ReadUInt32LittleEndian(image.AsSpan(24));
        UInt32 tagsAddr = BinaryPrimitives.ReadUInt32LittleEndian(image.AsSpan(32));
        UInt32 pageSize = BinaryPrimitives.ReadUInt32LittleEndian(image.AsSpan(36));
        if (pageSize is not (2048U or 4096U or 8192U or 16384U))
            throw new InvalidDataException($"Unsupported boot image page size {pageSize}.");

        Int64 kernelAligned = AlignPage(kernelSize, pageSize);
        Int64 ramdiskAligned = AlignPage(ramdiskSize, pageSize);
        Int64 secondAligned = AlignPage(secondSize, pageSize);
        Int64 requiredBytes = pageSize + kernelAligned + ramdiskAligned + secondAligned;
        if (kernelSize < 64 || ramdiskSize < 18 || image.Length < requiredBytes)
            throw new InvalidDataException("Boot image payload is truncated.");

        String name = ReadFixedAscii(image.AsSpan(48, 16));
        String cmdline = ReadFixedAscii(image.AsSpan(64, 512)) + ReadFixedAscii(image.AsSpan(608, 1024));

        ReadOnlySpan<Byte> kernelPayload = image.AsSpan((Int32)pageSize, checked((Int32)kernelSize));
        Int32 zImageBytes = ValidateArmZImage(kernelPayload);
        if (zImageBytes >= kernelPayload.Length)
            throw new InvalidDataException("Boot image kernel payload has no appended RM-940 DTB.");

        ReadOnlySpan<Byte> tail = kernelPayload[zImageBytes..];
        if (tail.Length < 40 || BinaryPrimitives.ReadUInt32BigEndian(tail) != FdtMagic)
            throw new InvalidDataException("Appended DTB was not found immediately after zImage end.");

        DeviceTreeReport fdt = DeviceTreeBlob.Inspect(tail);
        ReadOnlySpan<Byte> ramdisk = image.AsSpan(checked((Int32)(pageSize + kernelAligned)), checked((Int32)ramdiskSize));
        Boolean ramdiskGzip = ramdisk.Length >= 18 && ramdisk[0] == 0x1F && ramdisk[1] == 0x8B;

        List<String> checks = new List<String>();
        Boolean ok = true;

        void Require(Boolean condition, String passText, String failText)
        {
            if (condition) checks.Add("PASS: " + passText);
            else { ok = false; checks.Add("FAIL: " + failText); }
        }

        Require(kernelAddr >= 0x10008000U,
            $"Kernel load address 0x{kernelAddr:X8} clears UEFI framebuffer (0x00400000) and lk1st (0x0FF00000).",
            $"Kernel load address 0x{kernelAddr:X8} collides with low SDRAM reservations.");
        Require(tagsAddr >= 0x13000000U && tagsAddr + (UInt32)fdt.TotalBytes <= ramdiskAddr,
            $"DTB tags address 0x{tagsAddr:X8} and ramdisk 0x{ramdiskAddr:X8} are non-overlapping.",
            $"DTB tags address 0x{tagsAddr:X8} overlaps kernel or ramdisk 0x{ramdiskAddr:X8}.");
        Require(fdt.Model == "Nokia Lumia 1520 (RM-940)",
            $"DTB model verified as '{fdt.Model}'.",
            $"Unexpected DTB model '{fdt.Model}'.");
        Require(fdt.NonOverlappingReservations,
            $"All {fdt.ReservedRegions.Length} reserved-memory regions are pairwise disjoint.",
            "Overlapping reserved-memory regions detected.");
        Require(fdt.FramebufferPresent,
            "SimpleDRM framebuffer node at 0x00400000 present.",
            "Missing SimpleDRM framebuffer node at 0x00400000.");
        Require(fdt.UsbPhyRegulatorRangeValid,
            "PM8941 L24 USB HS PHY 3.05V-3.30V range and allow-set-load verified.",
            "PM8941 L24 USB HS PHY regulator range invalid.");
        Require(ramdiskGzip,
            "Initramfs gzip header verified.",
            "Initramfs is not gzip compressed.");

        foreach (String requiredArg in new String[] { "nosmp", "maxcpus=1", "cpuidle.off=1", "clk_ignore_unused", "pd_ignore_unused" })
        {
            Require(HasToken(cmdline, requiredArg),
                $"Mandatory WP TrustZone/RPM flag '{requiredArg}' present.",
                $"Missing mandatory WP TrustZone/RPM flag '{requiredArg}'.");
        }

        return new AndroidBootImageReport(
            fullPath,
            image.Length,
            Convert.ToHexString(SHA256.HashData(image)),
            pageSize,
            kernelSize,
            kernelAddr,
            ramdiskSize,
            ramdiskAddr,
            secondSize,
            tagsAddr,
            name,
            cmdline,
            zImageBytes,
            fdt,
            ok,
            checks.ToArray());
    }

    private static Int32 ValidateArmZImage(ReadOnlySpan<Byte> kernel)
    {
        if (kernel.Length < 0x30 || BinaryPrimitives.ReadUInt32LittleEndian(kernel[0x24..]) != ArmZImageMagic)
            throw new InvalidDataException("Expected an ARM32 Linux zImage (magic 0x016F2818 at 0x24).");
        UInt32 start = BinaryPrimitives.ReadUInt32LittleEndian(kernel[0x28..]);
        UInt32 end = BinaryPrimitives.ReadUInt32LittleEndian(kernel[0x2C..]);
        Int32 zImageBytes = checked((Int32)(end - start));
        if (zImageBytes < 4096 || zImageBytes > kernel.Length)
            throw new InvalidDataException("Invalid ARM32 zImage start/end bounds.");
        return zImageBytes;
    }

    private static Int64 AlignPage(UInt32 length, UInt32 pageSize) =>
        ((Int64)length + pageSize - 1L) / pageSize * pageSize;

    private static void WriteAligned(Stream output, Byte[] data, Int32 pageSize)
    {
        output.Write(data);
        Int32 pad = (pageSize - (data.Length % pageSize)) % pageSize;
        if (pad > 0) output.Write(new Byte[pad]);
    }

    private static String ReadFixedAscii(ReadOnlySpan<Byte> field)
    {
        Int32 nul = field.IndexOf((Byte)0);
        Int32 len = nul >= 0 ? nul : field.Length;
        return Encoding.ASCII.GetString(field[..len]);
    }

    private static Boolean HasToken(String cmdline, String token) =>
        cmdline.Split(' ', StringSplitOptions.RemoveEmptyEntries).Contains(token, StringComparer.Ordinal);
}
