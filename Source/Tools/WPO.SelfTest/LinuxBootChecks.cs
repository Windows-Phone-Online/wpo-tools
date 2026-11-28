using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;
using WPO.Core;
using WPO.Linux;
using WPO.Servicing;

namespace WPO.SelfTest;

internal static class LinuxBootChecks
{
    internal static void Run()
    {
        DirectoryInfo temp = Directory.CreateTempSubdirectory("WPO-Linux-Test-");
        try
        {
            Byte[] validDtb = BuildMinimalRm940Dtb();
            DeviceTreeReport dtbReport = DeviceTreeBlob.Inspect(validDtb);
            if (dtbReport.Model != "Nokia Lumia 1520 (RM-940)" || !dtbReport.NonOverlappingReservations ||
                !dtbReport.FramebufferPresent || !dtbReport.UsbPhyRegulatorRangeValid || dtbReport.Sdhc1Status != "disabled")
            {
                throw new InvalidDataException("Minimal RM-940 DTB did not satisfy expected invariants.");
            }
            CheckFramebufferDescription();

            String kernelPath = Path.Combine(temp.FullName, "zImage");
            String dtbPath = Path.Combine(temp.FullName, "board.dtb");
            String ramdiskPath = Path.Combine(temp.FullName, "initramfs.cpio.gz");
            String bootImgPath = Path.Combine(temp.FullName, "boot.img");

            Byte[] fakeZImage = new Byte[8192];
            BinaryPrimitives.WriteUInt32LittleEndian(fakeZImage.AsSpan(0x24), 0x016F2818U);
            BinaryPrimitives.WriteUInt32LittleEndian(fakeZImage.AsSpan(0x28), 0U);
            BinaryPrimitives.WriteUInt32LittleEndian(fakeZImage.AsSpan(0x2C), (UInt32)fakeZImage.Length);
            File.WriteAllBytes(kernelPath, fakeZImage);
            File.WriteAllBytes(dtbPath, validDtb);

            using (FileStream gzFile = File.Create(ramdiskPath))
            using (GZipStream gz = new GZipStream(gzFile, CompressionLevel.Fastest))
            {
                gz.Write("070701"u8);
            }

            AndroidBootImageReport packed = AndroidBootImage.BuildRm940(kernelPath, dtbPath, ramdiskPath, bootImgPath);
            if (!packed.Rm940ChecksPassed || packed.KernelLoadAddress != 0x10008000U || packed.TagsLoadAddress != 0x13E00000U)
                throw new InvalidDataException("Packed RM-940 boot.img failed preflight checks.");

            String unsafeImgPath = Path.Combine(temp.FullName, "unsafe.img");
            Boolean rejectedUnsafe = false;
            try
            {
                AndroidBootImage.BuildRm940(kernelPath, dtbPath, ramdiskPath, unsafeImgPath, "console=tty0");
            }
            catch (InvalidDataException)
            {
                rejectedUnsafe = true;
            }
            if (!rejectedUnsafe)
                throw new InvalidDataException("Expected RM-940 boot.img builder to reject missing TrustZone/RPM safety flags.");

            String extRoot = Path.Combine(temp.FullName, "ext2-root");
            Directory.CreateDirectory(Path.Combine(extRoot, "extlinux"));
            File.WriteAllText(Path.Combine(extRoot, "extlinux", "extlinux.conf"), "DEFAULT wpo\n");
            String extImg = Path.Combine(temp.FullName, "data.ext2");
            Ext2ImageReport extReport = Ext2ImageBuilder.BuildFromDirectory(extRoot, 16, extImg);
            Byte[] extBytes = File.ReadAllBytes(extImg);
            if (extReport.FilesWritten != 1 || BinaryPrimitives.ReadUInt16LittleEndian(extBytes.AsSpan(1024 + 56)) != 0xEF53)
                throw new InvalidDataException("ext2 superblock magic or file count check failed.");

            CheckDeviceRegistryAndPilSplitter(temp.FullName);

            Console.WriteLine("Passed FDT reservation/regulator, PIL splitter, multi-device registry, ext2 image and RM-940 Android boot.img preflight checks.");
        }
        finally
        {
            temp.Delete(true);
        }
    }

    private static void CheckDeviceRegistryAndPilSplitter(String tempDir)
    {
        DeviceDescriptor[] all = DeviceRegistry.AllDescriptors();
        if (all.Length < 3 ||
            DeviceRegistry.Resolve("RM-940").Codename != "bandit" ||
            DeviceRegistry.Resolve("RM-914").SecuritySpec != BootSecuritySpec.LumiaSpecA ||
            DeviceRegistry.Resolve("RM-1010").SecuritySpec != BootSecuritySpec.LumiaSpecB)
        {
            throw new InvalidDataException("Multi-device registry failed model/codename/spec checks.");
        }

        // 1-segment MBA ELF -> mba.b00 only
        Byte[] mbaElf = new Byte[256];
        "\u007fELF"u8.CopyTo(mbaElf);
        mbaElf[4] = 1;
        BinaryPrimitives.WriteUInt32LittleEndian(mbaElf.AsSpan(0x1C), 52U);
        BinaryPrimitives.WriteUInt16LittleEndian(mbaElf.AsSpan(0x2A), 32);
        BinaryPrimitives.WriteUInt16LittleEndian(mbaElf.AsSpan(0x2C), 1);
        BinaryPrimitives.WriteUInt32LittleEndian(mbaElf.AsSpan(52), 1U);
        BinaryPrimitives.WriteUInt32LittleEndian(mbaElf.AsSpan(52 + 4), 128U);
        BinaryPrimitives.WriteUInt32LittleEndian(mbaElf.AsSpan(52 + 16), 64U);
        mbaElf.AsSpan(128, 64).Fill(0xAA);
        String mbaPath = Path.Combine(tempDir, "qcdsp1v28974.mbn");
        File.WriteAllBytes(mbaPath, mbaElf);

        String pilOut = Path.Combine(tempDir, "pil-out");
        PilSplitReport mbaSplit = QualcommPilSplitter.SplitMbn(mbaPath, pilOut, "mba");
        if (mbaSplit.GeneratedFiles.Length != 1 || mbaSplit.GeneratedFiles[0].FileName != "mba.b00" || mbaSplit.GeneratedFiles[0].Bytes != 64)
            throw new InvalidDataException("Single-segment PIL split failed.");

        // 3-segment signed PIL ELF -> wcnss.mdt + wcnss.b00..b02
        Byte[] pilElf = new Byte[512];
        "\u007fELF"u8.CopyTo(pilElf);
        pilElf[4] = 1;
        BinaryPrimitives.WriteUInt32LittleEndian(pilElf.AsSpan(0x1C), 52U);
        BinaryPrimitives.WriteUInt16LittleEndian(pilElf.AsSpan(0x2A), 32);
        BinaryPrimitives.WriteUInt16LittleEndian(pilElf.AsSpan(0x2C), 3);
        BinaryPrimitives.WriteUInt32LittleEndian(pilElf.AsSpan(52 + 4), 0U);
        BinaryPrimitives.WriteUInt32LittleEndian(pilElf.AsSpan(52 + 16), 148U);
        BinaryPrimitives.WriteUInt32LittleEndian(pilElf.AsSpan(84 + 4), 160U);
        BinaryPrimitives.WriteUInt32LittleEndian(pilElf.AsSpan(84 + 16), 32U);
        BinaryPrimitives.WriteUInt32LittleEndian(pilElf.AsSpan(116 + 4), 256U);
        BinaryPrimitives.WriteUInt32LittleEndian(pilElf.AsSpan(116 + 16), 128U);
        String wcnssPath = Path.Combine(tempDir, "qcwcnss8974.mbn");
        File.WriteAllBytes(wcnssPath, pilElf);

        PilSplitReport wcnssSplit = QualcommPilSplitter.SplitMbn(wcnssPath, pilOut, "wcnss");
        if (wcnssSplit.GeneratedFiles.Length != 4 || wcnssSplit.GeneratedFiles[0].FileName != "wcnss.mdt" || wcnssSplit.GeneratedFiles[0].Bytes != 180)
            throw new InvalidDataException("Multi-segment PIL split failed.");
    }

    private static void CheckFramebufferDescription()
    {
        static void Reject(String scenario, Byte[] dtb)
        {
            if (DeviceTreeBlob.Inspect(dtb).FramebufferPresent)
                throw new InvalidDataException($"Accepted invalid framebuffer description: {scenario}.");
        }

        Reject("wrong parent", BuildMinimalRm940Dtb(framebufferParent: "elsewhere"));
        Reject("wrong address cell count", BuildMinimalRm940Dtb(addressCells: 2));
        Reject("wrong size cell count", BuildMinimalRm940Dtb(sizeCells: 2));
        Reject("missing display reservation", BuildMinimalRm940Dtb(displayReservation: false));
        Reject("missing compatible", BuildMinimalRm940Dtb(properties => properties.Remove("compatible")));
        Reject("disabled display", BuildMinimalRm940Dtb(properties => properties["status"] = "disabled\0"u8.ToArray()));
        Reject("wrong width", BuildMinimalRm940Dtb(properties => properties["width"] = BigEndianCells(720)));
        Reject("malformed height", BuildMinimalRm940Dtb(properties => properties["height"] = [7, 128]));
        Reject("wrong stride", BuildMinimalRm940Dtb(properties => properties["stride"] = BigEndianCells(1080)));
        Reject("wrong format", BuildMinimalRm940Dtb(properties => properties["format"] = "r5g6b5\0"u8.ToArray()));
        Reject("missing aperture", BuildMinimalRm940Dtb(properties => properties.Remove("reg")));
        Reject("truncated aperture", BuildMinimalRm940Dtb(properties => properties["reg"] = BigEndianCells(0x00400000, 8294399)));
        Reject("oversized aperture", BuildMinimalRm940Dtb(properties => properties["reg"] = BigEndianCells(0x00400000, 0x00800001)));
        Reject("different base", BuildMinimalRm940Dtb(properties => properties["reg"] = BigEndianCells(0x00500000, 0x00800000)));
        Reject("unresolved memory-region overrides reg", BuildMinimalRm940Dtb(properties => properties["memory-region"] = BigEndianCells(2)));
        Byte[] byReference = BuildMinimalRm940Dtb(properties =>
        {
            properties.Remove("reg");
            properties["memory-region"] = BigEndianCells(1);
        });
        if (!DeviceTreeBlob.Inspect(byReference).FramebufferPresent)
            throw new InvalidDataException("The framebuffer memory-region did not resolve to the reserved aperture.");
    }

    private static Byte[] BigEndianCells(params UInt32[] values)
    {
        Byte[] bytes = new Byte[values.Length * 4];
        for (Int32 index = 0; index < values.Length; index++)
            BinaryPrimitives.WriteUInt32BigEndian(bytes.AsSpan(index * 4), values[index]);
        return bytes;
    }

    private static Byte[] BuildMinimalRm940Dtb(Action<Dictionary<String, Byte[]>>? changeFramebuffer = null,
        String framebufferParent = "chosen", UInt32 addressCells = 1, UInt32 sizeCells = 1, Boolean displayReservation = true)
    {
        List<Byte> strings = new List<Byte>();
        Dictionary<String, Int32> stringOffsets = new Dictionary<String, Int32>(StringComparer.Ordinal);
        Int32 StrOff(String name)
        {
            if (stringOffsets.TryGetValue(name, out Int32 existing)) return existing;
            Int32 off = strings.Count;
            strings.AddRange(Encoding.ASCII.GetBytes(name));
            strings.Add(0);
            stringOffsets[name] = off;
            return off;
        }

        using MemoryStream structStream = new MemoryStream();
        void WriteU32(UInt32 val)
        {
            Span<Byte> buf = stackalloc Byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(buf, val);
            structStream.Write(buf);
        }
        void BeginNode(String name)
        {
            WriteU32(1U);
            Byte[] raw = Encoding.ASCII.GetBytes(name + "\0");
            structStream.Write(raw);
            Int32 pad = (4 - (raw.Length & 3)) & 3;
            if (pad > 0) structStream.Write(new Byte[pad]);
        }
        void EndNode() => WriteU32(2U);
        void Prop(String name, ReadOnlySpan<Byte> data)
        {
            WriteU32(3U);
            WriteU32((UInt32)data.Length);
            WriteU32((UInt32)StrOff(name));
            structStream.Write(data);
            Int32 pad = (4 - (data.Length & 3)) & 3;
            if (pad > 0) structStream.Write(new Byte[pad]);
        }
        void PropStr(String name, String val) => Prop(name, Encoding.ASCII.GetBytes(val + "\0"));
        void PropU32(String name, UInt32 val)
        {
            Span<Byte> buf = stackalloc Byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(buf, val);
            Prop(name, buf);
        }
        void PropReg(UInt32 addr, UInt32 size)
        {
            Span<Byte> buf = stackalloc Byte[8];
            BinaryPrimitives.WriteUInt32BigEndian(buf, addr);
            BinaryPrimitives.WriteUInt32BigEndian(buf[4..], size);
            Prop("reg", buf);
        }

        BeginNode(String.Empty);
        PropStr("model", "Nokia Lumia 1520 (RM-940)");
        PropStr("compatible", "qcom,msm8974");

        BeginNode(framebufferParent);
        PropU32("#address-cells", addressCells);
        PropU32("#size-cells", sizeCells);
        Prop("ranges", []);
        BeginNode("framebuffer@400000");
        Dictionary<String, Byte[]> frame = new Dictionary<String, Byte[]>(StringComparer.Ordinal)
        {
            ["compatible"] = "simple-framebuffer\0"u8.ToArray(),
            ["reg"] = BigEndianCells(0x00400000, 0x00800000),
            ["width"] = BigEndianCells(1080),
            ["height"] = BigEndianCells(1920),
            ["stride"] = BigEndianCells(4320),
            ["format"] = "a8r8g8b8\0"u8.ToArray()
        };
        changeFramebuffer?.Invoke(frame);
        foreach ((String name, Byte[] value) in frame) Prop(name, value);
        EndNode();
        EndNode();

        BeginNode("reserved-memory");
        PropU32("#address-cells", 1);
        PropU32("#size-cells", 1);
        Prop("ranges", []);
        if (displayReservation)
        {
            BeginNode("memory@400000");
            PropU32("phandle", 1);
            PropReg(0x00400000U, 0x00800000U);
            Prop("no-map", []);
            EndNode();
        }
        BeginNode("smem@fa00000");
        PropReg(0x0FA00000U, 0x00200000U);
        EndNode();
        BeginNode("tz@fe00000");
        PropReg(0x0FE00000U, 0x00100000U);
        EndNode();
        EndNode();

        BeginNode("soc");
        BeginNode("mmc@f9824900");
        PropStr("status", "disabled");
        EndNode();
        BeginNode("usb@f9a55000");
        PropStr("status", "okay");
        PropStr("dr_mode", "peripheral");
        EndNode();
        BeginNode("rpm");
        BeginNode("l24");
        PropU32("regulator-min-microvolt", 3050000U);
        PropU32("regulator-max-microvolt", 3300000U);
        Prop("regulator-allow-set-load", []);
        EndNode();
        EndNode();
        EndNode();

        EndNode();
        WriteU32(9U); // FDT_END

        Byte[] structBytes = structStream.ToArray();
        Byte[] stringBytes = strings.ToArray();
        Int32 rsvMapOff = 40;
        Int32 structOff = rsvMapOff + 16;
        Int32 stringsOff = structOff + structBytes.Length;
        Int32 total = stringsOff + stringBytes.Length;

        Byte[] dtb = new Byte[total];
        BinaryPrimitives.WriteUInt32BigEndian(dtb.AsSpan(0), 0xD00DFEEDU);
        BinaryPrimitives.WriteUInt32BigEndian(dtb.AsSpan(4), (UInt32)total);
        BinaryPrimitives.WriteUInt32BigEndian(dtb.AsSpan(8), (UInt32)structOff);
        BinaryPrimitives.WriteUInt32BigEndian(dtb.AsSpan(12), (UInt32)stringsOff);
        BinaryPrimitives.WriteUInt32BigEndian(dtb.AsSpan(16), (UInt32)rsvMapOff);
        BinaryPrimitives.WriteUInt32BigEndian(dtb.AsSpan(20), 17U);
        BinaryPrimitives.WriteUInt32BigEndian(dtb.AsSpan(24), 16U);
        BinaryPrimitives.WriteUInt32BigEndian(dtb.AsSpan(32), (UInt32)stringBytes.Length);
        BinaryPrimitives.WriteUInt32BigEndian(dtb.AsSpan(36), (UInt32)structBytes.Length);
        structBytes.CopyTo(dtb, structOff);
        stringBytes.CopyTo(dtb, stringsOff);
        return dtb;
    }
}
