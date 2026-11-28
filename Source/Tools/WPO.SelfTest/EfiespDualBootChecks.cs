using System.Buffers.Binary;
using System.Text;
using WPO.Boot;

namespace WPO.SelfTest;

internal static class EfiespDualBootChecks
{
    internal static void Run()
    {
        DirectoryInfo temp = Directory.CreateTempSubdirectory("WPO-Efiesp-Test-");
        try
        {
            String srcEfiesp = Path.Combine(temp.FullName, "split-base.img");
            String shimPath = Path.Combine(temp.FullName, "BootShim.efi");
            String badShimPath = Path.Combine(temp.FullName, "BadBootShim.efi");
            String lkPath = Path.Combine(temp.FullName, "lk1st.elf");
            String dstEfiesp = Path.Combine(temp.FullName, "dualboot.img");

            File.WriteAllBytes(srcEfiesp, BuildSyntheticSplitEfiesp(dummyBootEntries: 14));
            Byte[] validShim = BuildSyntheticBootShimPe();
            File.WriteAllBytes(shimPath, validShim);

            Byte[] badShim = (Byte[])validShim.Clone();
            badShim[0x180] ^= 0xFF;
            File.WriteAllBytes(badShimPath, badShim);

            File.WriteAllBytes(lkPath, BuildSyntheticLk1stElf());

            Boolean rejectedBadChecksum = false;
            try
            {
                EfiespDualBoot.Stage(srcEfiesp, badShimPath, lkPath, Path.Combine(temp.FullName, "should-fail.img"));
            }
            catch (InvalidDataException)
            {
                rejectedBadChecksum = true;
            }
            if (!rejectedBadChecksum)
                throw new InvalidDataException("Expected EfiespDualBoot.Stage to reject BootShim with invalid PE checksum.");

            EfiespBootReport staged = EfiespDualBoot.Stage(srcEfiesp, shimPath, lkPath, dstEfiesp);
            if (!staged.SplitUnlockedLayout || !staged.DualBootConfigured || !staged.VolumeUpFfuPreserved ||
                !String.IsNullOrEmpty(staged.StartupSequenceGuid))
                throw new InvalidDataException($"Synthetic staged EFIESP (14 entries) failed checks: {staged}");

            String src15 = Path.Combine(temp.FullName, "split-base-15.img");
            String dst15 = Path.Combine(temp.FullName, "dualboot-15.img");
            File.WriteAllBytes(src15, BuildSyntheticSplitEfiesp(dummyBootEntries: 15));
            EfiespBootReport staged15 = EfiespDualBoot.Stage(src15, shimPath, lkPath, dst15);
            if (!staged15.SplitUnlockedLayout || !staged15.DualBootConfigured || !staged15.VolumeUpFfuPreserved ||
                !String.IsNullOrEmpty(staged15.StartupSequenceGuid))
                throw new InvalidDataException($"Synthetic staged EFIESP (15 entries straddling cluster boundary) failed checks: {staged15}");

            EfiespDualBoot.EfiespBcdDump dump = EfiespDualBoot.DumpDetails(dstEfiesp);
            if (OperatingSystem.IsWindows() && dump.KernelRegLoadAppKeyStatus != 0)
                throw new InvalidDataException($"Kernel RegLoadAppKeyW rejected synthetic staged BCD ({dump.KernelRegLoadAppKeyStatus}).");

            VerifyUefiBsNvCurrentPolicyShadow(temp.FullName);
            VerifyWpoBootloaderPeAndStaging(temp.FullName, srcEfiesp);

            Console.WriteLine("Passed split-unlocked EFIESP VFAT LFN, EDK2 FAT16 timestamp, cluster-boundary EOD, PE checksum, WPO-Bootloader PE32/staging, UEFI_BS_NV VAR2 shadow, and BCD checks.");
        }
        finally
        {
            temp.Delete(true);
        }
    }

    private static void VerifyWpoBootloaderPeAndStaging(String tempDir, String srcEfiesp)
    {
        // Build a minimal valid ARM32 PIE ELF32 (ET_DYN=3, EM_ARM=40) with 1 PT_LOAD segment
        Byte[] elf = new Byte[0x2000];
        elf[0] = 0x7F; elf[1] = (Byte)'E'; elf[2] = (Byte)'L'; elf[3] = (Byte)'F';
        elf[4] = 1; elf[5] = 1; elf[6] = 1;
        BinaryPrimitives.WriteUInt16LittleEndian(elf.AsSpan(16), 3);        // ET_DYN
        BinaryPrimitives.WriteUInt16LittleEndian(elf.AsSpan(18), 40);       // EM_ARM
        BinaryPrimitives.WriteUInt32LittleEndian(elf.AsSpan(20), 1U);       // EV_CURRENT
        BinaryPrimitives.WriteUInt32LittleEndian(elf.AsSpan(24), 0x1001U);  // Thumb entry @ 0x1001
        BinaryPrimitives.WriteUInt32LittleEndian(elf.AsSpan(28), 52U);      // e_phoff
        BinaryPrimitives.WriteUInt16LittleEndian(elf.AsSpan(40), 52);       // e_ehsize
        BinaryPrimitives.WriteUInt16LittleEndian(elf.AsSpan(42), 32);       // e_phentsize
        BinaryPrimitives.WriteUInt16LittleEndian(elf.AsSpan(44), 1);        // e_phnum

        // PT_LOAD: offset=0x1000, vaddr=0x1000, filesz=0x100, memsz=0x200, flags=PF_R|PF_X
        BinaryPrimitives.WriteUInt32LittleEndian(elf.AsSpan(52 + 0), 1U);
        BinaryPrimitives.WriteUInt32LittleEndian(elf.AsSpan(52 + 4), 0x1000U);
        BinaryPrimitives.WriteUInt32LittleEndian(elf.AsSpan(52 + 8), 0x1000U);
        BinaryPrimitives.WriteUInt32LittleEndian(elf.AsSpan(52 + 12), 0x1000U);
        BinaryPrimitives.WriteUInt32LittleEndian(elf.AsSpan(52 + 16), 0x100U);
        BinaryPrimitives.WriteUInt32LittleEndian(elf.AsSpan(52 + 20), 0x200U);
        BinaryPrimitives.WriteUInt32LittleEndian(elf.AsSpan(52 + 24), 5U);
        BinaryPrimitives.WriteUInt32LittleEndian(elf.AsSpan(52 + 28), 0x1000U);
        // BX LR (Thumb-2: 0x4770) at 0x1000
        BinaryPrimitives.WriteUInt16LittleEndian(elf.AsSpan(0x1000), 0x4770);

        String elfPath = Path.Combine(tempDir, "wpo-synth.elf");
        String efiPath = Path.Combine(tempDir, "wpo-synth.efi");
        String efiAppPath = Path.Combine(tempDir, "wpo-synth-app.efi");
        String wpoEfiesp = Path.Combine(tempDir, "wpo-bootloader-efiesp.img");
        File.WriteAllBytes(elfPath, elf);

        Pe32ArmEfiReport pe16 = Pe32ArmEfiBuilder.BuildFromElf(elfPath, efiPath, windowsBootApplication: true);
        Pe32ArmEfiReport pe10 = Pe32ArmEfiBuilder.BuildFromElf(elfPath, efiAppPath, windowsBootApplication: false);
        if (pe16.Subsystem != 16 || pe10.Subsystem != 10 || pe16.EntryRva != 0x1001U || pe16.CheckSum == 0U)
            throw new InvalidDataException($"Unexpected Pe32ArmEfiBuilder output: {pe16}");

        EfiespBootReport report = EfiespDualBoot.StageWpoBootloader(srcEfiesp, efiPath, wpoEfiesp);
        if (!report.SplitUnlockedLayout || !report.DualBootConfigured || !report.VolumeUpFfuPreserved ||
            !report.BootArmIntact || report.Lk1stPresent || !String.IsNullOrEmpty(report.StartupSequenceGuid))
            throw new InvalidDataException($"StageWpoBootloader failed invariants: {report}");

        EfiespDualBoot.EfiespBcdDump dump = EfiespDualBoot.DumpDetails(wpoEfiesp);
        if (OperatingSystem.IsWindows() && dump.KernelRegLoadAppKeyStatus != 0)
            throw new InvalidDataException($"Kernel RegLoadAppKeyW rejected StageWpoBootloader BCD ({dump.KernelRegLoadAppKeyStatus}).");
    }

    private static void VerifyUefiBsNvCurrentPolicyShadow(String tempDir)
    {
        Byte[] sb = new Byte[UefiBsNvShadow.ExpectedPartitionBytes];
        foreach (Int32 baseOff in new Int32[] { 0x010400, 0x020400 })
        {
            Span<Byte> v = sb.AsSpan(baseOff, 0xFC00);
            "VAR2"u8.CopyTo(v);
            BinaryPrimitives.WriteUInt32LittleEndian(v[4..], 0x00010001U);
            BinaryPrimitives.WriteUInt32LittleEndian(v[8..], 0xB8U);
            BinaryPrimitives.WriteUInt32LittleEndian(v[12..], 0xFC00U);
            BinaryPrimitives.WriteUInt32LittleEndian(v[16..], 3U);

            // Bucket 1: EFI_GLOBAL_VARIABLE (Heathcliff74 + SecureBoot = 0x00)
            BinaryPrimitives.WriteUInt32LittleEndian(v[0x14..], 0x60U);
            Byte[] g1 = [0x61, 0xDF, 0xE4, 0x8B, 0xCA, 0x93, 0xD2, 0x11, 0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C];
            g1.CopyTo(v[0x18..]);
            BinaryPrimitives.WriteUInt32LittleEndian(v[0x28..], 0x28U);
            BinaryPrimitives.WriteUInt32LittleEndian(v[0x2C..], 1U);
            Byte[] n1 = Encoding.Unicode.GetBytes("Heathcliff74\0");
            BinaryPrimitives.WriteUInt16LittleEndian(v[0x30..], (UInt16)n1.Length);
            n1.CopyTo(v[0x32..]);

            BinaryPrimitives.WriteUInt32LittleEndian(v[0x50..], 0x0124U);
            BinaryPrimitives.WriteUInt32LittleEndian(v[0x54..], 1U);
            Byte[] n2 = Encoding.Unicode.GetBytes("SecureBoot\0");
            BinaryPrimitives.WriteUInt16LittleEndian(v[0x58..], (UInt16)n2.Length);
            n2.CopyTo(v[0x5A..]);

            // Bucket 2: Microsoft Secure Boot Policy GUID (CopyOfDeviceID = "tttttttt")
            BinaryPrimitives.WriteUInt32LittleEndian(v[0x74..], 0x44U);
            Byte[] g2 = [0xBD, 0x9A, 0xFA, 0x77, 0x59, 0x03, 0x32, 0x4D, 0xBD, 0x60, 0x28, 0xF4, 0xE7, 0x8F, 0x78, 0x4B];
            g2.CopyTo(v[0x78..]);
            BinaryPrimitives.WriteUInt32LittleEndian(v[0x88..], 0x30U);
            BinaryPrimitives.WriteUInt32LittleEndian(v[0x8C..], 8U);
            Byte[] n3 = Encoding.Unicode.GetBytes("CopyOfDeviceID\0");
            BinaryPrimitives.WriteUInt16LittleEndian(v[0x90..], (UInt16)n3.Length);
            n3.CopyTo(v[0x92..]);
            "tttttttt"u8.CopyTo(v[0xB0..]);
        }

        Byte[] patched = UefiBsNvShadow.AppendCurrentPolicyShadow(sb);
        String nvPath = Path.Combine(tempDir, "uefi-bs-nv-shadow.img");
        File.WriteAllBytes(nvPath, patched);
        UefiBsNvReport report = UefiBsNvShadow.Inspect(nvPath);
        if (!report.SecureBootDisabled || !report.CurrentPolicyShadowed)
            throw new InvalidDataException($"Synthetic UEFI_BS_NV shadow failed validation: {report}");
        if (BinaryPrimitives.ReadUInt32LittleEndian(patched.AsSpan(0x010408)) != 0xE4U ||
            BinaryPrimitives.ReadUInt32LittleEndian(patched.AsSpan(0x010474)) != 0x70U ||
            BinaryPrimitives.ReadUInt32LittleEndian(patched.AsSpan(0x020408)) != 0xE4U ||
            BinaryPrimitives.ReadUInt32LittleEndian(patched.AsSpan(0x020474)) != 0x70U)
        {
            throw new InvalidDataException("Synthetic UEFI_BS_NV VAR2 sizes did not match expected 0xE4 / 0x70.");
        }
    }

    private static Byte[] BuildSyntheticBootShimPe()
    {
        Byte[] pe = new Byte[1024];
        pe[0] = (Byte)'M';
        pe[1] = (Byte)'Z';
        const Int32 PeOff = 0x80;
        BinaryPrimitives.WriteInt32LittleEndian(pe.AsSpan(0x3C), PeOff);
        "PE\0\0"u8.CopyTo(pe.AsSpan(PeOff));
        BinaryPrimitives.WriteUInt16LittleEndian(pe.AsSpan(PeOff + 4), 0x01C4); // IMAGE_FILE_MACHINE_ARMNT
        BinaryPrimitives.WriteUInt16LittleEndian(pe.AsSpan(PeOff + 6), 1);
        BinaryPrimitives.WriteUInt16LittleEndian(pe.AsSpan(PeOff + 20), 0x00E0);

        Int32 opt = PeOff + 24;
        BinaryPrimitives.WriteUInt16LittleEndian(pe.AsSpan(opt), 0x010B); // PE32
        BinaryPrimitives.WriteUInt16LittleEndian(pe.AsSpan(opt + 68), 16); // IMAGE_SUBSYSTEM_WINDOWS_BOOT_APPLICATION

        Int32 csumOff = opt + 64;
        UInt64 sum = 0UL;
        for (Int32 offset = 0; offset < pe.Length; offset += 2)
        {
            if (offset == csumOff || offset == csumOff + 2) continue;
            sum += BinaryPrimitives.ReadUInt16LittleEndian(pe.AsSpan(offset));
            sum = (sum & 0xFFFFUL) + (sum >> 16);
        }
        sum = (sum & 0xFFFFUL) + (sum >> 16);
        UInt32 checksum = checked((UInt32)(sum + (UInt64)pe.Length));
        BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(csumOff), checksum);
        return pe;
    }

    private static Byte[] BuildSyntheticLk1stElf()
    {
        Byte[] elf = new Byte[0x5000];
        "\u007fELF"u8.CopyTo(elf);
        elf[4] = 1;
        elf[5] = 1;
        elf[6] = 1;
        BinaryPrimitives.WriteUInt16LittleEndian(elf.AsSpan(16), 2); // ET_EXEC
        BinaryPrimitives.WriteUInt16LittleEndian(elf.AsSpan(18), 40); // EM_ARM
        BinaryPrimitives.WriteUInt32LittleEndian(elf.AsSpan(20), 1U);
        BinaryPrimitives.WriteUInt32LittleEndian(elf.AsSpan(24), 0x0FF00000U);
        BinaryPrimitives.WriteUInt32LittleEndian(elf.AsSpan(28), 52U);
        BinaryPrimitives.WriteUInt16LittleEndian(elf.AsSpan(40), 52);
        BinaryPrimitives.WriteUInt16LittleEndian(elf.AsSpan(42), 32);
        BinaryPrimitives.WriteUInt16LittleEndian(elf.AsSpan(44), 1);

        Span<Byte> ph = elf.AsSpan(52, 32);
        BinaryPrimitives.WriteUInt32LittleEndian(ph, 1U); // PT_LOAD
        BinaryPrimitives.WriteUInt32LittleEndian(ph[4..], 0x4000U);
        BinaryPrimitives.WriteUInt32LittleEndian(ph[8..], 0x0FF00000U);
        BinaryPrimitives.WriteUInt32LittleEndian(ph[12..], 0x0FF00000U);
        BinaryPrimitives.WriteUInt32LittleEndian(ph[16..], 0x1000U);
        BinaryPrimitives.WriteUInt32LittleEndian(ph[20..], 0x1000U);
        BinaryPrimitives.WriteUInt32LittleEndian(ph[24..], 7U);
        BinaryPrimitives.WriteUInt32LittleEndian(ph[28..], 0x4000U);
        return elf;
    }

    private static Byte[] BuildSyntheticSplitEfiesp(Int32 dummyBootEntries)
    {
        const Int32 FullBytes = 32 * 1024 * 1024;
        const Int32 HalfBytes = FullBytes / 2;
        const Int32 ReservedSectors = 4;
        const Int32 NumFats = 2;
        const Int32 RootEntries = 512;
        const Int32 SectorsPerFat = 128;

        Byte[] img = new Byte[FullBytes];
        WriteBpb(img.AsSpan(0, 512), (UInt32)(HalfBytes / 512), SectorsPerFat);
        WriteBpb(img.AsSpan(HalfBytes, 512), (UInt32)(FullBytes / 512), SectorsPerFat);

        Int32 fatOff = ReservedSectors * 512;
        Int32 fatBytes = SectorsPerFat * 512;
        Int32 rootOff = fatOff + (NumFats * fatBytes);
        Int32 dataOff = rootOff + (RootEntries * 32);

        void SetFat(UInt16 clus, UInt16 val)
        {
            for (Int32 f = 0; f < NumFats; f++)
                BinaryPrimitives.WriteUInt16LittleEndian(img.AsSpan(fatOff + (f * fatBytes) + (clus * 2)), val);
        }
        Span<Byte> ClusterSpan(UInt16 clus) => img.AsSpan(dataOff + ((clus - 2) * 512), 512);

        SetFat(0, 0xFFF8);
        SetFat(1, 0xFFFF);

        // Allocate directory clusters:
        // 2 = EFI, 3 = EFI\BOOT, 4 = EFI\MICROS~1, 5 = EFI\MICROS~1\BOOT,
        // 6 = WINDOWS, 7 = WINDOWS\SYSTEM32, 8 = WINDOWS\SYSTEM32\BOOT, 9..24 = BCD hive (8 KiB = 16 clusters)
        for (UInt16 c = 2; c <= 8; c++) SetFat(c, 0xFFFF);

        WriteDirEntry(img.AsSpan(rootOff, 32), "EFI        ", 0x10, 2, 0U);
        WriteDirEntry(img.AsSpan(rootOff + 32, 32), "WINDOWS    ", 0x10, 6, 0U);

        WriteDirEntry(ClusterSpan(2)[..32], "BOOT       ", 0x10, 3, 0U);
        WriteDirEntry(ClusterSpan(2).Slice(32, 32), "MICROS~1   ", 0x10, 4, 0U);
        WriteDirEntry(ClusterSpan(4)[..32], "BOOT       ", 0x10, 5, 0U);

        Byte[] bcd = BuildMinimalBcdHive();
        Int32 bcdClusters = (bcd.Length + 511) / 512;
        for (Int32 i = 0; i < bcdClusters; i++)
        {
            UInt16 clus = (UInt16)(9 + i);
            SetFat(clus, i + 1 < bcdClusters ? (UInt16)(clus + 1) : (UInt16)0xFFFF);
            Int32 copyLen = Math.Min(512, bcd.Length - (i * 512));
            bcd.AsSpan(i * 512, copyLen).CopyTo(ClusterSpan(clus));
        }
        WriteDirEntry(ClusterSpan(5)[..32], "BCD        ", 0x20, 9, (UInt32)bcd.Length);

        WriteDirEntry(ClusterSpan(6)[..32], "SYSTEM32   ", 0x10, 7, 0U);
        WriteDirEntry(ClusterSpan(7)[..32], "BOOT       ", 0x10, 8, 0U);

        // Pre-populate 14 entries in WINDOWS\SYSTEM32\BOOT (slots 0..13) so adding 2 slots (LFN + SFN)
        // fills slots 14..15 (16/16 of cluster 8) and forces continuation-cluster allocation for the 0x00 EOD!
        for (Int32 idx = 0; idx < dummyBootEntries; idx++)
        {
            String name83 = $"DUMMY{idx:D2} BIN";
            WriteDirEntry(ClusterSpan(8).Slice(idx * 32, 32), name83, 0x20, 0, 0U);
        }

        return img;
    }

    private static void WriteBpb(Span<Byte> bootSector, UInt32 totalSectors32, Int32 sectorsPerFat)
    {
        bootSector[0] = 0xEB;
        bootSector[1] = 0x3C;
        bootSector[2] = 0x90;
        "MSDOS5.0"u8.CopyTo(bootSector[3..]);
        BinaryPrimitives.WriteUInt16LittleEndian(bootSector[11..], 512);
        bootSector[13] = 1; // 1 sector per cluster
        BinaryPrimitives.WriteUInt16LittleEndian(bootSector[14..], 4);
        bootSector[16] = 2;
        BinaryPrimitives.WriteUInt16LittleEndian(bootSector[17..], 512);
        BinaryPrimitives.WriteUInt16LittleEndian(bootSector[19..], 0);
        bootSector[21] = 0xF8;
        BinaryPrimitives.WriteUInt16LittleEndian(bootSector[22..], (UInt16)sectorsPerFat);
        BinaryPrimitives.WriteUInt32LittleEndian(bootSector[32..], totalSectors32);
        "FAT16   "u8.CopyTo(bootSector[54..]);
        bootSector[510] = 0x55;
        bootSector[511] = 0xAA;
    }

    private static void WriteDirEntry(Span<Byte> slot, String raw11, Byte attr, UInt16 clus, UInt32 size)
    {
        slot.Clear();
        Encoding.ASCII.GetBytes(raw11).CopyTo(slot[..11]);
        slot[11] = attr;
        BinaryPrimitives.WriteUInt16LittleEndian(slot[14..], 0x6000);
        BinaryPrimitives.WriteUInt16LittleEndian(slot[16..], 0x4621);
        BinaryPrimitives.WriteUInt16LittleEndian(slot[18..], 0x4621);
        BinaryPrimitives.WriteUInt16LittleEndian(slot[22..], 0x6000);
        BinaryPrimitives.WriteUInt16LittleEndian(slot[24..], 0x4621);
        BinaryPrimitives.WriteUInt16LittleEndian(slot[26..], clus);
        BinaryPrimitives.WriteUInt32LittleEndian(slot[28..], size);
    }

    private static Byte[] BuildMinimalBcdHive()
    {
        const Int32 BinSize = 0x2000;
        Byte[] hive = new Byte[0x1000 + BinSize];
        "regf"u8.CopyTo(hive);
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(4), 1U);
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(8), 1U);
        BinaryPrimitives.WriteInt64LittleEndian(hive.AsSpan(12), 130645872000000000L);
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x14), 1U); // Major = 1
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x18), 5U); // Minor = 5 (lh)
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x20), 1U);
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x28), (UInt32)BinSize);

        "hbin"u8.CopyTo(hive.AsSpan(0x1000));
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x1004), 0U);
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x1008), (UInt32)BinSize);

        UInt32 cursor = 0x20U;
        UInt32 nkCount = 0U;
        UInt32 Alloc(Int32 payloadLen)
        {
            Int32 aligned = (payloadLen + 4 + 7) & ~7;
            UInt32 rel = cursor;
            BinaryPrimitives.WriteInt32LittleEndian(hive.AsSpan((Int32)(0x1000U + rel)), -aligned);
            cursor += (UInt32)aligned;
            return rel;
        }

        // Minimal self-contained SECURITY_DESCRIPTOR_RELATIVE in an sk cell
        Byte[] sd =
        [
            0x01, 0x00, 0x04, 0x80, 0x14, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x2C, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x12, 0x00, 0x00, 0x00,
            0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x12, 0x00, 0x00, 0x00, 0x02, 0x00, 0x1C, 0x00,
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0xFF, 0x01, 0x0F, 0x00, 0x01, 0x01, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00
        ];
        UInt32 skRel = Alloc(0x14 + sd.Length);
        Span<Byte> sk = hive.AsSpan((Int32)(0x1000U + skRel + 4));
        "sk"u8.CopyTo(sk);
        BinaryPrimitives.WriteUInt32LittleEndian(sk[4..], skRel);
        BinaryPrimitives.WriteUInt32LittleEndian(sk[8..], skRel);
        BinaryPrimitives.WriteUInt32LittleEndian(sk[16..], (UInt32)sd.Length);
        sd.CopyTo(sk[20..]);

        static UInt32 LhHash(String s)
        {
            UInt32 h = 0U;
            foreach (Char ch in s)
            {
                UInt32 up = ch is >= 'a' and <= 'z' ? (UInt32)(ch - 32) : ch;
                h = unchecked((h * 37U) + up);
            }
            return h;
        }

        UInt32 WriteLh(IReadOnlyList<(String Name, UInt32 Rel)> items)
        {
            List<(String Name, UInt32 Rel)> sorted = items.OrderBy(x => x.Name, StringComparer.OrdinalIgnoreCase).ToList();
            UInt32 rel = Alloc(4 + (sorted.Count * 8));
            Span<Byte> s = hive.AsSpan((Int32)(0x1000U + rel + 4));
            "lh"u8.CopyTo(s);
            BinaryPrimitives.WriteUInt16LittleEndian(s[2..], (UInt16)sorted.Count);
            for (Int32 i = 0; i < sorted.Count; i++)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(s[(4 + (i * 8))..], sorted[i].Rel);
                BinaryPrimitives.WriteUInt32LittleEndian(s[(8 + (i * 8))..], LhHash(sorted[i].Name));
            }
            return rel;
        }

        UInt32 WriteVk(String name, UInt32 rType, Byte[] data)
        {
            Byte[] nb = Encoding.Latin1.GetBytes(name);
            UInt32 dLen;
            UInt32 dField;
            if (rType == 4U && data.Length == 4)
            {
                dLen = 0x80000004U;
                dField = BinaryPrimitives.ReadUInt32LittleEndian(data);
            }
            else
            {
                dLen = (UInt32)data.Length;
                dField = Alloc(data.Length);
                data.CopyTo(hive.AsSpan((Int32)(0x1000U + dField + 4)));
            }
            UInt32 rel = Alloc(0x14 + nb.Length);
            Span<Byte> vk = hive.AsSpan((Int32)(0x1000U + rel + 4));
            "vk"u8.CopyTo(vk);
            BinaryPrimitives.WriteUInt16LittleEndian(vk[2..], (UInt16)nb.Length);
            BinaryPrimitives.WriteUInt32LittleEndian(vk[4..], dLen);
            BinaryPrimitives.WriteUInt32LittleEndian(vk[8..], dField);
            BinaryPrimitives.WriteUInt32LittleEndian(vk[12..], rType);
            BinaryPrimitives.WriteUInt16LittleEndian(vk[16..], 1);
            nb.CopyTo(vk[0x14..]);
            return rel;
        }

        UInt32 WriteNk(UInt32 parent, String name, IReadOnlyList<(String Name, UInt32 Rel)> subs, IReadOnlyList<UInt32> vals, Boolean isRoot)
        {
            Byte[] nb = Encoding.Latin1.GetBytes(name);
            UInt32 subRel = subs.Count > 0 ? WriteLh(subs) : 0xFFFFFFFFU;
            UInt32 valRel = 0xFFFFFFFFU;
            if (vals.Count > 0)
            {
                valRel = Alloc(vals.Count * 4);
                for (Int32 i = 0; i < vals.Count; i++)
                    BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan((Int32)(0x1000U + valRel + 4 + (i * 4))), vals[i]);
            }
            UInt32 rel = Alloc(0x4C + nb.Length);
            Span<Byte> nk = hive.AsSpan((Int32)(0x1000U + rel + 4));
            "nk"u8.CopyTo(nk);
            BinaryPrimitives.WriteUInt16LittleEndian(nk[2..], (UInt16)(isRoot ? 0x002C : 0x0020));
            BinaryPrimitives.WriteInt64LittleEndian(nk[4..], 130645872000000000L);
            BinaryPrimitives.WriteUInt32LittleEndian(nk[0x10..], parent);
            BinaryPrimitives.WriteUInt32LittleEndian(nk[0x14..], (UInt32)subs.Count);
            BinaryPrimitives.WriteUInt32LittleEndian(nk[0x1C..], subRel);
            BinaryPrimitives.WriteUInt32LittleEndian(nk[0x20..], 0xFFFFFFFFU);
            BinaryPrimitives.WriteUInt32LittleEndian(nk[0x24..], (UInt32)vals.Count);
            BinaryPrimitives.WriteUInt32LittleEndian(nk[0x28..], valRel);
            BinaryPrimitives.WriteUInt32LittleEndian(nk[0x2C..], skRel);
            BinaryPrimitives.WriteUInt32LittleEndian(nk[0x30..], 0xFFFFFFFFU);
            BinaryPrimitives.WriteUInt16LittleEndian(nk[0x48..], (UInt16)nb.Length);
            nb.CopyTo(nk[0x4C..]);
            nkCount++;
            return rel;
        }

        void PatchParent(UInt32 child, UInt32 parent) =>
            BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan((Int32)(0x1000U + child + 4 + 0x10)), parent);

        UInt32 MakeBcdObj(String guid, UInt32 objType, (String Key, UInt32 RType, Byte[] Data)[] elems)
        {
            UInt32 typeVk = WriteVk("Type", 4U, BitConverter.GetBytes(objType));
            UInt32 descNk = WriteNk(0U, "Description", [], [typeVk], isRoot: false);

            List<(String Name, UInt32 Rel)> eList = new List<(String Name, UInt32 Rel)>();
            foreach ((String key, UInt32 rType, Byte[] data) in elems)
            {
                UInt32 vk = WriteVk("Element", rType, data);
                UInt32 eNk = WriteNk(0U, key, [], [vk], isRoot: false);
                eList.Add((key, eNk));
            }
            UInt32 elemsNk = WriteNk(0U, "Elements", eList, [], isRoot: false);
            foreach ((String _, UInt32 eRel) in eList) PatchParent(eRel, elemsNk);

            UInt32 objNk = WriteNk(0U, guid, [("Description", descNk), ("Elements", elemsNk)], [], isRoot: false);
            PatchParent(descNk, objNk);
            PatchParent(elemsNk, objNk);
            return objNk;
        }

        Byte[] dummyDevice = new Byte[88];
        dummyDevice[16] = 6;

        UInt32 bootMgr = MakeBcdObj(EfiespDualBoot.BootMgrGuid, 0x10100002U,
        [
            ("23000003", 1U, Encoding.Unicode.GetBytes(EfiespDualBoot.WinLoadGuid + "\0")),
            ("24000002", 7U, Encoding.Unicode.GetBytes(EfiespDualBoot.MobileStartupGuid + "\0\0")),
            ("54000001", 7U, Encoding.Unicode.GetBytes(EfiespDualBoot.FfuLoaderGuid + "\0\0")),
            ("54000002", 7U, Encoding.Unicode.GetBytes(EfiespDualBoot.ResetPhoneGuid + "\0\0"))
        ]);

        UInt32 mobStart = MakeBcdObj(EfiespDualBoot.MobileStartupGuid, 0x1020000AU,
        [
            ("11000001", 3U, dummyDevice),
            ("12000002", 1U, Encoding.Unicode.GetBytes(@"\Windows\System32\Boot\mobilestartup.efi" + "\0")),
            ("14000008", 7U, Encoding.Unicode.GetBytes(EfiespDualBoot.UpdateOsGuid + "\0\0")),
            ("16000048", 3U, [1])
        ]);

        UInt32 ffuLoader = MakeBcdObj(EfiespDualBoot.FfuLoaderGuid, 0x1020000AU,
        [
            ("11000001", 3U, dummyDevice),
            ("12000002", 1U, Encoding.Unicode.GetBytes(@"\Windows\System32\Boot\ffuloader.efi" + "\0"))
        ]);

        UInt32 winLoad = MakeBcdObj(EfiespDualBoot.WinLoadGuid, 0x10200003U,
        [
            ("11000001", 3U, dummyDevice),
            ("12000002", 1U, Encoding.Unicode.GetBytes(@"\Windows\System32\Boot\winload.efi" + "\0"))
        ]);

        (String Name, UInt32 Rel)[] allObjs =
        [
            (EfiespDualBoot.BootMgrGuid, bootMgr),
            (EfiespDualBoot.MobileStartupGuid, mobStart),
            (EfiespDualBoot.FfuLoaderGuid, ffuLoader),
            (EfiespDualBoot.WinLoadGuid, winLoad)
        ];

        UInt32 objectsNk = WriteNk(0U, "Objects", allObjs, [], isRoot: false);
        foreach ((String _, UInt32 oRel) in allObjs) PatchParent(oRel, objectsNk);

        UInt32 rootNk = WriteNk(0xFFFFFFFFU, "BCD00000000", [("Objects", objectsNk)], [], isRoot: true);
        PatchParent(objectsNk, rootNk);

        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x24), rootNk);
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan((Int32)(0x1000U + skRel + 4 + 12)), nkCount);

        Int32 rem = BinSize - (Int32)cursor;
        if (rem >= 8)
            BinaryPrimitives.WriteInt32LittleEndian(hive.AsSpan((Int32)(0x1000U + cursor)), rem);

        UInt32 xor = 0U;
        for (Int32 off = 0; off < 0x1FC; off += 4)
            xor ^= BinaryPrimitives.ReadUInt32LittleEndian(hive.AsSpan(off));
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x1FC), xor);
        return hive;
    }
}
