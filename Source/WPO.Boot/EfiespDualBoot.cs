using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace WPO.Boot;

public sealed record EfiespBootReport(
    String Path,
    Int64 Bytes,
    String Sha256,
    Boolean SplitUnlockedLayout,
    Boolean BootArmIntact,
    Boolean BootShimPresent,
    String? BootShimSha256,
    Boolean Lk1stPresent,
    String? Lk1stSha256,
    String DefaultObjectGuid,
    String StartupSequenceGuid,
    String VolumeUpGuid,
    String VolumeDownGuid,
    Boolean VolumeUpFfuPreserved,
    Boolean DualBootConfigured);

public static class EfiespDualBoot
{
    public const String StockBootArm639651Sha1 = "501652BBAB34CE5CB283231D77EBBDDD90864F1D";
    public const String Lk1stBootAppGuid = "{1520b007-5e1f-4a1b-9b8e-62616e646974}";
    public const String BootMgrGuid = "{9dea862c-5cdd-4e70-acc1-f32b344d4795}";
    public const String MobileStartupGuid = "{01de5a27-8705-40db-bad6-96fa5187d4a6}";
    public const String WinLoadGuid = "{7619dcc9-fafe-11d9-b411-000476eba25f}";
    public const String UpdateOsGuid = "{311b88b5-9b30-491d-bad9-167ca3e2d417}";
    public const String FfuLoaderGuid = "{0ff5f24a-3785-4aeb-b8fe-4226215b88c4}";
    public const String ResetPhoneGuid = "{bd8951c4-eabd-4c6f-aafb-4ddb4eb0469b}";
    public const String BootLoaderSettingsGuid = "{6efb52bf-1766-41db-a6b3-0ee5eff72bd7}";
    public const String GlobalSettingsGuid = "{7ea2e1ac-2e61-4728-aaa3-896d9d0a9f0e}";

    public static EfiespBootReport Stage(
        String sourceEfiespPath,
        String bootShimPath,
        String lk1stElfPath,
        String destinationEfiespPath)
    {
        String output = Path.GetFullPath(destinationEfiespPath);
        if (Path.Exists(output)) throw new IOException("Choose a new EFIESP output image path.");

        Byte[] image = File.ReadAllBytes(Path.GetFullPath(sourceEfiespPath));
        Byte[] bootShim = File.ReadAllBytes(Path.GetFullPath(bootShimPath));
        Byte[] lk1st = File.ReadAllBytes(Path.GetFullPath(lk1stElfPath));

        ValidateBootShim(bootShim);
        ValidateLk1stElf(lk1st);

        Fat16Volume volume = Fat16Volume.Open(image);
        // Spec B Qualcomm UEFI always verifies \EFI\BOOT\BOOTARM.EFI's Authenticode signature via db;
        // never modify BOOTARM.EFI on disk (CurrentPolicy is shadowed in UEFI_BS_NV instead).
        Byte[] bcd = volume.ReadFile(["EFI", "MICROS~1", "BOOT", "BCD"])
            ?? volume.ReadFile(["EFI", "MICROSOFT", "BOOT", "BCD"])
            ?? throw new InvalidDataException("EFI\\Microsoft\\Boot\\BCD was not found in EFIESP.");

        Byte[] patchedBcd = PatchBcdHive(bcd);
        volume.WriteFileInDirectory(["WINDOWS", "SYSTEM32", "BOOT"], "BOOTSHIM.EFI", "bootshim.efi", bootShim);
        volume.WriteFileInDirectory(["EFI", "BOOT"], "BOOTSHIM.EFI", "bootshim.efi", bootShim);
        volume.WriteFileInDirectory([], "EMMC_A~1.MBN", "emmc_appsboot.mbn", lk1st);
        String[] bcdDir = volume.DirectoryExists(["EFI", "MICROS~1", "BOOT"])
            ? ["EFI", "MICROS~1", "BOOT"]
            : ["EFI", "MICROSOFT", "BOOT"];
        volume.WriteFileInDirectory(bcdDir, "BCD", null, patchedBcd);

        String? parent = Path.GetDirectoryName(output);
        if (!String.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
        String stage = output + "." + Guid.NewGuid().ToString("N") + ".partial";
        try
        {
            using (FileStream fs = new FileStream(stage, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                fs.Write(image);
                fs.Flush(flushToDisk: true);
            }
            EfiespBootReport verified = Inspect(stage);
            if (!verified.DualBootConfigured || !verified.VolumeUpFfuPreserved)
                throw new InvalidDataException($"Staged EFIESP failed dual-boot or FFU recovery verification: {verified}");
            File.Move(stage, output);
            return verified with { Path = output };
        }
        finally
        {
            File.Delete(stage);
        }
    }

    /// <summary>
    /// Stages a 100% first-party WPO-Bootloader.efi into a split-unlocked EFIESP image,
    /// completely eliminating BootShim.efi and lk1st (emmc_appsboot.mbn) while keeping
    /// stock Microsoft-signed BOOTARM.EFI, Volume Up -> ffuloader.efi, and clean relock intact.
    /// </summary>
    public static EfiespBootReport StageWpoBootloader(
        String sourceEfiespPath,
        String wpoBootloaderEfiPath,
        String destinationEfiespPath)
    {
        String output = Path.GetFullPath(destinationEfiespPath);
        if (Path.Exists(output)) throw new IOException("Choose a new EFIESP output image path.");

        Byte[] image = File.ReadAllBytes(Path.GetFullPath(sourceEfiespPath));
        Byte[] wpoBoot = File.ReadAllBytes(Path.GetFullPath(wpoBootloaderEfiPath));

        ValidateBootShim(wpoBoot);

        Fat16Volume volume = Fat16Volume.Open(image);
        Byte[] bcd = volume.ReadFile(["EFI", "MICROS~1", "BOOT", "BCD"])
            ?? volume.ReadFile(["EFI", "MICROSOFT", "BOOT", "BCD"])
            ?? throw new InvalidDataException("EFI\\Microsoft\\Boot\\BCD was not found in EFIESP.");

        Byte[] patchedBcd = PatchBcdHive(bcd, @"\Windows\System32\BOOT\wpoboot.efi", "WPO Bootloader (First-Party)");
        volume.WriteFileInDirectory(["WINDOWS", "SYSTEM32", "BOOT"], "WPOBOOT.EFI", "wpoboot.efi", wpoBoot);
        volume.WriteFileInDirectory(["EFI", "BOOT"], "WPOBOOT.EFI", "wpoboot.efi", wpoBoot);
        String[] bcdDir = volume.DirectoryExists(["EFI", "MICROS~1", "BOOT"])
            ? ["EFI", "MICROS~1", "BOOT"]
            : ["EFI", "MICROSOFT", "BOOT"];
        volume.WriteFileInDirectory(bcdDir, "BCD", null, patchedBcd);

        String? parent = Path.GetDirectoryName(output);
        if (!String.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
        String stage = output + "." + Guid.NewGuid().ToString("N") + ".partial";
        try
        {
            using (FileStream fs = new FileStream(stage, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                fs.Write(image);
                fs.Flush(flushToDisk: true);
            }
            EfiespBootReport verified = Inspect(stage);
            if (!verified.DualBootConfigured || !verified.VolumeUpFfuPreserved)
                throw new InvalidDataException($"Staged WPO-Bootloader EFIESP failed verification: {verified}");
            File.Move(stage, output);
            return verified with { Path = output };
        }
        finally
        {
            File.Delete(stage);
        }
    }

    public static EfiespBootReport Inspect(String efiespPath)
    {
        String fullPath = Path.GetFullPath(efiespPath);
        Byte[] image = File.ReadAllBytes(fullPath);
        Fat16Volume volume = Fat16Volume.Open(image);

        Boolean splitUnlocked = image.Length >= 32 * 1024 * 1024 &&
            BinaryPrimitives.ReadUInt32LittleEndian(image.AsSpan(0x20)) == (UInt32)(image.Length / 512 / 2) &&
            image.AsSpan((image.Length / 2) + 3, 8).SequenceEqual("MSDOS5.0"u8);

        Byte[]? bootArm = volume.ReadFile(["EFI", "BOOT", "BOOTARM.EFI"]);
        Boolean bootArmIntact = bootArm == null ||
            (volume.HasValidUefiMetadata(["EFI", "BOOT"], "BOOTARM.EFI", requireLongFileName: false) &&
             bootArm.Length >= 512 && bootArm[0] == (Byte)'M' && bootArm[1] == (Byte)'Z');

        Byte[]? wpoBoot = volume.ReadFile(["WINDOWS", "SYSTEM32", "BOOT", "wpoboot.efi"])
            ?? volume.ReadFile(["WINDOWS", "SYSTEM32", "BOOT", "WPOBOOT.EFI"]);
        Byte[]? bootShim = volume.ReadFile(["WINDOWS", "SYSTEM32", "BOOT", "bootshim.efi"])
            ?? volume.ReadFile(["WINDOWS", "SYSTEM32", "BOOT", "BOOTSHIM.EFI"]);
        Byte[]? lk1st = volume.ReadFile(["emmc_appsboot.mbn"]) ?? volume.ReadFile(["EMMC_A~1.MBN"]);
        Byte[] bcd = volume.ReadFile(["EFI", "MICROS~1", "BOOT", "BCD"])
            ?? volume.ReadFile(["EFI", "MICROSOFT", "BOOT", "BCD"])
            ?? throw new InvalidDataException("EFI\\Microsoft\\Boot\\BCD was not found in EFIESP.");

        Boolean wpoMode = wpoBoot != null &&
            bootArmIntact &&
            volume.HasValidUefiMetadata(["WINDOWS", "SYSTEM32", "BOOT"], "wpoboot.efi", requireLongFileName: true) &&
            volume.HasValidUefiMetadata(["EFI", "BOOT"], "wpoboot.efi", requireLongFileName: true);

        Boolean legacyMetaOk = bootShim != null && lk1st != null && bootArmIntact &&
            volume.HasValidUefiMetadata(["WINDOWS", "SYSTEM32", "BOOT"], "bootshim.efi", requireLongFileName: true) &&
            volume.HasValidUefiMetadata(["EFI", "BOOT"], "bootshim.efi", requireLongFileName: true) &&
            volume.HasValidUefiMetadata([], "emmc_appsboot.mbn", requireLongFileName: true);

        BcdInspection bcdState = InspectBcdHive(bcd);
        Boolean ffuOk = String.Equals(bcdState.VolumeUpGuid, FfuLoaderGuid, StringComparison.OrdinalIgnoreCase);
        Boolean dualBootOk = (wpoMode || legacyMetaOk) && ffuOk &&
            bcdState.Lk1stObjectPresent &&
            bcdState.Lk1stSecurityValid &&
            String.Equals(bcdState.DefaultObjectGuid, Lk1stBootAppGuid, StringComparison.OrdinalIgnoreCase) &&
            String.IsNullOrEmpty(bcdState.StartupSequenceGuid);

        Byte[]? activeBootApp = wpoBoot ?? bootShim;
        return new EfiespBootReport(
            fullPath,
            image.Length,
            Convert.ToHexString(SHA256.HashData(image)),
            splitUnlocked,
            bootArmIntact,
            activeBootApp != null,
            activeBootApp != null ? Convert.ToHexString(SHA256.HashData(activeBootApp)) : null,
            lk1st != null,
            lk1st != null ? Convert.ToHexString(SHA256.HashData(lk1st)) : null,
            bcdState.DefaultObjectGuid,
            bcdState.StartupSequenceGuid,
            bcdState.VolumeUpGuid,
            bcdState.VolumeDownGuid,
            ffuOk,
            dualBootOk);
    }

    public sealed record BcdElementDump(String Key, UInt32 RegType, Boolean IsInline, String Value);
    public sealed record BcdObjectDump(String Guid, String TypeHex, UInt32 SecurityCellHex, BcdElementDump[] Elements);
    public sealed record EfiespBcdDump(
        Int32 SectorsPerCluster,
        UInt32 TotalSectors,
        Int32 TotalClusters,
        String FatVariant,
        Int32 KernelRegLoadAppKeyStatus,
        String BootArmSha1,
        String MobileStartupSha1,
        String FfuLoaderSha1,
        String BootShimSha1,
        BcdObjectDump[] Objects);

    [System.Runtime.InteropServices.DllImport("advapi32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, ExactSpelling = true)]
    private static extern Int32 RegLoadAppKeyW(String lpFile, out IntPtr phkResult, UInt32 samDesired, UInt32 dwOptions, UInt32 Reserved);

    [System.Runtime.InteropServices.DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern Int32 RegCloseKey(IntPtr hKey);

    public static EfiespBcdDump DumpDetails(String efiespPath)
    {
        Byte[] image = File.ReadAllBytes(Path.GetFullPath(efiespPath));
        Fat16Volume volume = Fat16Volume.Open(image);
        Int32 spc = image[13];
        Int32 reserved = BinaryPrimitives.ReadUInt16LittleEndian(image.AsSpan(14));
        Int32 nfats = image[16];
        Int32 rootEntries = BinaryPrimitives.ReadUInt16LittleEndian(image.AsSpan(17));
        UInt32 tot16 = BinaryPrimitives.ReadUInt16LittleEndian(image.AsSpan(19));
        Int32 spf16 = BinaryPrimitives.ReadUInt16LittleEndian(image.AsSpan(22));
        UInt32 tot32 = BinaryPrimitives.ReadUInt32LittleEndian(image.AsSpan(32));
        UInt32 totalSectors = tot16 != 0 ? tot16 : tot32;
        Int32 dataStartSector = reserved + (nfats * spf16) + ((rootEntries * 32) / 512);
        Int32 totalClusters = ((Int32)totalSectors - dataStartSector) / spc;
        String fatVariant = totalClusters < 4085 ? "FAT12" : (totalClusters < 65525 ? "FAT16" : "FAT32");

        Byte[]? bootArm = volume.ReadFile(["EFI", "BOOT", "BOOTARM.EFI"]);
        Byte[]? mobStart = volume.ReadFile(["WINDOWS", "SYSTEM32", "BOOT", "MOBILESTARTUP.EFI"])
            ?? volume.ReadFile(["WINDOWS", "SYSTEM32", "BOOT", "MOBILES~1.EFI"])
            ?? volume.ReadFile(["WINDOWS", "SYSTEM32", "BOOT", "mobilestartup.efi"]);
        Byte[]? ffuLoad = volume.ReadFile(["WINDOWS", "SYSTEM32", "BOOT", "FFULOADER.EFI"])
            ?? volume.ReadFile(["WINDOWS", "SYSTEM32", "BOOT", "FFULOAD~1.EFI"])
            ?? volume.ReadFile(["WINDOWS", "SYSTEM32", "BOOT", "ffuloader.efi"]);
        Byte[]? shim = volume.ReadFile(["WINDOWS", "SYSTEM32", "BOOT", "BOOTSHIM.EFI"]);
        Byte[] bcd = volume.ReadFile(["EFI", "MICROS~1", "BOOT", "BCD"])
            ?? volume.ReadFile(["EFI", "MICROSOFT", "BOOT", "BCD"])
            ?? throw new InvalidDataException("BCD not found.");

        Int32 kernelLoadStatus = -1;
        if (OperatingSystem.IsWindows())
        {
            String tmpHive = Path.Combine(Path.GetTempPath(), "wpo-bcd-check-" + Guid.NewGuid().ToString("N") + ".hiv");
            try
            {
                File.WriteAllBytes(tmpHive, bcd);
                kernelLoadStatus = RegLoadAppKeyW(tmpHive, out IntPtr hKey, 0x20019U, 0U, 0U);
                if (kernelLoadStatus == 0 && hKey != IntPtr.Zero)
                    _ = RegCloseKey(hKey);
            }
            finally
            {
                File.Delete(tmpHive);
            }
        }

        ValidateHiveStructure(bcd);
        UInt32 rootCell = BinaryPrimitives.ReadUInt32LittleEndian(bcd.AsSpan(0x24));
        UInt32 objectsNk = FindSubkey(bcd, rootCell, "Objects")
            ?? throw new InvalidDataException("Missing Objects.");

        Span<Byte> objNkSpan = CellPayload(bcd, objectsNk);
        UInt32 subListRel = BinaryPrimitives.ReadUInt32LittleEndian(objNkSpan[0x1C..]);
        List<BcdObjectDump> dumps = new List<BcdObjectDump>();
        foreach (UInt32 child in ReadSubkeyRels(bcd, subListRel))
        {
            String guid = ReadNkName(bcd, child);
            UInt32 secCell = BinaryPrimitives.ReadUInt32LittleEndian(CellPayload(bcd, child)[0x2C..]);
            String typeHex = "none";
            UInt32? descNk = FindSubkey(bcd, child, "Description");
            if (descNk != null)
            {
                UInt32? typeVk = FindValueCell(bcd, descNk.Value, "Type");
                if (typeVk != null)
                {
                    Span<Byte> vk = CellPayload(bcd, typeVk.Value);
                    UInt32 dLen = BinaryPrimitives.ReadUInt32LittleEndian(vk[4..]);
                    UInt32 dOff = BinaryPrimitives.ReadUInt32LittleEndian(vk[8..]);
                    UInt32 val = (dLen & 0x80000000U) != 0 ? dOff : BinaryPrimitives.ReadUInt32LittleEndian(CellPayload(bcd, dOff));
                    typeHex = $"0x{val:X8}";
                }
            }

            List<BcdElementDump> elems = new List<BcdElementDump>();
            UInt32? elemsNk = FindSubkey(bcd, child, "Elements");
            if (elemsNk != null)
            {
                UInt32 eListRel = BinaryPrimitives.ReadUInt32LittleEndian(CellPayload(bcd, elemsNk.Value)[0x1C..]);
                foreach (UInt32 eNk in ReadSubkeyRels(bcd, eListRel))
                {
                    String eKey = ReadNkName(bcd, eNk);
                    UInt32? eVk = FindValueCell(bcd, eNk, "Element");
                    if (eVk == null) continue;
                    Span<Byte> vk = CellPayload(bcd, eVk.Value);
                    UInt32 dLen = BinaryPrimitives.ReadUInt32LittleEndian(vk[4..]);
                    UInt32 rType = BinaryPrimitives.ReadUInt32LittleEndian(vk[12..]);
                    Boolean isInline = (dLen & 0x80000000U) != 0U;
                    Byte[] raw = ReadElementBinary(bcd, child, eKey) ?? [];
                    String text = rType is 1U or 7U
                        ? Encoding.Unicode.GetString(raw).Replace('\0', '|')
                        : Convert.ToHexString(raw);
                    elems.Add(new BcdElementDump(eKey, rType, isInline, text));
                }
            }
            dumps.Add(new BcdObjectDump(guid, typeHex, secCell, elems.ToArray()));
        }

        static String Hash1(Byte[]? b) => b == null ? "missing" : Convert.ToHexString(SHA1.HashData(b));
        return new EfiespBcdDump(
            spc,
            totalSectors,
            totalClusters,
            fatVariant,
            kernelLoadStatus,
            Hash1(bootArm),
            Hash1(mobStart),
            Hash1(ffuLoad),
            Hash1(shim),
            dumps.ToArray());
    }

    public sealed record Elf32PhdrInfo(
        Int32 Index,
        String TypeHex,
        String OffsetHex,
        String VAddrHex,
        String PAddrHex,
        String FileSzHex,
        String MemSzHex,
        String FlagsHex,
        String AlignHex);

    public sealed record Elf32Inspection(
        String Path,
        Int32 FileBytes,
        String Sha256,
        UInt16 Machine,
        UInt16 ElfType,
        String EntryHex,
        UInt32 PhOff,
        UInt16 PhEntSize,
        UInt16 PhNum,
        Boolean BootShimPre3Compatible,
        String BootShimPre3Reason,
        Elf32PhdrInfo[] ProgramHeaders);

    public static Elf32Inspection InspectElf32(String elfPath)
    {
        String full = Path.GetFullPath(elfPath);
        Byte[] data = File.ReadAllBytes(full);
        UInt16 eType = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(16));
        UInt16 eMachine = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(18));
        UInt32 eEntry = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(24));
        UInt32 ePhOff = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(28));
        UInt16 ePhEntSize = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(42));
        UInt16 ePhNum = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(44));

        List<Elf32PhdrInfo> phdrs = new List<Elf32PhdrInfo>();
        for (Int32 i = 0; i < ePhNum; i++)
        {
            ReadOnlySpan<Byte> ph = data.AsSpan(checked((Int32)ePhOff + (i * ePhEntSize)), ePhEntSize);
            UInt32 pType = BinaryPrimitives.ReadUInt32LittleEndian(ph);
            UInt32 pOff = BinaryPrimitives.ReadUInt32LittleEndian(ph[4..]);
            UInt32 pVAddr = BinaryPrimitives.ReadUInt32LittleEndian(ph[8..]);
            UInt32 pPAddr = BinaryPrimitives.ReadUInt32LittleEndian(ph[12..]);
            UInt32 pFileSz = BinaryPrimitives.ReadUInt32LittleEndian(ph[16..]);
            UInt32 pMemSz = BinaryPrimitives.ReadUInt32LittleEndian(ph[20..]);
            UInt32 pFlags = BinaryPrimitives.ReadUInt32LittleEndian(ph[24..]);
            UInt32 pAlign = BinaryPrimitives.ReadUInt32LittleEndian(ph[28..]);
            phdrs.Add(new Elf32PhdrInfo(
                i,
                $"0x{pType:X8}",
                $"0x{pOff:X8}",
                $"0x{pVAddr:X8}",
                $"0x{pPAddr:X8}",
                $"0x{pFileSz:X8}",
                $"0x{pMemSz:X8}",
                $"0x{pFlags:X8}",
                $"0x{pAlign:X8}"));
        }

        // Exact simulation of imbushuo/boot-shim elf-loader-pre3 src/EFIApp.c (including its pointer arithmetic!)
        Boolean ok = false;
        String reason = "Unchecked";
        if (ePhOff < 52U)
        {
            reason = $"e_phoff ({ePhOff}) < sizeof(Elf32_Ehdr) (52)";
        }
        else
        {
            Int32 simPhCursor = (Int32)ePhOff;
            UInt32 payloadOffset = 0U;
            UInt32 payloadLength = 0U;
            for (Int32 phIdx = 0; phIdx < ePhNum; phIdx++)
            {
                simPhCursor += phIdx * 32;
                if (simPhCursor + 32 > data.Length)
                {
                    reason = $"Phdr cursor out of bounds at ph_idx={phIdx}";
                    break;
                }
                ReadOnlySpan<Byte> ph = data.AsSpan(simPhCursor, 32);
                UInt32 pType = BinaryPrimitives.ReadUInt32LittleEndian(ph);
                UInt32 pOff = BinaryPrimitives.ReadUInt32LittleEndian(ph[4..]);
                UInt32 pVAddr = BinaryPrimitives.ReadUInt32LittleEndian(ph[8..]);
                UInt32 pPAddr = BinaryPrimitives.ReadUInt32LittleEndian(ph[12..]);
                UInt32 pMemSz = BinaryPrimitives.ReadUInt32LittleEndian(ph[20..]);
                if (pType != 1U) continue;
                if (pPAddr != pVAddr) { reason = $"ph_idx={phIdx}: p_paddr (0x{pPAddr:X8}) != p_vaddr (0x{pVAddr:X8})"; continue; }
                if (pPAddr != eEntry) { reason = $"ph_idx={phIdx}: p_paddr (0x{pPAddr:X8}) != e_entry (0x{eEntry:X8})"; continue; }
                payloadOffset = pOff;
                payloadLength = pMemSz;
                break;
            }
            if (payloadOffset == 0U || payloadLength == 0U)
            {
                if (reason == "Unchecked")
                    reason = $"PayloadSectionOffset=0x{payloadOffset:X8}, PayloadLength=0x{payloadLength:X8} (BootShim rejects p_offset==0!)";
            }
            else
            {
                ok = true;
                reason = $"OK: loads offset 0x{payloadOffset:X8} len 0x{payloadLength:X8} -> 0x{eEntry:X8}";
            }
        }

        return new Elf32Inspection(
            full,
            data.Length,
            Convert.ToHexString(SHA256.HashData(data)),
            eMachine,
            eType,
            $"0x{eEntry:X8}",
            ePhOff,
            ePhEntSize,
            ePhNum,
            ok,
            reason,
            phdrs.ToArray());
    }

    private static void ValidateBootShim(ReadOnlySpan<Byte> pe)
    {
        if (pe.Length < 512 || pe[0] != (Byte)'M' || pe[1] != (Byte)'Z')
            throw new InvalidDataException("Expected a PE/COFF BootShim executable.");
        Int32 peOffset = BinaryPrimitives.ReadInt32LittleEndian(pe[0x3C..]);
        if (peOffset < 0x40 || peOffset + 0x70 > pe.Length || !pe.Slice(peOffset, 4).SequenceEqual("PE\0\0"u8))
            throw new InvalidDataException("Invalid BootShim PE header.");
        UInt16 machine = BinaryPrimitives.ReadUInt16LittleEndian(pe[(peOffset + 4)..]);
        Int32 checksumOffset = peOffset + 24 + 64;
        UInt32 storedChecksum = BinaryPrimitives.ReadUInt32LittleEndian(pe[checksumOffset..]);
        UInt16 subsystem = BinaryPrimitives.ReadUInt16LittleEndian(pe[(peOffset + 24 + 68)..]);
        if (machine is not (0x01C2 or 0x01C4) || subsystem != 16)
            throw new InvalidDataException("BootShim must be an ARM32 Windows Boot Application (Subsystem 16).");

        UInt32 computedChecksum = ComputePeChecksum(pe, checksumOffset);
        if (storedChecksum != computedChecksum)
            throw new InvalidDataException($"BootShim PE checksum mismatch (stored 0x{storedChecksum:X8} != computed 0x{computedChecksum:X8}).");
    }

    private static UInt32 ComputePeChecksum(ReadOnlySpan<Byte> pe, Int32 checksumFieldOffset)
    {
        UInt64 sum = 0UL;
        Int32 wordLimit = pe.Length & ~1;
        for (Int32 offset = 0; offset < wordLimit; offset += 2)
        {
            if (offset == checksumFieldOffset || offset == checksumFieldOffset + 2)
                continue;
            sum += BinaryPrimitives.ReadUInt16LittleEndian(pe[offset..]);
            sum = (sum & 0xFFFFUL) + (sum >> 16);
        }
        if ((pe.Length & 1) != 0)
        {
            sum += pe[^1];
            sum = (sum & 0xFFFFUL) + (sum >> 16);
        }
        sum = (sum & 0xFFFFUL) + (sum >> 16);
        return checked((UInt32)(sum + (UInt64)pe.Length));
    }

    private static void ValidateLk1stElf(ReadOnlySpan<Byte> elf)
    {
        if (elf.Length < 52 || !elf[..4].SequenceEqual("\u007fELF"u8) || !elf.Slice(4, 3).SequenceEqual(new Byte[] { 1, 1, 1 }))
            throw new InvalidDataException("Expected a 32-bit little-endian ELF executable for lk1st.");
        UInt16 eType = BinaryPrimitives.ReadUInt16LittleEndian(elf[16..]);
        UInt16 eMachine = BinaryPrimitives.ReadUInt16LittleEndian(elf[18..]);
        UInt32 entry = BinaryPrimitives.ReadUInt32LittleEndian(elf[24..]);
        UInt32 phOff = BinaryPrimitives.ReadUInt32LittleEndian(elf[28..]);
        UInt16 phEntSize = BinaryPrimitives.ReadUInt16LittleEndian(elf[42..]);
        UInt16 phNum = BinaryPrimitives.ReadUInt16LittleEndian(elf[44..]);
        if (eType != 2 || eMachine != 40 || phNum < 1 || phOff < 52U || entry < 0x0FA00000U)
            throw new InvalidDataException($"lk1st ELF must be ARM32 ET_EXEC above 0x0FA00000 (got entry 0x{entry:X8}).");

        // Match imbushuo/boot-shim elf-loader-pre3 src/EFIApp.c exact PT_LOAD selection & CopyMem bounds
        Int32 simPhCursor = (Int32)phOff;
        UInt32 matchedOffset = 0U;
        UInt32 matchedMemSz = 0U;
        for (Int32 index = 0; index < phNum; index++)
        {
            simPhCursor += index * phEntSize;
            if (simPhCursor + phEntSize > elf.Length)
                throw new InvalidDataException($"lk1st ELF program header {index} exceeds file bounds.");
            ReadOnlySpan<Byte> ph = elf.Slice(simPhCursor, phEntSize);
            if (BinaryPrimitives.ReadUInt32LittleEndian(ph) != 1U) continue;
            UInt32 offset = BinaryPrimitives.ReadUInt32LittleEndian(ph[4..]);
            UInt32 vaddr = BinaryPrimitives.ReadUInt32LittleEndian(ph[8..]);
            UInt32 paddr = BinaryPrimitives.ReadUInt32LittleEndian(ph[12..]);
            UInt32 memsz = BinaryPrimitives.ReadUInt32LittleEndian(ph[20..]);
            if (vaddr != paddr || paddr != entry) continue;
            matchedOffset = offset;
            matchedMemSz = memsz;
            break;
        }
        if (matchedOffset == 0U || matchedMemSz == 0U)
            throw new InvalidDataException("lk1st ELF has no BootShim-compatible PT_LOAD segment (p_offset > 0, p_paddr == p_vaddr == e_entry).");
        if ((UInt64)matchedOffset + (UInt64)matchedMemSz > (UInt64)elf.Length)
            throw new InvalidDataException($"lk1st ELF file length (0x{elf.Length:X}) is smaller than p_offset + p_memsz (0x{matchedOffset + matchedMemSz:X}), which would overrun BootShim CopyMem.");
    }

    private sealed record BcdInspection(
        String DefaultObjectGuid,
        String StartupSequenceGuid,
        String VolumeUpGuid,
        String VolumeDownGuid,
        Boolean Lk1stObjectPresent,
        Boolean Lk1stSecurityValid);

    private static BcdInspection InspectBcdHive(Byte[] hive)
    {
        ValidateHiveStructure(hive);
        UInt32 rootCell = BinaryPrimitives.ReadUInt32LittleEndian(hive.AsSpan(0x24));
        UInt32 objectsNk = FindSubkey(hive, rootCell, "Objects")
            ?? throw new InvalidDataException("BCD hive is missing /ROOT/Objects.");
        UInt32 bootMgrNk = FindSubkey(hive, objectsNk, BootMgrGuid)
            ?? throw new InvalidDataException("BCD hive is missing Windows Boot Manager object.");

        String defaultGuid = ReadElementString(hive, bootMgrNk, "23000003") ?? String.Empty;
        String startupGuid = ReadElementString(hive, bootMgrNk, "24000002") ?? String.Empty;
        String volUp = ReadElementString(hive, bootMgrNk, "54000001") ?? String.Empty;
        String volDown = ReadElementString(hive, bootMgrNk, "54000002") ?? String.Empty;
        Boolean hasBootSequence = ReadElementBinary(hive, bootMgrNk, "24000003") != null;
        UInt32? lkNk = FindSubkey(hive, objectsNk, Lk1stBootAppGuid);
        UInt32? winLoadNk = FindSubkey(hive, objectsNk, WinLoadGuid);
        UInt32? updateOsNk = FindSubkey(hive, objectsNk, UpdateOsGuid);
        UInt32? mobileStartupNk = FindSubkey(hive, objectsNk, MobileStartupGuid);

        Boolean lkClean = lkNk != null && IsCleanBootShimObject(hive, lkNk.Value);
        Boolean winLoadClean = winLoadNk == null || IsCleanBootShimObject(hive, winLoadNk.Value);
        Boolean updateOsClean = updateOsNk == null || IsCleanBootShimObject(hive, updateOsNk.Value);
        String mobRecovery = mobileStartupNk != null ? (ReadElementString(hive, mobileStartupNk.Value, "14000008") ?? String.Empty) : String.Empty;
        Boolean mobRecoveryClean = mobileStartupNk == null || String.Equals(mobRecovery, Lk1stBootAppGuid, StringComparison.OrdinalIgnoreCase);

        return new BcdInspection(
            defaultGuid,
            startupGuid,
            volUp,
            volDown,
            lkNk != null,
            lkClean && winLoadClean && updateOsClean && mobRecoveryClean && !hasBootSequence);
    }

    private static Boolean IsCleanBootShimObject(Byte[] hive, UInt32 objectNk)
    {
        if (BinaryPrimitives.ReadUInt32LittleEndian(CellPayload(hive, objectNk)[0x2C..]) == 0xFFFFFFFFU)
            return false;
        UInt32? elemsNk = FindSubkey(hive, objectNk, "Elements");
        if (elemsNk == null) return false;
        UInt32 subListRel = BinaryPrimitives.ReadUInt32LittleEndian(CellPayload(hive, elemsNk.Value)[0x1C..]);
        HashSet<String> keys = new HashSet<String>(StringComparer.OrdinalIgnoreCase);
        foreach (UInt32 eNk in ReadSubkeyRels(hive, subListRel))
        {
            keys.Add(ReadNkName(hive, eNk));
        }
        String[] expected = ["11000001", "12000002", "12000004", "16000048", "16000049"];
        if (keys.Count != expected.Length || !expected.All(keys.Contains))
            return false;
        Byte[]? noIntegrity = ReadElementBinary(hive, objectNk, "16000048");
        Byte[]? testSigning = ReadElementBinary(hive, objectNk, "16000049");
        String? appPath = ReadElementString(hive, objectNk, "12000002");
        return noIntegrity is [1] &&
               testSigning is [1] &&
               appPath != null &&
               (appPath.EndsWith(@"\bootshim.efi", StringComparison.OrdinalIgnoreCase) ||
                appPath.EndsWith(@"\wpoboot.efi", StringComparison.OrdinalIgnoreCase));
    }

    private static Byte[] PatchBcdHive(
        Byte[] sourceHive,
        String appPath = @"\Windows\System32\BOOT\bootshim.efi",
        String description = "WPO Linux (lk1st)")
    {
        ValidateHiveStructure(sourceHive);
        UInt32 minorVersion = BinaryPrimitives.ReadUInt32LittleEndian(sourceHive.AsSpan(0x18));
        UInt32 rootCell = BinaryPrimitives.ReadUInt32LittleEndian(sourceHive.AsSpan(0x24));
        UInt32 hiveBinsLen = BinaryPrimitives.ReadUInt32LittleEndian(sourceHive.AsSpan(0x28));
        if (0x1000L + hiveBinsLen > sourceHive.Length)
            throw new InvalidDataException("BCD hive data length exceeds file size.");

        UInt32 objectsNk = FindSubkey(sourceHive, rootCell, "Objects")
            ?? throw new InvalidDataException("BCD hive is missing /ROOT/Objects.");
        UInt32 bootMgrNk = FindSubkey(sourceHive, objectsNk, BootMgrGuid)
            ?? throw new InvalidDataException("BCD hive is missing Windows Boot Manager object.");
        UInt32 templateNk = FindSubkey(sourceHive, objectsNk, ResetPhoneGuid)
            ?? FindSubkey(sourceHive, objectsNk, MobileStartupGuid)
            ?? throw new InvalidDataException("BCD hive has neither ResetPhone nor MobileStartup template object on EFIESP.");

        Span<Byte> objectsNkSpan = CellPayload(sourceHive, objectsNk);
        Int64 parentTimestamp = BinaryPrimitives.ReadInt64LittleEndian(objectsNkSpan[4..]);
        UInt32 securityRel = BinaryPrimitives.ReadUInt32LittleEndian(objectsNkSpan[0x2C..]);
        if (securityRel == 0xFFFFFFFFU)
            throw new InvalidDataException("BCD Objects key has no security descriptor cell.");

        UInt32 templateType = ReadObjectType(sourceHive, templateNk) ?? 0x1020000AU;
        Byte[] appDeviceBytes = ReadElementBinary(sourceHive, templateNk, "11000001")
            ?? throw new InvalidDataException("Template boot object is missing ApplicationDevice (11000001).");

        // Append a fresh 16 KiB hbin block at 0x1000 + hiveBinsLen
        const UInt32 ArenaBinSize = 0x4000U;
        UInt32 newBinRel = hiveBinsLen;
        Int32 newTotalBytes = checked((Int32)(0x1000U + hiveBinsLen + ArenaBinSize));
        Byte[] hive = new Byte[newTotalBytes];
        sourceHive.AsSpan(0, checked((Int32)(0x1000U + hiveBinsLen))).CopyTo(hive);

        Span<Byte> hbin = hive.AsSpan(checked((Int32)(0x1000U + newBinRel)), (Int32)ArenaBinSize);
        "hbin"u8.CopyTo(hbin);
        BinaryPrimitives.WriteUInt32LittleEndian(hbin[4..], newBinRel);
        BinaryPrimitives.WriteUInt32LittleEndian(hbin[8..], ArenaBinSize);

        HiveArena arena = new HiveArena(hive, newBinRel + 0x20U, newBinRel + ArenaBinSize, securityRel, parentTimestamp, minorVersion >= 5U);

        // Remove any prior Lk1stBootAppGuid and recreate as a pure 5-element BootShim/WPO object (NO 14000006 Inherit!).
        DeleteSubkeyIfExists(hive, arena, objectsNk, Lk1stBootAppGuid);
        UInt32 lkObjRel = BuildBootShimObject(arena, objectsNk, Lk1stBootAppGuid, templateType, appDeviceBytes, appPath, description);
        InsertSubkey(hive, arena, objectsNk, Lk1stBootAppGuid, lkObjRel);

        // Also delete and recreate WinLoadGuid ({7619dcc9-...}) and UpdateOsGuid ({311b88b5-...}) as the exact same
        // pure 5-element object (zero OSLoader elements, zero MainOS references, zero 14000006 Inherit),
        // and redirect MobileStartup's RecoverySequence (14000008) to Lk1stBootAppGuid!
        // On WP 8.1 RM-940, donor W10M mobilestartup.efi runs SecureBootHack-V2-EFIESP in RAM during StartupSequence (24000002)
        // and then triggers RecoverySequence (14000008); redirecting both 14000008 and UpdateOsGuid ensures zero MainOS BitLocker hits.
        DeleteSubkeyIfExists(hive, arena, objectsNk, WinLoadGuid);
        UInt32 winLoadObjRel = BuildBootShimObject(arena, objectsNk, WinLoadGuid, templateType, appDeviceBytes, appPath, description);
        InsertSubkey(hive, arena, objectsNk, WinLoadGuid, winLoadObjRel);

        DeleteSubkeyIfExists(hive, arena, objectsNk, UpdateOsGuid);
        UInt32 updateOsObjRel = BuildBootShimObject(arena, objectsNk, UpdateOsGuid, templateType, appDeviceBytes, appPath, description);
        InsertSubkey(hive, arena, objectsNk, UpdateOsGuid, updateOsObjRel);

        UInt32? mobileStartupNk = FindSubkey(hive, objectsNk, MobileStartupGuid);
        if (mobileStartupNk != null)
        {
            SetElementUtf16(hive, arena, mobileStartupNk.Value, "14000008", 7U, Lk1stBootAppGuid + "\0\0");
        }

        // Configure {bootmgr}: set DefaultObject (23000003), DisplayOrder (24000001), Timeout = 0 (25000004),
        // and VolumeDown (54000002 -> Lk1stBootAppGuid).
        // Remove StartupSequence (24000002) and BootSequence (24000003) so normal boot jumps directly to BootShim.efi
        // without running donor mobilestartup.efi, while keeping ProcessCustomActionsFirst (26000028) and
        // VolumeUp (54000001 -> ffuloader.efi) untouched so Volume Up recovery remains 100% intact.
        UInt32? bootMgrElementsNk = FindSubkey(hive, bootMgrNk, "Elements");
        if (bootMgrElementsNk != null)
        {
            DeleteSubkeyIfExists(hive, arena, bootMgrElementsNk.Value, "24000002");
            DeleteSubkeyIfExists(hive, arena, bootMgrElementsNk.Value, "24000003");
        }
        SetElementUtf16(hive, arena, bootMgrNk, "23000003", 1U, Lk1stBootAppGuid + "\0");
        SetElementUtf16(hive, arena, bootMgrNk, "24000001", 7U, Lk1stBootAppGuid + "\0\0");
        SetElementBytes(hive, arena, bootMgrNk, "25000004", 3U, new Byte[8]);
        SetElementUtf16(hive, arena, bootMgrNk, "54000002", 7U, Lk1stBootAppGuid + "\0\0");

        // Adjust sk ReferenceCount (offset 0x0C in CM_KEY_SECURITY) by net (created - deleted) nk nodes
        if (arena.NetNkDelta != 0)
        {
            Span<Byte> skSpan = CellPayload(hive, securityRel);
            if (skSpan.Length >= 0x14 && skSpan[..2].SequenceEqual("sk"u8))
            {
                Int64 refs = BinaryPrimitives.ReadUInt32LittleEndian(skSpan[0x0C..]);
                UInt32 updatedRefs = checked((UInt32)Math.Max(0L, refs + arena.NetNkDelta));
                BinaryPrimitives.WriteUInt32LittleEndian(skSpan[0x0C..], updatedRefs);
            }
        }

        // Update regf header sequence numbers, timestamp, length, and XOR-32 checksum
        UInt32 seq = BinaryPrimitives.ReadUInt32LittleEndian(hive.AsSpan(4)) + 1U;
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(4), seq);
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(8), seq);
        BinaryPrimitives.WriteInt64LittleEndian(hive.AsSpan(12), parentTimestamp);
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x28), hiveBinsLen + ArenaBinSize);

        arena.FinalizeTrailingFreeCell();

        UInt32 xor = 0U;
        for (Int32 off = 0; off < 0x1FC; off += 4)
            xor ^= BinaryPrimitives.ReadUInt32LittleEndian(hive.AsSpan(off));
        if (xor == 0xFFFFFFFFU) xor = 0xFFFFFFFEU;
        else if (xor == 0U) xor = 1U;
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x1FC), xor);

        ValidateHiveStructure(hive);
        return hive;
    }

    private static UInt32? ReadObjectType(Byte[] hive, UInt32 objectNkRel)
    {
        UInt32? descNk = FindSubkey(hive, objectNkRel, "Description");
        if (descNk == null) return null;
        UInt32? typeVk = FindValueCell(hive, descNk.Value, "Type");
        if (typeVk == null) return null;
        Span<Byte> vk = CellPayload(hive, typeVk.Value);
        UInt32 dLen = BinaryPrimitives.ReadUInt32LittleEndian(vk[4..]);
        UInt32 dOff = BinaryPrimitives.ReadUInt32LittleEndian(vk[8..]);
        return (dLen & 0x80000000U) != 0 ? dOff : BinaryPrimitives.ReadUInt32LittleEndian(CellPayload(hive, dOff));
    }

    private static UInt32 BuildBootShimObject(
        HiveArena arena,
        UInt32 objectsParentRel,
        String objectGuid,
        UInt32 objectType,
        Byte[] appDeviceBytes,
        String appPath,
        String description)
    {
        UInt32 objRel = arena.Allocate(Align8(0x4C + objectGuid.Length));

        // Description subkey: Type (REG_DWORD = 0x1020000A)
        UInt32 descRel = arena.Allocate(Align8(0x4C + "Description".Length));
        UInt32 typeVkRel = arena.WriteVk("Type", 4U, BitConverter.GetBytes(objectType));
        UInt32 descValListRel = arena.WriteUInt32Array([typeVkRel]);
        arena.WriteNk(descRel, objRel, "Description", 0, 0xFFFFFFFFU, 0, 1, descValListRel, 8U, 4U, isRoot: false);

        // Pure 5-element boot application layout:
        // 11000001 (ApplicationDevice, REG_BINARY = EFIESP)
        // 12000002 (ApplicationPath, REG_SZ = \Windows\System32\BOOT\wpoboot.efi or bootshim.efi)
        // 12000004 (Description, REG_SZ)
        // 16000048 (DisableIntegrityChecks, REG_BINARY = 01 inline)
        // 16000049 (AllowPrereleaseSignatures, REG_BINARY = 01 inline)
        // NO 14000006 (Inherit) — inheriting GlobalSettings pulls retail signing policy flags!
        UInt32 elemsRel = arena.Allocate(Align8(0x4C + "Elements".Length));
        (String Name, UInt32 Type, Byte[] Data)[] elemDefs =
        [
            ("11000001", 3U, appDeviceBytes),
            ("12000002", 1U, Encoding.Unicode.GetBytes(appPath + "\0")),
            ("12000004", 1U, Encoding.Unicode.GetBytes(description + "\0")),
            ("16000048", 3U, [1]),
            ("16000049", 3U, [1])
        ];

        List<(String Name, UInt32 Rel)> elemSubkeys = new List<(String Name, UInt32 Rel)>();
        foreach ((String name, UInt32 dtype, Byte[] data) in elemDefs)
        {
            UInt32 eNkRel = arena.Allocate(Align8(0x4C + name.Length));
            UInt32 vkRel = arena.WriteVk("Element", dtype, data);
            UInt32 vListRel = arena.WriteUInt32Array([vkRel]);
            arena.WriteNk(eNkRel, elemsRel, name, 0, 0xFFFFFFFFU, 0, 1, vListRel, 14U, (UInt32)data.Length, isRoot: false);
            elemSubkeys.Add((name, eNkRel));
        }

        UInt32 elemsListRel = arena.WriteSubkeyList(elemSubkeys);
        arena.WriteNk(elemsRel, objRel, "Elements", (UInt32)elemSubkeys.Count, elemsListRel, 16U, 0, 0xFFFFFFFFU, 0U, 0U, isRoot: false);

        UInt32 objListRel = arena.WriteSubkeyList([("Description", descRel), ("Elements", elemsRel)]);
        arena.WriteNk(objRel, objectsParentRel, objectGuid, 2U, objListRel, 22U, 0, 0xFFFFFFFFU, 0U, 0U, isRoot: false);
        return objRel;
    }

    private static void ReleaseCell(Byte[] hive, UInt32 rel)
    {
        if (rel == 0U || rel == 0xFFFFFFFFU) return;
        Int32 pos = checked((Int32)(0x1000U + rel));
        Int32 curSize = BinaryPrimitives.ReadInt32LittleEndian(hive.AsSpan(pos));
        if (curSize < 0)
            BinaryPrimitives.WriteInt32LittleEndian(hive.AsSpan(pos), -curSize);
    }

    private static void ReleaseSubkeyListCells(Byte[] hive, UInt32 listRel)
    {
        if (listRel == 0U || listRel == 0xFFFFFFFFU) return;
        Span<Byte> list = CellPayload(hive, listRel);
        if (list.Length >= 4 && list[..2].SequenceEqual("ri"u8))
        {
            UInt16 count = BinaryPrimitives.ReadUInt16LittleEndian(list[2..]);
            UInt32[] subLists = new UInt32[count];
            for (Int32 i = 0; i < count; i++)
                subLists[i] = BinaryPrimitives.ReadUInt32LittleEndian(list[(4 + (i * 4))..]);
            foreach (UInt32 sub in subLists)
                ReleaseSubkeyListCells(hive, sub);
        }
        ReleaseCell(hive, listRel);
    }

    private static void ReleaseVkAndData(Byte[] hive, UInt32 vkRel)
    {
        if (vkRel == 0U || vkRel == 0xFFFFFFFFU) return;
        Span<Byte> vk = CellPayload(hive, vkRel);
        UInt32 dLen = BinaryPrimitives.ReadUInt32LittleEndian(vk[4..]);
        UInt32 dOff = BinaryPrimitives.ReadUInt32LittleEndian(vk[8..]);
        if ((dLen & 0x80000000U) == 0 && dLen > 0U && dOff != 0U && dOff != 0xFFFFFFFFU)
        {
            Span<Byte> body = CellPayload(hive, dOff);
            if (dLen > 16344U && body.Length >= 8 && body[..2].SequenceEqual("db"u8))
            {
                UInt16 nseg = BinaryPrimitives.ReadUInt16LittleEndian(body[2..]);
                UInt32 segsRel = BinaryPrimitives.ReadUInt32LittleEndian(body[4..]);
                Span<Byte> segs = CellPayload(hive, segsRel);
                UInt32[] segRels = new UInt32[nseg];
                for (Int32 i = 0; i < nseg; i++)
                    segRels[i] = BinaryPrimitives.ReadUInt32LittleEndian(segs[(i * 4)..]);
                foreach (UInt32 sRel in segRels)
                    ReleaseCell(hive, sRel);
                ReleaseCell(hive, segsRel);
            }
            ReleaseCell(hive, dOff);
        }
        ReleaseCell(hive, vkRel);
    }

    private static void DeleteTreeRecursive(Byte[] hive, HiveArena arena, UInt32 nodeRel)
    {
        Span<Byte> nk = CellPayload(hive, nodeRel);
        UInt32 subCount = BinaryPrimitives.ReadUInt32LittleEndian(nk[0x14..]);
        UInt32 subListRel = BinaryPrimitives.ReadUInt32LittleEndian(nk[0x1C..]);
        if (subCount > 0U && subListRel != 0xFFFFFFFFU)
        {
            UInt32[] children = ReadSubkeyRels(hive, subListRel);
            foreach (UInt32 child in children)
                DeleteTreeRecursive(hive, arena, child);
            ReleaseSubkeyListCells(hive, subListRel);
        }

        nk = CellPayload(hive, nodeRel);
        UInt32 valCount = BinaryPrimitives.ReadUInt32LittleEndian(nk[0x24..]);
        UInt32 valListRel = BinaryPrimitives.ReadUInt32LittleEndian(nk[0x28..]);
        if (valCount > 0U && valListRel != 0xFFFFFFFFU)
        {
            Span<Byte> vList = CellPayload(hive, valListRel);
            UInt32[] vkRels = new UInt32[valCount];
            for (Int32 i = 0; i < valCount; i++)
                vkRels[i] = BinaryPrimitives.ReadUInt32LittleEndian(vList[(i * 4)..]);
            foreach (UInt32 vRel in vkRels)
                ReleaseVkAndData(hive, vRel);
            ReleaseCell(hive, valListRel);
        }

        nk = CellPayload(hive, nodeRel);
        UInt16 classLen = BinaryPrimitives.ReadUInt16LittleEndian(nk[0x4A..]);
        UInt32 classRel = BinaryPrimitives.ReadUInt32LittleEndian(nk[0x30..]);
        if (classLen > 0 && classRel != 0xFFFFFFFFU)
            ReleaseCell(hive, classRel);

        arena.RecordDeletedNk();
        ReleaseCell(hive, nodeRel);
    }

    private static void DeleteSubkeyIfExists(Byte[] hive, HiveArena arena, UInt32 parentNkRel, String targetName)
    {
        UInt32? childRel = FindSubkey(hive, parentNkRel, targetName);
        if (childRel == null) return;

        Span<Byte> parentNk = CellPayload(hive, parentNkRel);
        UInt32 oldSubListRel = BinaryPrimitives.ReadUInt32LittleEndian(parentNk[0x1C..]);
        List<(String Name, UInt32 Rel)> remaining = new List<(String Name, UInt32 Rel)>();
        foreach (UInt32 cRel in ReadSubkeyRels(hive, oldSubListRel))
        {
            if (cRel != childRel.Value)
                remaining.Add((ReadNkName(hive, cRel), cRel));
        }

        DeleteTreeRecursive(hive, arena, childRel.Value);
        ReleaseSubkeyListCells(hive, oldSubListRel);

        remaining.Sort((left, right) => StringComparer.OrdinalIgnoreCase.Compare(left.Name, right.Name));
        UInt32 newListRel = remaining.Count > 0 ? arena.WriteSubkeyList(remaining) : 0xFFFFFFFFU;
        Span<Byte> updatedParent = CellPayload(hive, parentNkRel);
        BinaryPrimitives.WriteUInt32LittleEndian(updatedParent[0x14..], (UInt32)remaining.Count);
        BinaryPrimitives.WriteUInt32LittleEndian(updatedParent[0x1C..], newListRel);
    }

    private static void InsertSubkey(Byte[] hive, HiveArena arena, UInt32 parentNkRel, String newName, UInt32 newChildRel)
    {
        Span<Byte> parentNk = CellPayload(hive, parentNkRel);
        UInt32 subCount = BinaryPrimitives.ReadUInt32LittleEndian(parentNk.Slice(0x14));
        UInt32 subListRel = BinaryPrimitives.ReadUInt32LittleEndian(parentNk.Slice(0x1C));

        List<(String Name, UInt32 Rel)> all = new List<(String Name, UInt32 Rel)>();
        if (subCount > 0U && subListRel != 0xFFFFFFFFU)
        {
            foreach (UInt32 childRel in ReadSubkeyRels(hive, subListRel))
            {
                all.Add((ReadNkName(hive, childRel), childRel));
            }
            ReleaseSubkeyListCells(hive, subListRel);
        }
        all.Add((newName, newChildRel));
        all.Sort((left, right) => StringComparer.OrdinalIgnoreCase.Compare(left.Name, right.Name));

        UInt32 newListRel = arena.WriteSubkeyList(all);
        Span<Byte> updatedParent = CellPayload(hive, parentNkRel);
        BinaryPrimitives.WriteUInt32LittleEndian(updatedParent.Slice(0x14), (UInt32)all.Count);
        BinaryPrimitives.WriteUInt32LittleEndian(updatedParent.Slice(0x1C), newListRel);
        UInt32 maxNameBytes = (UInt32)all.Max(item => item.Name.Length * 2);
        if (maxNameBytes > BinaryPrimitives.ReadUInt32LittleEndian(updatedParent.Slice(0x34)))
            BinaryPrimitives.WriteUInt32LittleEndian(updatedParent.Slice(0x34), maxNameBytes);
    }

    private static void SetElementUtf16(Byte[] hive, HiveArena arena, UInt32 objectNkRel, String elementKey, UInt32 regType, String valueWithNulls) =>
        SetElementBytes(hive, arena, objectNkRel, elementKey, regType, Encoding.Unicode.GetBytes(valueWithNulls));

    private static void SetElementBytes(Byte[] hive, HiveArena arena, UInt32 objectNkRel, String elementKey, UInt32 regType, Byte[] payload)
    {
        UInt32 elementsNk = FindSubkey(hive, objectNkRel, "Elements")
            ?? throw new InvalidDataException("BCD object has no Elements subkey.");
        UInt32? elemNk = FindSubkey(hive, elementsNk, elementKey);
        if (elemNk == null)
        {
            UInt32 createdNk = arena.Allocate(Align8(0x4C + elementKey.Length));
            UInt32 vk = arena.WriteVk("Element", regType, payload);
            UInt32 vList = arena.WriteUInt32Array([vk]);
            arena.WriteNk(createdNk, elementsNk, elementKey, 0, 0xFFFFFFFFU, 0, 1, vList, 14U, (UInt32)payload.Length, isRoot: false);
            InsertSubkey(hive, arena, elementsNk, elementKey, createdNk);
            return;
        }

        UInt32 newVkRel = arena.WriteVk("Element", regType, payload);
        Span<Byte> nk = CellPayload(hive, elemNk.Value);
        UInt32 valCount = BinaryPrimitives.ReadUInt32LittleEndian(nk[0x24..]);
        UInt32 oldValListRel = BinaryPrimitives.ReadUInt32LittleEndian(nk[0x28..]);
        List<UInt32> newValList = new List<UInt32>();
        Boolean replaced = false;
        if (valCount > 0U && oldValListRel != 0xFFFFFFFFU)
        {
            UInt32[] existingVks = new UInt32[valCount];
            Span<Byte> vListSpan = CellPayload(hive, oldValListRel);
            for (Int32 i = 0; i < valCount; i++)
                existingVks[i] = BinaryPrimitives.ReadUInt32LittleEndian(vListSpan[(i * 4)..]);
            foreach (UInt32 existingVk in existingVks)
            {
                Span<Byte> vkBody = CellPayload(hive, existingVk);
                UInt16 nLen = BinaryPrimitives.ReadUInt16LittleEndian(vkBody[2..]);
                UInt16 flags = BinaryPrimitives.ReadUInt16LittleEndian(vkBody[16..]);
                ReadOnlySpan<Byte> rawName = vkBody.Slice(0x14, nLen);
                String vName = (flags & 1) != 0 ? Encoding.Latin1.GetString(rawName) : Encoding.Unicode.GetString(rawName);
                if (!replaced && String.Equals(vName, "Element", StringComparison.OrdinalIgnoreCase))
                {
                    ReleaseVkAndData(hive, existingVk);
                    newValList.Add(newVkRel);
                    replaced = true;
                }
                else
                {
                    newValList.Add(existingVk);
                }
            }
            ReleaseCell(hive, oldValListRel);
        }
        if (!replaced) newValList.Add(newVkRel);

        UInt32 newValListRel = arena.WriteUInt32Array(newValList.ToArray());
        Span<Byte> elemNkSpan = CellPayload(hive, elemNk.Value);
        BinaryPrimitives.WriteUInt32LittleEndian(elemNkSpan.Slice(0x24), (UInt32)newValList.Count);
        BinaryPrimitives.WriteUInt32LittleEndian(elemNkSpan.Slice(0x28), newValListRel);
        if (14U > BinaryPrimitives.ReadUInt32LittleEndian(elemNkSpan.Slice(0x3C)))
            BinaryPrimitives.WriteUInt32LittleEndian(elemNkSpan.Slice(0x3C), 14U);
        if ((UInt32)payload.Length > BinaryPrimitives.ReadUInt32LittleEndian(elemNkSpan.Slice(0x40)))
            BinaryPrimitives.WriteUInt32LittleEndian(elemNkSpan.Slice(0x40), (UInt32)payload.Length);
    }

    private static void ValidateRegfHeader(ReadOnlySpan<Byte> hive)
    {
        if (hive.Length < 0x2000 || !hive[..4].SequenceEqual("regf"u8))
            throw new InvalidDataException("Expected a Windows regf BCD registry hive.");
    }

    private static void ValidateHiveStructure(ReadOnlySpan<Byte> hive)
    {
        ValidateRegfHeader(hive);
        UInt32 seq1 = BinaryPrimitives.ReadUInt32LittleEndian(hive[4..]);
        UInt32 seq2 = BinaryPrimitives.ReadUInt32LittleEndian(hive[8..]);
        if (seq1 != seq2)
            throw new InvalidDataException($"BCD hive sequence mismatch ({seq1} != {seq2}).");

        UInt32 xor = 0U;
        for (Int32 off = 0; off < 0x1FC; off += 4)
            xor ^= BinaryPrimitives.ReadUInt32LittleEndian(hive[off..]);
        if (xor == 0xFFFFFFFFU) xor = 0xFFFFFFFEU;
        else if (xor == 0U) xor = 1U;
        UInt32 storedCsum = BinaryPrimitives.ReadUInt32LittleEndian(hive[0x1FC..]);
        if (xor != storedCsum)
            throw new InvalidDataException($"BCD hive header checksum mismatch (0x{storedCsum:X8} != 0x{xor:X8}).");

        UInt32 binsSize = BinaryPrimitives.ReadUInt32LittleEndian(hive[0x28..]);
        if (binsSize == 0U || (binsSize % 0x1000U) != 0U || 0x1000L + binsSize > hive.Length)
            throw new InvalidDataException($"Invalid BCD hive bins size 0x{binsSize:X}.");

        Int32 endPos = checked((Int32)(0x1000U + binsSize));
        Int32 binPos = 0x1000;
        while (binPos < endPos)
        {
            if (!hive.Slice(binPos, 4).SequenceEqual("hbin"u8))
                throw new InvalidDataException($"Missing hbin signature at 0x{binPos:X}.");
            UInt32 binFileOff = BinaryPrimitives.ReadUInt32LittleEndian(hive[(binPos + 4)..]);
            UInt32 binLen = BinaryPrimitives.ReadUInt32LittleEndian(hive[(binPos + 8)..]);
            if (binFileOff != (UInt32)(binPos - 0x1000) || binLen < 0x1000U || (binLen % 0x1000U) != 0U || binPos + (Int32)binLen > endPos)
                throw new InvalidDataException($"Corrupt hbin header at 0x{binPos:X}.");

            Int32 cellCur = binPos + 0x20;
            Int32 binEnd = binPos + (Int32)binLen;
            while (cellCur < binEnd)
            {
                Int32 rawSize = BinaryPrimitives.ReadInt32LittleEndian(hive[cellCur..]);
                Int32 absSize = Math.Abs(rawSize);
                if (rawSize == 0 || absSize < 8 || (absSize & 7) != 0 || cellCur + absSize > binEnd)
                    throw new InvalidDataException($"Corrupt hive cell chain at 0x{cellCur:X} (size={rawSize}).");
                cellCur += absSize;
            }
            if (cellCur != binEnd)
                throw new InvalidDataException($"Cell walk ended at 0x{cellCur:X} instead of 0x{binEnd:X}.");
            binPos = binEnd;
        }
    }

    private static Span<Byte> CellPayload(Byte[] hive, UInt32 rel)
    {
        Int32 pos = checked((Int32)(0x1000U + rel));
        Int32 rawSize = BinaryPrimitives.ReadInt32LittleEndian(hive.AsSpan(pos));
        Int32 absSize = Math.Abs(rawSize);
        if (absSize < 4 || pos + absSize > hive.Length)
            throw new InvalidDataException($"Invalid hive cell at 0x{rel:X}.");
        return hive.AsSpan(pos + 4, absSize - 4);
    }

    private static String ReadNkName(Byte[] hive, UInt32 nkRel)
    {
        Span<Byte> nk = CellPayload(hive, nkRel);
        if (!nk[..2].SequenceEqual("nk"u8)) throw new InvalidDataException("Expected an nk cell.");
        UInt16 flags = BinaryPrimitives.ReadUInt16LittleEndian(nk[2..]);
        UInt16 nameLen = BinaryPrimitives.ReadUInt16LittleEndian(nk[0x48..]);
        ReadOnlySpan<Byte> nameBytes = nk.Slice(0x4C, nameLen);
        return (flags & 0x0020) != 0
            ? Encoding.Latin1.GetString(nameBytes)
            : Encoding.Unicode.GetString(nameBytes);
    }

    private static UInt32[] ReadSubkeyRels(Byte[] hive, UInt32 listRel)
    {
        if (listRel == 0xFFFFFFFFU) return [];
        Span<Byte> list = CellPayload(hive, listRel);
        UInt16 count = BinaryPrimitives.ReadUInt16LittleEndian(list[2..]);
        List<UInt32> rels = new List<UInt32>(count);
        if (list[..2].SequenceEqual("lh"u8) || list[..2].SequenceEqual("lf"u8))
        {
            for (Int32 index = 0; index < count; index++)
                rels.Add(BinaryPrimitives.ReadUInt32LittleEndian(list[(4 + index * 8)..]));
        }
        else if (list[..2].SequenceEqual("li"u8))
        {
            for (Int32 index = 0; index < count; index++)
                rels.Add(BinaryPrimitives.ReadUInt32LittleEndian(list[(4 + index * 4)..]));
        }
        else if (list[..2].SequenceEqual("ri"u8))
        {
            Byte[][] subArrays = new Byte[count][];
            for (Int32 index = 0; index < count; index++)
            {
                UInt32 subRel = BinaryPrimitives.ReadUInt32LittleEndian(list[(4 + index * 4)..]);
                rels.AddRange(ReadSubkeyRels(hive, subRel));
            }
        }
        else
        {
            throw new InvalidDataException("Unsupported registry subkey index signature.");
        }
        return rels.ToArray();
    }

    private static UInt32? FindSubkey(Byte[] hive, UInt32 nkRel, String targetName)
    {
        Span<Byte> nk = CellPayload(hive, nkRel);
        UInt32 subCount = BinaryPrimitives.ReadUInt32LittleEndian(nk[0x14..]);
        UInt32 subListRel = BinaryPrimitives.ReadUInt32LittleEndian(nk[0x1C..]);
        if (subCount == 0 || subListRel == 0xFFFFFFFFU) return null;
        foreach (UInt32 child in ReadSubkeyRels(hive, subListRel))
        {
            if (String.Equals(ReadNkName(hive, child), targetName, StringComparison.OrdinalIgnoreCase))
                return child;
        }
        return null;
    }

    private static UInt32? FindValueCell(Byte[] hive, UInt32 nkRel, String valueName)
    {
        Span<Byte> nk = CellPayload(hive, nkRel);
        UInt32 valCount = BinaryPrimitives.ReadUInt32LittleEndian(nk[0x24..]);
        UInt32 valListRel = BinaryPrimitives.ReadUInt32LittleEndian(nk[0x28..]);
        if (valCount == 0 || valListRel == 0xFFFFFFFFU) return null;
        Span<Byte> vList = CellPayload(hive, valListRel);
        for (Int32 index = 0; index < valCount; index++)
        {
            UInt32 vkRel = BinaryPrimitives.ReadUInt32LittleEndian(vList[(index * 4)..]);
            Span<Byte> vk = CellPayload(hive, vkRel);
            UInt16 nLen = BinaryPrimitives.ReadUInt16LittleEndian(vk[2..]);
            UInt16 flags = BinaryPrimitives.ReadUInt16LittleEndian(vk[16..]);
            ReadOnlySpan<Byte> rawName = vk.Slice(0x14, nLen);
            String name = (flags & 1) != 0 ? Encoding.Latin1.GetString(rawName) : Encoding.Unicode.GetString(rawName);
            if (String.Equals(name, valueName, StringComparison.OrdinalIgnoreCase))
                return vkRel;
        }
        return null;
    }

    private static Byte[]? ReadElementBinary(Byte[] hive, UInt32 objectNkRel, String elementKey)
    {
        UInt32? elemsNk = FindSubkey(hive, objectNkRel, "Elements");
        if (elemsNk == null) return null;
        UInt32? elemNk = FindSubkey(hive, elemsNk.Value, elementKey);
        if (elemNk == null) return null;
        UInt32? vkRel = FindValueCell(hive, elemNk.Value, "Element");
        if (vkRel == null) return null;
        Span<Byte> vk = CellPayload(hive, vkRel.Value);
        UInt32 dLen = BinaryPrimitives.ReadUInt32LittleEndian(vk[4..]);
        UInt32 dOff = BinaryPrimitives.ReadUInt32LittleEndian(vk[8..]);
        if ((dLen & 0x80000000U) != 0)
        {
            Int32 inlineLen = (Int32)(dLen & 0x7FFFFFFFU);
            Byte[] inlineBuf = new Byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(inlineBuf, dOff);
            return inlineBuf[..inlineLen];
        }
        return CellPayload(hive, dOff)[..checked((Int32)dLen)].ToArray();
    }

    private static String? ReadElementString(Byte[] hive, UInt32 objectNkRel, String elementKey)
    {
        Byte[]? bytes = ReadElementBinary(hive, objectNkRel, elementKey);
        if (bytes == null) return null;
        return Encoding.Unicode.GetString(bytes).TrimEnd('\0');
    }

    private static Int32 Align8(Int32 sizeWithHeader) => ((sizeWithHeader + 4 + 7) & ~7);

    private static UInt32 ComputeLhHash(String name)
    {
        UInt32 hash = 0U;
        foreach (Char ch in name)
        {
            UInt32 upper = (ch >= 'a' && ch <= 'z') ? (UInt32)(ch - 32) : ch;
            hash = unchecked(hash * 37U + upper);
        }
        return hash;
    }

    private sealed class HiveArena
    {
        private readonly Byte[] _hive;
        private UInt32 _cursor;
        private readonly UInt32 _limit;
        private readonly UInt32 _securityRel;
        private readonly Int64 _timestamp;
        private readonly Boolean _useLhSignature;
        private Int32 _netNkDelta;

        public HiveArena(Byte[] hive, UInt32 startRel, UInt32 endRel, UInt32 securityRel, Int64 timestamp, Boolean useLhSignature)
        {
            _hive = hive;
            _cursor = startRel;
            _limit = endRel;
            _securityRel = securityRel;
            _timestamp = timestamp;
            _useLhSignature = useLhSignature;
        }

        public Int32 NetNkDelta => _netNkDelta;

        public void RecordDeletedNk() => _netNkDelta--;

        public UInt32 Allocate(Int32 alignedCellBytes)
        {
            if ((alignedCellBytes & 7) != 0 || alignedCellBytes < 8)
                throw new ArgumentOutOfRangeException(nameof(alignedCellBytes));
            if (_cursor + (UInt32)alignedCellBytes > _limit)
                throw new InvalidDataException("Exceeded 16 KiB BCD hbin allocation arena.");
            UInt32 rel = _cursor;
            Int32 pos = checked((Int32)(0x1000U + rel));
            _hive.AsSpan(pos, alignedCellBytes).Clear();
            BinaryPrimitives.WriteInt32LittleEndian(_hive.AsSpan(pos), -alignedCellBytes);
            _cursor += (UInt32)alignedCellBytes;
            return rel;
        }

        public UInt32 WriteDataCell(ReadOnlySpan<Byte> data)
        {
            UInt32 rel = Allocate(Align8(data.Length));
            data.CopyTo(_hive.AsSpan(checked((Int32)(0x1000U + rel + 4))));
            return rel;
        }

        public UInt32 WriteUInt32Array(ReadOnlySpan<UInt32> values)
        {
            UInt32 rel = Allocate(Align8(values.Length * 4));
            Span<Byte> dst = _hive.AsSpan(checked((Int32)(0x1000U + rel + 4)));
            for (Int32 index = 0; index < values.Length; index++)
                BinaryPrimitives.WriteUInt32LittleEndian(dst[(index * 4)..], values[index]);
            return rel;
        }

        public UInt32 WriteVk(String name, UInt32 regType, ReadOnlySpan<Byte> data)
        {
            Byte[] nameBytes = Encoding.Latin1.GetBytes(name);
            UInt32 encodedSize;
            UInt32 dataField;
            // Match DiscUtils.BootConfig / WPInternals BCD encoding: REG_DWORD (regType == 4U) is stored inline,
            // while REG_BINARY (regType == 3U, including 1-byte booleans 16000048/16000049) uses a data cell.
            if (regType == 4U && data.Length <= 4)
            {
                Span<Byte> inlineBytes = stackalloc Byte[4];
                inlineBytes.Clear();
                data.CopyTo(inlineBytes);
                encodedSize = 0x80000000U | (UInt32)data.Length;
                dataField = BinaryPrimitives.ReadUInt32LittleEndian(inlineBytes);
            }
            else
            {
                encodedSize = (UInt32)data.Length;
                dataField = WriteDataCell(data);
            }

            UInt32 rel = Allocate(Align8(0x14 + nameBytes.Length));
            Span<Byte> vk = _hive.AsSpan(checked((Int32)(0x1000U + rel + 4)));
            "vk"u8.CopyTo(vk);
            BinaryPrimitives.WriteUInt16LittleEndian(vk[2..], (UInt16)nameBytes.Length);
            BinaryPrimitives.WriteUInt32LittleEndian(vk[4..], encodedSize);
            BinaryPrimitives.WriteUInt32LittleEndian(vk[8..], dataField);
            BinaryPrimitives.WriteUInt32LittleEndian(vk[12..], regType);
            BinaryPrimitives.WriteUInt16LittleEndian(vk[16..], 1);
            nameBytes.CopyTo(vk[0x14..]);
            return rel;
        }

        public UInt32 WriteSubkeyList(IReadOnlyList<(String Name, UInt32 Rel)> sortedEntries)
        {
            UInt32 rel = Allocate(Align8(4 + sortedEntries.Count * 8));
            Span<Byte> list = _hive.AsSpan(checked((Int32)(0x1000U + rel + 4)));
            if (_useLhSignature)
                "lh"u8.CopyTo(list);
            else
                "lf"u8.CopyTo(list);
            BinaryPrimitives.WriteUInt16LittleEndian(list[2..], (UInt16)sortedEntries.Count);
            Span<Byte> lfHint = stackalloc Byte[4];
            for (Int32 index = 0; index < sortedEntries.Count; index++)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(list[(4 + index * 8)..], sortedEntries[index].Rel);
                if (_useLhSignature)
                {
                    BinaryPrimitives.WriteUInt32LittleEndian(list[(8 + index * 8)..], ComputeLhHash(sortedEntries[index].Name));
                }
                else
                {
                    lfHint.Clear();
                    String prefix = sortedEntries[index].Name.Length > 4 ? sortedEntries[index].Name[..4] : sortedEntries[index].Name;
                    Encoding.Latin1.GetBytes(prefix, lfHint);
                    lfHint.CopyTo(list.Slice(8 + index * 8, 4));
                }
            }
            return rel;
        }

        public void WriteNk(
            UInt32 rel,
            UInt32 parentRel,
            String name,
            UInt32 subkeyCount,
            UInt32 subkeysRel,
            UInt32 maxSubkeyNameBytes,
            UInt32 valueCount,
            UInt32 valuesRel,
            UInt32 maxValueNameBytes,
            UInt32 maxValueDataBytes,
            Boolean isRoot)
        {
            Byte[] nameBytes = Encoding.Latin1.GetBytes(name);
            Span<Byte> nk = _hive.AsSpan(checked((Int32)(0x1000U + rel + 4)));
            "nk"u8.CopyTo(nk);
            BinaryPrimitives.WriteUInt16LittleEndian(nk[2..], (UInt16)(isRoot ? 0x002CU : 0x0020U));
            BinaryPrimitives.WriteInt64LittleEndian(nk[4..], _timestamp);
            BinaryPrimitives.WriteUInt32LittleEndian(nk[0x10..], parentRel);
            BinaryPrimitives.WriteUInt32LittleEndian(nk[0x14..], subkeyCount);
            BinaryPrimitives.WriteUInt32LittleEndian(nk[0x18..], 0U);
            BinaryPrimitives.WriteUInt32LittleEndian(nk[0x1C..], subkeysRel);
            BinaryPrimitives.WriteUInt32LittleEndian(nk[0x20..], 0xFFFFFFFFU);
            BinaryPrimitives.WriteUInt32LittleEndian(nk[0x24..], valueCount);
            BinaryPrimitives.WriteUInt32LittleEndian(nk[0x28..], valuesRel);
            BinaryPrimitives.WriteUInt32LittleEndian(nk[0x2C..], _securityRel);
            BinaryPrimitives.WriteUInt32LittleEndian(nk[0x30..], 0xFFFFFFFFU);
            BinaryPrimitives.WriteUInt32LittleEndian(nk[0x34..], maxSubkeyNameBytes);
            BinaryPrimitives.WriteUInt32LittleEndian(nk[0x3C..], maxValueNameBytes);
            BinaryPrimitives.WriteUInt32LittleEndian(nk[0x40..], maxValueDataBytes);
            BinaryPrimitives.WriteUInt16LittleEndian(nk[0x48..], (UInt16)nameBytes.Length);
            BinaryPrimitives.WriteUInt16LittleEndian(nk[0x4A..], 0);
            nameBytes.CopyTo(nk[0x4C..]);
            _netNkDelta++;
        }

        public void FinalizeTrailingFreeCell()
        {
            Int32 remaining = checked((Int32)(_limit - _cursor));
            if (remaining >= 8)
            {
                Int32 pos = checked((Int32)(0x1000U + _cursor));
                _hive.AsSpan(pos, remaining).Clear();
                BinaryPrimitives.WriteInt32LittleEndian(_hive.AsSpan(pos), remaining);
            }
        }
    }

    private sealed class Fat16Volume
    {
        private readonly Byte[] _image;
        private readonly Int32 _bytesPerSector;
        private readonly Int32 _sectorsPerCluster;
        private readonly Int32 _bytesPerCluster;
        private readonly Int32 _fatOffset;
        private readonly Int32 _fatBytes;
        private readonly Int32 _fatCount;
        private readonly Int32 _rootDirOffset;
        private readonly Int32 _rootDirBytes;
        private readonly Int32 _dataOffset;
        private readonly Int32 _totalClusters;

        private Fat16Volume(
            Byte[] image,
            Int32 bps,
            Int32 spc,
            Int32 fatOff,
            Int32 fatBytes,
            Int32 fatCount,
            Int32 rootOff,
            Int32 rootBytes,
            Int32 dataOff,
            Int32 totalClusters)
        {
            _image = image;
            _bytesPerSector = bps;
            _sectorsPerCluster = spc;
            _bytesPerCluster = bps * spc;
            _fatOffset = fatOff;
            _fatBytes = fatBytes;
            _fatCount = fatCount;
            _rootDirOffset = rootOff;
            _rootDirBytes = rootBytes;
            _dataOffset = dataOff;
            _totalClusters = totalClusters;
        }

        public static Fat16Volume Open(Byte[] image)
        {
            if (image.Length < 65536 || image[510] != 0x55 || image[511] != 0xAA)
                throw new InvalidDataException("Expected a FAT16 EFIESP partition image.");
            Int32 bps = BinaryPrimitives.ReadUInt16LittleEndian(image.AsSpan(11));
            Int32 spc = image[13];
            Int32 reserved = BinaryPrimitives.ReadUInt16LittleEndian(image.AsSpan(14));
            Int32 nfats = image[16];
            Int32 rootEntries = BinaryPrimitives.ReadUInt16LittleEndian(image.AsSpan(17));
            UInt32 tot16 = BinaryPrimitives.ReadUInt16LittleEndian(image.AsSpan(19));
            Int32 spf16 = BinaryPrimitives.ReadUInt16LittleEndian(image.AsSpan(22));
            UInt32 tot32 = BinaryPrimitives.ReadUInt32LittleEndian(image.AsSpan(32));
            UInt32 totalSectors = tot16 != 0 ? tot16 : tot32;
            if (bps != 512 || spc == 0 || nfats < 1 || rootEntries == 0 || spf16 == 0 || (Int64)totalSectors * bps > image.Length)
                throw new InvalidDataException("Unsupported EFIESP FAT16 geometry.");

            Int32 fatOff = reserved * bps;
            Int32 fatBytes = spf16 * bps;
            Int32 rootOff = fatOff + nfats * fatBytes;
            Int32 rootBytes = rootEntries * 32;
            Int32 dataOff = rootOff + rootBytes;
            Int32 dataSectors = checked((Int32)totalSectors - (dataOff / bps));
            Int32 totalClusters = dataSectors / spc;
            return new Fat16Volume(image, bps, spc, fatOff, fatBytes, nfats, rootOff, rootBytes, dataOff, totalClusters);
        }

        public Boolean DirectoryExists(String[] segments) => ResolveDirectory(segments) != null;

        public Byte[]? ReadFile(String[] pathSegments)
        {
            if (pathSegments.Length == 0) return null;
            DirLocation? dir = ResolveDirectory(pathSegments[..^1]);
            if (dir == null) return null;
            DirMatch? match = FindEntry(dir.Value, pathSegments[^1]);
            if (match == null || (match.Value.Attributes & 0x10) != 0) return null;
            return ReadChain(match.Value.FirstCluster, checked((Int32)match.Value.Size));
        }

        public void WriteFileInDirectory(String[] dirSegments, String short83Name, String? longFileName, Byte[] content)
        {
            DirLocation dir = ResolveDirectory(dirSegments)
                ?? throw new InvalidDataException($"EFIESP directory '{String.Join('\\', dirSegments)}' was not found.");

            // Remove existing entry (and free its cluster chain) if already present
            String lookup = longFileName ?? short83Name;
            DirMatch? existing = FindEntry(dir, lookup) ?? FindEntry(dir, short83Name);
            if (existing != null)
            {
                FreeChain(existing.Value.FirstCluster);
                EraseDirSlots(dir, existing.Value.FirstSlotIndex, existing.Value.SlotCount);
            }

            UInt16 firstCluster = AllocateAndWriteChain(content);
            Byte[] raw83 = Format83(short83Name);
            List<Byte[]> entries = new List<Byte[]>();
            if (!String.IsNullOrEmpty(longFileName))
            {
                Byte checksum = LfnChecksum(raw83);
                Int32 lfnCount = (longFileName.Length + 12) / 13;
                for (Int32 seq = lfnCount; seq >= 1; seq--)
                {
                    Byte[] lfn = BuildLfnEntry(longFileName, seq, seq == lfnCount, checksum);
                    entries.Add(lfn);
                }
            }

            // Populate valid non-zero FAT16 timestamps (2015-01-01 12:00:00 -> Date=0x4621, Time=0x6000).
            // EDK2 FatPkg/EnhancedFatDxe (FatGetDirEntInfo -> FatIsValidTime) rejects Date == 0x0000 (Month=0, Day=0)
            // with EFI_VOLUME_CORRUPTED when BootShim.efi calls PayloadFileProtocol->GetInfo(&gEfiFileInfoGuid).
            const UInt16 ValidFatTime = 0x6000;
            const UInt16 ValidFatDate = 0x4621;

            Byte[] sfn = new Byte[32];
            raw83.CopyTo(sfn, 0);
            sfn[11] = 0x20; // ARCHIVE
            sfn[12] = 0x00;
            sfn[13] = 0x00;
            BinaryPrimitives.WriteUInt16LittleEndian(sfn.AsSpan(14), ValidFatTime);
            BinaryPrimitives.WriteUInt16LittleEndian(sfn.AsSpan(16), ValidFatDate);
            BinaryPrimitives.WriteUInt16LittleEndian(sfn.AsSpan(18), ValidFatDate);
            BinaryPrimitives.WriteUInt16LittleEndian(sfn.AsSpan(20), 0);
            BinaryPrimitives.WriteUInt16LittleEndian(sfn.AsSpan(22), ValidFatTime);
            BinaryPrimitives.WriteUInt16LittleEndian(sfn.AsSpan(24), ValidFatDate);
            BinaryPrimitives.WriteUInt16LittleEndian(sfn.AsSpan(26), firstCluster);
            BinaryPrimitives.WriteUInt32LittleEndian(sfn.AsSpan(28), checked((UInt32)content.Length));
            entries.Add(sfn);

            WriteDirSlots(dir, entries);
        }

        public Boolean HasValidUefiMetadata(String[] dirSegments, String targetName, Boolean requireLongFileName)
        {
            DirLocation? dir = ResolveDirectory(dirSegments);
            if (dir == null) return false;
            Byte[] raw = ReadDirBytes(dir.Value);
            Int32 totalSlots = raw.Length / 32;

            // Verify the directory contains an explicit 0x00 end-of-directory marker after its last active slot
            Int32 lastActive = -1;
            for (Int32 slot = 0; slot < totalSlots; slot++)
            {
                Byte firstByte = raw[slot * 32];
                if (firstByte == 0x00) break;
                if (firstByte != 0xE5) lastActive = slot;
            }
            if (lastActive + 1 >= totalSlots || raw[(lastActive + 1) * 32] != 0x00)
                return false;

            DirMatch? match = FindEntry(dir.Value, targetName);
            if (match == null) return false;
            if (requireLongFileName && match.Value.SlotCount < 2) return false;

            Int32 sfnSlot = match.Value.FirstSlotIndex + match.Value.SlotCount - 1;
            ReadOnlySpan<Byte> sfn = raw.AsSpan(sfnSlot * 32, 32);
            if (requireLongFileName)
            {
                Byte expectedCsum = LfnChecksum(sfn[..11]);
                for (Int32 idx = 0; idx < match.Value.SlotCount - 1; idx++)
                {
                    ReadOnlySpan<Byte> lfn = raw.AsSpan((match.Value.FirstSlotIndex + idx) * 32, 32);
                    if (lfn[11] != 0x0F || lfn[13] != expectedCsum) return false;
                }
            }

            if (BinaryPrimitives.ReadUInt16LittleEndian(sfn[20..]) != 0)
                return false;

            UInt16 createDate = BinaryPrimitives.ReadUInt16LittleEndian(sfn[16..]);
            UInt16 accessDate = BinaryPrimitives.ReadUInt16LittleEndian(sfn[18..]);
            UInt16 writeDate = BinaryPrimitives.ReadUInt16LittleEndian(sfn[24..]);
            return IsValidFatDate(createDate) && IsValidFatDate(accessDate) && IsValidFatDate(writeDate);
        }

        private static Boolean IsValidFatDate(UInt16 fatDate)
        {
            Int32 month = (fatDate >> 5) & 0x0F;
            Int32 day = fatDate & 0x1F;
            return month is >= 1 and <= 12 && day is >= 1 and <= 31;
        }

        private readonly record struct DirLocation(Boolean IsRoot, UInt16 FirstCluster);
        private readonly record struct DirMatch(Int32 FirstSlotIndex, Int32 SlotCount, Byte Attributes, UInt16 FirstCluster, UInt32 Size);

        private DirLocation? ResolveDirectory(String[] segments)
        {
            DirLocation current = new DirLocation(true, 0);
            foreach (String seg in segments)
            {
                DirMatch? next = FindEntry(current, seg);
                if (next == null || (next.Value.Attributes & 0x10) == 0) return null;
                current = new DirLocation(false, next.Value.FirstCluster);
            }
            return current;
        }

        private Byte[] ReadDirBytes(DirLocation dir) =>
            dir.IsRoot
                ? _image.AsSpan(_rootDirOffset, _rootDirBytes).ToArray()
                : ReadChainAll(dir.FirstCluster);

        private void WriteDirBytes(DirLocation dir, Byte[] updated)
        {
            if (dir.IsRoot)
            {
                if (updated.Length != _rootDirBytes)
                    throw new InvalidDataException("Root directory size mismatch.");
                updated.CopyTo(_image.AsSpan(_rootDirOffset, _rootDirBytes));
                return;
            }
            UInt16[] chain = GetClusterChain(dir.FirstCluster);
            while (chain.Length * _bytesPerCluster < updated.Length)
            {
                UInt16 extra = AllocateZeroedCluster();
                SetFatEntry(chain[^1], extra);
                SetFatEntry(extra, 0xFFFF);
                chain = [.. chain, extra];
            }
            for (Int32 index = 0; index < chain.Length; index++)
            {
                Int32 srcOff = index * _bytesPerCluster;
                Int32 copyLen = Math.Min(_bytesPerCluster, Math.Max(0, updated.Length - srcOff));
                Span<Byte> clusSpan = _image.AsSpan(_dataOffset + (chain[index] - 2) * _bytesPerCluster, _bytesPerCluster);
                clusSpan.Clear();
                if (copyLen > 0) updated.AsSpan(srcOff, copyLen).CopyTo(clusSpan);
            }
        }

        private DirMatch? FindEntry(DirLocation dir, String targetName)
        {
            Byte[] raw = ReadDirBytes(dir);
            Int32 slotCount = raw.Length / 32;
            List<(Int32 Seq, String Part)> lfnParts = new List<(Int32 Seq, String Part)>();
            Int32 lfnStartSlot = -1;

            for (Int32 slot = 0; slot < slotCount; slot++)
            {
                ReadOnlySpan<Byte> ent = raw.AsSpan(slot * 32, 32);
                if (ent[0] == 0x00) break;
                if (ent[0] == 0xE5)
                {
                    lfnParts.Clear();
                    lfnStartSlot = -1;
                    continue;
                }
                if (ent[11] == 0x0F)
                {
                    if (lfnStartSlot < 0) lfnStartSlot = slot;
                    lfnParts.Add((ent[0] & 0x3F, ReadLfnChars(ent)));
                    continue;
                }
                if ((ent[11] & 0x08) != 0)
                {
                    lfnParts.Clear();
                    lfnStartSlot = -1;
                    continue;
                }

                String shortBase = Encoding.ASCII.GetString(ent[..8]).TrimEnd(' ');
                String shortExt = Encoding.ASCII.GetString(ent.Slice(8, 3)).TrimEnd(' ');
                String shortName = shortExt.Length > 0 ? shortBase + "." + shortExt : shortBase;

                String? longName = null;
                if (lfnParts.Count > 0)
                {
                    String combined = String.Concat(lfnParts.OrderBy(item => item.Seq).Select(item => item.Part));
                    Int32 nul = combined.IndexOf('\0');
                    longName = nul >= 0 ? combined[..nul] : combined;
                }

                Int32 firstSlot = lfnStartSlot >= 0 ? lfnStartSlot : slot;
                Int32 count = slot - firstSlot + 1;
                lfnParts.Clear();
                lfnStartSlot = -1;

                if (String.Equals(shortName, targetName, StringComparison.OrdinalIgnoreCase) ||
                    (longName != null && String.Equals(longName, targetName, StringComparison.OrdinalIgnoreCase)))
                {
                    UInt16 clus = BinaryPrimitives.ReadUInt16LittleEndian(ent[26..]);
                    UInt32 size = BinaryPrimitives.ReadUInt32LittleEndian(ent[28..]);
                    return new DirMatch(firstSlot, count, ent[11], clus, size);
                }
            }
            return null;
        }

        private void EraseDirSlots(DirLocation dir, Int32 firstSlot, Int32 count)
        {
            Byte[] raw = ReadDirBytes(dir);
            for (Int32 index = 0; index < count; index++)
                raw[(firstSlot + index) * 32] = 0xE5;
            WriteDirBytes(dir, raw);
        }

        private void WriteDirSlots(DirLocation dir, List<Byte[]> entries)
        {
            Byte[] raw = ReadDirBytes(dir);
            Int32 totalSlots = raw.Length / 32;

            // In FAT12/16/32, the first 0x00 entry marks end-of-directory; clear any stale bytes past it.
            for (Int32 slot = 0; slot < totalSlots; slot++)
            {
                if (raw[slot * 32] == 0x00)
                {
                    raw.AsSpan(slot * 32).Clear();
                    break;
                }
            }

            while (true)
            {
                Int32 runStart = -1;
                Int32 runLen = 0;
                Boolean placed = false;
                for (Int32 slot = 0; slot < totalSlots; slot++)
                {
                    Byte marker = raw[slot * 32];
                    if (marker is 0x00 or 0xE5)
                    {
                        if (runStart < 0) runStart = slot;
                        runLen++;
                        if (runLen == entries.Count)
                        {
                            if (dir.IsRoot && runStart + entries.Count >= totalSlots)
                                break;
                            for (Int32 index = 0; index < entries.Count; index++)
                                entries[index].CopyTo(raw, (runStart + index) * 32);
                            placed = true;
                            break;
                        }
                    }
                    else
                    {
                        runStart = -1;
                        runLen = 0;
                    }
                }

                if (placed)
                    break;

                if (dir.IsRoot)
                    throw new IOException("EFIESP FAT16 root directory has no free directory entries.");

                Byte[] expanded = new Byte[raw.Length + _bytesPerCluster];
                raw.CopyTo(expanded, 0);
                raw = expanded;
                totalSlots = raw.Length / 32;
            }

            // Ensure every slot past the last active entry is zeroed, and that at least one trailing 0x00
            // end-of-directory entry exists (allocating a zeroed continuation cluster for subdirectories if full).
            Int32 lastActive = -1;
            for (Int32 slot = 0; slot < totalSlots; slot++)
            {
                Byte firstByte = raw[slot * 32];
                if (firstByte is not (0x00 or 0xE5))
                    lastActive = slot;
            }

            if (lastActive + 1 < totalSlots)
            {
                raw.AsSpan((lastActive + 1) * 32).Clear();
                WriteDirBytes(dir, raw);
                return;
            }

            if (dir.IsRoot)
                throw new IOException("EFIESP FAT16 root directory has no space for a trailing end-of-directory entry.");

            Byte[] withTerminatorCluster = new Byte[raw.Length + _bytesPerCluster];
            raw.CopyTo(withTerminatorCluster, 0);
            WriteDirBytes(dir, withTerminatorCluster);
        }

        private UInt16[] GetClusterChain(UInt16 firstCluster)
        {
            if (firstCluster < 2) return [];
            List<UInt16> chain = new List<UInt16>();
            UInt16 cur = firstCluster;
            Int32 guard = 0;
            while (cur >= 2 && cur < 0xFFF8)
            {
                if (++guard > _totalClusters + 2) throw new InvalidDataException("Cyclic FAT16 cluster chain.");
                chain.Add(cur);
                cur = GetFatEntry(cur);
            }
            return chain.ToArray();
        }

        private Byte[] ReadChain(UInt16 firstCluster, Int32 byteLength)
        {
            if (byteLength == 0) return [];
            Byte[] all = ReadChainAll(firstCluster);
            if (all.Length < byteLength) throw new InvalidDataException("FAT16 file chain is shorter than declared size.");
            return all[..byteLength];
        }

        private Byte[] ReadChainAll(UInt16 firstCluster)
        {
            UInt16[] chain = GetClusterChain(firstCluster);
            Byte[] result = new Byte[chain.Length * _bytesPerCluster];
            for (Int32 index = 0; index < chain.Length; index++)
            {
                _image.AsSpan(_dataOffset + (chain[index] - 2) * _bytesPerCluster, _bytesPerCluster)
                    .CopyTo(result.AsSpan(index * _bytesPerCluster));
            }
            return result;
        }

        private void FreeChain(UInt16 firstCluster)
        {
            foreach (UInt16 cluster in GetClusterChain(firstCluster))
                SetFatEntry(cluster, 0);
        }

        private UInt16 AllocateAndWriteChain(Byte[] content)
        {
            if (content.Length == 0) return 0;
            Int32 needed = (content.Length + _bytesPerCluster - 1) / _bytesPerCluster;
            UInt16[] allocated = new UInt16[needed];
            for (Int32 index = 0; index < needed; index++)
            {
                allocated[index] = AllocateZeroedCluster();
                SetFatEntry(allocated[index], 0xFFFF);
                if (index > 0) SetFatEntry(allocated[index - 1], allocated[index]);

                Int32 srcOff = index * _bytesPerCluster;
                Int32 copyLen = Math.Min(_bytesPerCluster, content.Length - srcOff);
                content.AsSpan(srcOff, copyLen).CopyTo(
                    _image.AsSpan(_dataOffset + (allocated[index] - 2) * _bytesPerCluster, copyLen));
            }
            return allocated[0];
        }

        private UInt16 AllocateZeroedCluster()
        {
            for (Int32 clus = 2; clus < _totalClusters + 2; clus++)
            {
                if (GetFatEntry((UInt16)clus) == 0)
                {
                    _image.AsSpan(_dataOffset + (clus - 2) * _bytesPerCluster, _bytesPerCluster).Clear();
                    return (UInt16)clus;
                }
            }
            throw new IOException("EFIESP FAT16 partition has insufficient free space.");
        }

        private UInt16 GetFatEntry(UInt16 cluster) =>
            BinaryPrimitives.ReadUInt16LittleEndian(_image.AsSpan(_fatOffset + cluster * 2));

        private void SetFatEntry(UInt16 cluster, UInt16 value)
        {
            for (Int32 fat = 0; fat < _fatCount; fat++)
                BinaryPrimitives.WriteUInt16LittleEndian(_image.AsSpan(_fatOffset + fat * _fatBytes + cluster * 2), value);
        }

        private static Byte[] Format83(String shortName)
        {
            Byte[] raw = Enumerable.Repeat((Byte)' ', 11).ToArray();
            String upper = shortName.ToUpperInvariant();
            Int32 dot = upper.IndexOf('.');
            String namePart = dot >= 0 ? upper[..dot] : upper;
            String extPart = dot >= 0 ? upper[(dot + 1)..] : String.Empty;
            if (namePart.Length is < 1 or > 8 || extPart.Length > 3)
                throw new ArgumentException($"Invalid 8.3 short name '{shortName}'.", nameof(shortName));
            Encoding.ASCII.GetBytes(namePart).CopyTo(raw, 0);
            Encoding.ASCII.GetBytes(extPart).CopyTo(raw, 8);
            return raw;
        }

        private static Byte LfnChecksum(ReadOnlySpan<Byte> raw83)
        {
            Byte sum = 0;
            for (Int32 index = 0; index < 11; index++)
                sum = (Byte)(((sum & 1) != 0 ? 0x80 : 0) + (sum >> 1) + raw83[index]);
            return sum;
        }

        private static Byte[] BuildLfnEntry(String longName, Int32 sequence, Boolean isLast, Byte checksum)
        {
            Byte[] entry = new Byte[32];
            entry[0] = (Byte)(sequence | (isLast ? 0x40 : 0x00));
            entry[11] = 0x0F;
            entry[12] = 0x00;
            entry[13] = checksum;
            entry[26] = 0x00;
            entry[27] = 0x00;

            Int32 startChar = (sequence - 1) * 13;
            Int32[] offsets = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
            for (Int32 idx = 0; idx < 13; idx++)
            {
                Int32 charIndex = startChar + idx;
                UInt16 codeUnit = charIndex < longName.Length
                    ? longName[charIndex]
                    : (charIndex == longName.Length ? (UInt16)0x0000 : (UInt16)0xFFFF);
                BinaryPrimitives.WriteUInt16LittleEndian(entry.AsSpan(offsets[idx]), codeUnit);
            }
            return entry;
        }

        private static String ReadLfnChars(ReadOnlySpan<Byte> entry)
        {
            Int32[] offsets = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
            Char[] chars = new Char[13];
            Int32 count = 0;
            foreach (Int32 off in offsets)
            {
                UInt16 ch = BinaryPrimitives.ReadUInt16LittleEndian(entry[off..]);
                if (ch == 0xFFFF) break;
                chars[count++] = (Char)ch;
                if (ch == 0x0000) break;
            }
            return new String(chars, 0, count);
        }
    }
}
