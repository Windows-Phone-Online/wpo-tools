using System.Buffers.Binary;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using WPO.Core;
using WPO.Devices.Lumia1520;
using WPO.Backup;
using WPO.Firmware;
using WPO.Servicing;

namespace WPO.Boot;

public sealed record PartitionBackupRecord(String Name, String Path, Int64 Bytes, String Sha256);

public sealed record Rm940PreparationReport(
    String CaptureDirectory,
    String CaptureSha256,
    Int64 DiskBytes,
    Int32 PartitionCount,
    PartitionBackupRecord[] StandalonePartitions,
    EfiespBootReport StagedEfiesp,
    Boolean FastbootEnumerated);

public static class Rm940Preparation
{
    private static readonly String[] CriticalPartitions =
    [
        "DPP",
        "MODEM_FSG",
        "MODEM_FS1",
        "MODEM_FS2",
        "SSD",
        "PLAT",
        "EFIESP",
        "BACKUP_BS_NV",
        "UEFI_BS_NV"
    ];

    public static Rm940PreparationReport Run(
        String wpInternalsExecutable,
        String profileFfuPath,
        String donorFfuPath,
        String emergencyEdePath,
        String emergencyEdpPath,
        String bootShimPath,
        String lk1stElfPath,
        String capturesRootDirectory)
    {
        String capturesRoot = Path.GetFullPath(capturesRootDirectory);
        String partDir = Path.Combine(capturesRoot, "rm940-partitions");
        Directory.CreateDirectory(partDir);
        String dualBootEfiesp = Path.Combine(partDir, "EFIESP-dualboot.img");

        Boolean fastbootAlreadyReady;
        using (IBulkUsbChannel? existingFb = CrossPlatformUsb.TryOpenFastboot())
        {
            fastbootAlreadyReady = existingFb != null;
        }

        EfiespBootReport staged;
        if (!fastbootAlreadyReady)
        {
            staged = BootstrapOnly(
                wpInternalsExecutable,
                profileFfuPath,
                donorFfuPath,
                emergencyEdePath,
                emergencyEdpPath,
                bootShimPath,
                lk1stElfPath,
                capturesRoot);
        }
        else
        {
            staged = File.Exists(dualBootEfiesp)
                ? EfiespDualBoot.Inspect(dualBootEfiesp)
                : throw new FileNotFoundException("Expected staged dual-boot EFIESP image.", dualBootEfiesp);
        }

        return CaptureAndVerifyOverFastboot(capturesRoot, partDir, staged);
    }

    public static EfiespBootReport StageOfflineEfiesp(
        String wpInternalsExecutable,
        String profileFfuPath,
        String donorFfuPath,
        String bootShimPath,
        String lk1stElfPath,
        String capturesRootDirectory)
    {
        String wpiExe = Path.GetFullPath(wpInternalsExecutable);
        String profileFfu = Path.GetFullPath(profileFfuPath);
        String donorFfu = Path.GetFullPath(donorFfuPath);
        String bootShim = Path.GetFullPath(bootShimPath);
        String lk1st = Path.GetFullPath(lk1stElfPath);
        String capturesRoot = Path.GetFullPath(capturesRootDirectory);

        Directory.CreateDirectory(capturesRoot);
        String partDir = Path.Combine(capturesRoot, "rm940-partitions");
        Directory.CreateDirectory(partDir);

        String stockEfiespPath = Path.Combine(partDir, "EFIESP-factory-stock.img");
        if (!File.Exists(stockEfiespPath))
        {
            Console.Error.WriteLine("[WPO] Extracting stock 32 MiB EFIESP from verified RM-940 factory FFU...");
            FirmwareFiles.Extract(profileFfu, "EFIESP", stockEfiespPath);
        }

        Byte[] stockBytes = File.ReadAllBytes(stockEfiespPath);
        const Int32 FullEfiespBytes = 32 * 1024 * 1024;
        const Int32 HalfEfiespBytes = FullEfiespBytes / 2;
        const UInt32 HalfEfiespSectors = (UInt32)(HalfEfiespBytes / 512);
        if (stockBytes.Length != FullEfiespBytes)
            throw new InvalidDataException($"Unexpected RM-940 EFIESP length {stockBytes.Length}.");

        // Build WPInternals split-unlocked 32 MiB layout:
        //   [0 .. 16 MiB): unlocked FAT16 volume with BPB TotSec32 (0x20) == 32,768 (0x8000)
        //   [16 MiB .. 32 MiB): factory stock EFIESP backup ("MSDOS5.0" at +0x01000003) for clean relock & IS_UNLOCKED detection
        Byte[] halfUnlocked = stockBytes.AsSpan(0, HalfEfiespBytes).ToArray();
        BinaryPrimitives.WriteUInt32LittleEndian(halfUnlocked.AsSpan(0x20), HalfEfiespSectors);
        String halfUnlockedPath = Path.Combine(partDir, "EFIESP-half-unlocked.img");
        File.WriteAllBytes(halfUnlockedPath, halfUnlocked);

        Console.Error.WriteLine("[WPO] Unlocking offline split 16 MiB EFIESP volume via donor FFU (zero drivers, zero Mass Storage)...");
        RunDirectConsoleProcess(wpiExe, ["-UnlockBootLoaderOnImage", halfUnlockedPath, donorFfu]);

        Byte[] unlockedHalfBytes = File.ReadAllBytes(halfUnlockedPath);
        if (unlockedHalfBytes.Length != HalfEfiespBytes)
            throw new InvalidDataException($"Unexpected half-unlocked EFIESP length {unlockedHalfBytes.Length}.");
        BinaryPrimitives.WriteUInt32LittleEndian(unlockedHalfBytes.AsSpan(0x20), HalfEfiespSectors);

        Byte[] splitBaseBytes = new Byte[FullEfiespBytes];
        unlockedHalfBytes.CopyTo(splitBaseBytes.AsSpan(0, HalfEfiespBytes));
        stockBytes.AsSpan(0, HalfEfiespBytes).CopyTo(splitBaseBytes.AsSpan(HalfEfiespBytes, HalfEfiespBytes));

        String unlockedBasePath = Path.Combine(partDir, "EFIESP-unlocked-base.img");
        File.WriteAllBytes(unlockedBasePath, splitBaseBytes);

        String dualBootEfiesp = Path.Combine(partDir, "EFIESP-dualboot.img");
        if (File.Exists(dualBootEfiesp)) File.Delete(dualBootEfiesp);
        Console.Error.WriteLine("[WPO] Staging BootShim.efi + lk1st-rm940.elf into split-unlocked 32 MiB EFIESP (keeping stock signed BOOTARM.EFI + Volume Up FFU recovery)...");
        EfiespBootReport staged = EfiespDualBoot.Stage(unlockedBasePath, bootShim, lk1st, dualBootEfiesp);
        if (!staged.DualBootConfigured || !staged.VolumeUpFfuPreserved || !staged.SplitUnlockedLayout || !staged.BootArmIntact)
            throw new InvalidDataException("Staged 32 MiB split-unlocked EFIESP failed pre-flash validation.");

        String shadowNvPath = Path.Combine(partDir, "UEFI_BS_NV-wpo-shadow.img");
        UefiBsNvReport nvReport = UefiBsNvShadow.StageCurrentPolicyShadow(wpiExe, shadowNvPath);
        Console.Error.WriteLine($"[WPO] Staged UEFI_BS_NV CurrentPolicy shadow ({nvReport.Bytes:N0} bytes, SHA256={nvReport.Sha256}).");

        return staged;
    }

    public static EfiespBootReport BootstrapOnly(
        String wpInternalsExecutable,
        String profileFfuPath,
        String donorFfuPath,
        String emergencyEdePath,
        String emergencyEdpPath,
        String bootShimPath,
        String lk1stElfPath,
        String capturesRootDirectory)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException(
                "Initial RM-940 Spec B unlock requires Windows; once lk1st Fastboot is staged, all backup/boot/flash operations run cross-platform.");
        }

        String wpiExe = Path.GetFullPath(wpInternalsExecutable);
        String profileFfu = Path.GetFullPath(profileFfuPath);
        String donorFfu = Path.GetFullPath(donorFfuPath);
        String edePath = Path.GetFullPath(emergencyEdePath);
        String edpPath = Path.GetFullPath(emergencyEdpPath);
        String capturesRoot = Path.GetFullPath(capturesRootDirectory);
        String dualBootEfiesp = Path.Combine(capturesRoot, "rm940-partitions", "EFIESP-dualboot.img");
        String shadowNvPath = Path.Combine(capturesRoot, "rm940-partitions", "UEFI_BS_NV-wpo-shadow.img");

        EfiespBootReport staged = StageOfflineEfiesp(
            wpiExe,
            profileFfu,
            donorFfu,
            bootShimPath,
            lk1stElfPath,
            capturesRoot);

        Console.Error.WriteLine("[WPO] Registering RM-940 profile FFU, donor FFU, and emergency reference...");
        RunDirectConsoleProcess(wpiExe, ["-AddFFU", profileFfu]);
        RunDirectConsoleProcess(wpiExe, ["-AddFFU", donorFfu]);
        RunDirectConsoleProcess(wpiExe, ["-AddEmergency", Lumia1520Board.Model, edePath, edpPath]);

        String configPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "WPInternals",
            "WPInternals.config");
        Boolean nvProfileAlreadyUnlocked = File.Exists(configPath) &&
            File.ReadAllText(configPath).Contains("<Type>" + Lumia1520Board.Model + "</Type>", StringComparison.Ordinal);

        if (!nvProfileAlreadyUnlocked)
        {
            Console.Error.WriteLine("[WPO] Enabling Spec B UEFI test signing over Nokia Flash App (100% inbox WinUSB, driver-free)...");
            RunDirectConsoleProcess(wpiExe, ["-EnableTestSigning", profileFfu]);
            Thread.Sleep(2000);
        }
        else
        {
            Console.Error.WriteLine("[WPO] Spec B UEFI test signing & RM-940 FlashProfile already established (BACKUP_BS_NV preserved)...");
        }

        Console.Error.WriteLine("[WPO] Flashing UEFI_BS_NV CurrentPolicy shadow (1-byte CurrentPolicy = 0x00 alongside SecureBoot = 0x00)...");
        RunDirectConsoleProcess(wpiExe, ["-FlashPartition", "UEFI_BS_NV", shadowNvPath, profileFfu]);

        Console.Error.WriteLine("[WPO] Flashing dual-boot EFIESP (stock signed BOOTARM.EFI + BootShim.efi + lk1st) and booting into lk1st Fastboot...");
        RunDirectConsoleProcess(wpiExe, ["-FlashPartition", "EFIESP", dualBootEfiesp, profileFfu]);

        Console.Error.WriteLine("[WPO] Waiting for lk1st-rm940 Fastboot (VID_18D1&PID_4EE0 inbox WinUSB WCID)...");
        if (!WaitForFastboot(TimeSpan.FromSeconds(180)))
        {
            throw new TimeoutException("Phone did not enumerate lk1st Fastboot within 180 seconds after EFIESP flash.");
        }

        return staged;
    }

    public static void Relock(String wpInternalsExecutable, String profileFfuPath)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Relocking via WPInternals requires Windows.");
        RunDirectConsoleProcess(Path.GetFullPath(wpInternalsExecutable), ["-AddFFU", Path.GetFullPath(profileFfuPath)]);
        RunDirectConsoleProcess(Path.GetFullPath(wpInternalsExecutable), ["-RelockPhone"]);
    }

    private static Rm940PreparationReport CaptureAndVerifyOverFastboot(
        String capturesRoot,
        String partDir,
        EfiespBootReport staged)
    {
        String primaryGptSnapshot = Path.Combine(capturesRoot, "rm940-unlocked-primary-gpt.bin");
        using (IBulkUsbChannel usb = FastbootClient.OpenFastbootOrThrow())
        {
            usb.SetTimeout(30000);
            Byte[] gptBytes = FastbootClient.FetchRange(usb, "mmc", 0UL, 34 * 512);
            File.WriteAllBytes(primaryGptSnapshot, gptBytes);
        }

        PartitionTable liveGpt = FirmwareFiles.ReadPrimaryGpt(primaryGptSnapshot);
        DeviceLayout observation = new DeviceLayout(Lumia1520Board.Model, Lumia1520Board.FactoryProductCode, liveGpt.Partitions);
        File.WriteAllText(
            Path.Combine(capturesRoot, "rm940-unlocked-observation.json"),
            JsonSerializer.Serialize(observation, DiskCapture.Json));

        String fullCaptureDir = Path.Combine(capturesRoot, "rm940-pre-linux");
        CaptureManifest manifest;
        if (!File.Exists(Path.Combine(fullCaptureDir, "capture.json")))
        {
            Console.Error.WriteLine("[WPO] Capturing full 15,634,268,160-byte raw eMMC over native lk1st Fastboot (two passes + GPT CRC + SHA-256)...");
            manifest = FastbootClient.CaptureFullEmmc(fullCaptureDir);
        }
        else
        {
            Console.Error.WriteLine("[WPO] Verifying existing full eMMC capture...");
            manifest = BackupFiles.Verify(fullCaptureDir);
        }

        String savedGpt = Path.Combine(partDir, "primary-gpt.bin");
        File.Copy(primaryGptSnapshot, savedGpt, overwrite: true);

        List<PartitionBackupRecord> standalone = new List<PartitionBackupRecord>();
        foreach (String partName in CriticalPartitions)
        {
            if (!liveGpt.Partitions.Any(p => String.Equals(p.Name, partName, StringComparison.OrdinalIgnoreCase)))
                continue;
            String outImg = Path.Combine(partDir, partName + ".img");
            if (!File.Exists(outImg))
                BackupFiles.Extract(fullCaptureDir, partName, outImg);
            PartitionFileVerification verified = BackupFiles.VerifyPartition(savedGpt, partName, outImg);
            standalone.Add(new PartitionBackupRecord(verified.Partition.Name, outImg, verified.Bytes, verified.Sha256));
            Console.Error.WriteLine($"[WPO] Verified standalone backup {verified.Partition.Name} ({verified.Bytes:N0} bytes, SHA256={verified.Sha256}).");
        }

        String liveEfiespImg = Path.Combine(partDir, "EFIESP.img");
        if (File.Exists(liveEfiespImg))
        {
            String liveSha = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(liveEfiespImg)));
            if (!String.Equals(liveSha, staged.Sha256, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException($"Live EFIESP SHA-256 ({liveSha}) does not match staged dual-boot EFIESP ({staged.Sha256}).");
        }

        Rm940PreparationReport report = new Rm940PreparationReport(
            fullCaptureDir,
            manifest.Sha256,
            manifest.Disk.Length,
            manifest.Disk.Partitions.Length,
            standalone.ToArray(),
            staged,
            FastbootEnumerated: true);

        File.WriteAllText(
            Path.Combine(capturesRoot, "rm940-preparation-report.json"),
            JsonSerializer.Serialize(report, DiskCapture.Json));

        return report;
    }

    private static void RunDirectConsoleProcess(String executable, String[] arguments)
    {
        ProcessStartInfo psi = new ProcessStartInfo(executable)
        {
            UseShellExecute = false,
            RedirectStandardOutput = false,
            RedirectStandardError = false,
            RedirectStandardInput = false
        };
        foreach (String arg in arguments)
            psi.ArgumentList.Add(arg);

        using Process proc = Process.Start(psi) ?? throw new IOException($"Could not start {executable}.");
        proc.WaitForExit();
        if (proc.ExitCode != 0)
            throw new IOException($"{Path.GetFileName(executable)} exited with code {proc.ExitCode}.");
    }

    private static Boolean WaitForFastboot(TimeSpan timeout)
    {
        Stopwatch sw = Stopwatch.StartNew();
        while (sw.Elapsed < timeout)
        {
            using IBulkUsbChannel? fb = CrossPlatformUsb.TryOpenFastboot();
            if (fb != null) return true;
            Thread.Sleep(1000);
        }
        return false;
    }
}
