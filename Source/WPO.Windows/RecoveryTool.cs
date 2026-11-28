using System.ComponentModel;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using WPO.Core;

namespace WPO.Windows;

public sealed record StockCheck(NokiaProduct Product, String Connection, String Platform, String PackageSha256, Boolean RootKeyMatched, Boolean ProgrammingSkipped);
public sealed record StockPackage(String Sha256, String Platform, String Model, String ProductCode, String NormalModel, String SoftwareVersion);
public sealed record InstalledSoftware(String ManufacturerModel, String ProductCode, String SoftwareVersion);
public sealed record UefiSecurityRead([property: JsonIgnore] String Log, InstalledSoftware? NormalSoftware);

public static class RecoveryTool
{
    private const String ToolHash = "BFDEB065E022BEF84B0DA0C6AF648E4270D57142849E4140C577627399471998";

    public static String Observe(String executable)
    {
        String tool = Path.GetFullPath(executable);
        using FileStream binary = OpenTool(tool);

        DirectoryInfo temporary = Directory.CreateTempSubdirectory("WPO-");
        String infoLog = Path.Combine(temporary.FullName, "info.log");
        String listLog = Path.Combine(temporary.FullName, "connections.log");
        String returnLog = Path.Combine(temporary.FullName, "normal.log");
        try
        {
            String connection = FindConnection(tool, listLog, normalOnly: true);
            try
            {
                Run(tool, ["-mode", "rnd", "-readdeviceinfo", "-skip_com_scan", "-conn", connection, "-logfile", infoLog]);
                return File.ReadAllText(infoLog);
            }
            finally
            {
                Run(tool, ["-mode", "rnd", "-bootnormalmode", "-skip_com_scan", "-conn", connection, "-logfile", returnLog]);
            }
        }
        finally
        {
            foreach (String log in new String[] { infoLog, listLog, returnLog }) File.Delete(log);
            Directory.Delete(temporary.FullName);
        }
    }

    private static FileStream OpenTool(String tool)
    {
        FileStream binary = File.OpenRead(tool);
        try
        {
            if (Convert.ToHexString(SHA256.HashData(binary)) != ToolHash)
                throw new InvalidDataException("Expected THOR2 from the pinned Microsoft WDRT 3.17 bundle.");
            return binary;
        }
        catch { binary.Dispose(); throw; }
    }

    private static String FindConnection(String tool, String log, Boolean normalOnly) =>
        FindConnection(tool, log, normalOnly, out Boolean _);

    private static String FindConnection(String tool, String log, Boolean normalOnly, out Boolean normal)
    {
        Run(tool, ["-mode", "list_connections", "-logfile", log]);
        MatchCollection endpoints = Regex.Matches(File.ReadAllText(log),
            @"(?m)([0-9.]+:\d+:\d+)\s+\{[0-9a-fA-F-]+\}\s+([^\r\n]+)");
        if (endpoints.Count != 1) throw new IOException("Expected one Nokia service connection.");
        String mode = endpoints[0].Groups[2].Value.Trim();
        normal = mode == "Normal mode connected";
        if (!normal && (normalOnly || mode != "Flash mode connected"))
            throw new IOException($"Unexpected USB connection mode: {mode}");
        return endpoints[0].Groups[1].Value;
    }

    public static void SetMode(String executable, String mode)
    {
        String flag = mode switch
        {
            "boot-manager" => "-bootlumiabootmgr",
            "flash" => "-bootflashapp",
            "phone-info" => "-bootphoneinfoapp",
            "normal" => "-bootnormalmode",
            _ => throw new InvalidDataException("Expected boot-manager, flash, phone-info or normal.")
        };
        String tool = Path.GetFullPath(executable);
        using FileStream binary = OpenTool(tool);
        DirectoryInfo temp = Directory.CreateTempSubdirectory("WPO-Mode-");
        try
        {
            String connection = FindConnection(tool, Path.Combine(temp.FullName, "connections.log"), false);
            Run(tool, ["-mode", "rnd", flag, "-skip_com_scan", "-conn", connection, "-logfile", Path.Combine(temp.FullName, "mode.log")]);
        }
        finally { temp.Delete(true); }
    }

    public static StockCheck CheckStock(String executable, String image, StockPackage expected)
    {
        String tool = Path.GetFullPath(executable);
        String package = Path.GetFullPath(image);
        using FileStream binary = OpenTool(tool);
        using FileStream factory = File.OpenRead(package);
        String digest = Convert.ToHexString(SHA256.HashData(factory));
        if (digest != expected.Sha256) throw new InvalidDataException("This FFU differs from the recorded RM-940 factory package.");
        DirectoryInfo temp = Directory.CreateTempSubdirectory("WPO-Stock-");
        try
        {
            String connection = FindConnection(tool, Path.Combine(temp.FullName, "connections.log"), false);
            String log = Path.Combine(temp.FullName, "check.log");
            Run(tool, ["-mode", "rnd", "-bootphoneinfoapp", "-skip_com_scan", "-conn", connection, "-logfile", Path.Combine(temp.FullName, "phoneinfo.log")]);
            NokiaProduct product = NokiaService.ReadProduct();
            if (product.Model != expected.Model || product.ProductCode != expected.ProductCode)
                throw new InvalidDataException("The connected product does not match this factory package.");
            Run(tool, ["-mode", "rnd", "-bootflashapp", "-skip_com_scan", "-conn", connection, "-logfile", Path.Combine(temp.FullName, "mode.log")]);
            if (NokiaService.Inspect().ApplicationId != 2) throw new IOException("Nokia Flash App did not enumerate.");
            Run(tool, ["-mode", "uefiflash", "-ffufile", package, "-skip_flash", "-conn", connection, "-timeout", "30", "-logfile", log]);
            String result = File.ReadAllText(log);
            String platform = Regex.Match(result, @"Platform ID of device: ([^\s]+)").Groups[1].Value;
            if (platform != expected.Platform || !result.Contains("RKH match between device and FFU file!", StringComparison.Ordinal) ||
                !result.Contains("Boot to flashApp successful with SKIP_FLASH option.", StringComparison.Ordinal))
                throw new InvalidDataException("THOR2 did not confirm the expected platform, root-key match and skip-flash result.");
            return new StockCheck(product, connection, platform, digest, true, true);
        }
        finally { temp.Delete(true); }
    }

    public static UefiSecurityRead ReadUefiSecurity(String executable, String normalModel, String productCode, String platform)
    {
        String tool = Path.GetFullPath(executable);
        using FileStream binary = OpenTool(tool);
        DirectoryInfo temp = Directory.CreateTempSubdirectory("WPO-Uefi-");
        try
        {
            String connection = FindConnection(tool, Path.Combine(temp.FullName, "start.log"), false, out Boolean normal);
            void Request(String operation, String log) => Run(tool, ["-mode", "rnd", operation, "-skip_com_scan",
                "-conn", connection, "-logfile", Path.Combine(temp.FullName, log)]);

            InstalledSoftware? software = normal ? ReadInstalled() : null;
            if (software != null && (software.ManufacturerModel != normalModel || software.ProductCode != productCode))
                throw new InvalidDataException("The connected handset does not match the selected product.");
            try
            {
                if (normal) Request("-bootflashapp", "enter.log");
                NokiaVersion flash = NokiaService.Inspect();
                if (flash.ApplicationId != 2 || flash.Platform != platform)
                    throw new InvalidDataException("Expected the Nokia Flash App for the selected platform.");
                Request("-uefisecurebootinfo", "info.log");
                return new UefiSecurityRead(File.ReadAllText(Path.Combine(temp.FullName, "info.log")), software);
            }
            finally
            {
                if (software != null)
                {
                    Request("-bootnormalmode", "return.log");
                    WaitForUefiReturn(tool, connection, temp, software);
                }
            }
        }
        finally { temp.Delete(true); }
    }

    private static void WaitForUefiReturn(String tool, String connection, DirectoryInfo temp, InstalledSoftware before)
    {
        Stopwatch elapsed = Stopwatch.StartNew();
        do
        {
            try
            {
                InstalledSoftware after = ReadInstalled();
                String current = FindConnection(tool, Path.Combine(temp.FullName, "verify.log"), true);
                if (current != connection || after != before)
                    throw new InvalidDataException("The USB port or handset identity changed while returning to normal mode.");
                return;
            }
            catch (Exception error) when (error is IOException or Win32Exception)
            {
                if (elapsed.Elapsed >= TimeSpan.FromMinutes(2))
                    throw new IOException("Could not verify the handset returned to its original OS on the same USB port.", error);
                Thread.Sleep(TimeSpan.FromSeconds(2));
            }
        } while (true);
    }

    public static CaptureManifest Backup(String executable, DeviceLayout expected, String platform, String normalUsbId, String destination)
    {
        String output = Path.GetFullPath(destination);
        if (Directory.Exists(output) || File.Exists(output)) throw new IOException("Capture destination already exists.");
        DriveInfo targetVolume = new DriveInfo(Path.GetPathRoot(output) ?? throw new IOException("Missing capture volume."));
        if (!targetVolume.IsReady) throw new IOException("Connect the destination volume before starting the handset backup.");
        String tool = Path.GetFullPath(executable);
        using FileStream binary = OpenTool(tool);
        DirectoryInfo temp = Directory.CreateTempSubdirectory("WPO-Backup-");
        try
        {
            String connection = FindConnection(tool, Path.Combine(temp.FullName, "connections.log"), true);
            HashSet<String> phoneLocation = UsbLocation.ForNormalPhone(normalUsbId).ToHashSet(StringComparer.OrdinalIgnoreCase);
            HashSet<String> previousDisks = WindowsStorage.GetUsbDisks().Select(disk => disk.Path).ToHashSet(StringComparer.OrdinalIgnoreCase);
            void RequestMode(String flag) => Run(tool, ["-mode", "rnd", flag, "-skip_com_scan", "-conn", connection,
                "-logfile", Path.Combine(temp.FullName, flag + ".log")]);

            Boolean handsetDiskVerified = false;
            try
            {
                RequestMode("-bootphoneinfoapp");
                NokiaProduct product = NokiaService.ReadProduct();
                if (product.Model != expected.Model || product.ProductCode != expected.ProductCode)
                    throw new InvalidDataException("The connected handset does not match the selected observation.");
                RequestMode("-bootlumiabootmgr");
                String prefixFile = Path.Combine(temp.FullName, "primary-gpt.bin");
                GptSnapshotReport snapshot = NokiaService.ExportGpt(expected, prefixFile);
                if (targetVolume.AvailableFreeSpace < snapshot.DiskBytes + 1024L * 1024)
                    throw new IOException($"The capture destination needs {snapshot.DiskBytes} bytes plus space for its manifest.");
                Byte[] prefix = File.ReadAllBytes(prefixFile);
                RequestMode("-bootflashapp");
                NokiaVersion flash = NokiaService.Inspect();
                if (flash.ApplicationId != 2 || flash.Platform != platform || (Int64?)flash.EmmcSectors * 512 != snapshot.DiskBytes)
                    throw new InvalidDataException("Flash App platform or capacity differs from the selected handset.");
                Console.Error.WriteLine($"Matched {product.Model} {product.ProductCode}, {snapshot.Partitions} partitions and {snapshot.DiskBytes} bytes.");
                Console.Error.WriteLine($"Flash App security: {System.Text.Json.JsonSerializer.Serialize(flash.Security)}");
                IOException? modeError = null;
                try { RequestMode("-bootmsc"); }
                catch (IOException error) { modeError = error; }

                Stopwatch waiting = Stopwatch.StartNew();
                do
                {
                    UsbDisk[] candidates = WindowsStorage.GetUsbDisks().Where(disk => !previousDisks.Contains(disk.Path) &&
                        disk.Length == snapshot.DiskBytes && disk.SectorSize == 512 && phoneLocation.Overlaps(UsbLocation.ForDisk(disk.Number))).ToArray();
                    if (candidates.Length > 1) throw new IOException("Multiple new USB disks match the handset capacity.");
                    if (candidates is [UsbDisk disk])
                    {
                        using FileStream source = WindowsStorage.Open(disk);
                        if (!phoneLocation.Overlaps(UsbLocation.ForDisk(disk.Number)))
                            throw new IOException("The physical disk USB port changed after enumeration.");
                        Byte[] actual = new Byte[prefix.Length];
                        source.ReadExactly(actual);
                        if (!actual.AsSpan().SequenceEqual(prefix))
                            throw new InvalidDataException("The physical disk header differs from the live Boot Manager read.");
                        handsetDiskVerified = true;
                        return DiskCapture.Create(source, disk.Length, disk.SectorSize, expected, output);
                    }
                    Thread.Sleep(TimeSpan.FromSeconds(1));
                } while (waiting.Elapsed < TimeSpan.FromSeconds(20));
                throw new IOException($"The handset did not expose its eMMC as a USB disk. {modeError?.Message}".TrimEnd(), modeError);
            }
            finally
            {
                if (!handsetDiskVerified)
                {
                    try
                    {
                        if (FindConnection(tool, Path.Combine(temp.FullName, "return-connections.log"), false) == connection)
                            RequestMode("-bootnormalmode");
                    }
                    catch (IOException error) { Console.Error.WriteLine($"Could not confirm return to normal mode: {error.Message}"); }
                }
            }
        }
        finally { temp.Delete(true); }
    }

    private static InstalledSoftware ReadInstalled()
    {
        NokiaProperty[] properties = NokiaNormal.Inspect();
        String Read(String name) => properties.Single(property => property.Name == name).Value
            ?? throw new InvalidDataException($"The running OS did not return {name}.");
        return new InstalledSoftware(Read("ManufacturerModelName"), Read("ProductCode"), Read("SwVersion"));
    }

    public static InstalledSoftware VerifyInstalled(StockPackage expected)
    {
        InstalledSoftware installed = ReadInstalled();
        if (installed.ManufacturerModel != expected.NormalModel || installed.ProductCode != expected.ProductCode ||
            installed.SoftwareVersion != expected.SoftwareVersion)
            throw new InvalidDataException($"The running OS reported {installed.ManufacturerModel}, {installed.ProductCode}, {installed.SoftwareVersion}.");
        return installed;
    }

    public static InstalledSoftware RestoreStock(String executable, String image, StockPackage expected, String logFile)
    {
        String tool = Path.GetFullPath(executable);
        String package = Path.GetFullPath(image);
        String log = Path.GetFullPath(logFile);
        if (File.Exists(log) || Directory.Exists(log)) throw new IOException("The restore log path already exists.");
        // Hold both files read-only across validation and programming.
        using FileStream toolLock = File.OpenRead(tool);
        using FileStream imageLock = File.OpenRead(package);
        StockCheck check = CheckStock(tool, package, expected);
        using (FileStream reserved = new FileStream(log, FileMode.CreateNew, FileAccess.Write, FileShare.None)) { }
        ProcessStartInfo start = new ProcessStartInfo(tool)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true
        };
        foreach (String argument in new String[] { "-mode", "uefiflash", "-ffufile", package, "-conn", check.Connection,
            "-show_detailed_progress", "-reboot", "-logfile", log }) start.ArgumentList.Add(argument);
        // Programming can take minutes. Let the vendor tool finish its own recovery or error handling.
        using Process process = Process.Start(start) ?? throw new IOException("Could not launch THOR2.");
        using Stream progress = Console.OpenStandardError();
        Task forwarding = process.StandardOutput.BaseStream.CopyToAsync(progress);
        process.WaitForExit();
        forwarding.GetAwaiter().GetResult();
        if (process.ExitCode != 0) throw new IOException($"THOR2 restore returned {process.ExitCode}. See {log}.");
        String result = File.ReadAllText(log);
        if (!result.Contains("programming operation completed!", StringComparison.Ordinal) ||
            !result.Contains("Exited with success", StringComparison.Ordinal) || result.Contains("SKIP_FLASH option", StringComparison.Ordinal))
            throw new IOException($"THOR2 did not confirm programming completion. See {log}.");

        Console.Error.WriteLine("THOR2 completed programming. Waiting for the stock OS on the same USB port.");
        Stopwatch elapsed = Stopwatch.StartNew();
        Exception? pending = null;
        while (elapsed.Elapsed < TimeSpan.FromMinutes(5))
        {
            try
            {
                InstalledSoftware installed = VerifyInstalled(expected);
                DirectoryInfo temp = Directory.CreateTempSubdirectory("WPO-Restore-");
                try
                {
                    String connection = FindConnection(tool, Path.Combine(temp.FullName, "connections.log"), true);
                    if (connection != check.Connection) throw new InvalidDataException("The running OS is on a different USB port.");
                }
                finally { temp.Delete(true); }
                return installed;
            }
            catch (InvalidDataException error)
            {
                throw new IOException($"Programming completed. The running system failed verification. {error.Message} See {log}.", error);
            }
            catch (Exception error) when (error is IOException or Win32Exception)
            {
                pending = error;
                Thread.Sleep(TimeSpan.FromSeconds(3));
            }
        }
        throw new IOException($"Programming completed. Normal-mode verification is pending. Use stock-verify after startup. See {log}.", pending);
    }

    private static void Run(String executable, String[] arguments)
    {
        ProcessStartInfo start = new ProcessStartInfo(executable)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        foreach (String argument in arguments) start.ArgumentList.Add(argument);
        using Process process = Process.Start(start) ?? throw new IOException("Could not launch THOR2.");
        Task stdout = process.StandardOutput.BaseStream.CopyToAsync(Stream.Null);
        Task stderr = process.StandardError.BaseStream.CopyToAsync(Stream.Null);
        if (!process.WaitForExit(90000))
        {
            process.Kill(true);
            process.WaitForExit();
            throw new IOException($"THOR2 timed out during {arguments[2]}. Check the handset mode.");
        }
        Task.WhenAll(stdout, stderr).GetAwaiter().GetResult();
        if (process.ExitCode != 0) throw new IOException($"THOR2 {String.Join(' ', arguments.Take(3))} returned {process.ExitCode}.");
    }
}

