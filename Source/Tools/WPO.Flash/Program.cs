using WPO.CommandLine;
using WPO.Servicing;

namespace WPO.Tools.Flash;

internal static class Program
{
    private const String Help = """
        WPO-Flash info
            Auto-detect and inspect a connected WPO-Bootloader (1209:5750), Nokia UEFI Service
            (0421:0714: Boot Manager / Flash App / Phone Info), or Normal OS (0421:0661) handset.

        WPO-Flash mode <boot-manager|flash|phone-info|normal|reboot|shutdown>
            Switch the connected Lumia between UEFI and OS modes natively over WinUSB / usbdevfs
            (zero Microsoft THOR2 or third-party tools required).

        WPO-Flash gpt <new-gpt.bin>
            Read the live primary GPT twice over Nokia UEFI (NOKT), verify consecutive equality
            and CRC32 headers, and write atomically with SHA-256 verification.

        WPO-Flash check <stock.ffu>
            Cryptographically verify the FFU PKCS#7 catalog and SHA-256 chunk hashes, validate
            live Platform ID and root-key hash, and perform a non-destructive SkipWrite header
            preflight over Nokia Flash App (zero THOR2 required).

        WPO-Flash flash-ffu <stock.ffu> --erase-user-data [--no-ram-backup] [--no-reboot]
            Full native signed FFU restore over Nokia Flash App (SyncV2 with SyncV1 fallback),
            optionally backing up provisioning partitions (MODEM_FS*, SSD, DPP) to RAM via NOKXFB.

        WPO-Flash flash-partition <name> <image.bin> [--reboot] [--allow-protected]
            Flash a raw partition image natively via WPO-Bootloader.efi (1209:5750) or unlocked
            Nokia Flash App (NOKF), enforcing WPO protected-partition safety guardrails.

        WPO-Flash erase-partition <name> [--allow-protected]
            Erase a partition natively via Nokia Flash App (NOKXFP), enforcing safety guardrails.

        WPO-Flash verify
            Check the running handset's model, product code and software version against the factory profile.

        All native commands operate cross-platform over inbox WinUSB (Windows) or usbdevfs (Linux)
        and emit JSON on success.
        """;

    public static Int32 Main(String[] arguments)
    {
        return CommandHost.Run(arguments, Help, Execute);
    }

    private static Object Execute(String[] arguments)
    {
        if (arguments.Length == 0)
        {
            throw new ArgumentException("Missing WPO-Flash subcommand. See WPO-Flash --help.");
        }

        return arguments[0] switch
        {
            "info" when arguments.Length == 1 => WpoFlashEngine.InspectConnected(),
            "mode" when arguments.Length == 2 => WpoFlashEngine.SwitchMode(arguments[1]),
            "gpt" when arguments.Length == 2 => WpoFlashEngine.ReadGpt(arguments[1]),
            "check" when arguments.Length == 2 => WpoFlashEngine.CheckFfu(arguments[1]),
            "check" when arguments.Length == 3 => LumiaFlash.Check(arguments[1], arguments[2]),
            "flash-ffu" => ExecuteFlashFfu(arguments),
            "restore" when arguments is ["restore", String tool, String image, String log, "--erase-user-data"] =>
                LumiaFlash.Restore(tool, image, log, eraseUserData: true),
            "flash-partition" => ExecuteFlashPartition(arguments),
            "erase-partition" => ExecuteErasePartition(arguments),
            "verify" when arguments.Length == 1 => LumiaFlash.VerifyInstalled(),
            _ => throw new ArgumentException("Invalid WPO-Flash command or arguments. See WPO-Flash --help.")
        };
    }

    private static WpoFfuFlashReport ExecuteFlashFfu(String[] arguments)
    {
        if (arguments.Length < 3)
        {
            throw new ArgumentException("Usage: WPO-Flash flash-ffu <stock.ffu> --erase-user-data [--no-ram-backup] [--no-reboot]");
        }

        String ffuPath = arguments[1];
        Boolean eraseUserData = false;
        Boolean ramBackup = true;
        Boolean reboot = true;

        for (Int32 index = 2; index < arguments.Length; index++)
        {
            switch (arguments[index])
            {
                case "--erase-user-data":
                    eraseUserData = true;
                    break;
                case "--no-ram-backup":
                    ramBackup = false;
                    break;
                case "--no-reboot":
                    reboot = false;
                    break;
                default:
                    throw new ArgumentException($"Unknown flash-ffu option '{arguments[index]}'.");
            }
        }

        return WpoFlashEngine.FlashFfu(ffuPath, eraseUserData, ramBackup, reboot);
    }

    private static WpoPartitionFlashReport ExecuteFlashPartition(String[] arguments)
    {
        if (arguments.Length < 3)
        {
            throw new ArgumentException("Usage: WPO-Flash flash-partition <name> <image.bin> [--reboot] [--allow-protected]");
        }

        String partitionName = arguments[1];
        String imagePath = arguments[2];
        Boolean reboot = false;
        Boolean allowProtected = false;

        for (Int32 index = 3; index < arguments.Length; index++)
        {
            switch (arguments[index])
            {
                case "--reboot":
                    reboot = true;
                    break;
                case "--allow-protected":
                    allowProtected = true;
                    break;
                default:
                    throw new ArgumentException($"Unknown flash-partition option '{arguments[index]}'.");
            }
        }

        return WpoFlashEngine.FlashPartition(partitionName, imagePath, reboot, allowProtected);
    }

    private static WpoPartitionEraseReport ExecuteErasePartition(String[] arguments)
    {
        if (arguments.Length < 2)
        {
            throw new ArgumentException("Usage: WPO-Flash erase-partition <name> [--allow-protected]");
        }

        String partitionName = arguments[1];
        Boolean allowProtected = false;
        for (Int32 index = 2; index < arguments.Length; index++)
        {
            if (arguments[index] == "--allow-protected")
            {
                allowProtected = true;
            }
            else
            {
                throw new ArgumentException($"Unknown erase-partition option '{arguments[index]}'.");
            }
        }

        return WpoFlashEngine.ErasePartition(partitionName, allowProtected);
    }
}
