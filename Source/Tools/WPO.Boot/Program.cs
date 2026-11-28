using WPO.Boot;
using WPO.CommandLine;

namespace WPO.Tools.Boot;

internal static class Program
{
    private const String Help = """
        WPO-Boot status                                           Read the current Lumia USB mode and boot security fields on Windows.
        WPO-Boot inspect <saved.json>                             Read a WPO-Device info, Nokia service or WPO-Backup live observation on any host.
        WPO-Boot uefi <thor2.exe>                                 Query PK, KEK, db, dbx and CurrentPolicy on the RM-940 via Microsoft THOR2.
        WPO-Boot inspect-uefi <log>                               Read an existing THOR2 1.8.2.18 UEFI policy log on any host.
        WPO-Boot stage-efiesp <efiesp.img> <bootshim.efi> <lk1st.elf> <new-efiesp.img>
                                                                  Stage BootShim + lk1st dual-boot into an EFIESP image on any host, preserving FFU recovery.
        WPO-Boot inspect-efiesp <efiesp.img>                      Inspect an EFIESP image's BootShim, lk1st and BCD dual-boot configuration on any host.
        WPO-Boot inspect-bcd <efiesp.img>                         Inspect all BCD objects, elements, and FAT16 geometry of an EFIESP image.
        WPO-Boot inspect-elf <lk1st.elf>                          Verify lk1st ELF32 program headers against BootShim elf-loader-pre3 invariants.
        WPO-Boot stage-rm940-offline <wpinternals.exe> <profile.ffu> <donor.ffu> <bootshim.efi> <lk1st.elf> <captures-dir>
                                                                  Build and verify the split-unlocked RM-940 dual-boot EFIESP image offline.
        WPO-Boot bootstrap-rm940 <wpinternals.exe> <profile.ffu> <donor.ffu> <ede> <edp> <bootshim.efi> <lk1st.elf> <captures-dir>
                                                                  Driver-free, Mass-Storage-free Spec B unlock and lk1st Fastboot staging.
        WPO-Boot prepare-rm940 <wpinternals.exe> <profile.ffu> <donor.ffu> <ede> <edp> <bootshim.efi> <lk1st.elf> <captures-dir>
                                                                  Driver-free, Mass-Storage-free Spec B unlock, lk1st staging, and full 15.63 GB Fastboot backup.
        WPO-Boot relock <wpinternals.exe> <profile.ffu>           Relock RM-940 back to stock UEFI Secure Boot.
        WPO-Boot fastboot-info                                    Query all lk1st Fastboot variables over native USB Fastboot.
        WPO-Boot fastboot-log                                     Read the lk1st boot log over native USB Fastboot.
        WPO-Boot fastboot-boot <boot.img>                         Verify RM-940 safety invariants and RAM-boot a Linux boot.img over native USB Fastboot.
        WPO-Boot fastboot-flash <partition> <img-file>            Flash a non-critical partition (such as Data) over native USB Fastboot.
        WPO-Boot fastboot-reboot                                  Reboot from lk1st over native USB Fastboot.
        WPO-Boot build-efi <input.elf> <output.efi> [--efi-app]   Convert an ARMv7 PIE ELF32 binary to a checksummed PE32 ARMNT .efi image.
        WPO-Boot stage-wpo-efiesp <efiesp.img> <wpoboot.efi> <new-efiesp.img>
                                                                  Stage first-party WPO-Bootloader.efi into EFIESP (zero BootShim/lk1st), preserving FFU recovery.
        WPO-Boot wpo-info                                         Query WPO-Bootloader.efi over native inbox-WinUSB (1209:5750).
        WPO-Boot wpo-boot <zImage> <dtb> [initramfs] [cmdline]    RAM-only boot a Linux kernel over WPO-Bootloader.efi USB (zero eMMC writes).
        WPO-Boot wpo-flash-data <data.ext2>                       Flash the allowlisted Data partition over WPO-Bootloader.efi USB.
        WPO-Boot wpo-read <part|mmc> <offset> <len> <out.bin>     Read raw eMMC bytes over WPO-Bootloader.efi USB.
        WPO-Boot wpo-reboot                                       Cold-reboot from WPO-Bootloader.efi over USB.
        """;

    public static Int32 Main(String[] arguments) => CommandHost.Run(arguments, Help, Execute);

    private static Object Execute(String[] arguments) => arguments switch
    {
        ["status"] => BootPolicy.ReadCurrent(),
        ["inspect", String path] => BootPolicy.ReadObservation(path),
        ["uefi", String tool] => UefiPolicy.ReadCurrent(tool),
        ["inspect-uefi", String path] => UefiPolicy.ReadLog(path),
        ["stage-efiesp", String source, String shim, String lk1st, String destination] =>
            EfiespDualBoot.Stage(source, shim, lk1st, destination),
        ["stage-wpo-efiesp", String source, String wpoEfi, String destination] =>
            EfiespDualBoot.StageWpoBootloader(source, wpoEfi, destination),
        ["build-efi", String elfPath, String efiPath] =>
            Pe32ArmEfiBuilder.BuildFromElf(elfPath, efiPath, windowsBootApplication: true),
        ["build-efi", String elfPath, String efiPath, "--efi-app"] =>
            Pe32ArmEfiBuilder.BuildFromElf(elfPath, efiPath, windowsBootApplication: false),
        ["inspect-efiesp", String path] => EfiespDualBoot.Inspect(path),
        ["inspect-bcd", String path] => EfiespDualBoot.DumpDetails(path),
        ["inspect-elf", String elfPath] => EfiespDualBoot.InspectElf32(elfPath),
        ["stage-rm940-offline", String wpi, String profile, String donor, String shim, String lk, String capDir] =>
            Rm940Preparation.StageOfflineEfiesp(wpi, profile, donor, shim, lk, capDir),
        ["bootstrap-rm940", String wpi, String profile, String donor, String ede, String edp, String shim, String lk, String capDir] =>
            Rm940Preparation.BootstrapOnly(wpi, profile, donor, ede, edp, shim, lk, capDir),
        ["prepare-rm940", String wpi, String profile, String donor, String ede, String edp, String shim, String lk, String capDir] =>
            Rm940Preparation.Run(wpi, profile, donor, ede, edp, shim, lk, capDir),
        ["relock", String wpi, String profile] => RunRelock(wpi, profile),
        ["fastboot-info"] => FastbootClient.GetVarAll(),
        ["fastboot-log"] => FastbootClient.OemLog(),
        ["fastboot-boot", String bootImage] => FastbootClient.BootRm940(bootImage),
        ["fastboot-flash", String partition, String image] => FastbootClient.Flash(partition, image),
        ["fastboot-reboot"] => FastbootClient.Reboot(),
        ["wpo-info"] => WpoUsbBootClient.ReadInfo(),
        ["wpo-boot", String zImage, String dtb] => WpoUsbBootClient.BootRam(zImage, dtb, null, String.Empty),
        ["wpo-boot", String zImage, String dtb, String initrd] => WpoUsbBootClient.BootRam(zImage, dtb, initrd, String.Empty),
        ["wpo-boot", String zImage, String dtb, String initrd, String cmdline] => WpoUsbBootClient.BootRam(zImage, dtb, initrd, cmdline),
        ["wpo-flash-data", String image] => WpoUsbBootClient.FlashData(image),
        ["wpo-read", String part, String off, String len, String outPath] =>
            WpoUsbBootClient.ReadPartition(part, UInt64.Parse(off), UInt32.Parse(len), outPath),
        ["wpo-reboot"] => WpoUsbBootClient.Reboot(),
        _ => throw new ArgumentException("See WPO-Boot --help for available commands.")
    };

    private static Object RunRelock(String wpi, String profile)
    {
        Rm940Preparation.Relock(wpi, profile);
        return new { Status = "Relocked" };
    }
}
