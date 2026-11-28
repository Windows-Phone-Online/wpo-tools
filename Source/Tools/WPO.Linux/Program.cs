using WPO.Devices.Lumia1520;
using WPO.Boot;
using WPO.CommandLine;
using WPO.Linux;
using WPO.Servicing;

namespace WPO.Tools.Linux;

internal static class Program
{
    private const String Help = """
        WPO-Linux board <model>
        WPO-Linux boards
        WPO-Linux split-pil <signed.mbn> <output-directory> <pil-basename>
        WPO-Linux initramfs <static-arm32-busybox> <new.cpio.gz>
        WPO-Linux initramfs-wpo <wpo-init> <wpo-metro-ui> <new.cpio.gz> [overlay-dir]
        WPO-Linux initramfs-rm940 <static-arm32-busybox> <modules-6.16.12.tar> <new.cpio.gz> [firstboot|hwtest|metro] [overlay-dir]
        WPO-Linux inspect-dtb <board.dtb>
        WPO-Linux pack-bootimg <vmlinuz> <board.dtb> <initramfs.cpio.gz> <new-boot.img> [cmdline]
        WPO-Linux inspect-bootimg <boot.img>
        WPO-Linux build-ext2 <source-directory> <size-mb> <new-ext2.img>
        WPO-Linux capture-boot <boot.img> <new-report.json>
        WPO-Linux capture-hwtest <boot.img> <new-report.json>
        WPO-Linux console-exec <shell-command> <end-marker>
        WPO-Linux cmd <command>
        WPO-Linux shell [host] [port]
        WPO-Linux status
        WPO-Linux lock-status
        WPO-Linux unlock [pin]
        WPO-Linux remote <tap|move|click|drag|swipe|type|key|page|cursor|vol|bl ...>
        WPO-Linux screenshot <output.bmp> [scale 1..6]
        WPO-Linux pull <remote-path> <local-file>
        WPO-Linux push <local-file> <remote-path>
        WPO-Linux test-boot <qemu-system-arm> <arm-kernel> <initramfs>

        All commands are implemented in cross-platform .NET 11 C#. capture-boot and capture-hwtest RAM-boot the
        supplied RM-940 boot image over native USB Fastboot and capture the live kernel log and diagnostics over
        USB CDC ACM (/dev/ttyGS0) or USB CDC NCM (172.16.42.1:2323).
        """;

    private static Int32 Main(String[] args) => CommandHost.Run(args, Help, command => command switch
    {
        ["board", String model] => DeviceRegistry.Resolve(model).LinuxBoard,
        ["boards"] => DeviceRegistry.AllDescriptors().Select(d => d.LinuxBoard).ToArray(),
        ["split-pil", String mbnPath, String outDir, String baseName] =>
            QualcommPilSplitter.SplitMbn(mbnPath, outDir, baseName),
        ["initramfs", String busyBox, String destination] => LinuxInitramfs.BuildArm32(busyBox, destination),
        ["initramfs-wpo", String wpoInit, String wpoUi, String destination] =>
            LinuxInitramfs.BuildFirstPartyWpo(wpoInit, wpoUi, destination),
        ["initramfs-wpo", String wpoInit, String wpoUi, String destination, String overlay] =>
            LinuxInitramfs.BuildFirstPartyWpo(wpoInit, wpoUi, destination, overlay),
        ["initramfs-rm940", String busyBox, String modulesTar, String destination] =>
            Rm940Initramfs.Build(busyBox, modulesTar, destination),
        ["initramfs-rm940", String busyBox, String modulesTar, String destination, String profile] =>
            Rm940Initramfs.Build(busyBox, modulesTar, destination, profile),
        ["initramfs-rm940", String busyBox, String modulesTar, String destination, String profile, String overlay] =>
            Rm940Initramfs.Build(busyBox, modulesTar, destination, profile, overlay),
        ["inspect-dtb", String dtbPath] => DeviceTreeBlob.InspectFile(dtbPath),
        ["pack-bootimg", String kernel, String dtb, String initramfs, String destination] =>
            AndroidBootImage.BuildRm940(kernel, dtb, initramfs, destination),
        ["pack-bootimg", String kernel, String dtb, String initramfs, String destination, String cmdline] =>
            AndroidBootImage.BuildRm940(kernel, dtb, initramfs, destination, cmdline),
        ["inspect-bootimg", String bootImage] => AndroidBootImage.Inspect(bootImage),
        ["build-ext2", String srcDir, String mb, String dest] =>
            Ext2ImageBuilder.BuildFromDirectory(srcDir, Int32.Parse(mb, System.Globalization.CultureInfo.InvariantCulture), dest),
        ["capture-boot", String bootImage, String reportJson] =>
            LinuxBootSession.BootAndCapture(bootImage, "/bin/wpo-report", "=== END WPO REPORT ===", reportJson),
        ["capture-hwtest", String bootImage, String reportJson] =>
            LinuxBootSession.BootAndCapture(bootImage, "/bin/wpo-hwtest", "=== END WPO HWTEST ===", reportJson),
        ["console-exec", String shellCmd, String marker] =>
            new { Output = LinuxBootSession.RunConsoleCommand(shellCmd, marker) },
        ["cmd", .. String[] cmdParts] when cmdParts.Length > 0 =>
            LinuxBootSession.RunInteractiveCommand(String.Join(' ', cmdParts)),
        ["shell"] =>
            LinuxBootSession.RunInteractiveUsbTerminal(),
        ["shell", String host] =>
            LinuxBootSession.RunInteractiveUsbTerminal(host),
        ["shell", String host, String portStr] =>
            LinuxBootSession.RunInteractiveUsbTerminal(host, Int32.Parse(portStr, System.Globalization.CultureInfo.InvariantCulture)),
        ["status"] =>
            LinuxBootSession.RunInteractiveCommand("status"),
        ["lock-status"] =>
            LinuxBootSession.RunInteractiveCommand("lock-status"),
        ["unlock"] =>
            LinuxBootSession.UnlockDeviceOverUsb(pin: null),
        ["unlock", String pin] =>
            LinuxBootSession.UnlockDeviceOverUsb(pin),
        ["remote", .. String[] uiParts] when uiParts.Length > 0 =>
            LinuxBootSession.SendRemoteUiCommand(String.Join(' ', uiParts)),
        ["screenshot", String outBmp] =>
            LinuxBootSession.CaptureScreenshot(outBmp, 3),
        ["screenshot", String outBmp, String scaleStr] =>
            LinuxBootSession.CaptureScreenshot(outBmp, Int32.Parse(scaleStr, System.Globalization.CultureInfo.InvariantCulture)),
        ["pull", String remotePath, String localDest] =>
            LinuxBootSession.PullFileOverUsb(remotePath, localDest),
        ["push", String localSrc, String remotePath] =>
            LinuxBootSession.PushFileOverUsb(localSrc, remotePath),
        ["test-boot", String emulator, String kernel, String initramfs] =>
            QemuBoot.TestAsync(emulator, kernel, initramfs).GetAwaiter().GetResult(),
        _ => throw new ArgumentException(Help)
    });
}
