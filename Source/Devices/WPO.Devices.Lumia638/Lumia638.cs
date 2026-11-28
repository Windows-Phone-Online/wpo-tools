using WPO.Core;

namespace WPO.Devices.Lumia638;

public sealed class Lumia638Module : IDeviceModule
{
    public static Lumia638Module Instance { get; } = new Lumia638Module();

    public static LinuxBoard Board { get; } = new LinuxBoard(
        "RM-1010",
        "059V835",
        "Nokia.MSM8926.P6171",
        "Qualcomm MSM8926",
        "ARMv7-A",
        LinuxBootVerified: false,
        [
            new HardwareTarget("Display", "FWVGA 480x854 MIPI DSI continuous-splash framebuffer", "Frame, backlight and blank/unblank cycle"),
            new HardwareTarget("Touch", "Synaptics RMI4 I2C capacitive touch", "Multitouch and interrupt delivery"),
            new HardwareTarget("Wi-Fi", "Qualcomm WCN3620 PRONTO / WCNSS PIL", "Start WCNSS, scan and associate"),
            new HardwareTarget("Storage", "8 GB internal eMMC user area (27 GPT partitions)", "Full raw eMMC backup before Data ext2 flash")
        ]);

    public static DeviceDescriptor Profile { get; } = new DeviceDescriptor(
        "Nokia Lumia 638",
        "RM-1010",
        "moneypenny",
        "059V835",
        "Nokia.MSM8926.P6171",
        "RM-1010_cmc_cn_1003",
        "Qualcomm MSM8926",
        "ARMv7-A",
        BootSecuritySpec.LumiaSpecB,
        "01061.00062.14216.44001",
        "62206299E5A05949DE3E4608599055B1E886FB6BBF2A4BDB12A501579C734DAE",
        0x0FF00000U,
        ["DPP", "PLAT", "EFIESP", "MainOS", "Data"],
        Board);

    public DeviceDescriptor Descriptor => Profile;
}
