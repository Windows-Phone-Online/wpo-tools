using WPO.Core;

namespace WPO.Devices.Lumia520;

public sealed class Lumia520Module : IDeviceModule
{
    public static Lumia520Module Instance { get; } = new Lumia520Module();

    public static LinuxBoard Board { get; } = new LinuxBoard(
        "RM-914",
        "059S0P5",
        "Nokia.MSM8227.P6036",
        "Qualcomm MSM8227",
        "ARMv7-A",
        LinuxBootVerified: false,
        [
            new HardwareTarget("Display", "WVGA 480x800 MIPI DSI framebuffer", "Frame, backlight and blank/unblank cycle"),
            new HardwareTarget("Touch", "Synaptics RMI4 capacitive touch controller", "Multitouch and interrupt delivery"),
            new HardwareTarget("Wi-Fi", "Qualcomm WCN3620 integrated WLAN", "Start WCNSS, scan and associate"),
            new HardwareTarget("Storage", "4 GB internal eMMC user area (28 GPT partitions)", "Full raw eMMC backup before Data ext2 flash")
        ]);

    public static DeviceDescriptor Profile { get; } = new DeviceDescriptor(
        "Nokia Lumia 520",
        "RM-914",
        "fame",
        "059S0P5",
        "Nokia.MSM8227.P6036",
        "RM-914_eu_euro1_352",
        "Qualcomm MSM8227",
        "ARMv7-A",
        BootSecuritySpec.LumiaSpecA,
        "1030.6408.1309.0001",
        "86C26E83EC0C2C6C6A586ACF3DAE41060C5C446AD4D8D39E1A99E011516CA844",
        0x88E00000U,
        ["DPP", "PLAT", "EFIESP", "MainOS", "Data"],
        Board);

    public DeviceDescriptor Descriptor => Profile;
}
