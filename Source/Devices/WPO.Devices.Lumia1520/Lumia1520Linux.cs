using WPO.Core;

namespace WPO.Devices.Lumia1520;

public static class Lumia1520Linux
{
    public static LinuxBoard Board { get; } = new LinuxBoard(Lumia1520Board.Model, Lumia1520Board.FactoryProductCode,
        Lumia1520Board.Platform, "Qualcomm MSM8974", "ARMv7-A", LinuxBootVerified: false,
        [
            new HardwareTarget("Display", "NOKIA_PANEL in the factory DSDT", "Frame, brightness and blank/unblank cycle"),
            new HardwareTarget("Touch", "NOKIA_TOUCH on I2C2 at 0x4B", "Multitouch and interrupt delivery"),
            new HardwareTarget("Wi-Fi", "QCOM242A and the QWLN resources", "Start WCNSS, scan, associate and transfer data"),
            new HardwareTarget("Camera", "CAMP camera controller and front/rear sensor packages", "Identify each sensor and capture a frame"),
            new HardwareTarget("Microphone", "WCD9320 calibration and handset recording routes", "Record and identify individual channels"),
            new HardwareTarget("SIM and modem", "Modem subsystem and Qualcomm broadband interface", "Report absent and present SIM states")
        ]);
}
