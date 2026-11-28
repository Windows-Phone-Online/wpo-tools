using System.Text.Json.Serialization;
using WPO.Windows;

namespace WPO.Servicing;

public sealed record UefiObservation([property: JsonIgnore] String ServiceLog, StockInstallation? NormalSoftware);

public static class LumiaUefi
{
    public static UefiObservation ReadSecurity(String tool)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Reading live Lumia UEFI policy requires Microsoft THOR2 on Windows.");

        using DeviceSession session = DeviceSession.Open();
        DeviceProfile profile = LumiaDevice.Profile;
        UefiSecurityRead observation = RecoveryTool.ReadUefiSecurity(tool, profile.ManufacturerModel, profile.ProductCode, profile.Platform);
        InstalledSoftware? normal = observation.NormalSoftware;
        return new UefiObservation(observation.Log, normal == null ? null :
            new StockInstallation(normal.ManufacturerModel, normal.ProductCode, normal.SoftwareVersion));
    }
}
