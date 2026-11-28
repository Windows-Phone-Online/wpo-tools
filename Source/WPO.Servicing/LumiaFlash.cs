using System.Runtime.Versioning;
using WPO.Windows;

namespace WPO.Servicing;

public sealed record StockCompatibility(ProductIdentity Product, String Connection, String Platform,
    String PackageSha256, Boolean RootKeyMatched, Boolean ProgrammingSkipped);

public sealed record StockInstallation(String ManufacturerModel, String ProductCode, String SoftwareVersion);

public static class LumiaFlash
{
    public static StockCompatibility Check(String tool, String image)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("The stock compatibility check requires Microsoft THOR2 on Windows.");
        }

        using DeviceSession session = DeviceSession.Open();
        StockCheck check = RecoveryTool.CheckStock(tool, image, GetPackage());
        ProductIdentity identity = new ProductIdentity(check.Product.Model, check.Product.ProductCode, check.Product.HardwareId);
        return new StockCompatibility(identity, check.Connection, check.Platform, check.PackageSha256,
            check.RootKeyMatched, check.ProgrammingSkipped);
    }

    public static StockInstallation Restore(String tool, String image, String newLog, Boolean eraseUserData)
    {
        if (!eraseUserData)
        {
            throw new ArgumentException("A stock restore requires explicit consent to erase user data.", nameof(eraseUserData));
        }
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("Stock firmware restoration requires Microsoft THOR2 on Windows.");
        }

        using DeviceSession session = DeviceSession.Open();
        return Describe(RecoveryTool.RestoreStock(tool, image, GetPackage(), newLog));
    }

    public static StockInstallation VerifyInstalled()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("Verifying the installed Lumia firmware currently requires Windows.");
        }

        using DeviceSession session = DeviceSession.Open();
        return Describe(RecoveryTool.VerifyInstalled(GetPackage()));
    }

    [SupportedOSPlatform("windows")]
    private static StockPackage GetPackage()
    {
        DeviceProfile profile = LumiaDevice.Profile;
        return new StockPackage(profile.StockFfuSha256, profile.Platform, profile.Model, profile.ProductCode,
            profile.ManufacturerModel, profile.SoftwareVersion);
    }

    [SupportedOSPlatform("windows")]
    private static StockInstallation Describe(InstalledSoftware software)
    {
        return new StockInstallation(software.ManufacturerModel, software.ProductCode, software.SoftwareVersion);
    }
}
