using WPO.Core;
using WPO.Devices.Lumia1520;
using WPO.Devices.Lumia520;
using WPO.Devices.Lumia638;

namespace WPO.Servicing;

public static class DeviceRegistry
{
    public static IReadOnlyList<IDeviceModule> Modules { get; } =
    [
        Lumia1520Module.Instance,
        Lumia520Module.Instance,
        Lumia638Module.Instance
    ];

    public static DeviceDescriptor[] AllDescriptors() =>
        Modules.Select(module => module.Descriptor).ToArray();

    public static DeviceDescriptor Resolve(String modelOrCodename)
    {
        IDeviceModule? match = Modules.FirstOrDefault(module =>
            String.Equals(module.Descriptor.Model, modelOrCodename, StringComparison.OrdinalIgnoreCase) ||
            String.Equals(module.Descriptor.Codename, modelOrCodename, StringComparison.OrdinalIgnoreCase));
        if (match == null)
        {
            String known = String.Join(", ", Modules.Select(m => $"{m.Descriptor.Model} ({m.Descriptor.Name})"));
            throw new ArgumentException($"Unsupported Windows Phone model '{modelOrCodename}'. Registered devices: {known}.");
        }
        return match.Descriptor;
    }

    public static DeviceProfile ToServiceProfile(DeviceDescriptor descriptor) =>
        new DeviceProfile(
            descriptor.Name,
            descriptor.Model,
            descriptor.Platform,
            descriptor.ProductCode,
            descriptor.ManufacturerModel,
            descriptor.StockSoftwareVersion,
            descriptor.StockFfuSha256);
}
