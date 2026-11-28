using System.Text.Json.Serialization;

namespace WPO.Servicing;

[JsonConverter(typeof(JsonStringEnumConverter<LumiaServiceMode>))]
public enum LumiaServiceMode
{
    [JsonStringEnumMemberName("boot-manager")] BootManager,
    [JsonStringEnumMemberName("flash")] Flash,
    [JsonStringEnumMemberName("phone-info")] PhoneInfo,
    [JsonStringEnumMemberName("normal")] Normal
}

public sealed record ModeRequest(LumiaServiceMode RequestedMode);

public sealed record PrimaryGptSnapshot(String Path, Int32 Bytes, String Sha256, UInt32 Partitions, Int64 DiskBytes);

[JsonDerivedType(typeof(NormalModeInformation))]
[JsonDerivedType(typeof(NokiaServiceInformation))]
[JsonDerivedType(typeof(FfuInformation))]
[JsonDerivedType(typeof(FastbootInformation))]
[JsonDerivedType(typeof(LinuxGadgetInformation))]
public abstract record DeviceInformation(String Mode);

public sealed record DeviceProperty(String Name, String? Value, Int32? DeviceError);

public sealed record NormalModeInformation(IReadOnlyList<DeviceProperty> Properties)
    : DeviceInformation("Normal");

public sealed record BootSecurity(Byte Version, Boolean? SecureFfuEnabled, Boolean? Authenticated,
    Boolean? RdcPresent, Boolean? UefiSecureBootEnabled);

public sealed record ProductIdentity(String Model, String ProductCode, String HardwareId);

public sealed record FirmwareIdentity(String Version, String RootKeySha256);

public sealed record NokiaServiceInformation(Byte ApplicationId, String Application, String Protocol,
    String Implementation, String? Platform, UInt32? TransferBytes, UInt32? WriteBufferBytes,
    UInt32? EmmcSectors, UInt32? SdSectors, UInt16? SecureFfuProtocolMask, IReadOnlyList<String> SubblockIds,
    BootSecurity? Security, ProductIdentity? Product, FirmwareIdentity? Firmware) : DeviceInformation("Nokia service");

public sealed record DiskGeometry(UInt32 TransferBytes, UInt32 SectorBytes, UInt64 LastSector);

public sealed record DiskQuery(String Status, Int32 ReceivedBytes, Int32? WindowsError, DiskGeometry? Geometry);

public sealed record FfuInformation(String Platform, Int32 ProtocolVersion, Boolean FastFlash,
    Boolean CompatibilityFastFlash, Byte BulkIn, Byte BulkOut, IReadOnlyDictionary<String, Boolean> AdvertisedCommands,
    DiskQuery DiskInfo) : DeviceInformation("Microsoft FFU");

public sealed record FastbootInformation(String HardwareId, IReadOnlyList<String> UsbFunctions)
    : DeviceInformation("Fastboot");

public sealed record LinuxGadgetInformation(String HardwareId, IReadOnlyList<String> UsbFunctions)
    : DeviceInformation("Linux gadget");
