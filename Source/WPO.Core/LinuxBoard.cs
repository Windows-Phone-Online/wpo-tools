namespace WPO.Core;

public sealed record HardwareTarget(String Function, String FactoryEvidence, String HardwareTest);

public sealed record LinuxBoard(String Model, String ProductCode, String Platform, String Soc, String Architecture,
    Boolean LinuxBootVerified, IReadOnlyList<HardwareTarget> Targets);
