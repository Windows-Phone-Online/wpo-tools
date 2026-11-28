using System.Text.Json.Serialization;
using WPO.Servicing;

namespace WPO.Boot;

[JsonConverter(typeof(JsonStringEnumConverter<OwnerTransitionEvidence>))]
public enum OwnerTransitionEvidence
{
    Unknown,
    NoPublishedManufacturerProcedureForProfile
}

public sealed record BootPolicySource(String Kind, String? FileName, String? Sha256);

public sealed record BootPolicyReport(BootPolicySource Source, String Mode, String? ObservedModel,
    String? ObservedProductCode, String? ObservedPlatform, String? MatchedProfile,
    BootSecurity? Security, String SecurityEvidence, Boolean? OwnerUnlocked, OwnerTransitionEvidence OwnerUnlock,
    OwnerTransitionEvidence OwnerRelock);
