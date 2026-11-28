using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using WPO.Servicing;

namespace WPO.Boot;

[JsonConverter(typeof(JsonStringEnumConverter<UefiVariableState>))]
public enum UefiVariableState
{
    Production,
    RnD,
    Unsecure,
    Undefined,
    [JsonStringEnumMemberName("Production Unlocked")] ProductionUnlocked,
    Invalid
}

public sealed record UefiVariables(UefiVariableState PK, UefiVariableState KEK,
    [property: JsonPropertyName("db")] UefiVariableState AllowedSignatures,
    [property: JsonPropertyName("dbx")] UefiVariableState ForbiddenSignatures,
    UefiVariableState CurrentPolicy);

public sealed record UefiPolicyReport(BootPolicySource Source, String Platform, Boolean? PlatformSecureBootEnabled,
    Boolean? UefiSecureBootEnabled, UefiVariables Variables, StockInstallation? VerifiedNormalSoftware);

public static partial class UefiPolicy
{
    // THOR2 1.8.2.18 emits fixed English labels, including platform information at D_ERR severity.
    [GeneratedRegex(@"^\[\d{2}:\d{2}:\d{2}\.\d{3}\] D_(?:MSG|ERR) : (.*)$", RegexOptions.CultureInvariant)]
    private static partial Regex LogLine();

    private static readonly String[] Labels =
    [
        "The state of public Platform Key (PK) UEFI variable:",
        "The state of Key Exchange Key Signature Database (KEK) UEFI variable:",
        "The state of Signature Database (db) UEFI variable:",
        "The state of Forbidden Certificates Database (dbx) UEFI variable:",
        "The state of Secure Boot Policy (CurrentPolicy) UEFI variable:"
    ];

    public static UefiPolicyReport ReadCurrent(String tool)
    {
        UefiObservation observation = LumiaUefi.ReadSecurity(tool);
        UefiPolicyReport report = Parse(observation.ServiceLog, new BootPolicySource("Live Microsoft THOR2", null, null), observation.NormalSoftware);
        if (report.Platform != LumiaDevice.Profile.Platform) throw new InvalidDataException("THOR2 reported a different platform.");
        return report;
    }

    public static UefiPolicyReport ReadLog(String path)
    {
        using FileStream stream = File.OpenRead(path);
        using SHA256 digest = SHA256.Create();
        using CryptoStream bytes = new CryptoStream(stream, digest, CryptoStreamMode.Read);
        using StreamReader reader = new StreamReader(bytes, new UTF8Encoding(false, true), detectEncodingFromByteOrderMarks: true);
        String log = reader.ReadToEnd();
        String hash = Convert.ToHexString(digest.Hash ?? throw new IOException("Could not complete log digest."));
        return Parse(log, new BootPolicySource("Saved Microsoft THOR2 log", Path.GetFileName(path), hash), null);
    }

    private static UefiPolicyReport Parse(String log, BootPolicySource source, StockInstallation? software)
    {
        List<String> messages = [];
        using StringReader lines = new StringReader(log);
        while (lines.ReadLine() is String line)
        {
            Match match = LogLine().Match(line);
            if (match.Success) messages.Add(match.Groups[1].Value.TrimEnd());
        }

        const String header = "-- UEFI Secure Boot Info --";
        Int32 start = messages.IndexOf(header);
        Int32 end = start + 1 + Labels.Length * 2;
        if (messages.Count == 0 || messages[0] != "THOR2 1.8.2.18" || start < 0 || start != messages.LastIndexOf(header)
            || end >= messages.Count || messages[end] != "Exited with success" || end != messages.Count - 1)
            throw new InvalidDataException("Expected one complete successful UEFI policy query from English THOR2 1.8.2.18.");

        const String platformPrefix = "PlatformInfo is ";
        String[] platforms = messages.Where(message => message.StartsWith(platformPrefix, StringComparison.Ordinal)).ToArray();
        if (platforms.Length != 1 || platforms[0].Length <= platformPrefix.Length)
            throw new InvalidDataException("Missing or ambiguous THOR2 platform identification.");
        String platform = platforms[0][platformPrefix.Length..];
        if (platform.Length > 128 || platform.Any(character => !Char.IsAsciiLetterOrDigit(character) && character is not ('.' or '_' or '-')))
            throw new InvalidDataException("Unexpected characters in the THOR2 platform identification.");

        UefiVariableState[] values = new UefiVariableState[Labels.Length];
        for (Int32 index = 0; index < Labels.Length; index++)
        {
            Int32 field = start + 1 + 2 * index;
            if (messages[field] != Labels[index]) throw new InvalidDataException("Unexpected UEFI variable label or ordering.");
            values[index] = messages[field + 1] switch
            {
                "Production" => UefiVariableState.Production,
                "RnD" => UefiVariableState.RnD,
                "Unsecure" => UefiVariableState.Unsecure,
                "Undefined" => UefiVariableState.Undefined,
                "Production Unlocked" => UefiVariableState.ProductionUnlocked,
                "Invalid" => UefiVariableState.Invalid,
                _ => throw new InvalidDataException("Unrecognized THOR2 UEFI variable state.")
            };
        }
        return new UefiPolicyReport(source, platform, ReadFlag(messages, "Platform secure boot"), ReadFlag(messages, "UEFI secure boot"),
            new UefiVariables(values[0], values[1], values[2], values[3], values[4]), software);
    }

    private static Boolean? ReadFlag(List<String> messages, String name) =>
        (messages.Contains(name + " enabled"), messages.Contains(name + " disabled")) switch
        {
            (true, false) => true,
            (false, true) => false,
            (false, false) => null,
            _ => throw new InvalidDataException("Contradictory secure boot flag values in the THOR2 log.")
        };
}
