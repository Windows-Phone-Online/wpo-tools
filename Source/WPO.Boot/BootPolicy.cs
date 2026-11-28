using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using WPO.Servicing;

namespace WPO.Boot;

public static class BootPolicy
{
    private sealed record SavedService(Byte ApplicationId, String Application, String Protocol,
        String Implementation, String? Platform, String[] SubblockIds, BootSecurity? Security = null,
        ProductIdentity? Product = null);

    private sealed record SavedBackup(String Program, String Model, String ProductCode, BootSecurity FlashAppSecurity);

    private static readonly JsonSerializerOptions Input = new JsonSerializerOptions
    {
        RespectRequiredConstructorParameters = true,
        RespectNullableAnnotations = true,
        AllowDuplicateProperties = false
    };

    public static BootPolicyReport ReadCurrent()
    {
        BootPolicySource source = new BootPolicySource("Live USB", null, null);
        return Describe(LumiaDevice.Inspect(), source);
    }

    public static BootPolicyReport ReadObservation(String path)
    {
        using FileStream stream = File.OpenRead(path);
        using SHA256 digest = SHA256.Create();
        using CryptoStream bytes = new CryptoStream(stream, digest, CryptoStreamMode.Read);
        using StreamReader input = new StreamReader(bytes, new UTF8Encoding(false, true), detectEncodingFromByteOrderMarks: true);
        using JsonDocument json = ReadObject(input);
        JsonElement root = json.RootElement;
        BootPolicySource source = new BootPolicySource("Saved JSON", Path.GetFileName(path),
            Convert.ToHexString(digest.Hash ?? throw new IOException("The observation digest could not be completed.")));

        if (root.TryGetProperty("Program", out JsonElement program) && program.ValueEquals("WPO-Backup live"))
        {
            SavedBackup backup = Read<SavedBackup>(root);
            if (String.IsNullOrWhiteSpace(backup.Model) || String.IsNullOrWhiteSpace(backup.ProductCode))
                throw new InvalidDataException("Missing backup observation identity.");
            return Report(source, "Flash App", backup.Model, backup.ProductCode, null, backup.FlashAppSecurity,
                "The backup recorded the handset's decoded Flash App security fields.");
        }

        if (root.TryGetProperty("ApplicationId", out JsonElement _))
        {
            SavedService service = Read<SavedService>(root);
            if (root.TryGetProperty("Mode", out JsonElement mode) && !mode.ValueEquals("Nokia service"))
                throw new InvalidDataException("The reported mode disagrees with the Nokia application.");
            if (!Version.TryParse(service.Protocol, out Version? _) || !Version.TryParse(service.Implementation, out Version? _))
                throw new InvalidDataException("Expected Nokia service protocol and implementation versions.");
            return ServiceReport(source, service.ApplicationId, service.Application, service.Platform,
                service.SubblockIds, service.Security, service.Product);
        }

        if (root.TryGetProperty("Mode", out JsonElement savedMode))
        {
            if (savedMode.ValueEquals("Normal")) return Describe(Read<NormalModeInformation>(root), source);
            if (savedMode.ValueEquals("Microsoft FFU")) return Describe(Read<FfuInformation>(root), source);
        }
        throw new InvalidDataException("Expected WPO-Device info, a Nokia service observation or WPO-Backup live evidence.");
    }

    private static JsonDocument ReadObject(TextReader input)
    {
        try
        {
            while (input.Peek() is ' ' or '\n' or '\r' or '\t') input.Read();
            if (input.Peek() != '{') throw new InvalidDataException("Expected a saved Lumia observation object.");
            return JsonDocument.Parse(input.ReadToEnd(), new JsonDocumentOptions { AllowDuplicateProperties = false });
        }
        catch (DecoderFallbackException error)
        {
            throw new InvalidDataException("Expected a text file containing a saved Lumia observation.", error);
        }
    }

    private static T Read<T>(JsonElement root) where T : class =>
        root.Deserialize<T>(Input) ?? throw new InvalidDataException("Missing observation data.");

    private static BootPolicyReport Describe(DeviceInformation information, BootPolicySource source)
    {
        switch (information)
        {
            case NormalModeInformation normal:
                String? Property(String name) => normal.Properties.SingleOrDefault(property =>
                    property.Name == name && property.DeviceError == null)?.Value;
                return Report(source, normal.Mode, Property("ManufacturerModelName"), Property("ProductCode"),
                    null, null, "The normal-mode interface reports device identity. Boot policy flags are unknown.");
            case NokiaServiceInformation service:
                return ServiceReport(source, service.ApplicationId, service.Application, service.Platform,
                    service.SubblockIds, service.Security, service.Product);
            case FfuInformation ffu:
                return Report(source, ffu.Mode, null, null, ffu.Platform, null,
                    "The Microsoft FFU interface reports the platform. Boot policy flags are unknown.");
            default:
                throw new InvalidDataException("Unknown Lumia observation type.");
        }
    }

    private static BootPolicyReport ServiceReport(BootPolicySource source, Byte id, String application, String? platform,
        IReadOnlyList<String> subblocks, BootSecurity? security, ProductIdentity? product)
    {
        String expected = id switch { 1 => "Boot Manager", 2 => "Flash App", 3 => "Phone Info", _ => "Unknown" };
        if (application != expected) throw new InvalidDataException("The service application ID and name disagree.");
        Int32 count = subblocks.Count(block => String.Equals(block, "0x0F", StringComparison.OrdinalIgnoreCase));
        if (count > 1 || (security != null && count != 1))
            throw new InvalidDataException("The security data and Nokia subblock list disagree.");
        String evidence = security != null ? "The Nokia service application supplied the security subblock." :
            count == 1 ? "The subblock list includes security. This observation has no decoded flag values." :
            "The service application did not report a security subblock. Boot policy flags are unknown.";
        return Report(source, application, product?.Model, product?.ProductCode, platform, security, evidence);
    }

    private static BootPolicyReport Report(BootPolicySource source, String mode, String? model, String? product,
        String? platform, BootSecurity? security, String evidence)
    {
        if (security is { Version: not 3 })
        {
            if (security.SecureFfuEnabled.HasValue || security.Authenticated.HasValue ||
                security.RdcPresent.HasValue || security.UefiSecureBootEnabled.HasValue)
                throw new InvalidDataException("Decoded flags require a supported security subblock version.");
            evidence = $"Security subblock version {security.Version} was observed. Its flags are unknown.";
        }
        DeviceProfile profile = LumiaDevice.Profile;
        Boolean matchingModel = model == profile.Model || model == profile.ManufacturerModel;
        Boolean matches = (matchingModel || platform == profile.Platform) && (model == null || matchingModel)
            && (platform == null || platform == profile.Platform) && (product == null || product == profile.ProductCode);
        OwnerTransitionEvidence procedures = matches ? OwnerTransitionEvidence.NoPublishedManufacturerProcedureForProfile :
            OwnerTransitionEvidence.Unknown;
        return new BootPolicyReport(source, mode, model, product, platform, matches ? profile.Model : null,
            security, evidence, null, procedures, procedures);
    }
}
