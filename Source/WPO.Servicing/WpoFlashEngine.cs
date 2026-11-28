using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using WPO.Core;

namespace WPO.Servicing;

public sealed record WpoFlashDeviceReport(
    String Transport,
    String Mode,
    String? Application,
    String? ProtocolVersion,
    String? ImplementationVersion,
    String? PlatformId,
    String? Model,
    String? ProductCode,
    String? HardwareId,
    String? FirmwareVersion,
    String? RootKeySha256,
    UInt32? EmmcSectors,
    UInt64? EmmcBytes,
    UInt32? TransferSizeBytes,
    UInt32? WriteBufferSizeBytes,
    String? SecureFfuProtocols,
    NokiaBatteryCharge? Battery,
    NokiaUefiSecurityInfo? Security,
    Dictionary<String, String>? ExtraFields);

public sealed record WpoFlashModeSwitchReport(
    String PreviousTransport,
    String RequestedMode,
    String ResultingMode);

public sealed record WpoGptReadReport(
    String OutputPath,
    Int32 Bytes,
    String Sha256,
    UInt32 PartitionCount,
    Int64 DiskBytes);

public sealed record WpoFfuCheckReport(
    String FfuPath,
    String FfuSha256,
    String FfuPlatformId,
    String DevicePlatformId,
    String? DeviceModel,
    String? DeviceProductCode,
    String? DeviceFirmwareVersion,
    String? DeviceRootKeySha256,
    Int32 ChunkBytes,
    Int64 TotalPayloadChunks,
    String SelectedProtocol,
    Boolean SignatureVerified,
    Boolean DryRunHeaderAccepted);

public sealed record WpoFfuFlashReport(
    String FfuPath,
    String FfuSha256,
    String DevicePlatformId,
    String ProtocolUsed,
    Int64 ChunksWritten,
    Int64 BytesWritten,
    String[] RamBackedUpPartitions,
    Boolean RebootSent);

public sealed record WpoPartitionFlashReport(
    String Backend,
    String PartitionName,
    String ImagePath,
    Int64 BytesWritten,
    String ImageSha256,
    UInt64 FirstSector,
    Boolean RebootSent);

public sealed record WpoPartitionEraseReport(
    String PartitionName,
    Boolean Erased);

/// <summary>
/// First-party, cross-platform, multi-device Windows Phone flashing engine.
/// Operates directly over <see cref="IBulkUsbChannel"/> (Windows inbox WinUSB / Linux usbdevfs)
/// with zero third-party flashing tools (no THOR2, no WPInternals).
/// </summary>
public static class WpoFlashEngine
{
    private static readonly HashSet<String> ProtectedPartitions = new HashSet<String>(StringComparer.OrdinalIgnoreCase)
    {
        "SBL1",
        "BACKUP_SBL1",
        "TZ",
        "BACKUP_TZ",
        "RPM",
        "BACKUP_RPM",
        "WINSECAPP",
        "BACKUP_WINSECAPP",
        "UEFI",
        "BACKUP_UEFI",
        "DPP",
        "MODEM_FSG",
        "MODEM_FS1",
        "MODEM_FS2",
        "MODEM_FSC",
        "SSD",
        "BACKUP_BS_NV",
        "DDR",
        "DBI"
    };

    private static readonly String[] ProvisioningRamBackupOrder =
    [
        "MODEM_FSG",
        "MODEM_FS1",
        "MODEM_FS2",
        "SSD",
        "DPP"
    ];

    public static Boolean IsProtectedPartition(String partitionName) =>
        ProtectedPartitions.Contains(partitionName.Trim());

    public static WpoFlashDeviceReport InspectConnected()
    {
        IBulkUsbChannel? wpoChannel = CrossPlatformUsb.TryOpenWpoBootloader();
        if (wpoChannel != null)
        {
            using (wpoChannel)
            {
                return InspectWpoBootloader(wpoChannel);
            }
        }

        IBulkUsbChannel? nokiaService = CrossPlatformUsb.TryOpenNokiaService();
        if (nokiaService != null)
        {
            using NokiaUefiProtocol protocol = new NokiaUefiProtocol(nokiaService, ownsChannel: true);
            return InspectNokiaUefi(protocol);
        }

        IBulkUsbChannel? msFfu = CrossPlatformUsb.TryOpenMicrosoftFfu();
        if (msFfu != null)
        {
            using (msFfu)
            {
                return InspectMicrosoftSimpleIoFfu(msFfu);
            }
        }

        IBulkUsbChannel? nokiaNormal = CrossPlatformUsb.TryOpenNokiaNormal();
        if (nokiaNormal != null)
        {
            using (nokiaNormal)
            {
                return new WpoFlashDeviceReport(
                    Transport: "Nokia/Microsoft Normal OS (0421:0661 / 045E:0A00)",
                    Mode: "normal",
                    Application: "Windows Phone Normal OS",
                    ProtocolVersion: "JSON-RPC 2.0",
                    ImplementationVersion: null,
                    PlatformId: null,
                    Model: null,
                    ProductCode: null,
                    HardwareId: null,
                    FirmwareVersion: null,
                    RootKeySha256: null,
                    EmmcSectors: null,
                    EmmcBytes: null,
                    TransferSizeBytes: null,
                    WriteBufferSizeBytes: null,
                    SecureFfuProtocols: null,
                    Battery: null,
                    Security: null,
                    ExtraFields: null);
            }
        }

        throw new IOException("No supported Windows Phone USB interface (WPO-Bootloader 1209:5750, Lumia UEFI 0421:0714/045E:0A02, Microsoft FFU 045E:062A, or Normal OS) is connected.");
    }

    public static WpoFlashDeviceReport InspectNokiaUefi(NokiaUefiProtocol protocol)
    {
        ArgumentNullException.ThrowIfNull(protocol);
        protocol.SetTimeout(5000);
        NokiaUefiVersionInfo version = protocol.ReadVersion();

        String? model = null;
        String? productCode = null;
        String? hardwareId = null;
        String? firmwareVersion = null;
        String? rootKeySha256 = null;
        NokiaBatteryCharge? battery = null;

        if (version.Application == NokiaUefiApplication.PhoneInfoApp)
        {
            model = protocol.ReadPhoneInfoVariable("TYPE");
            productCode = protocol.ReadPhoneInfoVariable("CTR");
            hardwareId = protocol.ReadPhoneInfoVariable("HWID");
        }
        else if (version.Application == NokiaUefiApplication.FlashApp)
        {
            firmwareVersion = protocol.ReadStringParameter("FVER");
            Byte[]? rkh = protocol.ReadParameter("RRKH");
            if (rkh != null && rkh.Length > 0)
            {
                rootKeySha256 = Convert.ToHexString(rkh);
            }
            battery = protocol.ReadBatteryCharge();
        }

        UInt64? emmcBytes = version.EmmcSectors.HasValue ? (UInt64)version.EmmcSectors.Value * 512UL : null;
        return new WpoFlashDeviceReport(
            Transport: "Nokia UEFI Service (0421:0714)",
            Mode: version.Application switch
            {
                NokiaUefiApplication.BootManager => "boot-manager",
                NokiaUefiApplication.FlashApp => "flash",
                NokiaUefiApplication.PhoneInfoApp => "phone-info",
                _ => "unknown"
            },
            Application: version.ApplicationName,
            ProtocolVersion: $"{version.ProtocolMajor}.{version.ProtocolMinor}",
            ImplementationVersion: $"{version.ImplementationMajor}.{version.ImplementationMinor}",
            PlatformId: version.PlatformId,
            Model: model,
            ProductCode: productCode,
            HardwareId: hardwareId,
            FirmwareVersion: firmwareVersion,
            RootKeySha256: rootKeySha256,
            EmmcSectors: version.EmmcSectors,
            EmmcBytes: emmcBytes,
            TransferSizeBytes: version.TransferSizeBytes,
            WriteBufferSizeBytes: version.WriteBufferSizeBytes,
            SecureFfuProtocols: version.SecureFfuProtocolMask.ToString(),
            Battery: battery,
            Security: version.Security,
            ExtraFields: null);
    }

    public static WpoFlashModeSwitchReport SwitchMode(String targetMode)
    {
        String normalized = targetMode.Trim().ToLowerInvariant();
        if (normalized is not ("boot-manager" or "flash" or "phone-info" or "normal" or "reboot" or "shutdown"))
        {
            throw new ArgumentException("Target mode must be one of: boot-manager, flash, phone-info, normal, reboot, shutdown.", nameof(targetMode));
        }

        IBulkUsbChannel? wpoChannel = CrossPlatformUsb.TryOpenWpoBootloader();
        if (wpoChannel != null)
        {
            using (wpoChannel)
            {
                if (normalized is "reboot" or "normal")
                {
                    wpoChannel.SetTimeout(5000);
                    wpoChannel.Send("REBOOT"u8);
                    return new WpoFlashModeSwitchReport("WPO-Bootloader (1209:5750)", normalized, "rebooting");
                }
                throw new InvalidOperationException($"WPO-Bootloader (1209:5750) only supports 'reboot' or 'normal'; requested '{normalized}'.");
            }
        }

        IBulkUsbChannel? normalChannel = CrossPlatformUsb.TryOpenNokiaNormal();
        if (normalChannel != null)
        {
            using (normalChannel)
            {
                if (normalized is "normal")
                {
                    return new WpoFlashModeSwitchReport("Nokia Normal OS (0421:0661)", normalized, "normal");
                }
                if (normalized is "shutdown")
                {
                    throw new NotSupportedException("Shutdown is only supported from Nokia UEFI service modes.");
                }

                String deviceMode = normalized is "reboot" or "boot-manager" ? "Normal" : "Flash";
                NokiaUefiProtocol.RequestNormalOsModeSwitch(normalChannel, deviceMode);
            }

            if (normalized is "reboot")
            {
                return new WpoFlashModeSwitchReport("Nokia Normal OS (0421:0661)", normalized, "rebooting");
            }

            NokiaUefiProtocol arrived = WaitForNokiaService(TimeSpan.FromSeconds(45));
            try
            {
                return EnsureNokiaUefiMode(ref arrived, normalized, "Lumia Normal OS (0421:0661 / 045E:0A00)", allowUsbReopen: true);
            }
            finally
            {
                arrived.Dispose();
            }
        }

        IBulkUsbChannel? msFfuChannel = CrossPlatformUsb.TryOpenMicrosoftFfu();
        if (msFfuChannel != null)
        {
            using (msFfuChannel)
            {
                if (normalized is "reboot" or "normal")
                {
                    msFfuChannel.SetTimeout(5000);
                    msFfuChannel.Send([0x0A]);
                    return new WpoFlashModeSwitchReport("Microsoft FFU SimpleIO (045E:062A)", normalized, "rebooting");
                }
                throw new InvalidOperationException($"Microsoft FFU SimpleIO (045E:062A) only supports 'reboot' or 'normal'; requested '{normalized}'.");
            }
        }

        IBulkUsbChannel? serviceChannel = CrossPlatformUsb.TryOpenNokiaService();
        if (serviceChannel != null)
        {
            NokiaUefiProtocol protocol = new NokiaUefiProtocol(serviceChannel, ownsChannel: true);
            try
            {
                return EnsureNokiaUefiMode(ref protocol, normalized, "Lumia UEFI Service (0421:0714 / 045E:0A02)", allowUsbReopen: true);
            }
            finally
            {
                protocol.Dispose();
            }
        }

        throw new IOException("No connected Nokia/WPO device found for mode switching.");
    }

    public static WpoGptReadReport ReadGpt(String outputPath)
    {
        String fullOut = Path.GetFullPath(outputPath);
        if (File.Exists(fullOut) || Directory.Exists(fullOut))
        {
            throw new IOException($"Output path already exists: {fullOut}");
        }

        using IBulkUsbChannel channel = CrossPlatformUsb.TryOpenNokiaService()
            ?? throw new IOException("Connect the handset in Nokia Boot Manager or Flash App (0421:0714) to read GPT.");
        using NokiaUefiProtocol protocol = new NokiaUefiProtocol(channel, ownsChannel: true);
        return ReadGpt(protocol, fullOut);
    }

    public static WpoGptReadReport ReadGpt(NokiaUefiProtocol protocol, String fullOut)
    {
        ArgumentNullException.ThrowIfNull(protocol);
        protocol.SetTimeout(10000);
        NokiaUefiVersionInfo initial = protocol.ReadVersion();
        Boolean switchedToBootMgr = false;

        if (initial.Application != NokiaUefiApplication.BootManager &&
            (initial.Security == null || initial.Security.IsBootloaderSecure))
        {
            protocol.SwitchToBootManagerContext();
            switchedToBootMgr = true;
        }

        Byte[] firstSnapshot;
        Byte[] secondSnapshot;
        try
        {
            firstSnapshot = protocol.ReadPrimaryGptSnapshot();
            secondSnapshot = protocol.ReadPrimaryGptSnapshot();
        }
        finally
        {
            if (switchedToBootMgr)
            {
                if (initial.Application == NokiaUefiApplication.FlashApp)
                {
                    SwitchBootManagerToFlashApp(protocol);
                }
                else if (initial.Application == NokiaUefiApplication.PhoneInfoApp)
                {
                    protocol.SwitchToPhoneInfoContext();
                }
            }
        }

        if (!firstSnapshot.AsSpan().SequenceEqual(secondSnapshot))
        {
            throw new IOException("Two consecutive NOKT GPT reads returned different bytes.");
        }

        PartitionTable table = PartitionTable.ReadPrimarySnapshot(firstSnapshot);
        Byte[] digest = SHA256.HashData(firstSnapshot);
        String? parentDir = Path.GetDirectoryName(fullOut);
        if (!String.IsNullOrEmpty(parentDir))
        {
            Directory.CreateDirectory(parentDir);
        }

        String temp = fullOut + "." + Guid.NewGuid().ToString("N") + ".partial";
        try
        {
            using (FileStream fs = new FileStream(temp, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None))
            {
                fs.Write(firstSnapshot);
                fs.Flush(flushToDisk: true);
                fs.Position = 0;
                if (!SHA256.HashData(fs).AsSpan().SequenceEqual(digest))
                {
                    throw new IOException("Written GPT file SHA-256 verification failed.");
                }
            }
            File.Move(temp, fullOut);
        }
        finally
        {
            if (File.Exists(temp))
            {
                File.Delete(temp);
            }
        }

        return new WpoGptReadReport(
            fullOut,
            firstSnapshot.Length,
            Convert.ToHexString(digest),
            checked((UInt32)table.Partitions.Length),
            table.Length);
    }

    public static WpoFfuCheckReport CheckFfu(String ffuPath)
    {
        String fullFfu = Path.GetFullPath(ffuPath);
        FactoryImageReport crypto = FactoryImage.Inspect(fullFfu);
        FfuPackageHeaders headers = FfuPackageHeaders.Read(fullFfu);

        IBulkUsbChannel channel = CrossPlatformUsb.TryOpenNokiaService()
            ?? throw new IOException("Connect the handset in Lumia Boot Manager or Flash App (0421:0714 / 045E:0A02) to verify FFU compatibility.");
        NokiaUefiProtocol protocol = new NokiaUefiProtocol(channel, ownsChannel: true);
        try
        {
            _ = EnsureFlashAppReady(ref protocol, allowUsbReopen: true);
            return CheckFfu(protocol, crypto, headers);
        }
        finally
        {
            protocol.Dispose();
        }
    }

    public static WpoFfuCheckReport CheckFfu(
        NokiaUefiProtocol protocol,
        FactoryImageReport cryptoReport,
        FfuPackageHeaders headers)
    {
        ArgumentNullException.ThrowIfNull(protocol);
        ArgumentNullException.ThrowIfNull(cryptoReport);
        ArgumentNullException.ThrowIfNull(headers);

        protocol.SetTimeout(15000);
        NokiaUefiVersionInfo flashInfo = EnsureFlashAppReady(protocol);

        String? model = null;
        String? productCode = null;
        try
        {
            protocol.SwitchToPhoneInfoContext();
            model = protocol.ReadPhoneInfoVariable("TYPE");
            productCode = protocol.ReadPhoneInfoVariable("CTR");
            protocol.SwitchToFlashAppFromPhoneInfo();
            flashInfo = protocol.ReadVersion();
        }
        catch (NotSupportedException)
        {
            // Older BootMgr/FlashApp v1 devices may not support runtime PhoneInfo switching.
        }

        String? firmwareVersion = protocol.ReadStringParameter("FVER");
        Byte[]? rkhBytes = protocol.ReadParameter("RRKH");
        String? rkhHex = rkhBytes != null && rkhBytes.Length > 0 ? Convert.ToHexString(rkhBytes) : null;

        String devicePlatform = flashInfo.PlatformId ?? String.Empty;
        if (!String.IsNullOrEmpty(devicePlatform) &&
            !String.IsNullOrEmpty(headers.PlatformId) &&
            !devicePlatform.StartsWith(headers.PlatformId, StringComparison.OrdinalIgnoreCase) &&
            !headers.PlatformId.StartsWith(devicePlatform, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException(
                $"Platform ID mismatch: connected device is '{devicePlatform}', FFU targets '{headers.PlatformId}'.");
        }

        String selectedProtocol = SelectFfuProtocolName(flashInfo);
        Boolean dryRunHeaderAccepted = false;
        Boolean isLockedRetail = flashInfo.Security != null && flashInfo.Security.IsBootloaderSecure;
        if (!isLockedRetail)
        {
            // Nokia FlashApp allows SkipWrite (0x01) only on authenticated/engineering devices;
            // retail locked handsets return 0x0012 (Authentication required).
            Byte[] combinedHeader = headers.ReadCombinedHeaders();
            protocol.SendFfuHeaderV1(combinedHeader, NokiaFlashOptions.SkipWrite);
            dryRunHeaderAccepted = true;
        }

        return new WpoFfuCheckReport(
            headers.FilePath,
            cryptoReport.Sha256,
            headers.PlatformId,
            devicePlatform,
            model,
            productCode,
            firmwareVersion,
            rkhHex,
            headers.ChunkBytes,
            headers.TotalPayloadChunks,
            selectedProtocol,
            SignatureVerified: true,
            DryRunHeaderAccepted: dryRunHeaderAccepted);
    }

    public static WpoFfuFlashReport FlashFfu(
        String ffuPath,
        Boolean eraseUserData,
        Boolean backupProvisioningToRam = true,
        Boolean rebootAfterwards = true)
    {
        if (!eraseUserData)
        {
            throw new ArgumentException("Full FFU flashing erases user data; pass --erase-user-data to confirm.", nameof(eraseUserData));
        }

        String fullFfu = Path.GetFullPath(ffuPath);
        Console.Error.WriteLine("[WPO-Flash] Verifying FFU PKCS#7 catalog and SHA-256 chunk table...");
        FactoryImageReport crypto = FactoryImage.Inspect(fullFfu);
        FfuPackageHeaders headers = FfuPackageHeaders.Read(fullFfu);

        IBulkUsbChannel channel = CrossPlatformUsb.TryOpenNokiaService()
            ?? throw new IOException("Connect the handset in Lumia Boot Manager or Flash App (0421:0714 / 045E:0A02) before flashing an FFU.");
        NokiaUefiProtocol protocol = new NokiaUefiProtocol(channel, ownsChannel: true);
        try
        {
            _ = EnsureFlashAppReady(ref protocol, allowUsbReopen: true);
            return FlashFfu(protocol, crypto, headers, backupProvisioningToRam, rebootAfterwards);
        }
        finally
        {
            protocol.Dispose();
        }
    }

    public static WpoFfuFlashReport FlashFfu(
        NokiaUefiProtocol protocol,
        FactoryImageReport cryptoReport,
        FfuPackageHeaders headers,
        Boolean backupProvisioningToRam,
        Boolean rebootAfterwards)
    {
        ArgumentNullException.ThrowIfNull(protocol);
        ArgumentNullException.ThrowIfNull(cryptoReport);
        ArgumentNullException.ThrowIfNull(headers);

        if (headers.UpdateType != 0U)
        {
            throw new InvalidDataException($"Only full-flash FFU images (UpdateType=0) are supported; got {headers.UpdateType}.");
        }

        protocol.SetTimeout(60000);
        NokiaUefiVersionInfo flashInfo = EnsureFlashAppReady(protocol);

        String devicePlatform = flashInfo.PlatformId ?? String.Empty;
        if (!String.IsNullOrEmpty(devicePlatform) &&
            !String.IsNullOrEmpty(headers.PlatformId) &&
            !devicePlatform.StartsWith(headers.PlatformId, StringComparison.OrdinalIgnoreCase) &&
            !headers.PlatformId.StartsWith(devicePlatform, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException(
                $"Refusing to flash mismatched FFU: device is '{devicePlatform}', FFU is '{headers.PlatformId}'.");
        }

        Boolean useSyncV2 = (flashInfo.SecureFfuProtocolMask & NokiaFfuProtocolMask.SyncV2) != 0;
        Boolean useSyncV1 = (flashInfo.SecureFfuProtocolMask & NokiaFfuProtocolMask.SyncV1) != 0;
        if (!useSyncV2 && !useSyncV1)
        {
            throw new NotSupportedException(
                $"Connected FlashApp reports unsupported SecureFfuProtocolMask '{flashInfo.SecureFfuProtocolMask}'.");
        }

        List<String> backedUp = new List<String>();
        if (backupProvisioningToRam)
        {
            foreach (String part in ProvisioningRamBackupOrder)
            {
                try
                {
                    protocol.BackupPartitionToRam(part);
                    backedUp.Add(part);
                }
                catch (NokiaUefiException)
                {
                    // Some devices omit one of these partitions (e.g. non-cellular tablets); keep going.
                }
                catch (NotSupportedException)
                {
                    break;
                }
            }
        }

        Byte[] combinedHeader = headers.ReadCombinedHeaders();
        Console.Error.WriteLine($"[WPO-Flash] Sending signed FFU header ({combinedHeader.Length:N0} bytes)...");
        protocol.SendFfuHeaderV1(combinedHeader, NokiaFlashOptions.None);

        Int64 chunksWritten = 0;
        Int64 bytesWritten = 0;
        using (FileStream ffuStream = File.OpenRead(headers.FilePath))
        {
            ffuStream.Position = headers.HeaderBytes;
            Int32 transferSize = useSyncV2 && flashInfo.WriteBufferSizeBytes.HasValue && flashInfo.WriteBufferSizeBytes.Value >= (UInt32)headers.ChunkBytes
                ? checked((Int32)(flashInfo.WriteBufferSizeBytes.Value / (UInt32)headers.ChunkBytes * (UInt32)headers.ChunkBytes))
                : headers.ChunkBytes;

            Byte[] buffer = new Byte[transferSize];
            Int32 lastLoggedPct = -1;
            while (ffuStream.Position < ffuStream.Length)
            {
                Int64 remaining = ffuStream.Length - ffuStream.Position;
                Int32 take = (Int32)Math.Min(buffer.Length, remaining);
                ffuStream.ReadExactly(buffer.AsSpan(0, take));
                chunksWritten += take / headers.ChunkBytes;
                bytesWritten += take;

                Byte pct = (Byte)Math.Clamp((Int32)(chunksWritten * 100L / Math.Max(1L, headers.TotalPayloadChunks)), 0, 100);
                if (useSyncV2)
                {
                    protocol.SendFfuPayloadV2(buffer.AsSpan(0, take), pct, 0);
                }
                else
                {
                    protocol.SendFfuPayloadV1(buffer.AsSpan(0, take), pct, 0);
                }

                if (pct / 10 != lastLoggedPct / 10)
                {
                    lastLoggedPct = pct;
                    Console.Error.WriteLine($"[WPO-Flash] Programmed {pct}% ({bytesWritten:N0} / {headers.PayloadBytes:N0} bytes)");
                }
            }
        }

        if (rebootAfterwards)
        {
            protocol.Reboot();
        }

        return new WpoFfuFlashReport(
            headers.FilePath,
            cryptoReport.Sha256,
            devicePlatform,
            useSyncV2 ? "SyncV2" : "SyncV1",
            chunksWritten,
            bytesWritten,
            backedUp.ToArray(),
            rebootAfterwards);
    }

    public static WpoPartitionFlashReport FlashPartition(
        String partitionName,
        String imagePath,
        Boolean rebootAfterwards = false,
        Boolean allowProtected = false)
    {
        if (String.IsNullOrWhiteSpace(partitionName))
        {
            throw new ArgumentException("Partition name is required.", nameof(partitionName));
        }

        String trimmedPart = partitionName.Trim();
        if (!allowProtected && IsProtectedPartition(trimmedPart))
        {
            throw new InvalidOperationException(
                $"Partition '{trimmedPart}' is protected by WPO safety guardrails to prevent device bricks. Pass --allow-protected only if you intentionally need to overwrite it.");
        }

        String fullImage = Path.GetFullPath(imagePath);
        FileInfo imageInfo = new FileInfo(fullImage);
        if (!imageInfo.Exists || imageInfo.Length == 0 || (imageInfo.Length % 512L) != 0)
        {
            throw new InvalidDataException("Partition image must exist and be a non-empty multiple of 512 bytes.");
        }

        IBulkUsbChannel? wpoChannel = CrossPlatformUsb.TryOpenWpoBootloader();
        if (wpoChannel != null)
        {
            using (wpoChannel)
            {
                return FlashViaWpoBootloader(wpoChannel, trimmedPart, fullImage, rebootAfterwards);
            }
        }

        IBulkUsbChannel? nokiaChannel = CrossPlatformUsb.TryOpenNokiaService();
        if (nokiaChannel != null)
        {
            using NokiaUefiProtocol protocol = new NokiaUefiProtocol(nokiaChannel, ownsChannel: true);
            return FlashRawPartitionOverNokiaUefi(protocol, trimmedPart, fullImage, rebootAfterwards, allowProtected);
        }

        throw new IOException("No WPO-Bootloader (1209:5750) or Nokia UEFI Flash App (0421:0714) device is currently connected.");
    }

    public static WpoPartitionFlashReport FlashRawPartitionOverNokiaUefi(
        NokiaUefiProtocol protocol,
        String partitionName,
        String imagePath,
        Boolean rebootAfterwards,
        Boolean allowProtected)
    {
        ArgumentNullException.ThrowIfNull(protocol);
        String trimmedPart = partitionName.Trim();
        if (!allowProtected && IsProtectedPartition(trimmedPart))
        {
            throw new InvalidOperationException(
                $"Partition '{trimmedPart}' is protected by WPO safety guardrails.");
        }

        String fullImage = Path.GetFullPath(imagePath);
        FileInfo fileInfo = new FileInfo(fullImage);
        if (!fileInfo.Exists || fileInfo.Length == 0 || (fileInfo.Length % 512L) != 0)
        {
            throw new InvalidDataException("Partition image must be a non-empty multiple of 512 bytes.");
        }

        protocol.SetTimeout(60000);
        NokiaUefiVersionInfo flashInfo = EnsureFlashAppReady(protocol);
        if (flashInfo.Security != null && flashInfo.Security.IsBootloaderSecure)
        {
            throw new InvalidOperationException(
                "Connected Nokia FlashApp has Secure FFU enabled (locked) and rejects raw NOKF sector writes. " +
                "Use 'WPO-Flash flash-ffu' for signed factory recovery, or boot WPO-Bootloader.efi (1209:5750) to flash Data.");
        }

        Byte[] gptSnapshot = protocol.ReadPrimaryGptSnapshot();
        PartitionTable table = PartitionTable.ReadPrimarySnapshot(gptSnapshot);
        Partition target = table.Partitions.FirstOrDefault(p =>
            String.Equals(p.Name, trimmedPart, StringComparison.OrdinalIgnoreCase))
            ?? throw new InvalidDataException($"Partition '{trimmedPart}' was not found in the device GPT.");

        Int64 partitionBytes = checked((target.LastSector - target.FirstSector + 1L) * table.SectorSize);
        if (fileInfo.Length > partitionBytes)
        {
            throw new InvalidDataException(
                $"Image size ({fileInfo.Length:N0} bytes) exceeds '{target.Name}' capacity ({partitionBytes:N0} bytes).");
        }

        const Int32 ChunkBytes = 2 * 1024 * 1024;
        Byte[] buffer = new Byte[ChunkBytes];
        UInt64 sectorCursor = checked((UInt64)target.FirstSector);
        Int64 totalWritten = 0;

        using IncrementalHash hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using (FileStream stream = File.OpenRead(fullImage))
        {
            while (stream.Position < stream.Length)
            {
                Int32 take = (Int32)Math.Min(buffer.Length, stream.Length - stream.Position);
                stream.ReadExactly(buffer.AsSpan(0, take));
                hasher.AppendData(buffer, 0, take);
                Byte pct = (Byte)Math.Clamp((Int32)((totalWritten + take) * 100L / stream.Length), 0, 100);
                protocol.FlashRawSectors(checked((UInt32)sectorCursor), buffer.AsSpan(0, take), pct);
                sectorCursor += (UInt64)(take / 512);
                totalWritten += take;
            }
        }

        if (rebootAfterwards)
        {
            protocol.Reboot();
        }

        return new WpoPartitionFlashReport(
            Backend: "Nokia FlashApp Raw (NOKF)",
            PartitionName: target.Name,
            ImagePath: fullImage,
            BytesWritten: totalWritten,
            ImageSha256: Convert.ToHexString(hasher.GetHashAndReset()),
            FirstSector: checked((UInt64)target.FirstSector),
            RebootSent: rebootAfterwards);
    }

    public static WpoPartitionEraseReport ErasePartition(String partitionName, Boolean allowProtected = false)
    {
        String trimmed = partitionName.Trim();
        if (!allowProtected && IsProtectedPartition(trimmed))
        {
            throw new InvalidOperationException(
                $"Partition '{trimmed}' is protected by WPO safety guardrails and cannot be erased without --allow-protected.");
        }

        using IBulkUsbChannel channel = CrossPlatformUsb.TryOpenNokiaService()
            ?? throw new IOException("Connect the handset in Nokia Flash App (0421:0714) to erase a partition.");
        using NokiaUefiProtocol protocol = new NokiaUefiProtocol(channel, ownsChannel: true);
        return ErasePartition(protocol, trimmed, allowProtected);
    }

    public static WpoPartitionEraseReport ErasePartition(
        NokiaUefiProtocol protocol,
        String partitionName,
        Boolean allowProtected)
    {
        ArgumentNullException.ThrowIfNull(protocol);
        String trimmed = partitionName.Trim();
        if (!allowProtected && IsProtectedPartition(trimmed))
        {
            throw new InvalidOperationException(
                $"Partition '{trimmed}' is protected by WPO safety guardrails.");
        }

        protocol.SetTimeout(60000);
        NokiaUefiVersionInfo flashInfo = EnsureFlashAppReady(protocol);
        if (!allowProtected && flashInfo.Security != null && flashInfo.Security.IsBootloaderSecure)
        {
            throw new InvalidOperationException(
                "Refusing standalone NOKXFP erase-partition on a locked Nokia FlashApp (IsBootloaderSecure=true): " +
                "NOKXFP sets FlashingStatus=in-progress and locks boot into FlashApp until a full signed FFU finishes. " +
                "Use WPO-Bootloader.efi (1209:5750) to write/clear Data instead, or pass --allow-protected to override.");
        }
        protocol.ErasePartition(trimmed);
        return new WpoPartitionEraseReport(trimmed, Erased: true);
    }

    private static WpoFlashDeviceReport InspectWpoBootloader(IBulkUsbChannel channel)
    {
        channel.SetTimeout(10000);
        channel.Send("INFO"u8);
        Byte[] rx = new Byte[4096];
        Int32 n = channel.Receive(rx);
        String reply = Encoding.ASCII.GetString(rx, 0, n).TrimEnd('\0');
        if (!reply.StartsWith("OKAY", StringComparison.Ordinal))
        {
            throw new IOException($"WPO-Bootloader INFO returned error: {reply}");
        }

        Dictionary<String, String> fields = new Dictionary<String, String>(StringComparer.OrdinalIgnoreCase);
        foreach (String line in reply[4..].Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            Int32 eq = line.IndexOf('=');
            if (eq > 0)
            {
                fields[line[..eq].Trim()] = line[(eq + 1)..].Trim();
            }
        }

        fields.TryGetValue("board", out String? board);
        fields.TryGetValue("version", out String? ver);
        return new WpoFlashDeviceReport(
            Transport: "WPO-Bootloader (1209:5750)",
            Mode: "wpo-bootloader",
            Application: "WPO-Bootloader.efi",
            ProtocolVersion: ver,
            ImplementationVersion: ver,
            PlatformId: board,
            Model: board,
            ProductCode: null,
            HardwareId: null,
            FirmwareVersion: null,
            RootKeySha256: null,
            EmmcSectors: null,
            EmmcBytes: null,
            TransferSizeBytes: 65536U,
            WriteBufferSizeBytes: 65536U,
            SecureFfuProtocols: "WPO-USB-v1",
            Battery: null,
            Security: null,
            ExtraFields: fields);
    }

    private static WpoPartitionFlashReport FlashViaWpoBootloader(
        IBulkUsbChannel channel,
        String partitionName,
        String fullImage,
        Boolean rebootAfterwards)
    {
        if (!String.Equals(partitionName, "Data", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                $"WPO-Bootloader.efi enforces a strict hardware write allowlist ('Data' only) and refuses writes to '{partitionName}'.");
        }

        Byte[] image = File.ReadAllBytes(fullImage);
        String sha256 = Convert.ToHexString(SHA256.HashData(image));
        String cmd = String.Format(CultureInfo.InvariantCulture, "FLASH:Data:{0}", image.Length);

        channel.SetTimeout(60000);
        channel.Send(Encoding.ASCII.GetBytes(cmd));
        String ack = ReadWpoTextReply(channel);
        if (!ack.StartsWith("DATA", StringComparison.Ordinal))
        {
            throw new IOException($"WPO-Bootloader rejected FLASH:Data: {ack}");
        }

        const Int32 ChunkBytes = 65536;
        Int32 pos = 0;
        while (pos < image.Length)
        {
            Int32 take = Math.Min(ChunkBytes, image.Length - pos);
            channel.Send(image.AsSpan(pos, take));
            pos += take;
        }

        String done = ReadWpoTextReply(channel);
        if (!done.StartsWith("OKAY", StringComparison.Ordinal))
        {
            throw new IOException($"WPO-Bootloader FLASH:Data failed: {done}");
        }

        if (rebootAfterwards)
        {
            channel.SetTimeout(5000);
            channel.Send("REBOOT"u8);
            _ = ReadWpoTextReply(channel);
        }

        return new WpoPartitionFlashReport(
            Backend: "WPO-Bootloader.efi (1209:5750)",
            PartitionName: "Data",
            ImagePath: fullImage,
            BytesWritten: image.Length,
            ImageSha256: sha256,
            FirstSector: 0UL,
            RebootSent: rebootAfterwards);
    }

    private static String ReadWpoTextReply(IBulkUsbChannel channel)
    {
        Byte[] rx = new Byte[4096];
        Int32 n = channel.Receive(rx);
        if (n <= 0)
        {
            throw new IOException("No response received from WPO-Bootloader.");
        }
        return Encoding.ASCII.GetString(rx, 0, n).TrimEnd('\0');
    }

    public static WpoFlashDeviceReport InspectMicrosoftSimpleIoFfu(IBulkUsbChannel channel)
    {
        ArgumentNullException.ThrowIfNull(channel);
        channel.SetTimeout(5000);
        channel.Send([0x01]);
        using MemoryStream identity = new MemoryStream();
        Byte[] packet = new Byte[4096];
        String? platform = null;
        while (platform == null)
        {
            Int32 received = channel.Receive(packet);
            if (received <= 0)
            {
                throw new EndOfStreamException("Empty Microsoft SimpleIO FFU identity transfer.");
            }
            identity.Write(packet, 0, received);
            if (identity.Length > 4096)
            {
                throw new InvalidDataException("Microsoft SimpleIO FFU identity exceeded 4096 bytes.");
            }
            if (identity.Length < 41)
            {
                continue;
            }
            identity.Position = 40;
            using BinaryReader reader = new BinaryReader(identity, Encoding.UTF8, leaveOpen: true);
            try
            {
                Int32 len = reader.Read7BitEncodedInt();
                if (len is < 1 or > 1024)
                {
                    throw new InvalidDataException($"Invalid SimpleIO platform name length {len}.");
                }
                if (len <= identity.Length - identity.Position)
                {
                    platform = new UTF8Encoding(false, true).GetString(reader.ReadBytes(len));
                }
            }
            catch (EndOfStreamException)
            {
            }
            identity.Position = identity.Length;
        }

        Byte[] hdr = identity.GetBuffer();
        Int32 version = 1 + hdr[22];
        Boolean fastFlash = hdr[8] >= 1;
        Boolean compatFastFlash = hdr[8] == 0 && hdr[23] == 1;
        Dictionary<String, String> extra = new Dictionary<String, String>(StringComparer.OrdinalIgnoreCase)
        {
            ["fast_flash"] = fastFlash ? "true" : "false",
            ["compatibility_fast_flash"] = compatFastFlash ? "true" : "false"
        };

        return new WpoFlashDeviceReport(
            Transport: "Microsoft SimpleIO FFU (045E:062A)",
            Mode: "microsoft-ffu",
            Application: "ffuloader.efi",
            ProtocolVersion: $"SimpleIO v{version}",
            ImplementationVersion: null,
            PlatformId: platform,
            Model: null,
            ProductCode: null,
            HardwareId: null,
            FirmwareVersion: null,
            RootKeySha256: null,
            EmmcSectors: null,
            EmmcBytes: null,
            TransferSizeBytes: null,
            WriteBufferSizeBytes: null,
            SecureFfuProtocols: $"SimpleIO-v{version}",
            Battery: null,
            Security: null,
            ExtraFields: extra);
    }

    private static WpoFlashModeSwitchReport EnsureNokiaUefiMode(
        ref NokiaUefiProtocol protocol,
        String targetMode,
        String previousTransport,
        Boolean allowUsbReopen)
    {
        protocol.SetTimeout(10000);
        NokiaUefiVersionInfo current = protocol.ReadVersion();

        switch (targetMode)
        {
            case "reboot":
                protocol.Reboot();
                return new WpoFlashModeSwitchReport(previousTransport, targetMode, "rebooting");
            case "normal":
                if (current.Application != NokiaUefiApplication.BootManager)
                {
                    try { protocol.SwitchToBootManagerContext(disableTimeout: false); } catch (NotSupportedException) { }
                }
                protocol.ContinueBoot();
                return new WpoFlashModeSwitchReport(previousTransport, targetMode, "booting-normal");
            case "shutdown":
                protocol.Shutdown();
                return new WpoFlashModeSwitchReport(previousTransport, targetMode, "shutting-down");
            case "boot-manager":
                if (current.Application != NokiaUefiApplication.BootManager)
                {
                    protocol.SwitchToBootManagerContext();
                }
                return new WpoFlashModeSwitchReport(previousTransport, targetMode, "boot-manager");
            case "phone-info":
                if (current.Application != NokiaUefiApplication.PhoneInfoApp)
                {
                    protocol.SwitchToPhoneInfoContext();
                }
                return new WpoFlashModeSwitchReport(previousTransport, targetMode, "phone-info");
            case "flash":
                _ = EnsureFlashAppReady(ref protocol, allowUsbReopen);
                return new WpoFlashModeSwitchReport(previousTransport, targetMode, "flash");
            default:
                throw new ArgumentException($"Unsupported mode '{targetMode}'.", nameof(targetMode));
        }
    }

    private static NokiaUefiVersionInfo EnsureFlashAppReady(NokiaUefiProtocol protocol)
    {
        NokiaUefiProtocol local = protocol;
        return EnsureFlashAppReady(ref local, allowUsbReopen: false);
    }

    private static NokiaUefiVersionInfo EnsureFlashAppReady(ref NokiaUefiProtocol protocol, Boolean allowUsbReopen)
    {
        NokiaUefiVersionInfo current = protocol.ReadVersion();
        if (current.Application == NokiaUefiApplication.BootManager)
        {
            Boolean isSpecABootMgrV1 = (current.EmbeddedFlashAppProtocolMajor ?? current.ProtocolMajor) < 2;
            protocol.SendEnterFlashAppFromBootManager();

            if (isSpecABootMgrV1 && allowUsbReopen)
            {
                // Spec A BootMgr v1 (WP 8.0 Lumia 520/620/720/820/920/925/1020) reboots into FlashApp over USB.
                protocol.Dispose();
                Thread.Sleep(1500);
                protocol = WaitForNokiaService(TimeSpan.FromSeconds(45));
                protocol.SetTimeout(10000);
            }
            else
            {
                try
                {
                    protocol.DisableRebootTimeout();
                }
                catch (IOException) when (allowUsbReopen)
                {
                    protocol.Dispose();
                    Thread.Sleep(1500);
                    protocol = WaitForNokiaService(TimeSpan.FromSeconds(45));
                    protocol.SetTimeout(10000);
                }
            }

            current = protocol.ReadVersion();
        }
        else if (current.Application == NokiaUefiApplication.PhoneInfoApp)
        {
            protocol.SwitchToFlashAppFromPhoneInfo();
            current = protocol.ReadVersion();
        }

        if (current.Application != NokiaUefiApplication.FlashApp)
        {
            throw new IOException($"Failed to enter Lumia Flash App (current app: {current.ApplicationName}).");
        }

        protocol.DisableRebootTimeout();
        return current;
    }

    private static void SwitchBootManagerToFlashApp(NokiaUefiProtocol protocol)
    {
        protocol.SendEnterFlashAppFromBootManager();
        protocol.DisableRebootTimeout();
    }

    private static NokiaUefiProtocol WaitForNokiaService(TimeSpan timeout)
    {
        DateTime deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            IBulkUsbChannel? ch = CrossPlatformUsb.TryOpenNokiaService();
            if (ch != null)
            {
                return new NokiaUefiProtocol(ch, ownsChannel: true);
            }
            Thread.Sleep(250);
        }
        throw new TimeoutException($"Nokia UEFI service interface (0421:0714) did not enumerate within {timeout.TotalSeconds:F0} seconds.");
    }

    private static String SelectFfuProtocolName(NokiaUefiVersionInfo info)
    {
        if ((info.SecureFfuProtocolMask & NokiaFfuProtocolMask.SyncV2) != 0)
        {
            return "SyncV2";
        }
        if ((info.SecureFfuProtocolMask & NokiaFfuProtocolMask.SyncV1) != 0)
        {
            return "SyncV1";
        }
        return "Unsupported";
    }
}
