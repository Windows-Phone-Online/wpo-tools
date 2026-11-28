using System.Buffers.Binary;
using System.Text;
using System.Text.Json;
using WPO.Core;

namespace WPO.Servicing;

[Flags]
public enum NokiaFfuProtocolMask : UInt16
{
    None = 0,
    SyncV1 = 1,
    AsyncV1 = 2,
    SyncV2 = 4,
    AsyncV2 = 8,
    AsyncV3 = 16
}

[Flags]
public enum NokiaFlashOptions : Byte
{
    None = 0,
    SkipWrite = 1,
    SkipHashCheck = 2,
    SkipIdCheck = 4,
    SkipSignatureCheck = 8
}

public enum NokiaUefiApplication : Byte
{
    Unknown = 0,
    BootManager = 1,
    FlashApp = 2,
    PhoneInfoApp = 3
}

public sealed record NokiaUefiSecurityInfo(
    Byte Version,
    Boolean PlatformSecureBootEnabled,
    Boolean SecureFfuEnabled,
    Boolean JtagDisabled,
    Boolean RdcPresent,
    Boolean Authenticated,
    Boolean UefiSecureBootEnabled,
    Boolean SecondaryHardwareKeyPresent)
{
    public Boolean IsBootloaderSecure => !(Authenticated || RdcPresent || !SecureFfuEnabled);
}

public sealed record NokiaUefiVersionInfo(
    NokiaUefiApplication Application,
    String ApplicationName,
    Byte ProtocolMajor,
    Byte ProtocolMinor,
    Byte ImplementationMajor,
    Byte ImplementationMinor,
    Byte? EmbeddedFlashAppProtocolMajor,
    Byte? EmbeddedFlashAppProtocolMinor,
    UInt32? TransferSizeBytes,
    UInt32? WriteBufferSizeBytes,
    UInt32? EmmcSectors,
    UInt32? SdCardSectors,
    String? PlatformId,
    NokiaFfuProtocolMask SecureFfuProtocolMask,
    Boolean AsyncSupported,
    Boolean MmosOverUsbSupported,
    NokiaUefiSecurityInfo? Security,
    IReadOnlyList<String> SubblockIds);

public sealed record NokiaBatteryCharge(UInt32 LevelPercent, Int32 CurrentMilliAmps);

public sealed class NokiaUefiException : IOException
{
    public UInt16 ErrorCode { get; }

    public NokiaUefiException(UInt16 errorCode, String operation)
        : base($"{operation} failed with Nokia FlashApp error 0x{errorCode:X4}: {DescribeError(errorCode)}")
    {
        ErrorCode = errorCode;
    }

    public static String DescribeError(UInt16 code) => code switch
    {
        0x0001 => "Unable to allocate memory on device",
        0x0002 => "Flash read failed",
        0x0004 => "Flash write failed",
        0x0008 => "Unsupported protocol or invalid options",
        0x0009 => "Locate UEFI protocol failed",
        0x000D => "Flash verify failed",
        0x000E => "Invalid subblock type",
        0x000F => "Invalid subblock count",
        0x0010 => "Invalid subblock length",
        0x0012 => "Authentication required",
        0x0013 => "Failed async message",
        0x1000 => "Invalid FFU header type",
        0x1001 => "FFU header contains unknown extra data",
        0x1003 => "Chunk SHA-256 hash mismatch",
        0x1004 => "Security header import missing",
        0x1005 => "Data not aligned correctly",
        0x1006 => "Missing hash entry for chunk index",
        0x1007 => "Payload data incomplete",
        0x1008 => "Internal FlashApp error",
        0x100B => "Excess payload data beyond image length",
        0x1100 => "Invalid FFU signature",
        0x1101 => "Invalid security header struct size",
        0x1102 => "Unsupported security hash algorithm",
        0x1103 => "Invalid security header chunk size",
        0x1104 => "Invalid catalog size",
        0x1105 => "Invalid hash table size",
        0x1106 => "Security header validation failed",
        0x1202 => "Invalid image header struct size",
        0x1203 => "Unsupported image header algorithm",
        0x1204 => "Invalid image header chunk size",
        0x1301 => "Invalid store update type",
        0x1302 => "Unsupported store struct version",
        0x1303 => "Unsupported FFU store version",
        0x1304 => "Invalid platform ID",
        0x1305 => "Invalid block size",
        0x1306 => "Invalid write descriptor info (count/length)",
        0x1307 => "Invalid write descriptor info (bounds)",
        _ => "Unrecognized Nokia UEFI status code"
    };
}

/// <summary>
/// Pure first-party cross-platform client for the Nokia/Lumia UEFI USB service protocol
/// (VID_0421&amp;PID_0714: BootMgr, FlashApp, PhoneInfoApp) and Normal OS NCSd JSON-RPC
/// (VID_0421&amp;PID_0661&amp;MI_03). Operates purely over <see cref="IBulkUsbChannel"/>
/// with zero third-party binaries or drivers.
/// </summary>
public sealed class NokiaUefiProtocol : IDisposable
{
    private static readonly String[] RamBackupAllowedPartitions =
    [
        "MODEM_FSG",
        "MODEM_FS1",
        "MODEM_FS2",
        "SSD",
        "DPP"
    ];

    private readonly IBulkUsbChannel _channel;
    private readonly Boolean _ownsChannel;

    public NokiaUefiProtocol(IBulkUsbChannel channel, Boolean ownsChannel = true)
    {
        _channel = channel ?? throw new ArgumentNullException(nameof(channel));
        _ownsChannel = ownsChannel;
    }

    public void SetTimeout(Int32 milliseconds) => _channel.SetTimeout(milliseconds);

    public void Hello()
    {
        Byte[] reply = Transact("NOKI"u8, expectPrefix: "NOKI"u8);
        if (reply.Length < 4)
        {
            throw new InvalidDataException("Short NOKI hello reply.");
        }
    }

    public void DisableRebootTimeout()
    {
        _ = Transact("NOKD"u8, expectPrefix: "NOKD"u8);
    }

    public NokiaUefiVersionInfo ReadVersion()
    {
        Byte[] data = Transact("NOKV"u8, expectPrefix: "NOKV"u8);
        if (data.Length < 11)
        {
            throw new InvalidDataException("Short NOKV version reply.");
        }

        NokiaUefiApplication app = Enum.IsDefined(typeof(NokiaUefiApplication), data[5])
            ? (NokiaUefiApplication)data[5]
            : NokiaUefiApplication.Unknown;
        String appName = app switch
        {
            NokiaUefiApplication.BootManager => "Boot Manager",
            NokiaUefiApplication.FlashApp => "Flash App",
            NokiaUefiApplication.PhoneInfoApp => "Phone Info",
            _ => $"Unknown (0x{data[5]:X2})"
        };

        Byte protoMajor = data[6];
        Byte protoMinor = data[7];
        Byte implMajor = data[8];
        Byte implMinor = data[9];
        Byte subblockCount = data[10];

        Byte? embeddedFlashProtoMajor = null;
        Byte? embeddedFlashProtoMinor = null;
        UInt32? transferSize = null;
        UInt32? writeBufferSize = null;
        UInt32? emmcSectors = null;
        UInt32? sdSectors = null;
        String? platformId = null;
        NokiaFfuProtocolMask protocolMask = NokiaFfuProtocolMask.None;
        Boolean asyncSupported = false;
        Boolean mmosSupported = false;
        NokiaUefiSecurityInfo? security = null;
        List<String> subblockIds = new List<String>(subblockCount);

        Int32 offset = 11;
        for (Int32 index = 0; index < subblockCount; index++)
        {
            if (data.Length - offset < 3)
            {
                throw new InvalidDataException("Truncated NOKV subblock header.");
            }

            Byte id = data[offset];
            UInt16 len = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(offset + 1, 2));
            offset += 3;
            if (len > data.Length - offset)
            {
                throw new InvalidDataException($"Truncated NOKV subblock 0x{id:X2}.");
            }

            ReadOnlySpan<Byte> value = data.AsSpan(offset, len);
            subblockIds.Add($"0x{id:X2}");

            switch (id)
            {
                case 0x01 when len == 4:
                    transferSize = BinaryPrimitives.ReadUInt32BigEndian(value);
                    break;
                case 0x02 when len == 4:
                    writeBufferSize = BinaryPrimitives.ReadUInt32BigEndian(value);
                    break;
                case 0x03 when len == 4:
                    emmcSectors = BinaryPrimitives.ReadUInt32BigEndian(value);
                    break;
                case 0x04 when app == NokiaUefiApplication.BootManager && len >= 4:
                    embeddedFlashProtoMajor = value[0];
                    embeddedFlashProtoMinor = value[1];
                    break;
                case 0x04 when app == NokiaUefiApplication.FlashApp && len == 4:
                    sdSectors = BinaryPrimitives.ReadUInt32BigEndian(value);
                    break;
                case 0x05:
                    platformId = Encoding.ASCII.GetString(value).Trim(' ', '\0');
                    break;
                case 0x0D when len >= 2:
                    asyncSupported = value[1] == 1;
                    break;
                case 0x0F when len >= 8 && value[0] == 3:
                    security = new NokiaUefiSecurityInfo(
                        Version: value[0],
                        PlatformSecureBootEnabled: value[1] == 1,
                        SecureFfuEnabled: value[2] == 1,
                        JtagDisabled: value[3] == 1,
                        RdcPresent: value[4] == 1,
                        Authenticated: value[5] == 1 || value[5] == 2,
                        UefiSecureBootEnabled: value[6] == 1,
                        SecondaryHardwareKeyPresent: value[7] == 1);
                    break;
                case 0x10 when len >= 3 && value[0] == 1:
                    protocolMask = (NokiaFfuProtocolMask)BinaryPrimitives.ReadUInt16BigEndian(value.Slice(1, 2));
                    break;
                case 0x1F when len >= 1:
                    mmosSupported = value[0] == 1;
                    break;
            }

            offset += len;
        }

        return new NokiaUefiVersionInfo(
            app,
            appName,
            protoMajor,
            protoMinor,
            implMajor,
            implMinor,
            embeddedFlashProtoMajor,
            embeddedFlashProtoMinor,
            transferSize,
            writeBufferSize,
            emmcSectors,
            sdSectors,
            platformId,
            protocolMask,
            asyncSupported,
            mmosSupported,
            security,
            subblockIds);
    }

    public Byte[]? ReadParameter(String parameterName)
    {
        if (String.IsNullOrEmpty(parameterName) || parameterName.Length > 4)
        {
            throw new ArgumentException("Nokia FlashApp parameter name must be 1..4 ASCII characters.", nameof(parameterName));
        }

        Byte[] request = new Byte[11];
        "NOKXFR"u8.CopyTo(request);
        Encoding.ASCII.GetBytes(parameterName).CopyTo(request, 7);

        Byte[] reply = Transact(request, expectPrefix: "NOKX"u8);
        if (reply.Length < 17)
        {
            return null;
        }

        Byte length = reply[16];
        if (length == 0 || length > reply.Length - 17)
        {
            return null;
        }

        return reply.AsSpan(17, length).ToArray();
    }

    public String? ReadStringParameter(String parameterName)
    {
        Byte[]? bytes = ReadParameter(parameterName);
        return bytes == null ? null : Encoding.ASCII.GetString(bytes).Trim(' ', '\0');
    }

    public NokiaBatteryCharge? ReadBatteryCharge()
    {
        Byte[]? data = ReadParameter("CS");
        if (data == null || data.Length != 8)
        {
            return null;
        }

        UInt32 level = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(0, 4)) + 1U;
        UInt32 rawCurrent = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(4, 4));
        Int32 currentMa = unchecked((Int32)(rawCurrent ^ 0xFFFFFFFFU) + 1);
        return new NokiaBatteryCharge(level, currentMa);
    }

    public String ReadPhoneInfoVariable(String variableName)
    {
        if (String.IsNullOrEmpty(variableName) || variableName.Length > 9)
        {
            throw new ArgumentException("Phone Info variable name must be 1..9 ASCII characters.", nameof(variableName));
        }

        Byte[] request = new Byte[16];
        Encoding.ASCII.GetBytes("NOKXPH" + variableName).CopyTo(request, 0);
        Byte[] reply = Transact(request, expectPrefix: "NOKX"u8);
        if (reply.Length < 8)
        {
            throw new InvalidDataException($"Short Phone Info reply for {variableName}.");
        }

        UInt16 length = BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(6, 2));
        if (length == 0 || length > reply.Length - 8)
        {
            throw new InvalidDataException($"Invalid Phone Info reply length {length} for {variableName}.");
        }

        return Encoding.ASCII.GetString(reply, 8, length).Trim(' ', '\0');
    }

    public Byte[] ReadPrimaryGptSnapshot()
    {
        Byte[] reply = Transact("NOKT"u8, expectPrefix: "NOKT"u8, bufferSize: 65536);
        if (reply.Length < 8)
        {
            throw new InvalidDataException("Short NOKT GPT response.");
        }

        UInt16 status = BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(6, 2));
        if (status != 0)
        {
            throw new NokiaUefiException(status, "ReadGPT (NOKT)");
        }

        const Int32 ExpectedPayloadBytes = 34 * 512;
        if (reply.Length != 8 + ExpectedPayloadBytes)
        {
            throw new InvalidDataException($"Unexpected NOKT payload length {reply.Length} (expected {8 + ExpectedPayloadBytes}).");
        }

        return reply.AsSpan(8, ExpectedPayloadBytes).ToArray();
    }

    public void SwitchToBootManagerContext(Boolean disableTimeout = true)
    {
        Byte[] reply = Transact("NOKXCBB"u8, expectPrefix: "NOK"u8);
        EnsureContextSwitchSucceeded(reply, "SwitchToBootManagerContext (NOKXCBB)");
        if (disableTimeout)
        {
            DisableRebootTimeout();
        }
    }

    public void SwitchToPhoneInfoContext(Boolean disableTimeout = true)
    {
        Byte[] reply = Transact("NOKXCBP"u8, expectPrefix: "NOK"u8);
        EnsureContextSwitchSucceeded(reply, "SwitchToPhoneInfoContext (NOKXCBP)");
        if (disableTimeout)
        {
            DisableRebootTimeout();
        }
    }

    public void SwitchToFlashAppFromPhoneInfo(Boolean disableTimeout = true)
    {
        Byte[] reply = Transact("NOKXCBF"u8, expectPrefix: "NOK"u8);
        EnsureContextSwitchSucceeded(reply, "SwitchToFlashAppFromPhoneInfo (NOKXCBF)");
        if (disableTimeout)
        {
            DisableRebootTimeout();
        }
    }

    /// <summary>
    /// Sends NOKS from Boot Manager to enter Flash App.
    /// On BootMgr v2 (Spec B) the context changes immediately on the same USB interface;
    /// on BootMgr v1 (Spec A) the handset reboots into Flash App.
    /// </summary>
    public void SendEnterFlashAppFromBootManager()
    {
        _channel.Send("NOKS"u8);
    }

    public void ContinueBoot() => _channel.Send("NOKA"u8);

    public void Reboot() => _channel.Send("NOKR"u8);

    public void Shutdown() => _channel.Send("NOKZ"u8);

    public void StartAsyncFlash()
    {
        Byte[] request = new Byte[14];
        "NOKXFFS"u8.CopyTo(request);
        request[8] = 1; // protocol version
        request[9] = 0; // protocol type
        _ = Transact(request, expectPrefix: "NOK"u8);
    }

    public void EndAsyncFlash()
    {
        _ = Transact("NOKXFFE"u8, expectPrefix: "NOK"u8);
    }

    public void BackupPartitionToRam(String partitionName)
    {
        String normalized = partitionName.Trim().ToUpperInvariant();
        if (!RamBackupAllowedPartitions.Contains(normalized, StringComparer.Ordinal))
        {
            throw new ArgumentException(
                $"Partition '{partitionName}' is not supported by FlashApp RAM backup (NOKXFB).",
                nameof(partitionName));
        }

        Byte[] request = new Byte[84];
        "NOKXFB"u8.CopyTo(request);
        request[7] = 1; // subblock count
        request[8] = 6; // subblock ID: backup partition to RAM
        BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(9, 2), 73);
        Byte[] nameUtf16 = Encoding.Unicode.GetBytes(normalized);
        Buffer.BlockCopy(nameUtf16, 0, request, 12, nameUtf16.Length);

        Byte[] reply = Transact(request, expectPrefix: "NOK"u8);
        CheckFlashResultCode(reply, $"BackupPartitionToRam ({normalized})");
    }

    public void SendFfuHeaderV1(ReadOnlySpan<Byte> combinedFfuHeader, NokiaFlashOptions options = NokiaFlashOptions.None)
    {
        Byte[] request = new Byte[combinedFfuHeader.Length + 0x20];
        "NOKXFS"u8.CopyTo(request);
        BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(0x06, 2), (UInt16)NokiaFfuProtocolMask.SyncV1);
        request[0x08] = 0;
        request[0x0B] = 1;
        BinaryPrimitives.WriteUInt32BigEndian(request.AsSpan(0x0C, 4), 0x0000000BU);
        BinaryPrimitives.WriteUInt32BigEndian(request.AsSpan(0x10, 4), checked((UInt32)(combinedFfuHeader.Length + 0x0C)));
        BinaryPrimitives.WriteUInt32BigEndian(request.AsSpan(0x14, 4), 0U);
        BinaryPrimitives.WriteUInt32BigEndian(request.AsSpan(0x18, 4), checked((UInt32)combinedFfuHeader.Length));
        request[0x1C] = (Byte)options;
        combinedFfuHeader.CopyTo(request.AsSpan(0x20));

        Byte[] reply = Transact(request, expectPrefix: "NOK"u8);
        CheckFlashResultCode(reply, "SendFfuHeaderV1");
    }

    public void SendFfuHeaderV2(
        UInt32 totalHeaderLength,
        UInt32 partOffset,
        ReadOnlySpan<Byte> headerPart,
        NokiaFlashOptions options = NokiaFlashOptions.None)
    {
        Byte[] request = new Byte[headerPart.Length + 0x3C];
        "NOKXFS"u8.CopyTo(request);
        BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(0x06, 2), (UInt16)NokiaFfuProtocolMask.SyncV2);
        request[0x08] = 0;
        request[0x0B] = 1;
        BinaryPrimitives.WriteUInt32BigEndian(request.AsSpan(0x0C, 4), 0x00000021U);
        BinaryPrimitives.WriteUInt32BigEndian(request.AsSpan(0x10, 4), checked((UInt32)(headerPart.Length + 0x28)));
        BinaryPrimitives.WriteUInt32BigEndian(request.AsSpan(0x14, 4), 0U);
        BinaryPrimitives.WriteUInt32BigEndian(request.AsSpan(0x18, 4), totalHeaderLength);
        request[0x1C] = (Byte)options;
        BinaryPrimitives.WriteUInt32BigEndian(request.AsSpan(0x1D, 4), partOffset);
        BinaryPrimitives.WriteUInt32BigEndian(request.AsSpan(0x21, 4), checked((UInt32)headerPart.Length));
        request[0x25] = 0; // no erase
        headerPart.CopyTo(request.AsSpan(0x3C));

        Byte[] reply = Transact(request, expectPrefix: "NOK"u8);
        if (reply.Length == 4)
        {
            throw new NotSupportedException("Target FlashApp reported that FFU Sync V2 header transfer is unsupported.");
        }
        CheckFlashResultCode(reply, "SendFfuHeaderV2");
    }

    public void SendFfuPayloadV1(ReadOnlySpan<Byte> chunkData, Byte progressPercent = 0, Byte dataOptions = 0)
    {
        Byte[] request = new Byte[chunkData.Length + 0x1C];
        "NOKXFS"u8.CopyTo(request);
        BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(0x06, 2), (UInt16)NokiaFfuProtocolMask.SyncV1);
        request[0x08] = progressPercent;
        request[0x0B] = 1;
        BinaryPrimitives.WriteUInt32BigEndian(request.AsSpan(0x0C, 4), 0x0000000CU);
        BinaryPrimitives.WriteUInt32BigEndian(request.AsSpan(0x10, 4), checked((UInt32)(chunkData.Length + 0x08)));
        BinaryPrimitives.WriteUInt32BigEndian(request.AsSpan(0x14, 4), checked((UInt32)chunkData.Length));
        request[0x18] = dataOptions;
        chunkData.CopyTo(request.AsSpan(0x1C));

        Byte[] reply = Transact(request, expectPrefix: "NOK"u8);
        CheckFlashResultCode(reply, "SendFfuPayloadV1");
    }

    public void SendFfuPayloadV2(ReadOnlySpan<Byte> payloadData, Byte progressPercent = 0, Byte dataOptions = 0)
    {
        Byte[] request = new Byte[payloadData.Length + 0x20];
        "NOKXFS"u8.CopyTo(request);
        BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(0x06, 2), (UInt16)NokiaFfuProtocolMask.SyncV2);
        request[0x08] = progressPercent;
        request[0x0B] = 1;
        BinaryPrimitives.WriteUInt32BigEndian(request.AsSpan(0x0C, 4), 0x0000001BU);
        BinaryPrimitives.WriteUInt32BigEndian(request.AsSpan(0x10, 4), checked((UInt32)(payloadData.Length + 0x0C)));
        BinaryPrimitives.WriteUInt32BigEndian(request.AsSpan(0x14, 4), checked((UInt32)payloadData.Length));
        request[0x18] = dataOptions;
        payloadData.CopyTo(request.AsSpan(0x20));

        Byte[] reply = Transact(request, expectPrefix: "NOK"u8);
        CheckFlashResultCode(reply, "SendFfuPayloadV2");
    }

    public void FlashRawSectors(UInt32 startSector, ReadOnlySpan<Byte> data, Byte progressPercent = 0)
    {
        if (data.Length == 0 || (data.Length % 512) != 0)
        {
            throw new ArgumentException("Raw sector write length must be a non-empty multiple of 512 bytes.", nameof(data));
        }

        Byte[] request = new Byte[data.Length + 0x40];
        "NOKF"u8.CopyTo(request);
        request[0x05] = 0; // eMMC device 0
        BinaryPrimitives.WriteUInt32BigEndian(request.AsSpan(0x0B, 4), startSector);
        BinaryPrimitives.WriteUInt32BigEndian(request.AsSpan(0x0F, 4), checked((UInt32)(data.Length / 512)));
        request[0x13] = progressPercent;
        request[0x18] = 0; // do verify
        request[0x19] = 0; // is test
        data.CopyTo(request.AsSpan(0x40));

        Byte[] reply = Transact(request, expectPrefix: "NOK"u8);
        if (reply.Length >= 8)
        {
            CheckFlashResultCode(reply, $"FlashRawSectors (LBA {startSector})");
        }
    }

    public void ErasePartition(String partitionName)
    {
        if (String.IsNullOrWhiteSpace(partitionName) || partitionName.Length > 35)
        {
            throw new ArgumentException("Partition name must be 1..35 characters.", nameof(partitionName));
        }

        Byte[] request = new Byte[0x50];
        "NOKXFP"u8.CopyTo(request);
        request[0x06] = 1; // protocol version
        request[0x07] = 0; // eMMC device 0
        Byte[] nameUtf16 = Encoding.Unicode.GetBytes(partitionName);
        Buffer.BlockCopy(nameUtf16, 0, request, 0x08, nameUtf16.Length);

        Byte[] reply = Transact(request, expectPrefix: "NOK"u8);
        if (reply.Length >= 8)
        {
            CheckFlashResultCode(reply, $"ErasePartition ({partitionName})");
        }
    }

    /// <summary>
    /// Requests a Nokia/Lumia device running Windows Phone Normal OS (0421:0661 MI_03)
    /// to reboot into "Flash" or "Normal" mode via NCSd JSON-RPC 2.0.
    /// </summary>
    public static void RequestNormalOsModeSwitch(IBulkUsbChannel normalChannel, String targetDeviceMode)
    {
        ArgumentNullException.ThrowIfNull(normalChannel);
        if (targetDeviceMode is not ("Flash" or "Normal"))
        {
            throw new ArgumentException("Normal OS SetDeviceMode supports 'Flash' or 'Normal'.", nameof(targetDeviceMode));
        }

        Byte[] json = JsonSerializer.SerializeToUtf8Bytes(new
        {
            jsonrpc = "2.0",
            id = 0,
            method = "SetDeviceMode",
            @params = new
            {
                DeviceMode = targetDeviceMode,
                ResetMethod = "HwReset",
                MessageVersion = 0
            }
        });
        normalChannel.SetTimeout(5000);
        normalChannel.Send(json);
    }

    private Byte[] Transact(ReadOnlySpan<Byte> request, ReadOnlySpan<Byte> expectPrefix, Int32 bufferSize = 32768)
    {
        _channel.Send(request);
        Byte[] rx = new Byte[bufferSize];
        Int32 received = _channel.Receive(rx);
        if (received < expectPrefix.Length)
        {
            throw new InvalidDataException($"Short Nokia UEFI response ({received} bytes).");
        }
        if (received >= 4 && rx.AsSpan(0, 4).SequenceEqual("NOKU"u8))
        {
            throw new NotSupportedException($"Target Nokia UEFI application rejected command '{Encoding.ASCII.GetString(request[..Math.Min(7, request.Length)])}' with NOKU.");
        }
        if (!rx.AsSpan(0, expectPrefix.Length).SequenceEqual(expectPrefix))
        {
            String got = Encoding.ASCII.GetString(rx, 0, Math.Min(8, received));
            throw new InvalidDataException($"Unexpected Nokia UEFI response header '{got}'.");
        }
        return rx.AsSpan(0, received).ToArray();
    }

    private static void EnsureContextSwitchSucceeded(Byte[] reply, String operation)
    {
        if (reply.Length < 8)
        {
            throw new InvalidDataException($"Short reply to {operation}.");
        }
        UInt16 status = BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(6, 2));
        if (status != 0)
        {
            throw new NokiaUefiException(status, operation);
        }
    }

    private static void CheckFlashResultCode(Byte[] reply, String operation)
    {
        if (reply.Length < 8)
        {
            throw new InvalidDataException($"Short reply to {operation} ({reply.Length} bytes).");
        }
        UInt16 status = BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(6, 2));
        if (status != 0)
        {
            throw new NokiaUefiException(status, operation);
        }
    }

    public void Dispose()
    {
        if (_ownsChannel)
        {
            _channel.Dispose();
        }
    }
}
