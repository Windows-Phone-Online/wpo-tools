using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using WPO.Core;

namespace WPO.Windows;

public sealed record NokiaVersion(Byte ApplicationId, String Application, String Protocol, String Implementation,
    UInt32? TransferBytes, UInt32? WriteBufferBytes, UInt32? EmmcSectors, UInt32? SdSectors,
    String? Platform, UInt16? SecureFfuProtocolMask, IReadOnlyList<String> SubblockIds, NokiaSecurity? Security);
public sealed record NokiaSecurity(Byte Version, Boolean? SecureFfuEnabled, Boolean? Authenticated,
    Boolean? RdcPresent, Boolean? UefiSecureBootEnabled);
public sealed record NokiaProduct(String Model, String ProductCode, String HardwareId);
public sealed record NokiaFirmware(String Version, String RootKeySha256);
public sealed record GptSnapshotReport(Int32 Bytes, String Sha256, UInt32 Partitions, Int64 DiskBytes);

public static class NokiaService
{
    private static PhoneUsbConnection Open() =>
        new PhoneUsbConnection(new Guid("9e3bd5f7-9690-4fcc-8810-3e2650cd6ecc"), "VID_0421&PID_0714");

    public static NokiaVersion Inspect()
    {
        using PhoneUsbConnection usb = Open();
        return ReadVersion(usb);
    }

    public static NokiaProduct ReadProduct()
    {
        using PhoneUsbConnection usb = Open();
        if (ReadVersion(usb).ApplicationId != 3) throw new IOException("Select Nokia Phone Info before reading product identity.");
        return new NokiaProduct(ReadVariable(usb, "TYPE"), ReadVariable(usb, "CTR"), ReadVariable(usb, "HWID"));
    }

    private static String ReadVariable(PhoneUsbConnection usb, String variable)
    {
        Byte[] request = new Byte[16];
        Encoding.ASCII.GetBytes("NOKXPH" + variable).CopyTo(request, 0);
        Byte[] reply = Request(usb, request);
        if (reply.Length < 8) throw new InvalidDataException("Short phone information reply.");
        UInt16 size = BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(6));
        if (size == 0 || size > reply.Length - 8) throw new InvalidDataException("Invalid phone information length.");
        return Encoding.ASCII.GetString(reply, 8, size).Trim(' ', '\0');
    }

    public static NokiaFirmware ReadFirmware()
    {
        using PhoneUsbConnection usb = Open();
        if (ReadVersion(usb).ApplicationId != 2) throw new IOException("Select Nokia Flash App before reading firmware details.");
        String version = Encoding.ASCII.GetString(ReadParameter(usb, "FVER")).Trim(' ', '\0');
        Byte[] root = ReadParameter(usb, "RRKH");
        if (root.Length != 32) throw new InvalidDataException("Unexpected root key hash length.");
        return new NokiaFirmware(version, Convert.ToHexString(root));
    }

    private static Byte[] ReadParameter(PhoneUsbConnection usb, String parameter)
    {
        Byte[] request = new Byte[11];
        "NOKXFR"u8.CopyTo(request);
        Encoding.ASCII.GetBytes(parameter).CopyTo(request, 7);
        Byte[] reply = Request(usb, request);
        if (reply.Length < 17 || reply[16] == 0 || reply[16] > reply.Length - 17)
            throw new InvalidDataException($"Invalid reply to {parameter}.");
        return reply.AsSpan(17, reply[16]).ToArray();
    }

    private static NokiaVersion ReadVersion(PhoneUsbConnection usb)
    {
        Byte[] data = Request(usb, "NOKV"u8);
        if (data.Length < 11) throw new InvalidDataException("Short Nokia version reply.");
        String application = data[5] switch { 1 => "Boot Manager", 2 => "Flash App", 3 => "Phone Info", _ => "Unknown" };
        List<String> ids = new List<String>(data[10]);
        UInt32? transfer = null, buffer = null, emmc = null, sd = null;
        UInt16? protocols = null;
        String? platform = null;
        NokiaSecurity? security = null;
        Int32 offset = 11;
        for (Int32 index = 0; index < data[10]; index++)
        {
            if (data.Length - offset < 3) throw new InvalidDataException("Truncated Nokia version subblock header.");
            Byte id = data[offset];
            UInt16 length = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(offset + 1));
            offset += 3;
            if (length > data.Length - offset) throw new InvalidDataException("Truncated Nokia version subblock.");
            ReadOnlySpan<Byte> value = data.AsSpan(offset, length);
            ids.Add($"0x{id:X2}");
            switch (id)
            {
                case 1 when length == 4: transfer = BinaryPrimitives.ReadUInt32BigEndian(value); break;
                case 2 when length == 4: buffer = BinaryPrimitives.ReadUInt32BigEndian(value); break;
                case 3 when length == 4: emmc = BinaryPrimitives.ReadUInt32BigEndian(value); break;
                case 4 when data[5] == 2 && length == 4: sd = BinaryPrimitives.ReadUInt32BigEndian(value); break;
                case 5: platform = Encoding.ASCII.GetString(value).Trim(' ', '\0'); break;
                case 0x0F:
                    if (security != null) throw new InvalidDataException("Duplicate Nokia security subblock.");
                    security = ReadSecurity(value);
                    break;
                case 0x10 when length >= 3 && value[0] == 1: protocols = BinaryPrimitives.ReadUInt16BigEndian(value[1..]); break;
            }
            offset += length;
        }
        return new NokiaVersion(data[5], application, $"{data[6]}.{data[7]}", $"{data[8]}.{data[9]}",
            transfer, buffer, emmc, sd, platform, protocols, ids, security);
    }

    private static NokiaSecurity ReadSecurity(ReadOnlySpan<Byte> value)
    {
        if (value.IsEmpty) throw new InvalidDataException("Missing Nokia security subblock version.");
        Byte version = value[0];
        if (version != 3) return new NokiaSecurity(version, null, null, null, null);
        if (value.Length < 8) throw new InvalidDataException("Truncated Nokia v3 security subblock.");
        Boolean? authenticated = value[5] switch { 0 => false, 1 or 2 => true, _ => null };
        return new NokiaSecurity(version, ReadFlag(value[2]), authenticated, ReadFlag(value[4]), ReadFlag(value[6]));
    }

    private static Boolean? ReadFlag(Byte value) => value switch { 0 => false, 1 => true, _ => null };

    public static GptSnapshotReport ExportGpt(DeviceLayout expected, String output)
    {
        String path = Path.GetFullPath(output);
        if (File.Exists(path) || Directory.Exists(path)) throw new IOException("Output exists.");
        using PhoneUsbConnection usb = Open();
        if (ReadVersion(usb).ApplicationId != 1) throw new IOException("Select Nokia Boot Manager to read the GPT.");
        Byte[] snapshot = ReadGpt(usb);
        PartitionTable table = PartitionTable.ReadPrimarySnapshot(snapshot);
        if (!table.Partitions.OrderBy(part => part.FirstSector).SequenceEqual(expected.Partitions.OrderBy(part => part.FirstSector)))
            throw new InvalidDataException("Live primary GPT differs from the selected observation.");
        if (!snapshot.AsSpan().SequenceEqual(ReadGpt(usb))) throw new IOException("Consecutive device reads differ.");
        Byte[] digest = SHA256.HashData(snapshot);
        String temporary = path + "." + Guid.NewGuid().ToString("N") + ".partial";
        try
        {
            using (FileStream file = new FileStream(temporary, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None))
            {
                file.Write(snapshot);
                file.Flush(true);
                file.Position = 0;
                if (!SHA256.HashData(file).AsSpan().SequenceEqual(digest)) throw new IOException("Stored GPT digest mismatch.");
            }
            File.Move(temporary, path);
        }
        finally { File.Delete(temporary); }
        return new GptSnapshotReport(snapshot.Length, Convert.ToHexString(digest), checked((UInt32)table.Partitions.Length), table.Length);
    }

    private static Byte[] ReadGpt(PhoneUsbConnection usb)
    {
        Byte[] reply = Request(usb, "NOKT"u8);
        if (reply.Length < 8) throw new InvalidDataException("Short Nokia GPT response header.");
        UInt16 status = BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(6));
        if (status != 0) throw new IOException($"Nokia GPT request returned status 0x{status:X4}.");
        if (reply.Length != 8 + 34 * 512) throw new InvalidDataException($"Unexpected GPT reply length {reply.Length}.");
        return reply[8..];
    }

    private static Byte[] Request(PhoneUsbConnection usb, ReadOnlySpan<Byte> name)
    {
        usb.Send(name.ToArray());
        Byte[] reply = new Byte[65536];
        Int32 count = usb.Receive(reply);
        if (count < 4 || !reply.AsSpan(0, 4).SequenceEqual(name[..4]))
            throw new InvalidDataException("Unexpected Nokia response header.");
        return reply[..count];
    }
}
