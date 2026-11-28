using System.Buffers.Binary;
using System.ComponentModel;
using System.Text;

namespace WPO.Windows;

public sealed record FfuGeometry(UInt32 TransferBytes, UInt32 SectorBytes, UInt64 LastSector);
public sealed record FfuQueryResult(String Status, Int32 ReceivedBytes, Int32? WindowsError, FfuGeometry? Geometry);
public sealed record FfuReport(String Platform, Int32 ProtocolVersion, Boolean FastFlash, Boolean CompatibilityFastFlash,
    Byte BulkIn, Byte BulkOut, IReadOnlyDictionary<String, Boolean> AdvertisedCommands, FfuQueryResult DiskInfo);

public static class FfuDiagnostics
{
    private static PhoneUsbConnection Open() =>
        new PhoneUsbConnection(new Guid("82809dd0-51f5-11e1-b86c-0800200c9a66"), "VID_045E&PID_062A");
    private sealed record Identity(String Platform, Int32 Version, Boolean FastFlash, Boolean CompatibilityFastFlash);

    public static void Reboot(String expectedPlatform)
    {
        using PhoneUsbConnection usb = Open();
        if (!String.Equals(ReadIdentity(usb).Platform, expectedPlatform, StringComparison.Ordinal))
            throw new IOException("The connected FFU platform differs from the selected board.");
        usb.Send(0x0A);
    }

    private static Identity ReadIdentity(PhoneUsbConnection usb)
    {
        usb.Send(0x01);
        using MemoryStream identity = new MemoryStream();
        Byte[] packet = new Byte[4096];
        String? name = null;
        while (name is null)
        {
            Int32 received = usb.Receive(packet);
            identity.Write(packet, 0, received);
            if (identity.Length > 4096) throw new InvalidDataException("FFU identity exceeds its size limit.");
            if (identity.Length < 41) continue;
            identity.Position = 40;
            using BinaryReader reader = new BinaryReader(identity, Encoding.UTF8, true);
            try
            {
                Int32 length = reader.Read7BitEncodedInt();
                if (length is < 1 or > 1024) throw new InvalidDataException("Invalid platform name length.");
                if (length <= identity.Length - identity.Position)
                    name = new UTF8Encoding(false, true).GetString(reader.ReadBytes(length));
            }
            catch (EndOfStreamException) { }
            identity.Position = identity.Length;
        }

        Byte[] header = identity.GetBuffer();
        return new Identity(name, 1 + header[22], header[8] >= 1, header[8] == 0 && header[23] == 1);
    }

    public static FfuReport Inspect()
    {
        using PhoneUsbConnection usb = Open();
        Identity identity = ReadIdentity(usb);
        Byte[] packet = new Byte[4096];
        Dictionary<String, Boolean> available = new Dictionary<String, Boolean>();
        if (identity.Version >= 2)
        {
            foreach ((String operation, Byte opcode) in new (String, Byte)[] {
                ("FactoryFlash", 0x02), ("Reboot", 0x0A), ("MassStorage", 0x0B),
                ("GetDiskInfo", 0x0C), ("ReadDisk", 0x0D), ("WriteDisk", 0x0E), ("ServicingLogs", 0x18) })
            {
                // The Microsoft library sends the query and its argument as separate USB transfers.
                usb.Send(0x17);
                usb.Send(opcode);
                if (usb.Receive(packet) != 1 || packet[0] > 1) throw new InvalidDataException("Invalid FFU availability response.");
                available.Add(operation, packet[0] == 1);
            }
        }
        FfuQueryResult info = available.TryGetValue("GetDiskInfo", out Boolean supported) && !supported
            ? new FfuQueryResult("Not advertised", 0, null, null) : ReadGeometry(usb);
        return new FfuReport(identity.Platform, identity.Version, identity.FastFlash, identity.CompatibilityFastFlash,
            usb.Input, usb.Output, available, info);
    }

    private static FfuQueryResult ReadGeometry(PhoneUsbConnection usb)
    {
        Byte[] reply = new Byte[16];
        Byte[] packet = new Byte[4096];
        Int32 count = 0;
        String phase = "Sending request";
        try
        {
            usb.Send(0x0C);
            phase = "Waiting for reply";
            while (count < reply.Length)
            {
                Int32 received = usb.Receive(packet);
                if (received > reply.Length - count) return new FfuQueryResult("Unexpected reply length", count + received, null, null);
                packet.AsSpan(0, received).CopyTo(reply.AsSpan(count));
                count += received;
            }
        }
        catch (Win32Exception error) { return new FfuQueryResult(phase, count, error.NativeErrorCode, null); }
        catch (EndOfStreamException) { return new FfuQueryResult("Empty transfer", count, null, null); }
        FfuGeometry geometry = new FfuGeometry(BinaryPrimitives.ReadUInt32LittleEndian(reply),
            BinaryPrimitives.ReadUInt32LittleEndian(reply.AsSpan(4)), BinaryPrimitives.ReadUInt64LittleEndian(reply.AsSpan(8)));
        Boolean valid = geometry.SectorBytes is 512 or 4096 && geometry.TransferBytes >= geometry.SectorBytes &&
            geometry.TransferBytes % geometry.SectorBytes == 0 && geometry.LastSector > 1;
        return new FfuQueryResult(valid ? "Available" : "Invalid geometry", count, null, geometry);
    }
}
