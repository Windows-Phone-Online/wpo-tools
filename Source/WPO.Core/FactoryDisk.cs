using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace WPO.Core;

/// <summary>Read-only view of a single-store Lumia v1 FFU applied to a blank disk of the factory minimum size.</summary>
public sealed class FactoryDisk : Stream
{
    private readonly FileStream source;
    private readonly Dictionary<Int64, Int64> blocks = new Dictionary<Int64, Int64>();
    private readonly Int32 blockSize;
    private Int64 position;

    public FactoryImageReport Image { get; }
    public PartitionTable Layout { get; }
    public override Int64 Length { get; }
    public override Boolean CanRead => true;
    public override Boolean CanWrite => false;
    public override Boolean CanSeek => true;
    public override Int64 Position
    {
        get => position;
        set => position = value >= 0 ? value : throw new ArgumentOutOfRangeException(nameof(value));
    }

    public FactoryDisk(String path)
    {
        source = File.OpenRead(path);
        try
        {
            Image = FactoryImage.Inspect(source);
            using BinaryReader reader = new BinaryReader(source, Encoding.ASCII, true);
            source.Position = source.Length - (Int64)Image.VerifiedChunks * Image.ChunkBytes;
            if (reader.ReadInt32() != 24 || !reader.ReadBytes(12).AsSpan().SequenceEqual("ImageFlash  "u8))
                throw new InvalidDataException("Unsupported FFU image header.");
            Int32 manifestLength = reader.ReadInt32();
            if (manifestLength is <= 0 or > 4 * 1024 * 1024 || reader.ReadInt32() != Image.ChunkBytes / 1024)
                throw new InvalidDataException("Invalid FFU manifest or chunk geometry.");
            String manifest = Encoding.ASCII.GetString(reader.ReadBytes(manifestLength));
            MatchCollection stores = Regex.Matches(manifest, @"(?im)^\[Store\][^\S\n]*$");
            if (stores.Count != 1) throw new InvalidDataException("Expected one factory store.");
            String storeSection = manifest[(stores[0].Index + stores[0].Length)..].Split("\n[", 2)[0];
            Int32 sectorSize = checked((Int32)Setting(storeSection, "SectorSize"));
            if (sectorSize is not (512 or 4096)) throw new InvalidDataException("Unsupported sector size.");
            Length = checked(Setting(storeSection, "MinSectorCount") * sectorSize);
            source.Position = Align(source.Position, Image.ChunkBytes);
            Byte[] header = new Byte[248];
            source.ReadExactly(header);
            if (BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(4)) != 1)
                throw new InvalidDataException("Only v1 store headers are supported.");
            blockSize = BitConverter.ToInt32(header, 204);
            if (blockSize != Image.ChunkBytes || Length <= 0 || Length % blockSize != 0)
                throw new InvalidDataException("Unsupported factory disk block geometry.");
            if (BitConverter.ToInt32(header, 216) != 0 || BitConverter.ToInt32(header, 220) != 0)
                throw new InvalidDataException("Store validation descriptors are unsupported.");

            ReadMappings(reader, BitConverter.ToInt32(header, 208), BitConverter.ToInt32(header, 212));
            Layout = PartitionTable.ReadFactoryLayout(this, Length, sectorSize);
            Position = 0;
        }
        catch { source.Dispose(); throw; }
    }

    private static Int64 Setting(String text, String name)
    {
        MatchCollection values = Regex.Matches(text, @"(?im)^[ \t]*" + name + @"[ \t]*=[ \t]*(\d+)[^\S\n]*$");
        if (values.Count != 1) throw new InvalidDataException($"Missing or ambiguous factory {name}.");
        return Int64.Parse(values[0].Groups[1].Value, CultureInfo.InvariantCulture);
    }

    private static Int64 Align(Int64 value, Int32 unit) => checked((value + unit - 1) / unit * unit);

    private void ReadMappings(BinaryReader reader, Int32 count, Int32 length)
    {
        if (count is <= 0 or > 4000000 || length < 16L * count || length > 64 * 1024 * 1024)
            throw new InvalidDataException("Invalid FFU descriptor count or length.");
        Int64 end = checked(source.Position + length);
        Int64 payload = Align(end, blockSize);
        Int64 diskBlocks = Length / blockSize;
        Int64 expanded = 0;
        for (Int32 descriptor = 0; descriptor < count; descriptor++)
        {
            Int32 locations = reader.ReadInt32();
            Int32 span = reader.ReadInt32();
            if (locations < 1 || span < 1 || locations * 8L > end - source.Position ||
                (Int64)span * blockSize > source.Length - payload)
                throw new InvalidDataException("Invalid FFU write descriptor.");
            expanded = checked(expanded + (Int64)locations * span);
            if (expanded > 4000000) throw new InvalidDataException("Factory block map is too large.");
            for (Int32 location = 0; location < locations; location++)
            {
                UInt32 method = reader.ReadUInt32();
                UInt32 index = reader.ReadUInt32();
                Int64 start = method switch
                {
                    0 => index,
                    2 when span == 1 => diskBlocks - 1 - index,
                    _ => throw new InvalidDataException("Unsupported FFU disk-addressing mode.")
                };
                if (start < 0 || start > diskBlocks - span) throw new InvalidDataException("FFU write exceeds factory disk.");
                for (Int32 i = 0; i < span; i++) blocks[start + i] = payload + (Int64)i * blockSize;
            }
            payload += (Int64)span * blockSize;
        }
        if (source.Position != end || payload != source.Length) throw new InvalidDataException("FFU payload length mismatch.");
    }

    public override Int32 Read(Span<Byte> buffer)
    {
        Int32 available = (Int32)Math.Min(buffer.Length, Math.Max(0, Length - Position));
        Int32 done = 0;
        while (done < available)
        {
            Int64 block = Math.DivRem(Position, blockSize, out Int64 offset);
            Int32 amount = Math.Min(available - done, blockSize - (Int32)offset);
            Span<Byte> slice = buffer.Slice(done, amount);
            if (blocks.TryGetValue(block, out Int64 payload))
            {
                source.Position = payload + offset;
                source.ReadExactly(slice);
            }
            else slice.Clear();
            done += amount;
            Position += amount;
        }
        return done;
    }

    public String Extract(String name, String output)
    {
        Partition[] matches = Layout.Partitions.Where(part => String.Equals(part.Name, name, StringComparison.OrdinalIgnoreCase)).ToArray();
        if (matches.Length != 1) throw new InvalidDataException("Expected one factory partition with that name.");
        Partition part = matches[0];
        Position = checked(part.FirstSector * Layout.SectorSize);
        Int64 length = checked((part.LastSector - part.FirstSector + 1) * Layout.SectorSize);
        String target = Path.GetFullPath(output);
        if (File.Exists(target) || Directory.Exists(target)) throw new IOException("Output already exists.");
        String stage = target + "." + Guid.NewGuid().ToString("N") + ".partial";
        try
        {
            using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            using (FileStream file = new FileStream(stage, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                Byte[] buffer = new Byte[1024 * 1024];
                while (length > 0)
                {
                    Int32 amount = (Int32)Math.Min(length, buffer.Length);
                    ReadExactly(buffer.AsSpan(0, amount));
                    file.Write(buffer, 0, amount);
                    hash.AppendData(buffer, 0, amount);
                    length -= amount;
                }
                file.Flush(true);
            }
            Byte[] expected = hash.GetHashAndReset();
            using (FileStream check = File.OpenRead(stage))
                if (!SHA256.HashData(check).AsSpan().SequenceEqual(expected)) throw new IOException("Export digest mismatch.");
            File.Move(stage, target);
            return Convert.ToHexString(expected);
        }
        finally { File.Delete(stage); }
    }

    public override Int32 Read(Byte[] buffer, Int32 offset, Int32 count) => Read(buffer.AsSpan(offset, count));
    public override Int64 Seek(Int64 offset, SeekOrigin origin) => Position = origin switch
    {
        SeekOrigin.Begin => offset,
        SeekOrigin.Current => checked(Position + offset),
        SeekOrigin.End => checked(Length + offset),
        _ => throw new ArgumentOutOfRangeException(nameof(origin))
    };
    public override void Flush() { }
    public override void SetLength(Int64 value) => throw new NotSupportedException();
    public override void Write(Byte[] buffer, Int32 offset, Int32 count) => throw new NotSupportedException();
    protected override void Dispose(Boolean disposing)
    {
        if (disposing) source.Dispose();
        base.Dispose(disposing);
    }
}

