using System.Buffers.Binary;
using System.IO.Hashing;
using System.Text;

namespace WPO.Core;

public sealed record Partition(String Name, Int64 FirstSector, Int64 LastSector);

public sealed record PartitionTable(Guid DiskId, Int32 SectorSize, Int64 Length, Partition[] Partitions)
{
    public static PartitionTable Read(Stream source, Int64 length, Int32 sectorSize)
        => Read(source, length, sectorSize, false);

    internal static PartitionTable ReadFactoryLayout(Stream source, Int64 length, Int32 sectorSize)
        => Read(source, length, sectorSize, true);

    private static PartitionTable Read(Stream source, Int64 length, Int32 sectorSize, Boolean factoryLayout)
    {
        if (sectorSize is not (512 or 4096) || length % sectorSize != 0 || length < 6L * sectorSize)
            throw new InvalidDataException("Invalid storage geometry.");

        Int64 last = length / sectorSize - 1;
        Header primary = ReadHeader(source, 1, last, sectorSize);
        Header backup = ReadHeader(source, last, 1, sectorSize);
        if (primary.DiskId != backup.DiskId || primary.First != backup.First || primary.Last != backup.Last ||
            primary.EntrySize != backup.EntrySize || !MatchingEntries(primary, backup, factoryLayout))
            throw new InvalidDataException("The two GPT copies disagree.");

        return Decode(primary, sectorSize, length);
    }

    public static PartitionTable ReadPrimarySnapshot(Byte[] snapshot)
    {
        using MemoryStream source = new MemoryStream(snapshot, false);
        return ReadPrimarySnapshot(source);
    }

    public static PartitionTable ReadPrimarySnapshot(Stream source)
    {
        const Int32 Sector = 512;
        if (source.Length != 34 * Sector) throw new InvalidDataException("Expected 34 Nokia GPT sectors.");
        source.Position = Sector + 32;
        Span<Byte> lastSector = stackalloc Byte[sizeof(Int64)];
        source.ReadExactly(lastSector);
        Int64 last = ReadInt64(lastSector, 0);
        if (last <= 34) throw new InvalidDataException("Invalid last disk sector.");
        Header primary = ReadHeader(source, 1, last, Sector);
        return Decode(primary, Sector, checked((last + 1) * Sector));
    }

    internal Partition FindPartition(String name)
    {
        Partition[] matches = Partitions.Where(part => String.Equals(part.Name, name, StringComparison.OrdinalIgnoreCase)).ToArray();
        if (matches.Length != 1) throw new InvalidDataException("Expected exactly one partition with that name.");
        return matches[0];
    }

    private static PartitionTable Decode(Header primary, Int32 sectorSize, Int64 length)
    {
        List<Partition> partitions = new List<Partition>();
        HashSet<Guid> identifiers = new HashSet<Guid>();
        for (Int32 offset = 0; offset < primary.Entries.Length; offset += primary.EntrySize)
        {
            ReadOnlySpan<Byte> entry = primary.Entries.AsSpan(offset, primary.EntrySize);
            if (new Guid(entry[..16]) == Guid.Empty) continue;
            Guid id = new Guid(entry.Slice(16, 16));
            Int64 first = ReadInt64(entry, 32);
            Int64 end = ReadInt64(entry, 40);
            if (id == Guid.Empty || !identifiers.Add(id) || first < primary.First || end > primary.Last || first > end)
                throw new InvalidDataException("GPT contains an invalid partition.");
            String name = Encoding.Unicode.GetString(entry.Slice(56, 72)).Split('\0')[0];
            partitions.Add(new Partition(name, first, end));
        }

        Int64 previous = 0;
        foreach (Partition partition in partitions.OrderBy(partition => partition.FirstSector))
        {
            if (partition.FirstSector <= previous) throw new InvalidDataException("GPT partitions overlap.");
            previous = partition.LastSector;
        }
        return new PartitionTable(primary.DiskId, sectorSize, length, partitions.ToArray());
    }

    private sealed record Header(Guid DiskId, Int64 First, Int64 Last, Int32 EntrySize, Byte[] Entries);

    private static Boolean MatchingEntries(Header primary, Header backup, Boolean factoryLayout)
    {
        if (primary.Entries.AsSpan().SequenceEqual(backup.Entries)) return true;
        if (primary.Entries.Length != backup.Entries.Length) return false;

        if (factoryLayout)
        {
            // The RM-940 factory backup GPT sets the no-drive-letter bit on MainOS.
            // Both tables have already passed their own CRC checks.
            for (Int32 offset = 0; offset < primary.Entries.Length; offset += primary.EntrySize)
            {
                ReadOnlySpan<Byte> left = primary.Entries.AsSpan(offset, primary.EntrySize);
                ReadOnlySpan<Byte> right = backup.Entries.AsSpan(offset, backup.EntrySize);
                if (left.SequenceEqual(right)) continue;
                if (!left[..55].SequenceEqual(right[..55]) || !left[56..].SequenceEqual(right[56..]) ||
                    left[55] != 0 || right[55] != 0x80 ||
                    Encoding.Unicode.GetString(left.Slice(56, 72)).TrimEnd('\0') != "MainOS")
                    return false;
            }
            return true;
        }

        // Spec B bootloader unlock updates the primary GPT (splitting UEFI_BS_NV -> BACKUP_BS_NV + UEFI_BS_NV
        // and adding IS_UNLOCKED) while leaving the factory backup GPT untouched at the end of eMMC.
        PartitionTable primaryDecoded = Decode(primary, 512, checked((primary.Last + 34) * 512));
        PartitionTable backupDecoded = Decode(backup, 512, checked((backup.Last + 34) * 512));
        Partition? backupBsNv = primaryDecoded.Partitions.SingleOrDefault(p => p.Name == "BACKUP_BS_NV");
        Partition? factoryBsNv = backupDecoded.Partitions.SingleOrDefault(p => p.Name == "UEFI_BS_NV");
        if (backupBsNv == null || factoryBsNv == null ||
            backupBsNv.FirstSector != factoryBsNv.FirstSector ||
            backupBsNv.LastSector != factoryBsNv.LastSector)
        {
            return false;
        }

        foreach (Partition bp in backupDecoded.Partitions)
        {
            if (bp.Name == "UEFI_BS_NV") continue;
            if (!primaryDecoded.Partitions.Contains(bp)) return false;
        }
        return true;
    }

    private static Header ReadHeader(Stream source, Int64 here, Int64 other, Int32 sector)
    {
        Byte[] block = new Byte[sector];
        source.Position = checked(here * sector);
        source.ReadExactly(block);
        Int32 headerSize = ReadInt32(block, 12);
        if (!block.AsSpan(0, 8).SequenceEqual("EFI PART"u8) || ReadInt32(block, 8) != 65536 ||
            headerSize < 92 || headerSize > sector || ReadInt64(block, 24) != here || ReadInt64(block, 32) != other)
            throw new InvalidDataException($"Invalid GPT header at sector {here}.");

        UInt32 headerCrc = BinaryPrimitives.ReadUInt32LittleEndian(block.AsSpan(16));
        block.AsSpan(16, 4).Clear();
        if (Crc32.HashToUInt32(block.AsSpan(0, headerSize)) != headerCrc)
            throw new InvalidDataException("GPT header CRC mismatch.");

        Int64 first = ReadInt64(block, 40);
        Int64 last = ReadInt64(block, 48);
        Guid id = new Guid(block.AsSpan(56, 16));
        Int64 table = ReadInt64(block, 72);
        Int32 count = ReadInt32(block, 80);
        Int32 width = ReadInt32(block, 84);
        Int64 bytes = (Int64)count * width;
        if (id == Guid.Empty || first <= 1 || last < first || last >= Math.Max(here, other) ||
            count <= 0 || width < 128 || width % 128 != 0 || bytes > 16 * 1024 * 1024)
            throw new InvalidDataException("Invalid GPT entry array geometry.");

        Int64 sectors = (bytes + sector - 1) / sector;
        Boolean inBounds = here == 1 ? table > 1 && table <= first - sectors : table > last && table <= here - sectors;
        if (!inBounds) throw new InvalidDataException("GPT entry array outside reserved space.");
        Byte[] entries = new Byte[checked((Int32)(sectors * sector))];
        source.Position = checked(table * sector);
        source.ReadExactly(entries);
        Array.Resize(ref entries, checked((Int32)bytes));
        if (Crc32.HashToUInt32(entries) != BinaryPrimitives.ReadUInt32LittleEndian(block.AsSpan(88)))
            throw new InvalidDataException("GPT entry array CRC mismatch.");
        return new Header(id, first, last, width, entries);
    }

    private static Int64 ReadInt64(ReadOnlySpan<Byte> bytes, Int32 offset) =>
        BinaryPrimitives.ReadInt64LittleEndian(bytes[offset..]);

    private static Int32 ReadInt32(ReadOnlySpan<Byte> bytes, Int32 offset) =>
        BinaryPrimitives.ReadInt32LittleEndian(bytes[offset..]);
}

