using System.Buffers.Binary;
using System.IO.Hashing;
using System.Security.Cryptography;
using System.Text;
using WPO.Core;

namespace WPO.SelfTest;

public static class Program
{
    public static void Main(String[] arguments)
    {
        foreach (Int32 sector in new Int32[] { 512, 4096 })
        {
            DirectoryInfo root = Directory.CreateTempSubdirectory("WPO-Test-");
            try { TestCapture(root.FullName, sector); }
            finally { root.Delete(true); }
            Console.WriteLine($"Passed capture, extraction and rejection checks for {sector}-byte sectors.");
        }
        TestPrimarySnapshot();
        UsbDiscoveryChecks.Run();
        LinuxBootChecks.Run();
        EfiespDualBootChecks.Run();
        NokiaFlashChecks.Run();
        if (arguments is [String factoryImage])
        {
            TestFactoryImage(factoryImage);
            NokiaFlashChecks.TestRealFfuHeaders(factoryImage);
        }
        else if (arguments.Length != 0) throw new ArgumentException("Expected an optional RM-940 factory FFU path.");
    }

    private static void TestPrimarySnapshot()
    {
        Byte[] disk = BuildDisk(512);
        Byte[] snapshot = disk[..(34 * 512)];
        PartitionTable table = PartitionTable.ReadPrimarySnapshot(snapshot);
        if (table.Length != disk.Length || table.Partitions is not [{ Name: "PLAT", FirstSector: 5, LastSector: 7 }])
            throw new InvalidDataException("Wrong primary GPT geometry or partition.");
        Expect<InvalidDataException>(() => PartitionTable.ReadPrimarySnapshot(snapshot[..^1]));
        snapshot[1024] ^= 1;
        Expect<InvalidDataException>(() => PartitionTable.ReadPrimarySnapshot(snapshot));
        Console.WriteLine("Passed primary GPT snapshot geometry, truncation and CRC checks.");
    }

    private static void TestFactoryImage(String path)
    {
        using FactoryDisk disk = new FactoryDisk(path);
        if (disk.Image.Sha256 != "525D32C682B6E9AC127020E76200A81CBF0C7E777CDB8C466392B085E275107B" ||
            disk.Length != 12884901888L || disk.Layout.Partitions.Length != 28)
            throw new InvalidDataException("Expected the RM-940 AT&T 14484.37028 factory fixture.");

        DirectoryInfo root = Directory.CreateTempSubdirectory("WPO-Factory-Test-");
        try
        {
            String output = Path.Combine(root.FullName, "plat.img");
            String digest = disk.Extract("PLAT", output);
            if (digest != "497BB5FE7BBDFDA2121A847706D72DD59B296411CD05126E7746BAD6888D61D1" ||
                new FileInfo(output).Length != 8388608)
                throw new InvalidDataException("Unexpected PLAT contents.");
            Expect<IOException>(() => disk.Extract("PLAT", output));
            Expect<InvalidDataException>(() => disk.Extract("Missing", output));

            using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            Partition system = disk.Layout.Partitions.Single(partition => partition.Name == "MainOS");
            disk.Position = system.FirstSector * disk.Layout.SectorSize;
            Int64 remaining = (system.LastSector - system.FirstSector + 1) * disk.Layout.SectorSize;
            Byte[] buffer = new Byte[1024 * 1024];
            while (remaining > 0)
            {
                Int32 count = (Int32)Math.Min(remaining, buffer.Length);
                disk.ReadExactly(buffer.AsSpan(0, count));
                hash.AppendData(buffer, 0, count);
                remaining -= count;
            }
            if (Convert.ToHexString(hash.GetHashAndReset()) != "1BD41ED8F9837FD2297D08CEF4DE659EBDE6DD567CAAF5F6DB6026042FF27E7F")
                throw new InvalidDataException("Unexpected MainOS contents.");
            Console.WriteLine("Passed factory layout, sparse MainOS reconstruction and PLAT export checks.");
        }
        finally { root.Delete(true); }
    }

    private static void TestCapture(String root, Int32 sector)
    {
        Byte[] bytes = BuildDisk(sector);
        using MemoryStream source = new MemoryStream(bytes);
        DeviceLayout device = new DeviceLayout("fixture", "synthetic", [new Partition("PLAT", 5, 7)]);
        String output = Path.Combine(root, "backup");
        String wrong = Path.Combine(root, "wrong");
        DeviceLayout other = device with { Partitions = [new Partition("PLAT", 6, 7)] };
        Expect<InvalidDataException>(() => DiskCapture.Create(source, bytes.Length, sector, other, wrong));
        if (Directory.Exists(wrong)) throw new Exception("Mismatched source published a backup.");

        CaptureManifest result = DiskCapture.Create(source, bytes.Length, sector, device, output);
        if (result.Sha256 != Convert.ToHexString(SHA256.HashData(bytes))) throw new Exception("Wrong full image digest.");
        DiskCapture.Verify(output);
        Expect<IOException>(() => DiskCapture.Create(source, bytes.Length, sector, device, output));
        String part = Path.Combine(root, "plat.bin");
        DiskCapture.Extract(output, "plat", part);
        if (!File.ReadAllBytes(part).AsSpan().SequenceEqual(bytes.AsSpan(sector * 5, sector * 3)))
            throw new Exception("Wrong partition payload.");
        Expect<IOException>(() => DiskCapture.Extract(output, "PLAT", part));

        if (sector == 512)
        {
            String gptPath = Path.Combine(root, "primary-gpt.bin");
            File.WriteAllBytes(gptPath, bytes[..(34 * sector)]);
            String expected = Convert.ToHexString(SHA256.HashData(bytes.AsSpan(sector * 5, sector * 3)));
            PartitionFileVerification evidence = DiskCapture.VerifyPartition(gptPath, "plat", part);
            if (evidence.Bytes != sector * 3 || evidence.Sha256 != expected || evidence.ExpectedHashMatched != null ||
                evidence.Partition.Name != "PLAT" || evidence.DiskId != result.Disk.DiskId)
                throw new InvalidDataException("Wrong standalone partition evidence.");
            if (DiskCapture.VerifyPartition(gptPath, "PLAT", part, expected.ToLowerInvariant()).ExpectedHashMatched != true)
                throw new InvalidDataException("Expected independently supplied digest to match.");
            Expect<InvalidDataException>(() => DiskCapture.VerifyPartition(gptPath, "PLAT", part, new String('0', 64)));
            Expect<InvalidDataException>(() => DiskCapture.VerifyPartition(gptPath, "PLAT", part, "invalid"));
            Expect<InvalidDataException>(() => DiskCapture.VerifyPartition(gptPath, "Missing", part));
            using (FileStream truncated = File.OpenWrite(part)) truncated.SetLength(sector * 3 - 1);
            Expect<InvalidDataException>(() => DiskCapture.VerifyPartition(gptPath, "PLAT", part));
            Console.WriteLine("Passed standalone partition image size and digest checks.");
        }

        String imagePath = Path.Combine(output, "disk.img");
        bytes[7 * sector + 4] ^= 1;
        File.WriteAllBytes(imagePath, bytes);
        Expect<InvalidDataException>(() => DiskCapture.Verify(output));
        bytes[bytes.Length - sector] ^= 1;
        Expect<InvalidDataException>(() => PartitionTable.Read(source, bytes.Length, sector));
        using (FileStream truncated = File.OpenWrite(imagePath)) truncated.SetLength(bytes.Length - sector);
        Expect<InvalidDataException>(() => DiskCapture.Verify(output));
    }

    private static Byte[] BuildDisk(Int32 sector)
    {
        const Int32 Sectors = 64;
        Byte[] disk = new Byte[Sectors * sector];
        RandomNumberGenerator.Fill(disk.AsSpan(5 * sector, 3 * sector));
        Byte[] entries = new Byte[128 * 4];
        Guid.NewGuid().TryWriteBytes(entries.AsSpan(0, 16));
        Guid.NewGuid().TryWriteBytes(entries.AsSpan(16, 16));
        Put64(entries, 32, 5);
        Put64(entries, 40, 7);
        Encoding.Unicode.GetBytes("PLAT").CopyTo(entries, 56);
        Guid diskId = Guid.NewGuid();
        foreach (Int32 here in new Int32[] { 1, Sectors - 1 })
        {
            Int32 arraySector = here == 1 ? 2 : Sectors - 2;
            entries.CopyTo(disk, arraySector * sector);
            Span<Byte> header = disk.AsSpan(here * sector, sector);
            "EFI PART"u8.CopyTo(header);
            Put32(header, 8, 65536);
            Put32(header, 12, 92);
            Put64(header, 24, here);
            Put64(header, 32, here == 1 ? Sectors - 1 : 1);
            Put64(header, 40, 4);
            Put64(header, 48, Sectors - 3);
            diskId.TryWriteBytes(header.Slice(56, 16));
            Put64(header, 72, arraySector);
            Put32(header, 80, 4);
            Put32(header, 84, 128);
            Put32(header, 88, Crc32.HashToUInt32(entries));
            Put32(header, 16, Crc32.HashToUInt32(header[..92]));
        }
        return disk;
    }

    private static void Put32(Span<Byte> data, Int32 offset, UInt32 value) =>
        BinaryPrimitives.WriteUInt32LittleEndian(data[offset..], value);

    private static void Put64(Span<Byte> data, Int32 offset, Int64 value) =>
        BinaryPrimitives.WriteInt64LittleEndian(data[offset..], value);

    private static void Expect<T>(Action action) where T : Exception
    {
        try { action(); }
        catch (T) { return; }
        throw new Exception($"Expected {typeof(T).Name}.");
    }
}

