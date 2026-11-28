using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

namespace WPO.Linux;

public sealed record InitramfsResult(String Path, Int64 Bytes, String Sha256, String BusyBoxSha256);

public sealed record FirstPartyInitramfsResult(
    String Path,
    Int64 Bytes,
    String Sha256,
    String InitSha256,
    String MetroUiSha256,
    Int32 OverlayFiles);

public static class LinuxInitramfs
{
    public static FirstPartyInitramfsResult BuildFirstPartyWpo(
        String wpoInitPath,
        String wpoMetroUiPath,
        String destination,
        String? overlayDir = null)
    {
        String output = Path.GetFullPath(destination);
        if (Path.Exists(output))
            File.Delete(output);

        Byte[] initBin = File.ReadAllBytes(Path.GetFullPath(wpoInitPath));
        Byte[] uiBin = File.ReadAllBytes(Path.GetFullPath(wpoMetroUiPath));
        CheckStaticArmExecutable(initBin);
        CheckStaticArmExecutable(uiBin);

        String? parent = Path.GetDirectoryName(output);
        if (!String.IsNullOrEmpty(parent))
            Directory.CreateDirectory(parent);

        String stage = output + "." + Guid.NewGuid().ToString("N") + ".partial";
        Int32 overlayCount = 0;
        try
        {
            using (FileStream file = new FileStream(stage, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                using (GZipStream archive = new GZipStream(file, CompressionLevel.Optimal, leaveOpen: true))
                {
                    UInt32 inode = 0;
                    HashSet<String> dirs = new HashSet<String>(StringComparer.Ordinal);
                    void EnsureDir(String dir)
                    {
                        String trimmed = dir.Trim('/');
                        if (String.IsNullOrEmpty(trimmed)) return;
                        String[] parts = trimmed.Split('/');
                        String cur = String.Empty;
                        foreach (String part in parts)
                        {
                            cur = String.IsNullOrEmpty(cur) ? part : (cur + "/" + part);
                            if (dirs.Add(cur))
                                Entry(archive, ++inode, cur, 0x41ED, []);
                        }
                    }

                    foreach (String d in new String[] { "bin", "data", "dev", "dev/pts", "etc", "lib", "lib/firmware", "proc", "root", "run", "sys", "tmp", "usr", "usr/bin" })
                        EnsureDir(d);

                    Entry(archive, ++inode, "dev/console", 0x2180, [], 5, 1);
                    Entry(archive, ++inode, "dev/null", 0x21B6, [], 1, 3);
                    Entry(archive, ++inode, "init", 0x81ED, initBin);
                    Entry(archive, ++inode, "usr/bin/wpo-metro-ui", 0x81ED, uiBin);

                    if (!String.IsNullOrWhiteSpace(overlayDir))
                    {
                        String fullOverlay = Path.GetFullPath(overlayDir);
                        if (!Directory.Exists(fullOverlay))
                            throw new DirectoryNotFoundException($"Overlay directory not found: {fullOverlay}");

                        foreach (String filePath in Directory.EnumerateFiles(fullOverlay, "*", SearchOption.AllDirectories).OrderBy(p => p, StringComparer.Ordinal))
                        {
                            String rel = Path.GetRelativePath(fullOverlay, filePath).Replace('\\', '/');
                            String? relDir = Path.GetDirectoryName(rel)?.Replace('\\', '/');
                            if (!String.IsNullOrEmpty(relDir))
                                EnsureDir(relDir);
                            Byte[] payload = File.ReadAllBytes(filePath);
                            UInt32 mode = rel.StartsWith("bin/", StringComparison.Ordinal) || rel.StartsWith("usr/bin/", StringComparison.Ordinal)
                                ? 0x81EDU
                                : 0x81A4U;
                            Entry(archive, ++inode, rel, mode, payload);
                            overlayCount++;
                        }
                    }

                    Entry(archive, ++inode, "TRAILER!!!", 0, []);
                }
                file.Flush(flushToDisk: true);
            }

            FirstPartyInitramfsResult result;
            using (FileStream finished = File.OpenRead(stage))
            {
                result = new FirstPartyInitramfsResult(
                    output,
                    finished.Length,
                    Convert.ToHexString(SHA256.HashData(finished)),
                    Convert.ToHexString(SHA256.HashData(initBin)),
                    Convert.ToHexString(SHA256.HashData(uiBin)),
                    overlayCount);
            }
            File.Move(stage, output);
            return result;
        }
        finally
        {
            if (File.Exists(stage))
                File.Delete(stage);
        }
    }
    private const String InitTable = """
        ::sysinit:/bin/busybox mount -t devtmpfs devtmpfs /dev
        ::sysinit:/bin/busybox mount -t proc proc /proc
        ::sysinit:/bin/busybox mount -t sysfs sysfs /sys
        ::sysinit:/bin/busybox uname -a
        ::sysinit:/bin/busybox echo WPO early userspace ready
        ::askfirst:-/bin/sh
        ::shutdown:/bin/busybox umount -a -r
        """;

    public static InitramfsResult BuildArm32(String busyBoxPath, String destination)
    {
        String output = Path.GetFullPath(destination);
        if (Path.Exists(output)) throw new IOException("Choose a new initramfs output path.");
        using FileStream source = File.OpenRead(busyBoxPath);
        if (source.Length is < 52 or > 64 * 1024 * 1024)
            throw new InvalidDataException("Expected a static 32-bit ARM BusyBox executable, up to 64 MiB.");
        Byte[] busyBox = new Byte[checked((Int32)source.Length)];
        source.ReadExactly(busyBox);
        CheckStaticArmExecutable(busyBox);
        String stage = output + "." + Guid.NewGuid().ToString("N") + ".partial";
        try
        {
            using (FileStream file = new FileStream(stage, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                using (GZipStream archive = new GZipStream(file, CompressionLevel.Optimal, leaveOpen: true))
                {
                    UInt32 inode = 0;
                    foreach (String directory in new String[] { "bin", "dev", "etc", "proc", "sys" })
                        Entry(archive, ++inode, directory, 0x41ED, []);
                    Entry(archive, ++inode, "dev/console", 0x2180, [], 5, 1);
                    Entry(archive, ++inode, "dev/null", 0x21B6, [], 1, 3);
                    Entry(archive, ++inode, "bin/busybox", 0x81ED, busyBox);
                    Entry(archive, ++inode, "bin/sh", 0xA1FF, "busybox"u8);
                    Entry(archive, ++inode, "init", 0xA1FF, "bin/busybox"u8);
                    Entry(archive, ++inode, "etc/inittab", 0x81A4,
                        Encoding.ASCII.GetBytes(InitTable.ReplaceLineEndings("\n") + "\n"));
                    Entry(archive, ++inode, "TRAILER!!!", 0, []);
                }
                file.Flush(flushToDisk: true);
            }
            InitramfsResult result;
            using (FileStream finished = File.OpenRead(stage))
            {
                result = new InitramfsResult(output, finished.Length, Convert.ToHexString(SHA256.HashData(finished)),
                    Convert.ToHexString(SHA256.HashData(busyBox)));
            }
            File.Move(stage, output);
            return result;
        }
        finally { File.Delete(stage); }
    }

    private static void Entry(Stream archive, UInt32 inode, String path, UInt32 mode, ReadOnlySpan<Byte> data,
        UInt32 deviceMajor = 0, UInt32 deviceMinor = 0)
    {
        Byte[] name = Encoding.ASCII.GetBytes(path + "\0");
        UInt32 links = (mode & 0xF000) == 0x4000 ? 2U : 1U;
        String header = FormattableString.Invariant(
            $"070701{inode:X8}{mode:X8}{0:X8}{0:X8}{links:X8}{0:X8}{data.Length:X8}{0:X8}{0:X8}{deviceMajor:X8}{deviceMinor:X8}{name.Length:X8}{0:X8}");
        archive.Write(Encoding.ASCII.GetBytes(header));
        archive.Write(name);
        ReadOnlySpan<Byte> padding = [0, 0, 0];
        archive.Write(padding[..(-(header.Length + name.Length) & 3)]);
        archive.Write(data);
        archive.Write(padding[..(-data.Length & 3)]);
    }

    private static void CheckStaticArmExecutable(ReadOnlySpan<Byte> elf)
    {
        if (!elf[..4].SequenceEqual("\u007fELF"u8) || !elf.Slice(4, 3).SequenceEqual(new Byte[] { 1, 1, 1 })
            || BinaryPrimitives.ReadUInt16LittleEndian(elf[16..]) != 2
            || BinaryPrimitives.ReadUInt16LittleEndian(elf[18..]) != 40
            || BinaryPrimitives.ReadUInt32LittleEndian(elf[20..]) != 1 || elf[39] != 5)
            throw new InvalidDataException("Expected a little-endian ARM32 EABI5 executable.");

        UInt32 start = BinaryPrimitives.ReadUInt32LittleEndian(elf[28..]);
        UInt16 size = BinaryPrimitives.ReadUInt16LittleEndian(elf[42..]);
        UInt16 count = BinaryPrimitives.ReadUInt16LittleEndian(elf[44..]);
        UInt32 entry = BinaryPrimitives.ReadUInt32LittleEndian(elf[24..]) & ~1U;
        if (size != 32 || start < 52 || (UInt64)start + (UInt64)size * count > (UInt64)elf.Length)
            throw new InvalidDataException("Invalid ARM32 program header table.");
        Boolean executableEntry = false;
        for (Int32 index = 0; index < count; index++)
        {
            ReadOnlySpan<Byte> program = elf.Slice(checked((Int32)start + index * size), size);
            UInt32 type = BinaryPrimitives.ReadUInt32LittleEndian(program);
            if (type is 2 or 3) throw new InvalidDataException("Early userspace requires a statically linked BusyBox.");
            if (type != 1) continue;
            UInt32 offset = BinaryPrimitives.ReadUInt32LittleEndian(program[4..]);
            UInt32 address = BinaryPrimitives.ReadUInt32LittleEndian(program[8..]);
            UInt32 bytes = BinaryPrimitives.ReadUInt32LittleEndian(program[16..]);
            UInt32 memoryBytes = BinaryPrimitives.ReadUInt32LittleEndian(program[20..]);
            UInt32 flags = BinaryPrimitives.ReadUInt32LittleEndian(program[24..]);
            if ((UInt64)offset + bytes > (UInt64)elf.Length || bytes > memoryBytes)
                throw new InvalidDataException("ARM32 load segment exceeds the file or memory range.");
            if ((flags & 1) != 0 && entry >= address && (UInt64)entry < (UInt64)address + bytes)
                executableEntry = true;
        }
        if (!executableEntry) throw new InvalidDataException("ARM32 entry point is outside its executable segments.");
    }
}
