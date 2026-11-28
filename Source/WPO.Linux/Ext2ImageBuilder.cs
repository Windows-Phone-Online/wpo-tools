using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace WPO.Linux;

public sealed record Ext2ImageReport(
    String Path,
    Int64 Bytes,
    String Sha256,
    UInt32 TotalBlocks,
    UInt32 FreeBlocks,
    UInt32 TotalInodes,
    UInt32 FreeInodes,
    Int32 FilesWritten);

public static class Ext2ImageBuilder
{
    private const Int32 BlockSize = 4096;
    private const UInt32 BlocksPerGroup = 32768U;
    private const UInt32 InodesPerGroup = 2048U;
    private const Int32 InodeSize = 128;
    private const UInt16 Ext2Magic = 0xEF53;

    public static Ext2ImageReport BuildFromDirectory(String sourceDirectory, Int32 sizeMegabytes, String destinationPath)
    {
        if (sizeMegabytes is < 16 or > 128)
            throw new ArgumentOutOfRangeException(nameof(sizeMegabytes), "Single-group bootable ext2 image size must be between 16 and 128 MiB.");

        String rootDir = Path.GetFullPath(sourceDirectory);
        if (!Directory.Exists(rootDir))
            throw new DirectoryNotFoundException($"Source directory not found: {rootDir}");

        String output = Path.GetFullPath(destinationPath);
        if (Path.Exists(output))
            throw new IOException("Choose a new ext2 output image path.");

        Int32 totalBytes = checked(sizeMegabytes * 1024 * 1024);
        UInt32 totalBlocks = checked((UInt32)(totalBytes / BlockSize));
        Byte[] image = new Byte[totalBytes];

        // Single block-group layout (4096-byte blocks):
        // Block 0: Boot sector + Superblock at offset 1024
        // Block 1: Group Descriptor Table (1 group = 32 bytes)
        // Block 2: Block Bitmap
        // Block 3: Inode Bitmap
        // Blocks 4..67: Inode Table (2048 * 128 bytes = 262,144 bytes = 64 blocks)
        // Blocks 68..(totalBlocks-1): Data blocks
        const UInt32 BlockBitmapBlock = 2U;
        const UInt32 InodeBitmapBlock = 3U;
        const UInt32 InodeTableFirstBlock = 4U;
        const UInt32 InodeTableBlocks = (InodesPerGroup * InodeSize) / BlockSize; // 64
        UInt32 nextFreeBlock = InodeTableFirstBlock + InodeTableBlocks; // 68
        UInt32 nextFreeInode = 12U; // 1..10 reserved, 2 is root directory, 11 is lost+found
        UInt16 usedDirectories = 0;
        Int32 filesWritten = 0;

        UInt32 AllocateBlock()
        {
            if (nextFreeBlock >= totalBlocks)
                throw new IOException("ext2 image ran out of free 4 KiB blocks; increase sizeMegabytes.");
            UInt32 b = nextFreeBlock++;
            SetBit(image.AsSpan((Int32)(BlockBitmapBlock * BlockSize), BlockSize), (Int32)b);
            return b;
        }

        UInt32 AllocateInode()
        {
            if (nextFreeInode > InodesPerGroup)
                throw new IOException("ext2 image ran out of inodes.");
            UInt32 ino = nextFreeInode++;
            SetBit(image.AsSpan((Int32)(InodeBitmapBlock * BlockSize), BlockSize), (Int32)(ino - 1U));
            return ino;
        }

        // Mark metadata blocks 0..67 and trailing out-of-range bits in block bitmap as used
        Span<Byte> blockBitmap = image.AsSpan((Int32)(BlockBitmapBlock * BlockSize), BlockSize);
        for (Int32 b = 0; b < (Int32)nextFreeBlock; b++)
            SetBit(blockBitmap, b);
        for (Int32 b = (Int32)totalBlocks; b < (Int32)BlocksPerGroup; b++)
            SetBit(blockBitmap, b);

        // Mark reserved inodes 1..11 in inode bitmap as used
        Span<Byte> inodeBitmap = image.AsSpan((Int32)(InodeBitmapBlock * BlockSize), BlockSize);
        for (Int32 idx = 0; idx < 11; idx++)
            SetBit(inodeBitmap, idx);
        for (Int32 idx = (Int32)InodesPerGroup; idx < BlockSize * 8; idx++)
            SetBit(inodeBitmap, idx);

        UInt32[] StorePayloadBlocks(ReadOnlySpan<Byte> payload, out UInt32 totalAllocatedBlocks)
        {
            Int32 dataBlockCount = (payload.Length + BlockSize - 1) / BlockSize;
            UInt32[] iBlock = new UInt32[15];
            UInt32 allocated = 0U;

            UInt32[] dataBlocks = new UInt32[dataBlockCount];
            for (Int32 index = 0; index < dataBlockCount; index++)
            {
                UInt32 blk = AllocateBlock();
                allocated++;
                dataBlocks[index] = blk;
                Int32 srcOff = index * BlockSize;
                Int32 take = Math.Min(BlockSize, payload.Length - srcOff);
                payload.Slice(srcOff, take).CopyTo(image.AsSpan(checked((Int32)(blk * BlockSize)), take));
            }

            Int32 directCount = Math.Min(12, dataBlockCount);
            for (Int32 index = 0; index < directCount; index++)
                iBlock[index] = dataBlocks[index];

            if (dataBlockCount > 12)
            {
                const Int32 PtrPerBlock = BlockSize / 4; // 1024
                Int32 singleCount = Math.Min(PtrPerBlock, dataBlockCount - 12);
                UInt32 indBlock = AllocateBlock();
                allocated++;
                iBlock[12] = indBlock;
                Span<Byte> indSpan = image.AsSpan(checked((Int32)(indBlock * BlockSize)), BlockSize);
                for (Int32 index = 0; index < singleCount; index++)
                    BinaryPrimitives.WriteUInt32LittleEndian(indSpan[(index * 4)..], dataBlocks[12 + index]);

                if (dataBlockCount > 12 + PtrPerBlock)
                {
                    Int32 remaining = dataBlockCount - (12 + PtrPerBlock);
                    UInt32 dindBlock = AllocateBlock();
                    allocated++;
                    iBlock[13] = dindBlock;
                    Int32 l1Needed = (remaining + PtrPerBlock - 1) / PtrPerBlock;
                    if (l1Needed > PtrPerBlock)
                        throw new IOException("File exceeds double-indirect ext2 capacity.");
                    for (Int32 l1 = 0; l1 < l1Needed; l1++)
                    {
                        UInt32 subInd = AllocateBlock();
                        allocated++;
                        BinaryPrimitives.WriteUInt32LittleEndian(
                            image.AsSpan(checked((Int32)(dindBlock * BlockSize + l1 * 4))), subInd);
                        Int32 subCount = Math.Min(PtrPerBlock, remaining - l1 * PtrPerBlock);
                        Span<Byte> subSpan = image.AsSpan(checked((Int32)(subInd * BlockSize)), BlockSize);
                        for (Int32 subIdx = 0; subIdx < subCount; subIdx++)
                        {
                            Int32 srcBlockIdx = 12 + PtrPerBlock + l1 * PtrPerBlock + subIdx;
                            BinaryPrimitives.WriteUInt32LittleEndian(subSpan[(subIdx * 4)..], dataBlocks[srcBlockIdx]);
                        }
                    }
                }
            }

            totalAllocatedBlocks = allocated;
            return iBlock;
        }

        void WriteInode(UInt32 ino, UInt16 mode, UInt16 links, UInt32 byteSize, UInt32 allocated4kBlocks, UInt32[] iBlock)
        {
            Int32 off = checked((Int32)(InodeTableFirstBlock * BlockSize + (ino - 1U) * InodeSize));
            Span<Byte> inode = image.AsSpan(off, InodeSize);
            inode.Clear();
            UInt32 now = 1763490000U;
            BinaryPrimitives.WriteUInt16LittleEndian(inode[0..], mode);
            BinaryPrimitives.WriteUInt32LittleEndian(inode[4..], byteSize);
            BinaryPrimitives.WriteUInt32LittleEndian(inode[8..], now);
            BinaryPrimitives.WriteUInt32LittleEndian(inode[12..], now);
            BinaryPrimitives.WriteUInt32LittleEndian(inode[16..], now);
            BinaryPrimitives.WriteUInt16LittleEndian(inode[26..], links);
            BinaryPrimitives.WriteUInt32LittleEndian(inode[28..], allocated4kBlocks * (BlockSize / 512U));
            for (Int32 index = 0; index < 15; index++)
                BinaryPrimitives.WriteUInt32LittleEndian(inode[(40 + index * 4)..], iBlock[index]);
        }

        Byte[] BuildDirectoryPayload(UInt32 selfIno, UInt32 parentIno, List<(String Name, UInt32 Ino, Byte FileType)> children)
        {
            List<(String Name, UInt32 Ino, Byte FileType)> all = new List<(String Name, UInt32 Ino, Byte FileType)>
            {
                (".", selfIno, 2),
                ("..", parentIno, 2)
            };
            all.AddRange(children);

            using MemoryStream ms = new MemoryStream();
            Int32 posInBlock = 0;
            for (Int32 index = 0; index < all.Count; index++)
            {
                (String name, UInt32 ino, Byte ftype) = all[index];
                Byte[] nameBytes = Encoding.UTF8.GetBytes(name);
                if (nameBytes.Length > 255) throw new InvalidDataException($"Filename '{name}' exceeds 255 bytes.");
                Int32 needed = (8 + nameBytes.Length + 3) & ~3;
                if (posInBlock + needed > BlockSize)
                {
                    throw new IOException("Single directory exceeds 4096-byte directory block.");
                }
                Boolean isLast = index == all.Count - 1;
                Int32 recLen = isLast ? (BlockSize - posInBlock) : needed;
                Byte[] rec = new Byte[recLen];
                BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(0), ino);
                BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(4), (UInt16)recLen);
                rec[6] = (Byte)nameBytes.Length;
                rec[7] = ftype;
                nameBytes.CopyTo(rec.AsSpan(8));
                ms.Write(rec);
                posInBlock += recLen;
            }
            return ms.ToArray();
        }

        void PopulateDirectory(String hostDir, UInt32 dirIno, UInt32 parentIno, Boolean isRoot)
        {
            usedDirectories++;
            List<(String Name, UInt32 Ino, Byte FileType)> entries = new List<(String Name, UInt32 Ino, Byte FileType)>();
            UInt16 subDirLinks = 2;

            if (isRoot)
            {
                // Inode 11: lost+found
                usedDirectories++;
                Byte[] lfBytes = BuildDirectoryPayload(11U, 2U, []);
                UInt32[] lfBlocks = StorePayloadBlocks(lfBytes, out UInt32 lfAlloc);
                WriteInode(11U, (UInt16)0x41ED, 2, (UInt32)lfBytes.Length, lfAlloc, lfBlocks);
                entries.Add(("lost+found", 11U, 2));
                subDirLinks++;
            }

            foreach (String subDir in Directory.EnumerateDirectories(hostDir).Order(StringComparer.Ordinal))
            {
                String name = Path.GetFileName(subDir);
                UInt32 childIno = AllocateInode();
                entries.Add((name, childIno, 2));
                subDirLinks++;
                PopulateDirectory(subDir, childIno, dirIno, isRoot: false);
            }

            foreach (String file in Directory.EnumerateFiles(hostDir).Order(StringComparer.Ordinal))
            {
                String name = Path.GetFileName(file);
                Byte[] fileBytes = File.ReadAllBytes(file);
                UInt32 fileIno = AllocateInode();
                Boolean exec = name.EndsWith(".sh", StringComparison.Ordinal) ||
                    hostDir.Replace('\\', '/').EndsWith("/bin", StringComparison.Ordinal) ||
                    hostDir.Replace('\\', '/').EndsWith("/sbin", StringComparison.Ordinal);
                UInt16 mode = exec ? (UInt16)0x81EDU : (UInt16)0x81A4U;
                UInt32[] fBlocks = StorePayloadBlocks(fileBytes, out UInt32 fAlloc);
                WriteInode(fileIno, mode, 1, checked((UInt32)fileBytes.Length), fAlloc, fBlocks);
                entries.Add((name, fileIno, 1));
                filesWritten++;
            }

            Byte[] dirBytes = BuildDirectoryPayload(dirIno, parentIno, entries);
            UInt32[] dBlocks = StorePayloadBlocks(dirBytes, out UInt32 dAlloc);
            WriteInode(dirIno, (UInt16)0x41ED, subDirLinks, (UInt32)dirBytes.Length, dAlloc, dBlocks);
        }

        PopulateDirectory(rootDir, 2U, 2U, isRoot: true);

        UInt32 freeBlocks = totalBlocks - nextFreeBlock;
        UInt32 freeInodes = InodesPerGroup - (nextFreeInode - 1U);

        // Write Superblock at offset 1024
        Span<Byte> sb = image.AsSpan(1024, 1024);
        BinaryPrimitives.WriteUInt32LittleEndian(sb[0..], InodesPerGroup);
        BinaryPrimitives.WriteUInt32LittleEndian(sb[4..], totalBlocks);
        BinaryPrimitives.WriteUInt32LittleEndian(sb[8..], 0U);
        BinaryPrimitives.WriteUInt32LittleEndian(sb[12..], freeBlocks);
        BinaryPrimitives.WriteUInt32LittleEndian(sb[16..], freeInodes);
        BinaryPrimitives.WriteUInt32LittleEndian(sb[20..], 0U); // s_first_data_block = 0 for 4 KiB blocks
        BinaryPrimitives.WriteUInt32LittleEndian(sb[24..], 2U); // log2(4096) - 10 = 2
        BinaryPrimitives.WriteUInt32LittleEndian(sb[28..], 2U);
        BinaryPrimitives.WriteUInt32LittleEndian(sb[32..], BlocksPerGroup);
        BinaryPrimitives.WriteUInt32LittleEndian(sb[36..], BlocksPerGroup);
        BinaryPrimitives.WriteUInt32LittleEndian(sb[40..], InodesPerGroup);
        BinaryPrimitives.WriteUInt32LittleEndian(sb[48..], 1763490000U);
        BinaryPrimitives.WriteUInt16LittleEndian(sb[54..], 20);
        BinaryPrimitives.WriteUInt16LittleEndian(sb[56..], Ext2Magic);
        BinaryPrimitives.WriteUInt16LittleEndian(sb[58..], 1); // EXT2_VALID_FS
        BinaryPrimitives.WriteUInt16LittleEndian(sb[60..], 1); // EXT2_ERRORS_CONTINUE
        BinaryPrimitives.WriteUInt32LittleEndian(sb[76..], 1U); // EXT2_DYNAMIC_REV
        BinaryPrimitives.WriteUInt32LittleEndian(sb[84..], 11U); // s_first_ino
        BinaryPrimitives.WriteUInt16LittleEndian(sb[88..], InodeSize);
        BinaryPrimitives.WriteUInt32LittleEndian(sb[96..], 2U); // EXT2_FEATURE_INCOMPAT_FILETYPE
        BinaryPrimitives.WriteUInt32LittleEndian(sb[100..], 1U); // EXT2_FEATURE_RO_COMPAT_SPARSE_SUPER
        new Guid("15206c69-6e75-7877-706f-726f6f746673").TryWriteBytes(sb.Slice(104, 16));
        Encoding.ASCII.GetBytes("WPO-LINUX").CopyTo(sb.Slice(120, 16));

        // Write Block Group Descriptor at Block 1 (offset 4096)
        Span<Byte> gd = image.AsSpan(BlockSize, 32);
        BinaryPrimitives.WriteUInt32LittleEndian(gd[0..], BlockBitmapBlock);
        BinaryPrimitives.WriteUInt32LittleEndian(gd[4..], InodeBitmapBlock);
        BinaryPrimitives.WriteUInt32LittleEndian(gd[8..], InodeTableFirstBlock);
        BinaryPrimitives.WriteUInt16LittleEndian(gd[12..], checked((UInt16)freeBlocks));
        BinaryPrimitives.WriteUInt16LittleEndian(gd[14..], checked((UInt16)freeInodes));
        BinaryPrimitives.WriteUInt16LittleEndian(gd[16..], usedDirectories);

        String? parent = Path.GetDirectoryName(output);
        if (!String.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
        String stage = output + "." + Guid.NewGuid().ToString("N") + ".partial";
        try
        {
            using (FileStream fs = new FileStream(stage, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                fs.Write(image);
                fs.Flush(flushToDisk: true);
            }
            String sha = Convert.ToHexString(SHA256.HashData(image));
            File.Move(stage, output);
            return new Ext2ImageReport(output, image.Length, sha, totalBlocks, freeBlocks, InodesPerGroup, freeInodes, filesWritten);
        }
        finally
        {
            File.Delete(stage);
        }
    }

    private static void SetBit(Span<Byte> bitmap, Int32 bitIndex) =>
        bitmap[bitIndex >> 3] |= (Byte)(1 << (bitIndex & 7));
}
