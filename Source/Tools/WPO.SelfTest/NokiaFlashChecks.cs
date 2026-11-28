using System.Buffers.Binary;
using System.IO.Hashing;
using System.Security.Cryptography;
using System.Text;
using WPO.Core;
using WPO.Servicing;

namespace WPO.SelfTest;

internal static class NokiaFlashChecks
{
    public static void Run()
    {
        TestVersionAndInspect();
        TestGptDoubleReadAndMismatchRejection();
        TestCheckFfuAndPlatformGuard();
        TestFlashFfuSyncV2AndSyncV1();
        TestRawPartitionFlashAndSafetyGuardrails();
        TestErrorDecodingAndNoku();
        TestMicrosoftSimpleIoInspect();
        Console.WriteLine("Passed first-party Lumia UEFI (Nokia + Microsoft) & SimpleIO WPO-Flash checks.");
    }

    public static void TestRealFfuHeaders(String factoryFfuPath)
    {
        FfuPackageHeaders headers = FfuPackageHeaders.Read(factoryFfuPath);
        if (headers.ChunkBytes != 131072 ||
            !headers.PlatformId.StartsWith("Nokia.MSM8974", StringComparison.OrdinalIgnoreCase) ||
            headers.UpdateType != 0U ||
            headers.TotalPayloadChunks <= 0 ||
            headers.HeaderBytes + headers.PayloadBytes != headers.TotalFileBytes)
        {
            throw new InvalidDataException($"Unexpected RM-940 FFU header geometry: {headers}");
        }
        Console.WriteLine($"Passed live RM-940 FFU header parse ({headers.PlatformId}, {headers.TotalPayloadChunks} chunks, {headers.HeaderBytes:N0} header bytes).");
    }

    private static void TestVersionAndInspect()
    {
        MockNokiaChannel channel = new MockNokiaChannel(
            initialApp: NokiaUefiApplication.FlashApp,
            secureFfu: true,
            authenticated: false,
            protocolMask: NokiaFfuProtocolMask.SyncV1 | NokiaFfuProtocolMask.SyncV2);

        using NokiaUefiProtocol protocol = new NokiaUefiProtocol(channel, ownsChannel: false);
        WpoFlashDeviceReport report = WpoFlashEngine.InspectNokiaUefi(protocol);
        if (report.Mode != "flash" ||
            report.PlatformId != "Nokia.MSM8974.P6081_ATT.2.2" ||
            report.FirmwareVersion != "02540.00019.14484.37000" ||
            report.EmmcSectors != 30535680U ||
            report.WriteBufferSizeBytes != 262144U ||
            report.Security == null ||
            !report.Security.IsBootloaderSecure ||
            report.Battery == null ||
            report.Battery.LevelPercent != 85U)
        {
            throw new InvalidDataException($"Unexpected Nokia UEFI inspect report: {report}");
        }
    }

    private static void TestGptDoubleReadAndMismatchRejection()
    {
        Byte[] validGpt = BuildValidGptSnapshot(512);
        MockNokiaChannel channel = new MockNokiaChannel(
            initialApp: NokiaUefiApplication.FlashApp,
            secureFfu: true,
            authenticated: false,
            protocolMask: NokiaFfuProtocolMask.SyncV2,
            gptSnapshot: validGpt);

        DirectoryInfo temp = Directory.CreateTempSubdirectory("WPO-Flash-Gpt-");
        try
        {
            String outPath = Path.Combine(temp.FullName, "live-gpt.bin");
            using NokiaUefiProtocol protocol = new NokiaUefiProtocol(channel, ownsChannel: false);
            WpoGptReadReport report = WpoFlashEngine.ReadGpt(protocol, outPath);
            if (report.Bytes != 34 * 512 ||
                report.PartitionCount != 2U ||
                report.Sha256 != Convert.ToHexString(SHA256.HashData(validGpt)))
            {
                throw new InvalidDataException($"Unexpected GPT read report: {report}");
            }

            // Verify consecutive read mismatch is rejected
            channel.CorruptSecondGptRead = true;
            String badPath = Path.Combine(temp.FullName, "bad-gpt.bin");
            Boolean threw = false;
            try
            {
                _ = WpoFlashEngine.ReadGpt(protocol, badPath);
            }
            catch (IOException)
            {
                threw = true;
            }
            if (!threw || File.Exists(badPath))
            {
                throw new InvalidDataException("Expected consecutive GPT read mismatch to fail without publishing output.");
            }
        }
        finally
        {
            temp.Delete(recursive: true);
        }
    }

    private static void TestCheckFfuAndPlatformGuard()
    {
        DirectoryInfo temp = Directory.CreateTempSubdirectory("WPO-Flash-Ffu-");
        try
        {
            String ffuPath = Path.Combine(temp.FullName, "synthetic.ffu");
            Byte[] payloadData = BuildSyntheticFfu(ffuPath, "Nokia.MSM8974.P6081_ATT.2.2", chunkBytes: 4096, chunkCount: 3);
            FfuPackageHeaders headers = FfuPackageHeaders.Read(ffuPath);
            if (headers.ChunkBytes != 4096 || headers.TotalPayloadChunks != 3 || payloadData.Length != 12288)
            {
                throw new InvalidDataException("Synthetic FFU header parse failed.");
            }

            FactoryImageReport fakeCrypto = new FactoryImageReport(
                headers.TotalFileBytes,
                new String('A', 64),
                3,
                4096,
                "Test Signer",
                new String('B', 64),
                true,
                []);

            MockNokiaChannel channel = new MockNokiaChannel(
                initialApp: NokiaUefiApplication.BootManager,
                secureFfu: true,
                authenticated: true,
                protocolMask: NokiaFfuProtocolMask.SyncV1 | NokiaFfuProtocolMask.SyncV2);

            using NokiaUefiProtocol protocol = new NokiaUefiProtocol(channel, ownsChannel: false);
            WpoFfuCheckReport check = WpoFlashEngine.CheckFfu(protocol, fakeCrypto, headers);
            if (!check.DryRunHeaderAccepted ||
                check.DeviceModel != "RM-940" ||
                check.DeviceProductCode != "059T5X8" ||
                check.SelectedProtocol != "SyncV2" ||
                channel.LastHeaderOptions != NokiaFlashOptions.SkipWrite)
            {
                throw new InvalidDataException($"Unexpected FFU check report: {check}");
            }

            // On retail locked handsets (authenticated=false), SkipWrite is skipped to avoid 0x0012.
            MockNokiaChannel retailChannel = new MockNokiaChannel(
                initialApp: NokiaUefiApplication.FlashApp,
                secureFfu: true,
                authenticated: false,
                protocolMask: NokiaFfuProtocolMask.SyncV1 | NokiaFfuProtocolMask.SyncV2);
            using NokiaUefiProtocol retailProto = new NokiaUefiProtocol(retailChannel, ownsChannel: false);
            WpoFfuCheckReport retailCheck = WpoFlashEngine.CheckFfu(retailProto, fakeCrypto, headers);
            if (!retailCheck.SignatureVerified || retailCheck.DryRunHeaderAccepted || retailCheck.SelectedProtocol != "SyncV2")
            {
                throw new InvalidDataException($"Unexpected retail FFU check report: {retailCheck}");
            }

            // Platform mismatch must be refused before sending any header
            String wrongFfuPath = Path.Combine(temp.FullName, "wrong-platform.ffu");
            _ = BuildSyntheticFfu(wrongFfuPath, "Microsoft.MSM8994.P9999.1.0", chunkBytes: 4096, chunkCount: 1);
            FfuPackageHeaders wrongHeaders = FfuPackageHeaders.Read(wrongFfuPath);
            Boolean rejected = false;
            try
            {
                _ = WpoFlashEngine.CheckFfu(protocol, fakeCrypto, wrongHeaders);
            }
            catch (InvalidDataException)
            {
                rejected = true;
            }
            if (!rejected)
            {
                throw new InvalidDataException("Expected FFU platform mismatch to be rejected.");
            }
        }
        finally
        {
            temp.Delete(recursive: true);
        }
    }

    private static void TestFlashFfuSyncV2AndSyncV1()
    {
        DirectoryInfo temp = Directory.CreateTempSubdirectory("WPO-Flash-Stream-");
        try
        {
            String ffuPath = Path.Combine(temp.FullName, "stream.ffu");
            Byte[] expectedPayload = BuildSyntheticFfu(ffuPath, "Nokia.MSM8974.P6081_ATT.2.2", chunkBytes: 4096, chunkCount: 5);
            FfuPackageHeaders headers = FfuPackageHeaders.Read(ffuPath);
            FactoryImageReport fakeCrypto = new FactoryImageReport(
                headers.TotalFileBytes,
                new String('C', 64),
                5,
                4096,
                "Test Signer",
                new String('D', 64),
                true,
                []);

            // SyncV2 test (WriteBufferSize = 8192 = 2 chunks per transfer -> 3 transfers for 5 chunks)
            MockNokiaChannel syncV2Channel = new MockNokiaChannel(
                initialApp: NokiaUefiApplication.FlashApp,
                secureFfu: true,
                authenticated: false,
                protocolMask: NokiaFfuProtocolMask.SyncV1 | NokiaFfuProtocolMask.SyncV2,
                writeBufferBytes: 8192U);
            using (NokiaUefiProtocol protoV2 = new NokiaUefiProtocol(syncV2Channel, ownsChannel: false))
            {
                WpoFfuFlashReport res = WpoFlashEngine.FlashFfu(
                    protoV2,
                    fakeCrypto,
                    headers,
                    backupProvisioningToRam: true,
                    rebootAfterwards: true);
                if (res.ProtocolUsed != "SyncV2" ||
                    res.ChunksWritten != 5 ||
                    res.BytesWritten != expectedPayload.Length ||
                    res.RamBackedUpPartitions.Length != 5 ||
                    !res.RebootSent ||
                    !syncV2Channel.RebootSent ||
                    syncV2Channel.PayloadV2Packets != 3 ||
                    !syncV2Channel.ReceivedPayload.ToArray().AsSpan().SequenceEqual(expectedPayload))
                {
                    throw new InvalidDataException("SyncV2 FFU flash wire payload or metadata mismatch.");
                }
            }

            // SyncV1 fallback test (older WP8 device supporting SyncV1 only -> 5 transfers of 1 chunk)
            MockNokiaChannel syncV1Channel = new MockNokiaChannel(
                initialApp: NokiaUefiApplication.FlashApp,
                secureFfu: true,
                authenticated: false,
                protocolMask: NokiaFfuProtocolMask.SyncV1,
                writeBufferBytes: 4096U);
            using (NokiaUefiProtocol protoV1 = new NokiaUefiProtocol(syncV1Channel, ownsChannel: false))
            {
                WpoFfuFlashReport res = WpoFlashEngine.FlashFfu(
                    protoV1,
                    fakeCrypto,
                    headers,
                    backupProvisioningToRam: false,
                    rebootAfterwards: false);
                if (res.ProtocolUsed != "SyncV1" ||
                    res.ChunksWritten != 5 ||
                    res.RamBackedUpPartitions.Length != 0 ||
                    res.RebootSent ||
                    syncV1Channel.PayloadV1Packets != 5 ||
                    !syncV1Channel.ReceivedPayload.ToArray().AsSpan().SequenceEqual(expectedPayload))
                {
                    throw new InvalidDataException("SyncV1 FFU flash fallback wire payload mismatch.");
                }
            }
        }
        finally
        {
            temp.Delete(recursive: true);
        }
    }

    private static void TestRawPartitionFlashAndSafetyGuardrails()
    {
        foreach (String critical in new String[] { "SBL1", "TZ", "UEFI", "DPP", "MODEM_FS1", "BACKUP_BS_NV" })
        {
            if (!WpoFlashEngine.IsProtectedPartition(critical))
            {
                throw new InvalidDataException($"Expected '{critical}' to be protected.");
            }
        }
        if (WpoFlashEngine.IsProtectedPartition("Data") || WpoFlashEngine.IsProtectedPartition("EFIESP"))
        {
            throw new InvalidDataException("Data and EFIESP should not be marked unconditionally protected.");
        }

        DirectoryInfo temp = Directory.CreateTempSubdirectory("WPO-Flash-Raw-");
        try
        {
            Byte[] gpt = BuildValidGptSnapshot(512);
            String imagePath = Path.Combine(temp.FullName, "data.img");
            Byte[] imageBytes = new Byte[4 * 512];
            RandomNumberGenerator.Fill(imageBytes);
            File.WriteAllBytes(imagePath, imageBytes);

            // Locked FlashApp must reject raw NOKF writes cleanly
            MockNokiaChannel lockedChannel = new MockNokiaChannel(
                initialApp: NokiaUefiApplication.FlashApp,
                secureFfu: true,
                authenticated: false,
                protocolMask: NokiaFfuProtocolMask.SyncV2,
                gptSnapshot: gpt);
            using (NokiaUefiProtocol lockedProto = new NokiaUefiProtocol(lockedChannel, ownsChannel: false))
            {
                Boolean lockedRejected = false;
                try
                {
                    _ = WpoFlashEngine.FlashRawPartitionOverNokiaUefi(lockedProto, "Data", imagePath, false, false);
                }
                catch (InvalidOperationException)
                {
                    lockedRejected = true;
                }
                if (!lockedRejected)
                {
                    throw new InvalidDataException("Locked FlashApp should reject raw NOKF writes.");
                }
            }

            // Unlocked FlashApp must refuse protected partition SBL1, and succeed on Data
            MockNokiaChannel unlockedChannel = new MockNokiaChannel(
                initialApp: NokiaUefiApplication.FlashApp,
                secureFfu: true,
                authenticated: true,
                protocolMask: NokiaFfuProtocolMask.SyncV2,
                gptSnapshot: gpt);
            using (NokiaUefiProtocol unlockedProto = new NokiaUefiProtocol(unlockedChannel, ownsChannel: false))
            {
                Boolean protectedRejected = false;
                try
                {
                    _ = WpoFlashEngine.FlashRawPartitionOverNokiaUefi(unlockedProto, "SBL1", imagePath, false, allowProtected: false);
                }
                catch (InvalidOperationException)
                {
                    protectedRejected = true;
                }
                if (!protectedRejected)
                {
                    throw new InvalidDataException("Protected partition SBL1 must be refused without --allow-protected.");
                }

                WpoPartitionFlashReport report = WpoFlashEngine.FlashRawPartitionOverNokiaUefi(
                    unlockedProto,
                    "Data",
                    imagePath,
                    rebootAfterwards: false,
                    allowProtected: false);
                if (report.FirstSector != 100UL ||
                    report.BytesWritten != imageBytes.Length ||
                    report.ImageSha256 != Convert.ToHexString(SHA256.HashData(imageBytes)) ||
                    unlockedChannel.LastRawStartSector != 100U ||
                    !unlockedChannel.LastRawWritten.SequenceEqual(imageBytes))
                {
                    throw new InvalidDataException($"Unexpected raw NOKF partition flash result: {report}");
                }

                WpoPartitionEraseReport erase = WpoFlashEngine.ErasePartition(unlockedProto, "Data", allowProtected: false);
                if (!erase.Erased || unlockedChannel.LastErasedPartition != "Data")
                {
                    throw new InvalidDataException("NOKXFP partition erase failed.");
                }
            }
        }
        finally
        {
            temp.Delete(recursive: true);
        }
    }

    private static void TestErrorDecodingAndNoku()
    {
        if (!NokiaUefiException.DescribeError(0x1100).Contains("signature", StringComparison.OrdinalIgnoreCase) ||
            !NokiaUefiException.DescribeError(0x1304).Contains("platform", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException("NokiaUefiException error descriptions are missing expected entries.");
        }

        MockNokiaChannel nokuChannel = new MockNokiaChannel(
            initialApp: NokiaUefiApplication.FlashApp,
            secureFfu: true,
            authenticated: false,
            protocolMask: NokiaFfuProtocolMask.SyncV2)
        {
            RejectContextSwitchWithNoku = true
        };
        using NokiaUefiProtocol proto = new NokiaUefiProtocol(nokuChannel, ownsChannel: false);
        Boolean threwNoku = false;
        try
        {
            proto.SwitchToPhoneInfoContext();
        }
        catch (NotSupportedException)
        {
            threwNoku = true;
        }
        if (!threwNoku)
        {
            throw new InvalidDataException("Expected NOKU response to throw NotSupportedException.");
        }
    }

    private static void TestMicrosoftSimpleIoInspect()
    {
        String expectedPlatform = "Microsoft.MSM8992.P6218.1.1";
        Byte[] platformBytes = Encoding.UTF8.GetBytes(expectedPlatform);
        Byte[] identityReply = new Byte[41 + platformBytes.Length];
        identityReply[8] = 1; // FastFlash = true
        identityReply[22] = 1; // Version = 1 + 1 = 2
        identityReply[40] = checked((Byte)platformBytes.Length);
        platformBytes.CopyTo(identityReply.AsSpan(41));

        using MockSimpleIoChannel simpleChannel = new MockSimpleIoChannel(identityReply);
        WpoFlashDeviceReport report = WpoFlashEngine.InspectMicrosoftSimpleIoFfu(simpleChannel);
        if (report.Mode != "microsoft-ffu" ||
            report.PlatformId != expectedPlatform ||
            report.ProtocolVersion != "SimpleIO v2" ||
            report.ExtraFields == null ||
            report.ExtraFields["fast_flash"] != "true")
        {
            throw new InvalidDataException($"Unexpected SimpleIO FFU inspect report: {report}");
        }
    }

    private sealed class MockSimpleIoChannel : IBulkUsbChannel
    {
        private readonly Byte[] _identity;
        private Boolean _identityRequested;

        public MockSimpleIoChannel(Byte[] identity)
        {
            _identity = identity;
        }

        public void SetTimeout(Int32 milliseconds) { }

        public void Send(ReadOnlySpan<Byte> data)
        {
            if (data.Length == 1 && data[0] == 0x01)
            {
                _identityRequested = true;
                return;
            }
            throw new InvalidOperationException("Unexpected SimpleIO opcode.");
        }

        public Int32 Receive(Span<Byte> buffer)
        {
            if (!_identityRequested)
            {
                throw new InvalidOperationException("Receive called before 0x01 identity request.");
            }
            _identity.CopyTo(buffer);
            return _identity.Length;
        }

        public void Dispose() { }
    }

    private static Byte[] BuildSyntheticFfu(String path, String platformId, Int32 chunkBytes, Int32 chunkCount)
    {
        Byte[] sec = new Byte[chunkBytes];
        BinaryPrimitives.WriteUInt32LittleEndian(sec.AsSpan(0, 4), 32U);
        "SignedImage "u8.CopyTo(sec.AsSpan(4, 12));
        BinaryPrimitives.WriteInt32LittleEndian(sec.AsSpan(16, 4), chunkBytes / 1024);
        BinaryPrimitives.WriteUInt32LittleEndian(sec.AsSpan(20, 4), 0x800CU);
        BinaryPrimitives.WriteUInt32LittleEndian(sec.AsSpan(24, 4), 64U);
        BinaryPrimitives.WriteUInt32LittleEndian(sec.AsSpan(28, 4), checked((UInt32)(chunkCount * 32)));

        Byte[] img = new Byte[chunkBytes];
        BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(0, 4), 24U);
        "ImageFlash  "u8.CopyTo(img.AsSpan(4, 12));
        Byte[] manifest = Encoding.ASCII.GetBytes("[Store]\nSectorSize = 512\nMinSectorCount = 1024\nFirmwareVersion = 02540.00019.14484.37000\n");
        BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(16, 4), checked((UInt32)manifest.Length));
        BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(20, 4), checked((UInt32)(chunkBytes / 1024)));
        manifest.CopyTo(img.AsSpan(24));

        Byte[] store = new Byte[chunkBytes];
        BinaryPrimitives.WriteUInt32LittleEndian(store.AsSpan(0, 4), 0U);
        BinaryPrimitives.WriteUInt16LittleEndian(store.AsSpan(4, 2), 1);
        Encoding.ASCII.GetBytes(platformId).CopyTo(store.AsSpan(12));
        BinaryPrimitives.WriteInt32LittleEndian(store.AsSpan(204, 4), chunkBytes);
        BinaryPrimitives.WriteInt32LittleEndian(store.AsSpan(208, 4), 1);  // 1 write descriptor
        BinaryPrimitives.WriteUInt32LittleEndian(store.AsSpan(212, 4), 16U); // 16-byte descriptor
        // Descriptor: 1 location, chunkCount chunks, method=0, index=0
        BinaryPrimitives.WriteUInt32LittleEndian(store.AsSpan(248, 4), 1U);
        BinaryPrimitives.WriteUInt32LittleEndian(store.AsSpan(252, 4), checked((UInt32)chunkCount));
        BinaryPrimitives.WriteUInt32LittleEndian(store.AsSpan(256, 4), 0U);
        BinaryPrimitives.WriteUInt32LittleEndian(store.AsSpan(260, 4), 0U);

        Byte[] payload = new Byte[chunkCount * chunkBytes];
        RandomNumberGenerator.Fill(payload);

        using FileStream fs = File.Create(path);
        fs.Write(sec);
        fs.Write(img);
        fs.Write(store);
        fs.Write(payload);
        return payload;
    }

    private static Byte[] BuildValidGptSnapshot(Int32 sectorSize)
    {
        const Int32 TotalSectors = 256;
        Byte[] snapshot = new Byte[34 * sectorSize];
        Byte[] entries = new Byte[128 * 4];

        // Entry 0: SBL1 (sectors 40..47)
        Guid.NewGuid().TryWriteBytes(entries.AsSpan(0, 16));
        Guid.NewGuid().TryWriteBytes(entries.AsSpan(16, 16));
        BinaryPrimitives.WriteInt64LittleEndian(entries.AsSpan(32, 8), 40L);
        BinaryPrimitives.WriteInt64LittleEndian(entries.AsSpan(40, 8), 47L);
        Encoding.Unicode.GetBytes("SBL1").CopyTo(entries.AsSpan(56));

        // Entry 1: Data (sectors 100..199)
        Guid.NewGuid().TryWriteBytes(entries.AsSpan(128, 16));
        Guid.NewGuid().TryWriteBytes(entries.AsSpan(144, 16));
        BinaryPrimitives.WriteInt64LittleEndian(entries.AsSpan(160, 8), 100L);
        BinaryPrimitives.WriteInt64LittleEndian(entries.AsSpan(168, 8), 199L);
        Encoding.Unicode.GetBytes("Data").CopyTo(entries.AsSpan(184));

        entries.CopyTo(snapshot.AsSpan(2 * sectorSize));
        Span<Byte> hdr = snapshot.AsSpan(sectorSize, sectorSize);
        "EFI PART"u8.CopyTo(hdr);
        BinaryPrimitives.WriteUInt32LittleEndian(hdr.Slice(8, 4), 0x00010000U);
        BinaryPrimitives.WriteUInt32LittleEndian(hdr.Slice(12, 4), 92U);
        BinaryPrimitives.WriteInt64LittleEndian(hdr.Slice(24, 8), 1L);
        BinaryPrimitives.WriteInt64LittleEndian(hdr.Slice(32, 8), TotalSectors - 1L);
        BinaryPrimitives.WriteInt64LittleEndian(hdr.Slice(40, 8), 34L);
        BinaryPrimitives.WriteInt64LittleEndian(hdr.Slice(48, 8), TotalSectors - 34L);
        Guid.NewGuid().TryWriteBytes(hdr.Slice(56, 16));
        BinaryPrimitives.WriteInt64LittleEndian(hdr.Slice(72, 8), 2L);
        BinaryPrimitives.WriteUInt32LittleEndian(hdr.Slice(80, 4), 4U);
        BinaryPrimitives.WriteUInt32LittleEndian(hdr.Slice(84, 4), 128U);
        BinaryPrimitives.WriteUInt32LittleEndian(hdr.Slice(88, 4), Crc32.HashToUInt32(entries));
        BinaryPrimitives.WriteUInt32LittleEndian(hdr.Slice(16, 4), Crc32.HashToUInt32(hdr.Slice(0, 92)));
        return snapshot;
    }

    private sealed class MockNokiaChannel : IBulkUsbChannel
    {
        private NokiaUefiApplication _app;
        private readonly Boolean _secureFfu;
        private readonly Boolean _authenticated;
        private readonly NokiaFfuProtocolMask _protocolMask;
        private readonly UInt32 _writeBufferBytes;
        private readonly Byte[] _gptSnapshot;
        private Byte[] _pendingReply = [];
        private Int32 _gptReads;

        public Boolean CorruptSecondGptRead { get; set; }
        public Boolean RejectContextSwitchWithNoku { get; set; }
        public NokiaFlashOptions LastHeaderOptions { get; private set; }
        public Int32 PayloadV1Packets { get; private set; }
        public Int32 PayloadV2Packets { get; private set; }
        public MemoryStream ReceivedPayload { get; } = new MemoryStream();
        public Boolean RebootSent { get; private set; }
        public UInt32 LastRawStartSector { get; private set; }
        public Byte[] LastRawWritten { get; private set; } = [];
        public String? LastErasedPartition { get; private set; }

        public MockNokiaChannel(
            NokiaUefiApplication initialApp,
            Boolean secureFfu,
            Boolean authenticated,
            NokiaFfuProtocolMask protocolMask,
            UInt32 writeBufferBytes = 262144U,
            Byte[]? gptSnapshot = null)
        {
            _app = initialApp;
            _secureFfu = secureFfu;
            _authenticated = authenticated;
            _protocolMask = protocolMask;
            _writeBufferBytes = writeBufferBytes;
            _gptSnapshot = gptSnapshot ?? new Byte[34 * 512];
        }

        public void SetTimeout(Int32 milliseconds) { }

        public void Send(ReadOnlySpan<Byte> data)
        {
            if (data.SequenceEqual("NOKI"u8)) { _pendingReply = "NOKI"u8.ToArray(); return; }
            if (data.SequenceEqual("NOKD"u8)) { _pendingReply = "NOKD"u8.ToArray(); return; }
            if (data.SequenceEqual("NOKS"u8)) { _app = NokiaUefiApplication.FlashApp; _pendingReply = []; return; }
            if (data.SequenceEqual("NOKR"u8)) { RebootSent = true; _pendingReply = []; return; }
            if (data.SequenceEqual("NOKA"u8) || data.SequenceEqual("NOKZ"u8)) { _pendingReply = []; return; }

            if (data.SequenceEqual("NOKV"u8))
            {
                _pendingReply = BuildNokvReply();
                return;
            }
            if (data.SequenceEqual("NOKT"u8))
            {
                _gptReads++;
                Byte[] reply = new Byte[8 + _gptSnapshot.Length];
                "NOKT"u8.CopyTo(reply);
                _gptSnapshot.CopyTo(reply.AsSpan(8));
                if (CorruptSecondGptRead && _gptReads % 2 == 0)
                {
                    reply[8 + 512] ^= 0xFF;
                }
                _pendingReply = reply;
                return;
            }
            if (data.Length == 7 && data[..6].SequenceEqual("NOKXCB"u8))
            {
                if (RejectContextSwitchWithNoku)
                {
                    _pendingReply = "NOKU"u8.ToArray();
                    return;
                }
                _app = data[6] switch
                {
                    (Byte)'B' => NokiaUefiApplication.BootManager,
                    (Byte)'F' => NokiaUefiApplication.FlashApp,
                    (Byte)'P' => NokiaUefiApplication.PhoneInfoApp,
                    _ => _app
                };
                Byte[] ok = new Byte[8];
                "NOKXCB"u8.CopyTo(ok);
                _pendingReply = ok;
                return;
            }
            if (data.Length >= 10 && data[..6].SequenceEqual("NOKXPH"u8))
            {
                String name = Encoding.ASCII.GetString(data[6..]).TrimEnd('\0');
                String val = name switch
                {
                    "TYPE" => "RM-940",
                    "CTR" => "059T5X8",
                    "HWID" => "4100",
                    _ => String.Empty
                };
                Byte[] ascii = Encoding.ASCII.GetBytes(val);
                Byte[] reply = new Byte[8 + ascii.Length];
                "NOKXPH"u8.CopyTo(reply);
                BinaryPrimitives.WriteUInt16BigEndian(reply.AsSpan(6, 2), (UInt16)ascii.Length);
                ascii.CopyTo(reply.AsSpan(8));
                _pendingReply = reply;
                return;
            }
            if (data.Length >= 11 && data[..6].SequenceEqual("NOKXFR"u8))
            {
                String param = Encoding.ASCII.GetString(data.Slice(7, 4)).TrimEnd('\0');
                Byte[] payload = param switch
                {
                    "FVER" => Encoding.ASCII.GetBytes("02540.00019.14484.37000"),
                    "RRKH" => Enumerable.Repeat((Byte)0x37, 32).ToArray(),
                    "CS" => [0x00, 0x00, 0x00, 0x54, 0xFF, 0xFF, 0xFF, 0x9C], // 85%, -100mA
                    _ => []
                };
                Byte[] reply = new Byte[17 + payload.Length];
                "NOKXFR"u8.CopyTo(reply);
                reply[16] = (Byte)payload.Length;
                payload.CopyTo(reply.AsSpan(17));
                _pendingReply = reply;
                return;
            }
            if (data.Length >= 84 && data[..6].SequenceEqual("NOKXFB"u8))
            {
                Byte[] ok = new Byte[8];
                "NOKXFB"u8.CopyTo(ok);
                _pendingReply = ok;
                return;
            }
            if (data.Length >= 0x50 && data[..6].SequenceEqual("NOKXFP"u8))
            {
                LastErasedPartition = Encoding.Unicode.GetString(data.Slice(8, 70)).TrimEnd('\0');
                Byte[] ok = new Byte[8];
                "NOKXFP"u8.CopyTo(ok);
                _pendingReply = ok;
                return;
            }
            if (data.Length >= 0x40 && data[..4].SequenceEqual("NOKF"u8))
            {
                LastRawStartSector = BinaryPrimitives.ReadUInt32BigEndian(data.Slice(0x0B, 4));
                LastRawWritten = data[0x40..].ToArray();
                Byte[] ok = new Byte[8];
                "NOKF"u8.CopyTo(ok);
                _pendingReply = ok;
                return;
            }
            if (data.Length >= 0x1C && data[..6].SequenceEqual("NOKXFS"u8))
            {
                UInt32 subType = BinaryPrimitives.ReadUInt32BigEndian(data.Slice(0x0C, 4));
                if (subType == 0x0000000BU)
                {
                    LastHeaderOptions = (NokiaFlashOptions)data[0x1C];
                }
                else if (subType == 0x0000000CU)
                {
                    PayloadV1Packets++;
                    ReceivedPayload.Write(data[0x1C..]);
                }
                else if (subType == 0x0000001BU)
                {
                    PayloadV2Packets++;
                    ReceivedPayload.Write(data[0x20..]);
                }
                Byte[] ok = new Byte[8];
                "NOKXFS"u8.CopyTo(ok);
                _pendingReply = ok;
                return;
            }

            throw new InvalidOperationException($"MockNokiaChannel received unexpected command.");
        }

        public Int32 Receive(Span<Byte> buffer)
        {
            _pendingReply.CopyTo(buffer);
            return _pendingReply.Length;
        }

        public void Dispose() { }

        private Byte[] BuildNokvReply()
        {
            using MemoryStream ms = new MemoryStream();
            ms.Write("NOKV"u8);
            ms.WriteByte(0);
            ms.WriteByte((Byte)_app);
            ms.WriteByte(2); // proto major
            ms.WriteByte(34); // proto minor
            ms.WriteByte(2); // impl major
            ms.WriteByte(59); // impl minor
            ms.WriteByte(6); // 6 subblocks

            WriteSubblockU32(ms, 0x01, 2363392U);
            WriteSubblockU32(ms, 0x02, _writeBufferBytes);
            WriteSubblockU32(ms, 0x03, 30535680U);
            WriteSubblockBytes(ms, 0x05, Encoding.ASCII.GetBytes("Nokia.MSM8974.P6081_ATT.2.2"));
            WriteSubblockBytes(ms, 0x0F,
            [
                3,
                1,
                _secureFfu ? (Byte)1 : (Byte)0,
                1,
                0,
                _authenticated ? (Byte)1 : (Byte)0,
                1,
                1
            ]);
            Byte[] protoMaskBytes = new Byte[3];
            protoMaskBytes[0] = 1;
            BinaryPrimitives.WriteUInt16BigEndian(protoMaskBytes.AsSpan(1, 2), (UInt16)_protocolMask);
            WriteSubblockBytes(ms, 0x10, protoMaskBytes);
            return ms.ToArray();
        }

        private static void WriteSubblockU32(MemoryStream ms, Byte id, UInt32 value)
        {
            Byte[] buf = new Byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(buf, value);
            WriteSubblockBytes(ms, id, buf);
        }

        private static void WriteSubblockBytes(MemoryStream ms, Byte id, Byte[] value)
        {
            ms.WriteByte(id);
            Byte[] len = new Byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(len, checked((UInt16)value.Length));
            ms.Write(len);
            ms.Write(value);
        }
    }
}
