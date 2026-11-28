using System.Buffers.Binary;
using System.Text;
using WPO.Core;

namespace WPO.Boot;

public static class QualcommSahara
{
    public static Boolean ResetWithProgrammer(IBulkUsbChannel channel, String programmerPath)
    {
        Byte[] programmer = File.ReadAllBytes(Path.GetFullPath(programmerPath));
        channel.SetTimeout(5000);

        Byte[] rx = new Byte[4096];
        Int32 helloLen = channel.Receive(rx);
        if (helloLen < 48 || BinaryPrimitives.ReadUInt32LittleEndian(rx) != 1U)
            return false;

        Byte[] helloResp = new Byte[48];
        BinaryPrimitives.WriteUInt32LittleEndian(helloResp.AsSpan(0), 2U);
        BinaryPrimitives.WriteUInt32LittleEndian(helloResp.AsSpan(4), 48U);
        BinaryPrimitives.WriteUInt32LittleEndian(helloResp.AsSpan(8), 2U);
        BinaryPrimitives.WriteUInt32LittleEndian(helloResp.AsSpan(12), 1U);
        channel.Send(helloResp);

        while (true)
        {
            Int32 reqLen = channel.Receive(rx);
            if (reqLen < 8) return false;
            UInt32 cmdId = BinaryPrimitives.ReadUInt32LittleEndian(rx);
            if (cmdId == 4U) break; // EndImageTransfer
            if (cmdId != 3U || reqLen < 20) return false; // ReadData

            UInt32 offset = BinaryPrimitives.ReadUInt32LittleEndian(rx.AsSpan(12));
            UInt32 length = BinaryPrimitives.ReadUInt32LittleEndian(rx.AsSpan(16));
            if ((UInt64)offset + length > (UInt64)programmer.Length) return false;
            channel.Send(programmer.AsSpan(checked((Int32)offset), checked((Int32)length)));
        }

        // StartProgrammer (Done = 5 -> DoneResp = 6)
        Byte[] doneCmd = [5, 0, 0, 0, 8, 0, 0, 0];
        channel.Send(doneCmd);
        Int32 doneLen = channel.Receive(rx);
        if (doneLen < 4 || BinaryPrimitives.ReadUInt32LittleEndian(rx) != 6U)
            return false;

        // Connect to Lumia Firehose programmer in test mode and send XML reset
        Byte[] testHello = new Byte[0x20C];
        BinaryPrimitives.WriteUInt32LittleEndian(testHello.AsSpan(0), 0x57503730U);
        BinaryPrimitives.WriteUInt32LittleEndian(testHello.AsSpan(0x28), 0x57503730U);
        BinaryPrimitives.WriteUInt16LittleEndian(testHello.AsSpan(0x48), 0x4445);
        BinaryPrimitives.WriteUInt32LittleEndian(testHello.AsSpan(0x208), 0x57503730U);

        Boolean handshakeOk = false;
        Byte[] xmlBuf = new Byte[16384];
        for (Int32 attempt = 0; attempt < 6 && !handshakeOk; attempt++)
        {
            channel.SetTimeout(300);
            try { channel.Send(testHello); } catch { }
            try
            {
                channel.SetTimeout(600);
                Int32 n = channel.Receive(xmlBuf);
                String text = Encoding.ASCII.GetString(xmlBuf, 0, n);
                if (text.Contains("Chip serial num", StringComparison.Ordinal))
                {
                    n = channel.Receive(xmlBuf);
                    text = Encoding.ASCII.GetString(xmlBuf, 0, n);
                }
                while (!text.Contains("response value", StringComparison.Ordinal))
                {
                    n = channel.Receive(xmlBuf);
                    text = Encoding.ASCII.GetString(xmlBuf, 0, n);
                }
                if (!text.Contains("Failed to authenticate Digital Signature.", StringComparison.Ordinal))
                    handshakeOk = true;
            }
            catch
            {
                // Retry Firehose test-mode hello
            }
        }

        if (!handshakeOk) return false;

        channel.SetTimeout(2000);
        Byte[] resetXml = "<?xml version=\"1.0\" ?><data><power value=\"reset\"/></data>"u8.ToArray();
        channel.Send(resetXml);
        try
        {
            while (true)
            {
                Int32 n = channel.Receive(xmlBuf);
                String text = Encoding.ASCII.GetString(xmlBuf, 0, n);
                if (text.Contains("response value", StringComparison.Ordinal)) break;
            }
        }
        catch
        {
            // Device disconnects immediately upon reset
        }
        return true;
    }
}
