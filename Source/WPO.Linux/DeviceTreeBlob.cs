using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace WPO.Linux;

public sealed record ReservedRegion(String Node, UInt64 Start, UInt64 End);

public sealed record DeviceTreeReport(
    String Model,
    String[] Compatible,
    Int32 TotalBytes,
    String Sha256,
    Boolean NonOverlappingReservations,
    ReservedRegion[] ReservedRegions,
    String? Sdhc1Status,
    String? UsbMode,
    Boolean FramebufferPresent,
    Boolean UsbPhyRegulatorRangeValid);

public static class DeviceTreeBlob
{
    private const UInt32 FdtMagic = 0xD00DFEEDU;
    private const UInt32 FdtBeginNode = 1U;
    private const UInt32 FdtEndNode = 2U;
    private const UInt32 FdtProp = 3U;
    private const UInt32 FdtNop = 4U;
    private const UInt32 FdtEnd = 9U;

    public static DeviceTreeReport InspectFile(String path)
    {
        Byte[] bytes = File.ReadAllBytes(Path.GetFullPath(path));
        return Inspect(bytes);
    }

    public static DeviceTreeReport Inspect(ReadOnlySpan<Byte> blob)
    {
        if (blob.Length < 40 || BinaryPrimitives.ReadUInt32BigEndian(blob) != FdtMagic)
            throw new InvalidDataException("Expected a Flattened Device Tree (0xD00DFEED).");

        Int32 totalSize = checked((Int32)BinaryPrimitives.ReadUInt32BigEndian(blob[4..]));
        Int32 structOffset = checked((Int32)BinaryPrimitives.ReadUInt32BigEndian(blob[8..]));
        Int32 stringsOffset = checked((Int32)BinaryPrimitives.ReadUInt32BigEndian(blob[12..]));
        Int32 structSize = checked((Int32)BinaryPrimitives.ReadUInt32BigEndian(blob[36..]));
        if (totalSize < 40 || totalSize > blob.Length || structOffset < 28 || stringsOffset < 28 ||
            (Int64)structOffset + structSize > totalSize || stringsOffset >= totalSize)
            throw new InvalidDataException("Invalid Flattened Device Tree header bounds.");

        ReadOnlySpan<Byte> dtb = blob[..totalSize];
        Dictionary<String, Dictionary<String, Byte[]>> tree = new Dictionary<String, Dictionary<String, Byte[]>>(StringComparer.Ordinal);
        List<String> stack = new List<String>();
        Int32 pos = structOffset;
        Int32 structEnd = structOffset + structSize;
        Boolean sawEnd = false;

        while (pos + 4 <= structEnd)
        {
            UInt32 token = BinaryPrimitives.ReadUInt32BigEndian(dtb[pos..]);
            pos += 4;
            if (token == FdtBeginNode)
            {
                Int32 nul = dtb[pos..structEnd].IndexOf((Byte)0);
                if (nul < 0) throw new InvalidDataException("Unterminated FDT node name.");
                String nodeName = Encoding.ASCII.GetString(dtb.Slice(pos, nul));
                pos = Align4(pos + nul + 1);
                stack.Add(nodeName);
                String nodePath = CurrentPath(stack);
                if (!tree.ContainsKey(nodePath))
                    tree[nodePath] = new Dictionary<String, Byte[]>(StringComparer.Ordinal);
            }
            else if (token == FdtEndNode)
            {
                if (stack.Count == 0) throw new InvalidDataException("Unbalanced FDT_END_NODE.");
                stack.RemoveAt(stack.Count - 1);
            }
            else if (token == FdtProp)
            {
                if (pos + 8 > structEnd || stack.Count == 0)
                    throw new InvalidDataException("Malformed FDT_PROP record.");
                Int32 length = checked((Int32)BinaryPrimitives.ReadUInt32BigEndian(dtb[pos..]));
                Int32 nameOffset = checked((Int32)BinaryPrimitives.ReadUInt32BigEndian(dtb[(pos + 4)..]));
                pos += 8;
                if (length < 0 || pos + length > structEnd || stringsOffset + nameOffset >= totalSize)
                    throw new InvalidDataException("FDT property exceeds structure or strings block.");
                Byte[] value = dtb.Slice(pos, length).ToArray();
                pos = Align4(pos + length);
                ReadOnlySpan<Byte> nameTail = dtb[(stringsOffset + nameOffset)..];
                Int32 nameEnd = nameTail.IndexOf((Byte)0);
                if (nameEnd < 0) throw new InvalidDataException("Unterminated FDT property name.");
                String propName = Encoding.ASCII.GetString(nameTail[..nameEnd]);
                tree[CurrentPath(stack)][propName] = value;
            }
            else if (token == FdtNop)
            {
                continue;
            }
            else if (token == FdtEnd)
            {
                sawEnd = true;
                break;
            }
            else
            {
                throw new InvalidDataException($"Unexpected FDT token 0x{token:X8}.");
            }
        }

        if (!sawEnd || stack.Count != 0 || !tree.TryGetValue("/", out Dictionary<String, Byte[]>? root))
            throw new InvalidDataException("Incomplete Flattened Device Tree structure.");

        String model = root.TryGetValue("model", out Byte[]? modelBytes) ? ReadNullTerminated(modelBytes) : String.Empty;
        String[] compatible = root.TryGetValue("compatible", out Byte[]? compBytes) ? ReadStringList(compBytes) : [];

        List<ReservedRegion> regions = new List<ReservedRegion>();
        foreach (KeyValuePair<String, Dictionary<String, Byte[]>> item in tree)
        {
            if (!item.Key.StartsWith("/reserved-memory/", StringComparison.Ordinal)) continue;
            if (!item.Value.TryGetValue("reg", out Byte[]? reg) || reg.Length < 8) continue;
            UInt32 start = BinaryPrimitives.ReadUInt32BigEndian(reg);
            UInt32 size = BinaryPrimitives.ReadUInt32BigEndian(reg.AsSpan(4));
            regions.Add(new ReservedRegion(item.Key["/reserved-memory/".Length..], start, (UInt64)start + size));
        }

        ReservedRegion[] sorted = regions.OrderBy(region => region.Start).ThenBy(region => region.End).ToArray();
        Boolean nonOverlapping = true;
        for (Int32 index = 0; index + 1 < sorted.Length; index++)
        {
            if (sorted[index].End > sorted[index + 1].Start)
            {
                nonOverlapping = false;
                break;
            }
        }

        String? sdhc1Status = null;
        if (tree.TryGetValue("/soc/mmc@f9824900", out Dictionary<String, Byte[]>? sdhc1))
            sdhc1Status = sdhc1.TryGetValue("status", out Byte[]? st) ? ReadNullTerminated(st) : "okay";

        String? usbMode = null;
        if (tree.TryGetValue("/soc/usb@f9a55000", out Dictionary<String, Byte[]>? usb))
        {
            String usbStatus = usb.TryGetValue("status", out Byte[]? ust) ? ReadNullTerminated(ust) : "okay";
            if (usbStatus == "okay" && usb.TryGetValue("dr_mode", out Byte[]? dr))
                usbMode = ReadNullTerminated(dr);
        }

        Boolean framebufferPresent = HasRm940Framebuffer(tree);

        Boolean l24Valid = false;
        KeyValuePair<String, Dictionary<String, Byte[]>> l24Entry =
            tree.FirstOrDefault(entry => entry.Key.EndsWith("/l24", StringComparison.Ordinal));
        if (l24Entry.Value != null &&
            l24Entry.Value.TryGetValue("regulator-min-microvolt", out Byte[]? minBytes) && minBytes.Length == 4 &&
            l24Entry.Value.TryGetValue("regulator-max-microvolt", out Byte[]? maxBytes) && maxBytes.Length == 4)
        {
            UInt32 minUv = BinaryPrimitives.ReadUInt32BigEndian(minBytes);
            UInt32 maxUv = BinaryPrimitives.ReadUInt32BigEndian(maxBytes);
            l24Valid = minUv < maxUv && minUv <= 3075000U && maxUv >= 3300000U &&
                l24Entry.Value.ContainsKey("regulator-allow-set-load");
        }

        return new DeviceTreeReport(
            model,
            compatible,
            totalSize,
            Convert.ToHexString(SHA256.HashData(dtb)),
            nonOverlapping,
            sorted,
            sdhc1Status,
            usbMode,
            framebufferPresent,
            l24Valid);
    }

    // This checks the description supplied to SimpleDRM. The active scanout still requires hardware evidence.
    private static Boolean HasRm940Framebuffer(Dictionary<String, Dictionary<String, Byte[]>> tree)
    {
        const UInt32 displayBase = 0x00400000;
        const UInt32 reservedBytes = 0x00800000;
        const UInt32 width = 1080;
        const UInt32 height = 1920;
        const UInt32 stride = width * 4;

        if (!tree.TryGetValue("/chosen", out Dictionary<String, Byte[]>? chosen) || !IsIdentityBus(chosen) ||
            !tree.TryGetValue("/chosen/framebuffer@400000", out Dictionary<String, Byte[]>? frame) ||
            !IsAvailable(frame) || !frame.TryGetValue("compatible", out Byte[]? types) || types.Length == 0 ||
            types[^1] != 0 || !ReadStringList(types).Contains("simple-framebuffer", StringComparer.Ordinal) ||
            Cell(frame, "width") != width || Cell(frame, "height") != height || Cell(frame, "stride") != stride ||
            !frame.TryGetValue("format", out Byte[]? format) || !format.AsSpan().SequenceEqual("a8r8g8b8\0"u8) ||
            !tree.TryGetValue("/reserved-memory", out Dictionary<String, Byte[]>? reserved) || !IsIdentityBus(reserved))
            return false;

        Boolean usesRegion = frame.ContainsKey("memory-region");
        UInt32? reference = Cell(frame, "memory-region");
        if (usesRegion && reference is null or 0 or UInt32.MaxValue) return false;

        if (!usesRegion)
        {
            if (!frame.TryGetValue("reg", out Byte[]? reg) || reg.Length != 8 ||
                BinaryPrimitives.ReadUInt32BigEndian(reg) != displayBase) return false;
            UInt32 aperture = BinaryPrimitives.ReadUInt32BigEndian(reg.AsSpan(4));
            if (aperture < height * stride || aperture > reservedBytes) return false;
        }

        // Linux prefers a memory-region phandle over reg when both are supplied.
        const String prefix = "/reserved-memory/";
        foreach ((String path, Dictionary<String, Byte[]> region) in tree)
        {
            if (!path.StartsWith(prefix, StringComparison.Ordinal) || path.IndexOf('/', prefix.Length) >= 0 ||
                !IsAvailable(region) || !region.TryGetValue("reg", out Byte[]? range) || range.Length != 8 ||
                BinaryPrimitives.ReadUInt32BigEndian(range) != displayBase ||
                BinaryPrimitives.ReadUInt32BigEndian(range.AsSpan(4)) != reservedBytes) continue;
            if (!usesRegion || (Cell(region, "phandle") ?? Cell(region, "linux,phandle")) == reference) return true;
        }
        return false;
    }

    private static UInt32? Cell(Dictionary<String, Byte[]> node, String name) =>
        node.TryGetValue(name, out Byte[]? data) && data.Length == 4 ? BinaryPrimitives.ReadUInt32BigEndian(data) : null;

    private static Boolean IsAvailable(Dictionary<String, Byte[]> node) =>
        !node.TryGetValue("status", out Byte[]? status) ||
        status.AsSpan().SequenceEqual("okay\0"u8) || status.AsSpan().SequenceEqual("ok\0"u8);

    private static Boolean IsIdentityBus(Dictionary<String, Byte[]> node) =>
        IsAvailable(node) && Cell(node, "#address-cells") == 1 && Cell(node, "#size-cells") == 1 &&
        node.TryGetValue("ranges", out Byte[]? ranges) && ranges.Length == 0;

    private static Int32 Align4(Int32 value) => (value + 3) & ~3;

    private static String CurrentPath(List<String> stack)
    {
        IEnumerable<String> parts = stack.Where(part => part.Length > 0);
        String joined = String.Join("/", parts);
        return "/" + joined;
    }

    private static String ReadNullTerminated(Byte[] bytes)
    {
        Int32 nul = Array.IndexOf(bytes, (Byte)0);
        Int32 len = nul >= 0 ? nul : bytes.Length;
        return Encoding.UTF8.GetString(bytes, 0, len);
    }

    private static String[] ReadStringList(Byte[] bytes)
    {
        List<String> result = new List<String>();
        Int32 start = 0;
        for (Int32 index = 0; index < bytes.Length; index++)
        {
            if (bytes[index] != 0) continue;
            if (index > start) result.Add(Encoding.UTF8.GetString(bytes, start, index - start));
            start = index + 1;
        }
        if (start < bytes.Length)
            result.Add(Encoding.UTF8.GetString(bytes, start, bytes.Length - start));
        return result.ToArray();
    }
}
