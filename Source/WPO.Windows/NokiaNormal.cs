using System.Text.Json;

namespace WPO.Windows;

public sealed record NokiaProperty(String Name, String? Value, Int32? DeviceError);

public static class NokiaNormal
{
    public static NokiaProperty[] Inspect()
    {
        using PhoneUsbConnection usb = new PhoneUsbConnection(new Guid("7eaff726-34cc-4204-b09d-f95471b873cf"), "VID_0421&PID_0661&MI_03");
        (String Method, String Property)[] queries =
        [
            ("ReadManufacturerModelName", "ManufacturerModelName"), ("ReadProductCode", "ProductCode"),
            ("ReadHwVersion", "HWVersion"), ("ReadSwVersion", "SwVersion"), ("ReadBspVersion", "BspVersion"),
            ("ReadAkVersion", "AkVersion"), ("ReadOperatorName", "OperatorName"), ("ReadBatteryLevel", "BatteryLevel")
        ];
        List<NokiaProperty> results = new List<NokiaProperty>();
        Byte[] buffer = new Byte[65536];
        for (Int32 id = 0; id < queries.Length; id++)
        {
            (String method, String property) = queries[id];
            Byte[] request = JsonSerializer.SerializeToUtf8Bytes(new { jsonrpc = "2.0", id, method, @params = new { MessageVersion = 0 } });
            usb.Send(request);
            Int32 length = usb.Receive(buffer);
            using JsonDocument reply = JsonDocument.Parse(buffer.AsMemory(0, length));
            JsonElement root = reply.RootElement;
            if (!root.TryGetProperty("id", out JsonElement replyId) || replyId.ValueKind != JsonValueKind.Number ||
                !replyId.TryGetInt32(out Int32 receivedId) || receivedId != id)
                throw new InvalidDataException($"Mismatched Nokia reply to {method}.");
            if (root.TryGetProperty("error", out JsonElement error) && error.ValueKind == JsonValueKind.Object)
            {
                if (!error.TryGetProperty("code", out JsonElement code) || !code.TryGetInt32(out Int32 number))
                    throw new InvalidDataException($"Invalid error response to {method}.");
                results.Add(new NokiaProperty(property, null, number));
                continue;
            }
            if (!root.TryGetProperty("result", out JsonElement result) || result.ValueKind != JsonValueKind.Object ||
                !result.TryGetProperty(property, out JsonElement value))
                throw new InvalidDataException($"Missing {property} in Nokia reply.");
            results.Add(new NokiaProperty(property, value.ToString(), null));
        }
        return results.ToArray();
    }
}
