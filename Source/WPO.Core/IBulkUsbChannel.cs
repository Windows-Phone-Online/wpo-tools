namespace WPO.Core;

public interface IBulkUsbChannel : IDisposable
{
    void Send(ReadOnlySpan<Byte> data);
    Int32 Receive(Span<Byte> buffer);
    void SetTimeout(Int32 milliseconds);
}
