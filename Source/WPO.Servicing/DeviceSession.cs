namespace WPO.Servicing;

internal sealed class DeviceSession : IDisposable
{
    private readonly Mutex _mutex;

    private DeviceSession(Mutex mutex)
    {
        _mutex = mutex;
    }

    internal static DeviceSession Open()
    {
        Mutex mutex = new Mutex(false, @"Local\WPO.UsbSession");
        try
        {
            if (!mutex.WaitOne(0))
            {
                throw new IOException("Another WPO operation is using the handset.");
            }
        }
        catch (AbandonedMutexException)
        {
            // Windows grants ownership when the previous process exits without releasing the mutex.
        }
        catch
        {
            mutex.Dispose();
            throw;
        }

        return new DeviceSession(mutex);
    }

    public void Dispose()
    {
        _mutex.ReleaseMutex();
        _mutex.Dispose();
    }
}
