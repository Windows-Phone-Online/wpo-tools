using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;

namespace WPO.Linux;

public sealed record QemuBootResult(DateTimeOffset VerifiedUtc, String Machine, String Cpu, String Architecture,
    String KernelRelease, String DeviceTreeModel, String Pid1Name, String Pid1Executable, Boolean ProcMounted,
    Boolean SysMounted, Boolean PoweredOff, Int32 EmulatorExitCode, String KernelSha256, String InitramfsSha256);

public static class QemuBoot
{
    private const String Probe = """
        printf '\nWPO-%s|%s|%s|%s|%s|%s|%s|%s\nWPO-%s\n' RESULT "$(/bin/busybox uname -m)" "$(/bin/busybox uname -r)" "$(/bin/busybox tr -d '\000' </proc/device-tree/model)" "$(/bin/busybox cat /proc/1/comm)" "$(/bin/busybox readlink /proc/1/exe)" "$(/bin/busybox grep -c ' /proc proc ' /proc/mounts)" "$(/bin/busybox grep -c ' /sys sysfs ' /proc/mounts)" END
        """;

    public static async Task<QemuBootResult> TestAsync(String executable, String kernelPath, String initramfsPath,
        CancellationToken cancellationToken = default)
    {
        String kernel = Path.GetFullPath(kernelPath);
        String initramfs = Path.GetFullPath(initramfsPath);
        using FileStream kernelFile = File.OpenRead(kernel);
        using FileStream initramfsFile = File.OpenRead(initramfs);
        String kernelDigest = Convert.ToHexString(await SHA256.HashDataAsync(kernelFile, cancellationToken));
        String initramfsDigest = Convert.ToHexString(await SHA256.HashDataAsync(initramfsFile, cancellationToken));
        ProcessStartInfo start = new ProcessStartInfo(Path.GetFullPath(executable))
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        String[] arguments = ["-no-user-config", "-nodefaults", "-machine", "virt", "-cpu", "cortex-a15",
            "-accel", "tcg", "-m", "384", "-smp", "1", "-display", "none", "-monitor", "none",
            "-serial", "stdio", "-nic", "none", "-no-reboot", "-kernel", kernel, "-initrd", initramfs,
            "-append", "console=ttyAMA0 rdinit=/init panic=-1 loglevel=4"];
        foreach (String argument in arguments) start.ArgumentList.Add(argument);

        using CancellationTokenSource deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromMinutes(2));
        using Process process = Process.Start(start) ?? throw new IOException("Could not start QEMU.");
        SerialReader serial = new SerialReader(process.StandardOutput);
        Task<String> errors = ReadTailAsync(process.StandardError);
        try
        {
            CancellationToken token = deadline.Token;
            String startup = await serial.ThroughAsync("Please press Enter to activate this console.", token);
            if (!startup.Contains("WPO early userspace ready", StringComparison.Ordinal))
                throw new InvalidDataException("WPO userspace startup marker is missing.");
            process.StandardInput.NewLine = "\n";
            await process.StandardInput.WriteLineAsync(String.Empty.AsMemory(), token);
            String shell = await serial.ThroughAsync("~ # ", token);
            if (!shell.Contains("BusyBox", StringComparison.Ordinal))
                throw new InvalidDataException("The guest did not announce a BusyBox shell.");
            await SendCommandAsync(process.StandardInput, Probe, token);
            String report = await serial.ThroughAsync("WPO-END", token);
            String[] lines = report.ReplaceLineEndings("\n").Split('\n');
            String? result = lines.SingleOrDefault(line => line.StartsWith("WPO-RESULT|", StringComparison.Ordinal));
            String[] fields = result?.Split('|') ?? [];
            if (fields.Length != 8 || fields[1] != "armv7l" || String.IsNullOrWhiteSpace(fields[2])
                || fields[3] != "linux,dummy-virt" || fields[4] is not ("init" or "busybox")
                || fields[5] != "/bin/busybox" || fields[6] != "1" || fields[7] != "1")
                throw new InvalidDataException("Guest architecture, kernel, board, PID 1 or filesystem check failed.");
            await serial.ThroughAsync("~ # ", token);
            await SendCommandAsync(process.StandardInput, "/bin/busybox poweroff", token);
            String shutdown = await ReadTailAsync(process.StandardOutput).WaitAsync(token);
            await process.WaitForExitAsync(token);
            if (process.ExitCode != 0 || !shutdown.Contains("Power down", StringComparison.OrdinalIgnoreCase)
                && !shutdown.Contains("Requesting system poweroff", StringComparison.OrdinalIgnoreCase))
                throw new IOException($"QEMU did not confirm guest poweroff. Exit {process.ExitCode}. {shutdown.Trim()}");
            await errors.WaitAsync(token);
            return new QemuBootResult(DateTimeOffset.UtcNow, "virt", "cortex-a15", fields[1], fields[2],
                fields[3], fields[4], fields[5], true, true, true, process.ExitCode, kernelDigest, initramfsDigest);
        }
        catch (Exception error)
        {
            if (!process.HasExited)
            {
                try { process.Kill(entireProcessTree: true); }
                catch (InvalidOperationException) when (process.HasExited) { }
            }
            await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5));
            String diagnostic = await errors.WaitAsync(TimeSpan.FromSeconds(5));
            cancellationToken.ThrowIfCancellationRequested();
            String reason = error is OperationCanceledException ? "QEMU boot verification timed out." : error.Message;
            throw new IOException($"{reason} Serial output: {serial.Tail}. {diagnostic.Trim()}".Trim(), error);
        }
    }

    private static async Task SendCommandAsync(StreamWriter input, String command, CancellationToken token)
    {
        // The emulated PL011 can drop a burst of redirected stdin before the guest drains its receive FIFO.
        for (Int32 index = 0; index < command.Length; index++)
        {
            await input.WriteAsync(command.AsMemory(index, 1), token);
            await Task.Delay(TimeSpan.FromMilliseconds(8), token);
        }
        await input.WriteLineAsync(ReadOnlyMemory<Char>.Empty, token);
    }

    private static async Task<String> ReadTailAsync(StreamReader reader)
    {
        StringBuilder tail = new StringBuilder();
        Char[] buffer = new Char[2048];
        Int32 read;
        while ((read = await reader.ReadAsync(buffer.AsMemory())) != 0)
        {
            tail.Append(buffer, 0, read);
            if (tail.Length > 4096) tail.Remove(0, tail.Length - 4096);
        }
        return tail.ToString();
    }

    private sealed class SerialReader(StreamReader reader)
    {
        private String _pending = String.Empty;
        private readonly Char[] _buffer = new Char[1024];

        internal String Tail { get; private set; } = String.Empty;

        internal async Task<String> ThroughAsync(String marker, CancellationToken token)
        {
            while (true)
            {
                Int32 index = _pending.IndexOf(marker, StringComparison.Ordinal);
                if (index >= 0)
                {
                    Int32 end = index + marker.Length;
                    String result = _pending[..end];
                    _pending = _pending[end..];
                    return result;
                }
                if (_pending.Length > 65536) throw new IOException($"Excess guest output while waiting for {marker}.");
                Int32 read = await reader.ReadAsync(_buffer.AsMemory(), token).AsTask().WaitAsync(token);
                if (read == 0) throw new EndOfStreamException($"Serial console closed while waiting for {marker}.");
                String chunk = new String(_buffer, 0, read);
                _pending += chunk;
                Tail += chunk;
                if (Tail.Length > 2048) Tail = Tail[^2048..];
            }
        }
    }
}
