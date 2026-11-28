using System.Diagnostics;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using WPO.Core;
using WPO.Linux;
using WPO.Servicing;

namespace WPO.Boot;

public sealed record LinuxLiveBootEvidence(
    DateTimeOffset CapturedUtc,
    String BootImagePath,
    String BootImageSha256,
    String DtbSha256,
    String BootTransport,
    String ConsoleTransport,
    Boolean EarlyUserspaceMarkerObserved,
    String Uname,
    String DeviceTreeModel,
    String CommandLine,
    String RawTranscriptPath,
    String RawTranscriptSha256);

public sealed record LinuxScreenshotResult(
    String Path,
    Int32 Width,
    Int32 Height,
    Int64 SizeBytes,
    String Transport,
    String Sha256);

public sealed record LinuxRemoteCommandResult(
    String Command,
    String Transport,
    String Output);

public sealed record LinuxFileTransferResult(
    String Direction,
    String RemotePath,
    String LocalPath,
    Int64 Bytes,
    String Transport,
    String Sha256);

public static class LinuxBootSession
{
    public static LinuxLiveBootEvidence BootAndCapture(
        String bootImagePath,
        String scriptCommand,
        String endMarker,
        String outputJsonPath)
    {
        String jsonDest = Path.GetFullPath(outputJsonPath);
        if (Path.Exists(jsonDest)) throw new IOException("Choose a new output report path.");

        AndroidBootImageReport bootReport = AndroidBootImage.Inspect(bootImagePath);
        if (!bootReport.Rm940ChecksPassed)
            throw new InvalidDataException("Boot image failed RM-940 preflight checks.");

        FastbootClient.BootRm940(bootReport.Path);

        (String ConsoleKind, String Transcript) captured = CaptureFromUsbGadgetOrTcp(scriptCommand, endMarker, TimeSpan.FromSeconds(75));

        String uname = ExtractPrefixedLine(captured.Transcript, "UNAME:") ?? ExtractLinuxBannerLine(captured.Transcript);
        String dtModel = ExtractPrefixedLine(captured.Transcript, "MODEL:")
            ?? ExtractPrefixedLine(captured.Transcript, "DT_MODEL=")
            ?? String.Empty;
        String cmdline = ExtractPrefixedLine(captured.Transcript, "CMDLINE:") ?? bootReport.CommandLine;
        Boolean readyMarker = captured.Transcript.Contains("WPO early userspace ready", StringComparison.Ordinal);

        String? dir = Path.GetDirectoryName(jsonDest);
        if (!String.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        String transcriptPath = Path.ChangeExtension(jsonDest, ".log");
        Byte[] rawBytes = Encoding.UTF8.GetBytes(captured.Transcript);
        File.WriteAllBytes(transcriptPath, rawBytes);

        LinuxLiveBootEvidence evidence = new LinuxLiveBootEvidence(
            DateTimeOffset.UtcNow,
            bootReport.Path,
            bootReport.Sha256,
            bootReport.AppendedDeviceTree.Sha256,
            "BootShim.efi -> lk1st-rm940.elf -> Native USB Fastboot RAM boot",
            captured.ConsoleKind,
            readyMarker,
            uname,
            dtModel,
            cmdline,
            transcriptPath,
            Convert.ToHexString(SHA256.HashData(rawBytes)));

        File.WriteAllText(jsonDest, JsonSerializer.Serialize(evidence, DiskCapture.Json));
        return evidence;
    }

    public static String RunConsoleCommand(String command, String endMarker, Int32 timeoutSeconds = 30)
    {
        (String _, String transcript) = CaptureFromUsbGadgetOrTcp(command, endMarker, TimeSpan.FromSeconds(timeoutSeconds));
        return transcript;
    }

    private static readonly String[] DefaultUsbHosts = ["169.254.42.1", "172.16.42.1"];

    public static LinuxRemoteCommandResult RunInteractiveCommand(String command, Int32 timeoutSeconds = 25)
    {
        if (TryRunOverUsbTcp(command, TimeSpan.FromSeconds(timeoutSeconds), out Byte[] tcpRaw, out String? tcpHost))
        {
            return new LinuxRemoteCommandResult(
                command,
                $"USB CDC NCM TCP ({tcpHost}:2324)",
                Encoding.UTF8.GetString(tcpRaw).TrimEnd());
        }

        using Stream? serial = CrossPlatformUsb.TryOpenLinuxGadgetSerial();
        if (serial == null)
            throw new IOException("No WPO Linux USB CDC ACM console or USB NCM TCP endpoint detected.");

        String output = ExchangePromptedSerial(serial, command, TimeSpan.FromSeconds(timeoutSeconds));
        return new LinuxRemoteCommandResult(command, "USB CDC ACM (/dev/ttyGS0)", output);
    }

    public static LinuxRemoteCommandResult RunInteractiveUsbTerminal(String? hostOverride = null, Int32 port = 2325)
    {
        String[] hosts = String.IsNullOrWhiteSpace(hostOverride) ? DefaultUsbHosts : [hostOverride.Trim()];
        TcpClient? tcp = null;
        Stream? transport = null;
        String transportName = String.Empty;

        try
        {
            for (Int32 h = 0; h < hosts.Length; h++)
            {
                TcpClient probe = new();
                Task connectTask = probe.ConnectAsync(hosts[h], port);
                if (connectTask.Wait(TimeSpan.FromMilliseconds(600)) && probe.Connected)
                {
                    probe.NoDelay = true;
                    tcp = probe;
                    transport = probe.GetStream();
                    transportName = $"USB CDC NCM PTY ({hosts[h]}:{port})";
                    break;
                }

                probe.Dispose();
            }

            if (transport is null)
            {
                transport = CrossPlatformUsb.TryOpenLinuxGadgetSerial();
                if (transport is null)
                {
                    throw new IOException($"No WPO Linux USB PTY ({String.Join(", ", hosts)}:{port}) or USB CDC ACM (/dev/ttyGS0) detected.");
                }

                transportName = "USB CDC ACM (/dev/ttyGS0)";
            }

            Console.WriteLine($"Connected to WPO Linux Native USB Terminal via {transportName}.");
            Console.WriteLine("Press Ctrl+] to disconnect and return to host shell.");

            using CancellationTokenSource cts = new();
            Stream activeStream = transport;
            Stream stdout = Console.OpenStandardOutput();

            Task readLoop = Task.Run(() =>
            {
                Byte[] buf = new Byte[4096];
                while (!cts.IsCancellationRequested)
                {
                    try
                    {
                        Int32 read = activeStream.Read(buf, 0, buf.Length);
                        if (read <= 0)
                        {
                            if (tcp is not null)
                            {
                                cts.Cancel();
                                break;
                            }

                            Thread.Sleep(15);
                            continue;
                        }

                        stdout.Write(buf, 0, read);
                        stdout.Flush();
                    }
                    catch (TimeoutException)
                    {
                    }
                    catch (IOException)
                    {
                        if (tcp is not null)
                        {
                            cts.Cancel();
                            break;
                        }
                    }
                }
            });

            // Trigger prompt immediately
            Byte[] wake = "\r"u8.ToArray();
            activeStream.Write(wake, 0, wake.Length);
            activeStream.Flush();

            Boolean prevTreatCtrlC = Console.TreatControlCAsInput;
            try
            {
                Console.TreatControlCAsInput = true;
                while (!cts.IsCancellationRequested)
                {
                    if (!Console.KeyAvailable)
                    {
                        Thread.Sleep(10);
                        continue;
                    }

                    ConsoleKeyInfo key = Console.ReadKey(intercept: true);
                    if (key.Modifiers.HasFlag(ConsoleModifiers.Control) && key.Key == ConsoleKey.Oem6)
                    {
                        cts.Cancel();
                        break;
                    }

                    Byte[]? toSend = EncodeTerminalKey(key);
                    if (toSend is not null && toSend.Length > 0)
                    {
                        activeStream.Write(toSend, 0, toSend.Length);
                        activeStream.Flush();
                    }
                }
            }
            finally
            {
                Console.TreatControlCAsInput = prevTreatCtrlC;
            }

            readLoop.Wait(TimeSpan.FromMilliseconds(500));
            return new LinuxRemoteCommandResult("shell", transportName, "Disconnected cleanly from WPO Linux USB terminal.");
        }
        finally
        {
            transport?.Dispose();
            tcp?.Dispose();
        }
    }

    private static Byte[]? EncodeTerminalKey(ConsoleKeyInfo key)
    {
        return key.Key switch
        {
            ConsoleKey.Enter => "\r"u8.ToArray(),
            ConsoleKey.Backspace => [0x7F],
            ConsoleKey.Tab => "\t"u8.ToArray(),
            ConsoleKey.Escape => [0x1B],
            ConsoleKey.UpArrow => "\x1b[A"u8.ToArray(),
            ConsoleKey.DownArrow => "\x1b[B"u8.ToArray(),
            ConsoleKey.RightArrow => "\x1b[C"u8.ToArray(),
            ConsoleKey.LeftArrow => "\x1b[D"u8.ToArray(),
            ConsoleKey.Home => "\x1b[H"u8.ToArray(),
            ConsoleKey.End => "\x1b[F"u8.ToArray(),
            ConsoleKey.Delete => "\x1b[3~"u8.ToArray(),
            _ => key.KeyChar != '\0' ? Encoding.UTF8.GetBytes([key.KeyChar]) : null
        };
    }

    public static LinuxRemoteCommandResult SendRemoteUiCommand(String uiArguments)
    {
        String fullCommand = String.IsNullOrWhiteSpace(uiArguments) ? "ui" : "ui " + uiArguments.Trim();
        return RunInteractiveCommand(fullCommand, 15);
    }

    public static LinuxRemoteCommandResult UnlockDeviceOverUsb(String? pin)
    {
        String secret = pin ?? ReadMaskedPinFromConsole();
        LinuxRemoteCommandResult raw = RunInteractiveCommand($"unlock {secret.Trim()}", 15);
        // Never echo PIN back in returned JSON Command field
        return new LinuxRemoteCommandResult("unlock ****", raw.Transport, raw.Output);
    }

    private static String ReadMaskedPinFromConsole()
    {
        Console.Write("Enter pin: ");
        StringBuilder sb = new();
        while (true)
        {
            ConsoleKeyInfo key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter)
            {
                Console.WriteLine();
                return sb.ToString();
            }

            if (key.Key == ConsoleKey.Backspace && sb.Length > 0)
            {
                sb.Length--;
                Console.Write("\b \b");
            }
            else if (key.KeyChar >= '0' && key.KeyChar <= '9' && sb.Length < 16)
            {
                sb.Append(key.KeyChar);
                Console.Write('*');
            }
        }
    }

    private static void ThrowIfLockedPayload(Byte[] raw)
    {
        if (raw.Length >= 7 &&
            raw[0] == (Byte)'L' && raw[1] == (Byte)'O' && raw[2] == (Byte)'C' &&
            raw[3] == (Byte)'K' && raw[4] == (Byte)'E' && raw[5] == (Byte)'D' && raw[6] == (Byte)':')
        {
            String msg = Encoding.UTF8.GetString(raw).Trim();
            throw new IOException(msg);
        }
    }

    public static LinuxScreenshotResult CaptureScreenshot(String outputBmpPath, Int32 scale = 3)
    {
        Int32 clampedScale = Math.Clamp(scale, 1, 6);
        String destPath = Path.GetFullPath(outputBmpPath);
        String? parentDir = Path.GetDirectoryName(destPath);
        if (!String.IsNullOrEmpty(parentDir)) Directory.CreateDirectory(parentDir);

        Byte[] bmpBytes;
        String transport;

        if (TryRunOverUsbTcp($"SCREENSHOT {clampedScale}", TimeSpan.FromSeconds(20), out Byte[] tcpRaw, out String? tcpHost))
        {
            ThrowIfLockedPayload(tcpRaw);
            if (tcpRaw.Length >= 54 && tcpRaw[0] == (Byte)'B' && tcpRaw[1] == (Byte)'M')
            {
                bmpBytes = tcpRaw;
                transport = $"USB CDC NCM TCP ({tcpHost}:2324)";
            }
            else
            {
                throw new InvalidDataException("Unexpected screenshot response over USB NCM TCP.");
            }
        }
        else
        {
            using Stream? serial = CrossPlatformUsb.TryOpenLinuxGadgetSerial();
            if (serial == null)
                throw new IOException("No WPO Linux USB CDC ACM console or USB NCM TCP endpoint detected.");

            String rawTranscript = ExchangeOverStream(serial, $"screenshot {clampedScale}", "WPO_BMP_END", TimeSpan.FromSeconds(15));
            if (rawTranscript.Contains("LOCKED:", StringComparison.Ordinal))
                throw new IOException("Device is locked. Unlock on device or run 'WPO-Linux unlock <pin>'.");
            Int32 endIdx = rawTranscript.LastIndexOf("WPO_BMP_END", StringComparison.Ordinal);
            Int32 beginIdx = endIdx > 0 ? rawTranscript.LastIndexOf("WPO_BMP_BEGIN", endIdx, StringComparison.Ordinal) : -1;
            if (beginIdx < 0 || endIdx <= beginIdx)
                throw new InvalidDataException("Did not receive valid WPO_BMP_BEGIN..WPO_BMP_END framing over USB serial.");

            Int32 nlAfterHeader = rawTranscript.IndexOf('\n', beginIdx);
            if (nlAfterHeader < 0 || nlAfterHeader >= endIdx)
                throw new InvalidDataException("Malformed WPO_BMP_BEGIN header line.");

            String b64Section = rawTranscript[(nlAfterHeader + 1)..endIdx];
            StringBuilder cleanB64 = new StringBuilder(b64Section.Length);
            for (Int32 i = 0; i < b64Section.Length; i++)
            {
                Char c = b64Section[i];
                if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=')
                    cleanB64.Append(c);
            }

            bmpBytes = Convert.FromBase64String(cleanB64.ToString());
            if (bmpBytes.Length < 54 || bmpBytes[0] != (Byte)'B' || bmpBytes[1] != (Byte)'M')
                throw new InvalidDataException("Decoded screenshot payload is not a valid BMP image.");

            transport = "USB CDC ACM (/dev/ttyGS0)";
        }

        File.WriteAllBytes(destPath, bmpBytes);
        Int32 width = BitConverter.ToInt32(bmpBytes, 18);
        Int32 height = Math.Abs(BitConverter.ToInt32(bmpBytes, 22));
        return new LinuxScreenshotResult(
            destPath,
            width,
            height,
            bmpBytes.LongLength,
            transport,
            Convert.ToHexString(SHA256.HashData(bmpBytes)));
    }

    public static LinuxFileTransferResult PullFileOverUsb(String remotePath, String localDestinationPath)
    {
        String destPath = Path.GetFullPath(localDestinationPath);
        String? parentDir = Path.GetDirectoryName(destPath);
        if (!String.IsNullOrEmpty(parentDir)) Directory.CreateDirectory(parentDir);

        Byte[] fileBytes;
        String transport;

        if (TryRunOverUsbTcp($"PULL {remotePath.Trim()}", TimeSpan.FromSeconds(30), out Byte[] tcpRaw, out String? tcpHost) && tcpRaw.Length > 0)
        {
            ThrowIfLockedPayload(tcpRaw);
            fileBytes = tcpRaw;
            transport = $"USB CDC NCM TCP ({tcpHost}:2324)";
        }
        else
        {
            using Stream? serial = CrossPlatformUsb.TryOpenLinuxGadgetSerial();
            if (serial == null)
                throw new IOException("No WPO Linux USB CDC ACM console or USB NCM TCP endpoint detected.");

            String rawTranscript = ExchangeOverStream(serial, $"pull {remotePath.Trim()}", "WPO_FILE_END", TimeSpan.FromSeconds(20));
            if (rawTranscript.Contains("LOCKED:", StringComparison.Ordinal))
                throw new IOException("Device is locked. Unlock on device or run 'WPO-Linux unlock <pin>'.");
            Int32 endIdx = rawTranscript.LastIndexOf("WPO_FILE_END", StringComparison.Ordinal);
            Int32 beginIdx = endIdx > 0 ? rawTranscript.LastIndexOf("WPO_FILE_BEGIN", endIdx, StringComparison.Ordinal) : -1;
            if (beginIdx < 0 || endIdx <= beginIdx)
                throw new InvalidDataException($"Did not receive valid WPO_FILE_BEGIN..WPO_FILE_END framing for '{remotePath}'.");

            Int32 nlAfterHeader = rawTranscript.IndexOf('\n', beginIdx);
            if (nlAfterHeader < 0 || nlAfterHeader >= endIdx)
                throw new InvalidDataException("Malformed WPO_FILE_BEGIN header line.");

            String b64Section = rawTranscript[(nlAfterHeader + 1)..endIdx];
            StringBuilder cleanB64 = new StringBuilder(b64Section.Length);
            for (Int32 i = 0; i < b64Section.Length; i++)
            {
                Char c = b64Section[i];
                if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=')
                    cleanB64.Append(c);
            }

            fileBytes = Convert.FromBase64String(cleanB64.ToString());
            transport = "USB CDC ACM (/dev/ttyGS0)";
        }

        File.WriteAllBytes(destPath, fileBytes);
        return new LinuxFileTransferResult(
            "pull",
            remotePath,
            destPath,
            fileBytes.LongLength,
            transport,
            Convert.ToHexString(SHA256.HashData(fileBytes)));
    }

    public static LinuxFileTransferResult PushFileOverUsb(String localSourcePath, String remotePath)
    {
        String srcPath = Path.GetFullPath(localSourcePath);
        Byte[] data = File.ReadAllBytes(srcPath);
        const Int32 chunkBytes = 1020; // divisible by 3 for clean Base64 framing within 2048-byte console line
        String transport = "USB CDC ACM (/dev/ttyGS0)";

        using Stream? serial = CrossPlatformUsb.TryOpenLinuxGadgetSerial();
        if (serial == null)
            throw new IOException("No WPO Linux USB CDC ACM console detected for file push.");

        Int32 offset = 0;
        Boolean first = true;
        while (offset < data.Length || first)
        {
            Int32 take = Math.Min(chunkBytes, data.Length - offset);
            String b64 = Convert.ToBase64String(data, offset, take);
            String cmd = first
                ? $"push {remotePath.Trim()} {b64}"
                : $"push {remotePath.Trim()} {b64} append";
            String reply = ExchangePromptedSerial(serial, cmd, TimeSpan.FromSeconds(15));
            if (!reply.Contains("PUSH OK", StringComparison.Ordinal))
                throw new IOException($"Remote push failed at offset {offset}: {reply}");
            offset += take;
            first = false;
        }

        return new LinuxFileTransferResult(
            "push",
            remotePath,
            srcPath,
            data.LongLength,
            transport,
            Convert.ToHexString(SHA256.HashData(data)));
    }

    private static Boolean TryRunOverUsbTcp(String commandLine, TimeSpan readTimeout, out Byte[] payload, out String? connectedHost)
    {
        payload = Array.Empty<Byte>();
        connectedHost = null;
        for (Int32 h = 0; h < DefaultUsbHosts.Length; h++)
        {
            String host = DefaultUsbHosts[h];
            try
            {
                using TcpClient tcp = new TcpClient();
                IAsyncResult ar = tcp.BeginConnect(host, 2324, null, null);
                if (!ar.AsyncWaitHandle.WaitOne(TimeSpan.FromMilliseconds(350)) || !tcp.Connected)
                    continue;

                tcp.EndConnect(ar);
                using NetworkStream net = tcp.GetStream();
                net.ReadTimeout = (Int32)readTimeout.TotalMilliseconds;
                net.WriteTimeout = 3000;
                Byte[] req = Encoding.UTF8.GetBytes(commandLine + "\n");
                net.Write(req, 0, req.Length);
                net.Flush();

                using MemoryStream ms = new MemoryStream();
                Byte[] buf = new Byte[65536];
                while (true)
                {
                    Int32 n = net.Read(buf, 0, buf.Length);
                    if (n <= 0) break;
                    ms.Write(buf, 0, n);
                }

                payload = ms.ToArray();
                if (payload.Length > 0)
                {
                    connectedHost = host;
                    return true;
                }
            }
            catch (Exception)
            {
            }
        }

        return false;
    }

    private static String ExchangePromptedSerial(Stream stream, String command, TimeSpan readWindow)
    {
        Thread.Sleep(150);
        Byte[] drain = new Byte[4096];
        try
        {
            for (Int32 d = 0; d < 2; d++)
            {
                Int32 ignored = stream.Read(drain, 0, drain.Length);
                if (ignored <= 0) break;
            }
        }
        catch (IOException)
        {
        }
        catch (TimeoutException)
        {
        }

        Byte[] payload = Encoding.UTF8.GetBytes(command.Trim() + "\n");
        stream.Write(payload, 0, payload.Length);
        stream.Flush();

        StringBuilder sb = new StringBuilder();
        Byte[] buffer = new Byte[8192];
        Stopwatch sw = Stopwatch.StartNew();

        while (sw.Elapsed < readWindow)
        {
            try
            {
                Int32 n = stream.Read(buffer, 0, buffer.Length);
                if (n > 0)
                {
                    sb.Append(Encoding.UTF8.GetString(buffer, 0, n));
                    String current = sb.ToString();
                    if (current.EndsWith("~ # ", StringComparison.Ordinal))
                        return current[..^4].Trim();
                }
            }
            catch (IOException)
            {
            }
            catch (TimeoutException)
            {
            }
        }

        return sb.ToString().Trim();
    }

    private static (String ConsoleKind, String Transcript) CaptureFromUsbGadgetOrTcp(
        String command,
        String endMarker,
        TimeSpan timeout)
    {
        Stopwatch sw = Stopwatch.StartNew();
        Exception? lastError = null;

        while (sw.Elapsed < timeout)
        {
            try
            {
                using Stream? serial = CrossPlatformUsb.TryOpenLinuxGadgetSerial();
                if (serial != null)
                {
                    String output = ExchangeOverStream(serial, command, endMarker, TimeSpan.FromSeconds(25));
                    return ("USB CDC ACM (/dev/ttyGS0)", output);
                }
            }
            catch (Exception ex)
            {
                lastError = ex;
            }

            try
            {
                using TcpClient tcp = new TcpClient();
                IAsyncResult ar = tcp.BeginConnect("172.16.42.1", 2323, null, null);
                if (ar.AsyncWaitHandle.WaitOne(TimeSpan.FromMilliseconds(800)) && tcp.Connected)
                {
                    tcp.EndConnect(ar);
                    using NetworkStream net = tcp.GetStream();
                    net.ReadTimeout = 2000;
                    net.WriteTimeout = 2000;
                    String output = ExchangeOverStream(net, command, endMarker, TimeSpan.FromSeconds(25));
                    return ("USB CDC NCM TCP (172.16.42.1:2323)", output);
                }
            }
            catch (Exception ex)
            {
                lastError = ex;
            }

            Thread.Sleep(1000);
        }

        throw new TimeoutException(
            $"Timed out waiting for WPO Linux USB gadget console ({lastError?.Message ?? "no interface detected"}).");
    }

    private static String ExchangeOverStream(Stream stream, String command, String endMarker, TimeSpan readWindow)
    {
        Thread.Sleep(400);
        Byte[] payload = Encoding.ASCII.GetBytes("\n" + command.Trim() + "\n");
        stream.Write(payload);
        stream.Flush();

        StringBuilder sb = new StringBuilder();
        Byte[] buffer = new Byte[8192];
        Stopwatch sw = Stopwatch.StartNew();
        Boolean resent = false;

        while (sw.Elapsed < readWindow)
        {
            try
            {
                Int32 n = stream.Read(buffer, 0, buffer.Length);
                if (n > 0)
                {
                    sb.Append(Encoding.UTF8.GetString(buffer, 0, n));
                    String cur = sb.ToString();
                    if (cur.Contains(endMarker, StringComparison.Ordinal) ||
                        (cur.Contains("LOCKED:", StringComparison.Ordinal) && cur.EndsWith("~ # ", StringComparison.Ordinal)))
                        return cur;
                }
            }
            catch (IOException)
            {
                // Read timeout tick
            }
            catch (TimeoutException)
            {
                // Read timeout tick
            }

            if (!resent && sw.Elapsed > TimeSpan.FromSeconds(4) && sb.Length < 64)
            {
                stream.Write(payload);
                stream.Flush();
                resent = true;
            }
        }

        if (sb.Length > 0) return sb.ToString();
        throw new TimeoutException($"Did not receive '{endMarker}' from Linux console.");
    }

    private static String? ExtractPrefixedLine(String text, String prefix)
    {
        foreach (String rawLine in text.Split('\n'))
        {
            String line = rawLine.Trim('\r', ' ', '\t');
            if (line.StartsWith(prefix, StringComparison.Ordinal))
                return line[prefix.Length..].Trim();
        }
        return null;
    }

    private static String ExtractLinuxBannerLine(String text)
    {
        foreach (String rawLine in text.Split('\n'))
        {
            String line = rawLine.Trim('\r', ' ', '\t');
            if (line.StartsWith("Linux ", StringComparison.Ordinal))
                return line;
        }
        return String.Empty;
    }
}
