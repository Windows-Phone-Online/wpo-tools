using System.Text.Json;

namespace WPO.CommandLine;

public static class CommandHost
{
    private static readonly JsonSerializerOptions Output = new JsonSerializerOptions { WriteIndented = true };

    public static Int32 Run(String[] args, String help, Func<String[], Object?> execute)
    {
        if (args is [] or ["--help"] or ["-h"])
        {
            Console.WriteLine(help);
            return 0;
        }

        try
        {
            Object? result = execute(args);
            if (result != null) Console.WriteLine(JsonSerializer.Serialize(result, result.GetType(), Output));
            return 0;
        }
        catch (PlatformNotSupportedException error) { return Fail(3, "unsupported_platform", error.Message); }
        catch (ArgumentException error) { return Fail(2, "invalid_arguments", error.Message); }
        catch (Exception error) { return Fail(1, "operation_failed", error.Message); }
    }

    private static Int32 Fail(Int32 exitCode, String code, String message)
    {
        Console.Error.WriteLine(JsonSerializer.Serialize(new { Code = code, Message = message }, Output));
        return exitCode;
    }
}
