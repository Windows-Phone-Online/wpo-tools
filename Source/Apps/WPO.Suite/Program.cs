using Avalonia;

namespace WPO.Suite;

internal static class Program
{
    [STAThread]
    private static Int32 Main(String[] args)
    {
        return AppBuilder.Configure<App>()
            .UsePlatformDetect()
            .WithInterFont()
            .StartWithClassicDesktopLifetime(args);
    }
}
