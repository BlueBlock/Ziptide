using Microsoft.UI.Xaml;

namespace Ziptide.App.WinUI;

public partial class App : Application
{
    private Window? _window;

    public App()
    {
        InitializeComponent();
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        string[] cliArgs = Environment.GetCommandLineArgs();
        LaunchOptions launchOptions = LaunchOptions.Parse(cliArgs);

        _window = new MainWindow(launchOptions);
        _window.Activate();
    }
}

public sealed record LaunchOptions(
    string? InitialArchivePath,
    string? UiCaptureDirectory,
    string? CaptureArchivePath,
    string? ForcedTheme)
{
    public static LaunchOptions Parse(string[] args)
    {
        string? initialArchive = null;
        string? captureDir = null;
        string? captureArchive = null;
        string? forcedTheme = null;

        for (int i = 1; i < args.Length; i++)
        {
            string arg = args[i];
            if (string.Equals(arg, "--ui-capture-dir", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                captureDir = args[++i];
            }
            else if (string.Equals(arg, "--capture-archive", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                captureArchive = args[++i];
            }
            else if (string.Equals(arg, "--theme", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                forcedTheme = args[++i];
            }
            else if (!arg.StartsWith("--", StringComparison.Ordinal) && initialArchive is null)
            {
                initialArchive = arg;
            }
        }

        return new LaunchOptions(initialArchive, captureDir, captureArchive, forcedTheme);
    }
}
