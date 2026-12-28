using System.Text;

namespace Ziptide.App.Core.Updates;

/// <summary>
/// Pure, zero-dependency helpers for Windows Restart Manager registration and
/// non-elevated post-MSI relaunch orchestration when Ziptide.App updates itself.
/// </summary>
public static class UpdateRelaunchHelper
{
    /// <summary>
    /// Restart Manager flags: restart only for installer / OS updates, never on crash or hang.
    /// (RESTART_NO_CRASH = 0x1 | RESTART_NO_HANG = 0x2)
    /// </summary>
    public const uint RestartOnUpdateOnlyFlags = 0x0000_0003u;

    /// <summary>
    /// Static PowerShell relaunch script that reads all paths and pre-quoted arguments
    /// exclusively from process environment variables (zero string interpolation / injection-proof).
    /// Waits briefly for the exiting app PID, runs msiexec, and relaunches the app
    /// at normal Medium IL only if msiexec succeeded (0 or 3010).
    /// </summary>
    public const string PostInstallRelaunchScript =
        "if ($env:ZIPTIDE_WAIT_PID) { Wait-Process -Id ([int]$env:ZIPTIDE_WAIT_PID) -Timeout 8 -ErrorAction SilentlyContinue }; " +
        "$p = Start-Process -FilePath $env:ZIPTIDE_MSIEXEC -ArgumentList $env:ZIPTIDE_MSI_ARGS -Wait -PassThru; " +
        "if ($p -and ($p.ExitCode -eq 0 -or $p.ExitCode -eq 3010) -and $env:ZIPTIDE_APP_EXE -and (Test-Path -LiteralPath $env:ZIPTIDE_APP_EXE)) { " +
        "if ($env:ZIPTIDE_OPEN_ARCHIVE -and $env:ZIPTIDE_RELAUNCH_ARGS -and (Test-Path -LiteralPath $env:ZIPTIDE_OPEN_ARCHIVE)) { " +
        "Start-Process -FilePath $env:ZIPTIDE_APP_EXE -ArgumentList $env:ZIPTIDE_RELAUNCH_ARGS " +
        "} else { Start-Process -FilePath $env:ZIPTIDE_APP_EXE } }";

    /// <summary>
    /// Builds the properly quoted msiexec.exe argument string for Start-Process
    /// so paths containing spaces (e.g. user profile directories) are never split.
    /// </summary>
    public static string BuildMsiExecArgumentString(string msiPath, string logPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(msiPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(logPath);
        return $"/i {QuoteWindowsArgument(msiPath)} /qb /norestart /L*v {QuoteWindowsArgument(logPath)}";
    }

    /// <summary>
    /// Builds the command-line argument string passed to Win32 RegisterApplicationRestart
    /// so external MSI/WinGet upgrades reopen Ziptide.App (and the currently open archive)
    /// only when the app was running during the update.
    /// </summary>
    public static string BuildRestartManagerCommandLine(string? openArchivePath)
    {
        if (string.IsNullOrWhiteSpace(openArchivePath))
        {
            return string.Empty;
        }

        string trimmed = openArchivePath.Trim();
        foreach (char c in trimmed)
        {
            if (char.IsControl(c))
            {
                return string.Empty;
            }
        }

        return $"-open {QuoteWindowsArgument(trimmed)}";
    }

    /// <summary>
    /// Formats a single command-line argument following Windows CommandLineToArgvW rules.
    /// </summary>
    public static string QuoteWindowsArgument(string arg)
    {
        if (string.IsNullOrEmpty(arg))
        {
            return "\"\"";
        }

        StringBuilder sb = new(arg.Length + 4);
        sb.Append('"');
        int backslashes = 0;
        foreach (char c in arg)
        {
            if (c == '\\')
            {
                backslashes++;
            }
            else if (c == '"')
            {
                sb.Append('\\', backslashes * 2 + 1);
                sb.Append('"');
                backslashes = 0;
            }
            else
            {
                if (backslashes > 0)
                {
                    sb.Append('\\', backslashes);
                    backslashes = 0;
                }
                sb.Append(c);
            }
        }

        if (backslashes > 0)
        {
            sb.Append('\\', backslashes * 2);
        }

        sb.Append('"');
        return sb.ToString();
    }
}
