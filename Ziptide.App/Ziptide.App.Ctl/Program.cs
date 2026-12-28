using System.Text.Json;
using System.Text.Json.Serialization;
using Ziptide.App.Core.Diagnostics;
using Ziptide.App.Core.ShellMenu;
using Ziptide.App.Core.Updates;
using Ziptide.App.Interop;

namespace Ziptide.App.Ctl;

internal static class Program
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    private static int Main(string[] args)
    {
        if (args.Length == 0 || HasFlag(args, "-h") || HasFlag(args, "--help") || string.Equals(args[0], "help", StringComparison.OrdinalIgnoreCase))
        {
            PrintUsage();
            return 0;
        }

        if (HasFlag(args, "--version") || HasFlag(args, "-V"))
        {
            Console.WriteLine($"ZiptideCtl {WinHttpUpdateClient.CurrentAppVersion} ({WinHttpUpdateClient.CurrentArchitecture})");
            return 0;
        }

        bool json = HasFlag(args, "--json");
        string command = args[0].ToLowerInvariant();
        string[] rest = args[1..];

        try
        {
            return command switch
            {
                "update" => RunUpdate(rest, json),
                "shell-menu" => RunShellMenu(rest, json),
                "policy" => RunPolicy(json),
                "doctor" => RunDoctor(json),
                _ => Fail($"Unknown command '{args[0]}'. Run 'ZiptideCtl --help' for usage.", json),
            };
        }
        catch (Exception ex)
        {
            return Fail(ex.Message, json);
        }
    }

    private static int RunUpdate(string[] args, bool json)
    {
        bool useCache = HasFlag(args, "--cached");
        bool install = HasFlag(args, "--install");
        bool dryRun = HasFlag(args, "--dry-run");

        UpdatePolicySettings policy = EnterprisePolicyReader.ReadUpdatePolicy(includeUserPreference: false);

        if (install)
        {
            InstallUpdateResult res = WinHttpUpdateClient.InstallUpdate(
                policy,
                WinHttpUpdateClient.CurrentAppVersion,
                WinHttpUpdateClient.CurrentArchitecture,
                dryRun);

            if (json)
            {
                WriteJson(res);
            }
            else
            {
                Console.WriteLine(res.Message);
                if (!string.IsNullOrWhiteSpace(res.Sha256))
                {
                    Console.WriteLine($"  Asset  : {res.MsiAssetName}");
                    Console.WriteLine($"  SHA256 : {res.Sha256}");
                }

                if (!string.IsNullOrWhiteSpace(res.MsiLogPath))
                {
                    Console.WriteLine($"  Log    : {res.MsiLogPath}");
                }
            }

            return 0;
        }

        UpdateCheckResult check = WinHttpUpdateClient.CheckForUpdates(
            policy,
            WinHttpUpdateClient.CurrentAppVersion,
            WinHttpUpdateClient.CurrentArchitecture,
            forceRefresh: !useCache);

        if (json)
        {
            WriteJson(check);
        }
        else
        {
            Console.WriteLine($"Ziptide v{check.CurrentVersion} ({check.Architecture}) — {check.Status}");
            if (!string.IsNullOrWhiteSpace(check.LatestVersion))
            {
                Console.WriteLine($"  Latest : v{check.LatestVersion}");
            }

            Console.WriteLine($"  Feed   : {check.FeedUrl}{(check.FromCache ? " (cached)" : string.Empty)}");
            if (!string.IsNullOrWhiteSpace(check.ReleaseUrl))
            {
                Console.WriteLine($"  Notes  : {check.ReleaseUrl}");
            }

            if (check.UpdateAvailable && check.SelfUpdateSupported)
            {
                Console.WriteLine("  Action : Run 'ZiptideCtl update --install' to download, SHA-256 verify, and install the MSI.");
            }
            else if (!string.IsNullOrWhiteSpace(check.SelfUpdateDisabledReason))
            {
                Console.WriteLine($"  Policy : {check.SelfUpdateDisabledReason}");
            }

            if (!string.IsNullOrWhiteSpace(check.Error))
            {
                Console.Error.WriteLine($"  Error  : {check.Error}");
            }
        }

        return check.ExitCode;
    }

    private static int RunShellMenu(string[] args, bool json)
    {
        if (args.Length == 0)
        {
            return Fail("Missing shell-menu subcommand: status, install, or uninstall.", json);
        }

        string sub = args[0].ToLowerInvariant();
        string[] rest = args[1..];
        bool dryRun = HasFlag(rest, "--dry-run");

        switch (sub)
        {
            case "status":
            {
                ShellMenuStatus st = ShellMenuManager.GetStatus();
                if (json)
                {
                    WriteJson(st);
                }
                else
                {
                    Console.WriteLine("Ziptide Windows Context Menu Status:");
                    Console.WriteLine($"  Win11 Top-Level : {(st.Win11TopLevel.Installed ? $"Installed ({(st.Win11TopLevel.IsSparsePackage ? "Sparse MSIX" : "Full MSIX")}: {st.Win11TopLevel.PackageFullName})" : "Not installed")}");
                    Console.WriteLine($"  Classic HKLM    : {(st.ClassicHklmRegistered ? "Registered" : "Not registered")}");
                    Console.WriteLine($"  Classic HKCU    : {(st.ClassicHkcuRegistered ? "Registered" : "Not registered")}");
                    Console.WriteLine($"  Developer Mode  : {(st.DeveloperModeEnabled ? "Enabled" : "Disabled")}");
                    Console.WriteLine($"  Native MSIX API : {(st.NativeMsixPackaging ? "Available (zero Windows SDK required)" : "Unavailable")}");
                    Console.WriteLine($"  Engine Dir      : {st.EngineDirectory ?? "Not found"}");
                }

                return 0;
            }

            case "install":
            {
                string mode = (GetOptionValue(rest, "--mode") ?? "sparse").ToLowerInvariant();
                string scopeStr = (GetOptionValue(rest, "--scope") ?? "user").ToLowerInvariant();
                MenuScope scope = scopeStr == "machine" ? MenuScope.Machine : MenuScope.User;
                string? explicitBinDir = GetOptionValue(rest, "--bin-dir");
                string binDir = !string.IsNullOrWhiteSpace(explicitBinDir)
                    ? Path.GetFullPath(explicitBinDir)
                    : ZiptideEngineLocator.Locate()?.EngineDirectory
                      ?? throw new InvalidOperationException("Could not locate Ziptide installation directory; pass --bin-dir <path>.");

                ShellMenuActionResult result;
                if (mode == "classic")
                {
                    result = ShellMenuManager.InstallClassicMenu(scope, binDir, dryRun);
                }
                else if (mode == "sparse")
                {
                    bool devMode = HasFlag(rest, "--dev-mode");
                    bool selfSign = HasFlag(rest, "--self-sign");
                    string? thumb = GetOptionValue(rest, "--cert-thumbprint");

                    int count = (devMode ? 1 : 0) + (selfSign ? 1 : 0) + (!string.IsNullOrWhiteSpace(thumb) ? 1 : 0);
                    if (count != 1)
                    {
                        return Fail("Specify exactly one sparse signing mode: --self-sign, --dev-mode, or --cert-thumbprint <hex>.", json);
                    }

                    SparseSigningMode signingMode = devMode
                        ? SparseSigningMode.DevMode
                        : selfSign
                            ? SparseSigningMode.SelfSign
                            : SparseSigningMode.CertThumbprint;

                    result = ShellMenuManager.InstallSparseMenu(new SparseInstallOptions(
                        binDir,
                        ShellMenuManager.DefaultSparseStageDirectory,
                        signingMode,
                        thumb,
                        dryRun));
                }
                else
                {
                    return Fail($"Unsupported --mode '{mode}'. Expected 'sparse' or 'classic'.", json);
                }

                EmitActionResult(result, json);
                return 0;
            }

            case "uninstall":
            {
                string mode = (GetOptionValue(rest, "--mode") ?? "all").ToLowerInvariant();
                string scopeStr = (GetOptionValue(rest, "--scope") ?? "user").ToLowerInvariant();
                MenuScope scope = scopeStr == "machine" ? MenuScope.Machine : MenuScope.User;

                bool removeSparse = mode is "all" or "sparse";
                bool removeClassic = mode is "all" or "classic";
                if (!removeSparse && !removeClassic)
                {
                    return Fail($"Unsupported --mode '{mode}'. Expected 'all', 'sparse', or 'classic'.", json);
                }

                ShellMenuActionResult result = ShellMenuManager.UninstallShellMenu(removeSparse, removeClassic, scope, dryRun);
                EmitActionResult(result, json);
                return 0;
            }

            default:
                return Fail($"Unknown shell-menu subcommand '{sub}'. Expected status, install, or uninstall.", json);
        }
    }

    private static int RunPolicy(bool json)
    {
        EnterprisePolicyReport report = EnterprisePolicyReader.ReadFullReport();
        if (json)
        {
            WriteJson(report);
        }
        else
        {
            Console.WriteLine($"Enterprise Policy Source: {report.RegistryPath} (GPO enforced: {report.AnyGpoEnforced})");
            foreach (PolicyEntryReport p in report.Policies)
            {
                Console.WriteLine($"  {p.Name,-36} = {p.Value}  [{p.Source}]");
            }
        }

        return 0;
    }

    private static int RunDoctor(bool json)
    {
        DoctorReport report = DoctorProbe.Run();
        if (json)
        {
            WriteJson(report);
        }
        else
        {
            Console.WriteLine($"Ziptide Doctor v{report.AppVersion} ({report.Architecture}) — Overall: {report.OverallStatus.ToUpperInvariant()}");
            foreach (DoctorCheckItem item in report.Checks)
            {
                Console.WriteLine($"  [{item.Status.ToUpperInvariant(),-7}] {item.Name,-20} {item.Detail}");
            }
        }

        return report.ExitCode;
    }

    private static void EmitActionResult(ShellMenuActionResult res, bool json)
    {
        if (json)
        {
            WriteJson(res);
            return;
        }

        Console.WriteLine(res.Message);
        foreach (string step in res.Steps)
        {
            Console.WriteLine($"  - {step}");
        }
    }

    private static int Fail(string message, bool json)
    {
        if (json)
        {
            WriteJson(new { error = message });
        }
        else
        {
            Console.Error.WriteLine($"Error: {message}");
        }

        return 2;
    }

    private static void WriteJson<T>(T payload) =>
        Console.WriteLine(JsonSerializer.Serialize(payload, JsonOpts));

    private static bool HasFlag(string[] args, string flag) =>
        args.Any(a => string.Equals(a, flag, StringComparison.OrdinalIgnoreCase));

    private static string? GetOptionValue(string[] args, string optionName)
    {
        for (int i = 0; i < args.Length; i++)
        {
            if (string.Equals(args[i], optionName, StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                return args[i + 1];
            }

            string prefix = optionName + "=";
            if (args[i].StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                return args[i][prefix.Length..];
            }
        }

        return null;
    }

    private static void PrintUsage()
    {
        Console.WriteLine("""
            ZiptideCtl — Companion Admin & Enterprise CLI for Ziptide

            Usage:
              ZiptideCtl update [--cached] [--install] [--dry-run] [--json]
              ZiptideCtl shell-menu status [--json]
              ZiptideCtl shell-menu install [--mode sparse|classic] [--self-sign|--dev-mode|--cert-thumbprint <hex>] [--scope user|machine] [--bin-dir <path>] [--dry-run] [--json]
              ZiptideCtl shell-menu uninstall [--mode all|sparse|classic] [--scope user|machine] [--dry-run] [--json]
              ZiptideCtl policy [--json]
              ZiptideCtl doctor [--json]
              ZiptideCtl --version

            Exit codes:
              0  Clean / up-to-date / action succeeded
              1  Update available or warning detected
              2  Error, invalid arguments, or blocked by Group Policy
            """);
    }
}
