using Ziptide.App.Core.Diagnostics;
using Ziptide.App.Core.Models;
using Ziptide.App.Core.ShellMenu;
using Ziptide.App.Core.Updates;

namespace Ziptide.App.Interop;

/// <summary>
/// Read-only endpoint readiness diagnostics for `ZiptideCtl doctor --json` (Intune / SCCM / local troubleshooting).
/// </summary>
public static class DoctorProbe
{
    public static DoctorReport Run()
    {
        ZiptideEngineLocator.EngineLocation? engine = ZiptideEngineLocator.Locate();
        SandboxCapabilities sandbox = SandboxBrokerNative.Probe(engine?.EngineDirectory);
        ShellMenuStatus shellMenu = ShellMenuManager.GetStatus();
        UpdatePolicySettings updatePolicy = EnterprisePolicyReader.ReadUpdatePolicy(includeUserPreference: false);

        List<DoctorCheckItem> checks = [];
        bool hasError = false;
        bool hasWarning = false;

        if (engine is not null)
        {
            checks.Add(new DoctorCheckItem("engine_console", "ok", $"Found {engine.ConsoleExePath}"));
        }
        else
        {
            hasError = true;
            checks.Add(new DoctorCheckItem("engine_console", "error", "ZiptideC.exe / NanaZip.Universal.Console.exe not located."));
        }

        if (sandbox.BrokerAvailable && sandbox.AchievedTier is SandboxTier.Lpac or SandboxTier.AppContainer)
        {
            checks.Add(new DoctorCheckItem("lpac_sandbox", "ok", $"{sandbox.TierDisplayName} active (Policy: {sandbox.PolicyMode})"));
        }
        else if (sandbox.BrokerAvailable)
        {
            hasWarning = true;
            checks.Add(new DoctorCheckItem("lpac_sandbox", "warning", $"Broker loaded but achieved tier is {sandbox.TierDisplayName}."));
        }
        else
        {
            hasError = true;
            checks.Add(new DoctorCheckItem("lpac_sandbox", "error", sandbox.ProbeError ?? "Ziptide.Sandbox.Broker.dll unavailable."));
        }

        if (sandbox.RustCodecsLoaded)
        {
            checks.Add(new DoctorCheckItem("rust_codecs", "ok", $"{sandbox.RustParsersDisplayName}: {string.Join(", ", sandbox.RustFormats)}"));
        }
        else
        {
            hasWarning = true;
            checks.Add(new DoctorCheckItem("rust_codecs", "warning", "Ziptide.RustCodecs.dll not loaded."));
        }

        if (shellMenu.Win11TopLevel.Installed)
        {
            string kind = shellMenu.Win11TopLevel.IsSparsePackage ? "Sparse MSIX" : "Full MSIX";
            checks.Add(new DoctorCheckItem("win11_context_menu", "ok", $"Active ({kind}: {shellMenu.Win11TopLevel.PackageFullName})"));
        }
        else if (shellMenu.ClassicHklmRegistered || shellMenu.ClassicHkcuRegistered)
        {
            checks.Add(new DoctorCheckItem(
                "win11_context_menu",
                "ok",
                $"Classic ExplorerCommandHandler registered (HKLM={shellMenu.ClassicHklmRegistered}, HKCU={shellMenu.ClassicHkcuRegistered}); Win11 top-level Sparse MSIX not registered."));
        }
        else
        {
            hasWarning = true;
            checks.Add(new DoctorCheckItem("win11_context_menu", "warning", "No Explorer context menu registered."));
        }

        string updateSummary = updatePolicy.DisableUpdateCheck
            ? "Disabled by GPO (DisableUpdateCheck=1)"
            : updatePolicy.DisableSelfUpdate
                ? "Notify-only (DisableSelfUpdate=1)"
                : updatePolicy.UpdateFeedUrl is not null
                    ? $"Custom Enterprise feed ({updatePolicy.UpdateFeedUrl})"
                    : "Enabled (GitHub Releases + SHA-256 verified MSI)";
        checks.Add(new DoctorCheckItem("updates_policy", "ok", updateSummary));

        string overall = hasError ? "error" : hasWarning ? "warning" : "ok";
        return new DoctorReport(
            WinHttpUpdateClient.CurrentAppVersion,
            WinHttpUpdateClient.CurrentArchitecture,
            overall,
            engine?.EngineDirectory,
            sandbox,
            shellMenu,
            updatePolicy,
            checks);
    }
}
