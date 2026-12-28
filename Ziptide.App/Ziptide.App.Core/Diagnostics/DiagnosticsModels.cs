using Ziptide.App.Core.Models;
using Ziptide.App.Core.ShellMenu;
using Ziptide.App.Core.Updates;

namespace Ziptide.App.Core.Diagnostics;

public sealed record PolicyEntryReport(
    string Name,
    string Value,
    string Source,
    bool EnforcedByGpo);

public sealed record EnterprisePolicyReport(
    string RegistryPath,
    bool PolicyKeyPresent,
    bool AnyGpoEnforced,
    IReadOnlyList<PolicyEntryReport> Policies,
    UpdatePolicySettings Updates);

public sealed record DoctorCheckItem(
    string Name,
    string Status,
    string Detail);

public sealed record DoctorReport(
    string AppVersion,
    string Architecture,
    string OverallStatus,
    string? EngineDirectory,
    SandboxCapabilities Sandbox,
    ShellMenuStatus ShellMenu,
    UpdatePolicySettings UpdatePolicy,
    IReadOnlyList<DoctorCheckItem> Checks)
{
    public int ExitCode => OverallStatus switch
    {
        "ok" => 0,
        "warning" => 1,
        _ => 2,
    };
}
