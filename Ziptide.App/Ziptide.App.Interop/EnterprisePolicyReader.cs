using Microsoft.Win32;
using Ziptide.App.Core.Diagnostics;
using Ziptide.App.Core.Updates;

namespace Ziptide.App.Interop;

/// <summary>
/// Reads Ziptide Enterprise Group Policy values from HKLM\Software\Policies\BlueBlock\Ziptide
/// (combining with per-user update preferences when HKLM GPO does not lock DisableUpdateCheck).
/// </summary>
public static class EnterprisePolicyReader
{
    public const string PolicySubKey = @"Software\Policies\BlueBlock\Ziptide";
    public const string PolicyDisplayPath = @"HKLM\Software\Policies\BlueBlock\Ziptide";

    public static UpdatePolicySettings ReadUpdatePolicy(bool includeUserPreference = true)
    {
        bool disableCheckFromGpo = false;
        bool disableCheck = false;
        bool disableSelfFromGpo = false;
        bool disableSelf = false;
        bool feedFromGpo = false;
        string? feedUrl = null;

        try
        {
            using RegistryKey? key = Registry.LocalMachine.OpenSubKey(PolicySubKey, writable: false);
            if (key is not null)
            {
                if (TryReadDword(key, "DisableUpdateCheck", out uint v1))
                {
                    disableCheckFromGpo = true;
                    disableCheck = v1 != 0;
                }

                if (TryReadDword(key, "DisableSelfUpdate", out uint v2))
                {
                    disableSelfFromGpo = true;
                    disableSelf = v2 != 0;
                }

                if (TryReadString(key, "UpdateFeedUrl", out string? v3) && !string.IsNullOrWhiteSpace(v3))
                {
                    feedFromGpo = true;
                    feedUrl = v3.Trim();
                }
            }
        }
        catch
        {
            // Fall through to defaults on restricted registry access
        }

        if (!disableCheckFromGpo && includeUserPreference)
        {
            UiPreferencesStore.UiState uiState = new UiPreferencesStore().Load();
            if (!uiState.CheckForUpdatesAutomatically)
            {
                disableCheck = false; // Manual checks remain permitted; passive check respects UiState separately
            }
        }

        return new UpdatePolicySettings(
            disableCheck,
            disableSelf,
            feedUrl,
            disableCheckFromGpo,
            disableSelfFromGpo,
            feedFromGpo);
    }

    public static EnterprisePolicyReport ReadFullReport()
    {
        List<PolicyEntryReport> entries = [];
        bool keyPresent = false;
        bool anyGpo = false;

        using RegistryKey? key = OpenPolicyKeyReadOnly();
        keyPresent = key is not null;

        void AddDword(string name, string defaultLabel, Func<uint, string> formatter)
        {
            if (key is not null && TryReadDword(key, name, out uint raw))
            {
                anyGpo = true;
                entries.Add(new PolicyEntryReport(name, formatter(raw), "HKLM GPO", true));
            }
            else
            {
                entries.Add(new PolicyEntryReport(name, defaultLabel, "Default", false));
            }
        }

        void AddString(string name, string defaultLabel)
        {
            if (key is not null && TryReadString(key, name, out string? raw) && !string.IsNullOrWhiteSpace(raw))
            {
                anyGpo = true;
                entries.Add(new PolicyEntryReport(name, raw.Trim(), "HKLM GPO", true));
            }
            else
            {
                entries.Add(new PolicyEntryReport(name, defaultLabel, "Default", false));
            }
        }

        void AddMultiString(string name, string defaultLabel)
        {
            if (key is not null && TryReadMultiString(key, name, out string[]? values) && values is { Length: > 0 })
            {
                anyGpo = true;
                entries.Add(new PolicyEntryReport(name, string.Join(", ", values), "HKLM GPO", true));
            }
            else
            {
                entries.Add(new PolicyEntryReport(name, defaultLabel, "Default", false));
            }
        }

        AddDword("SandboxMode", "1 (Auto — LPAC/AppContainer)", v => v switch
        {
            0 => "0 (Disabled)",
            2 => "2 (Enforce — fail-closed)",
            _ => "1 (Auto — LPAC/AppContainer)",
        });
        AddDword("RiskPolicyMode", "1 (BlockCritical)", v => v switch
        {
            0 => "0 (Off)",
            2 => "2 (BlockSuspicious)",
            _ => "1 (BlockCritical)",
        });
        AddDword("RustParsersMode", "1 (Prefer)", v => v switch
        {
            0 => "0 (Disabled)",
            2 => "2 (StrictOnly — fail-closed)",
            _ => "1 (Prefer)",
        });
        AddDword("MaxWorkerMemoryMB", "0 (Unlimited)", v => v == 0 ? "0 (Unlimited)" : $"{v} MB");
        AddDword("MaxExtractionSizeMB", "0 (Unlimited)", v => v == 0 ? "0 (Unlimited)" : $"{v} MB");
        AddDword("MaxExpansionRatio", "0 (Unlimited)", v => v == 0 ? "0 (Unlimited)" : $"{v}x");
        AddDword("BlockSymlinksOnExtract", "0 (Validate traversal)", v => v != 0 ? "1 (Blocked)" : "0 (Validate traversal)");
        AddDword("BlockAlternateDataStreamsOnExtract", "0 (Default)", v => v != 0 ? "1 (Blocked)" : "0 (Default)");
        AddDword("WriteZoneIdExtract", "Unset (User preference)", v => v switch
        {
            0 => "0 (Off)",
            1 => "1 (All extracted files)",
            2 => "2 (Unsafe extensions only)",
            _ => v.ToString(System.Globalization.CultureInfo.InvariantCulture),
        });
        AddDword("AllowDynamicCodeGeneration", "0 (Blocked — ACG)", v => v != 0 ? "1 (Allowed)" : "0 (Blocked — ACG)");
        AddDword("AllowChildProcessCreation", "0 (Blocked)", v => v != 0 ? "1 (Allowed)" : "0 (Blocked)");
        AddMultiString("AllowedHandlers", "Unset (All allowed)");
        AddMultiString("BlockedHandlers", "Unset (None blocked)");
        AddMultiString("AllowedCodecs", "Unset (All allowed)");
        AddMultiString("BlockedCodecs", "Unset (None blocked)");
        AddDword("DisableUpdateCheck", "0 (Allowed)", v => v != 0 ? "1 (Disabled by GPO)" : "0 (Allowed)");
        AddDword("DisableSelfUpdate", "0 (Allowed)", v => v != 0 ? "1 (Disabled by GPO)" : "0 (Allowed)");
        AddString("UpdateFeedUrl", $"Default ({UpdateFeedParser.DefaultUpdateFeedUrl})");

        UpdatePolicySettings updates = ReadUpdatePolicy(includeUserPreference: false);
        return new EnterprisePolicyReport(PolicyDisplayPath, keyPresent, anyGpo, entries, updates);
    }

    private static RegistryKey? OpenPolicyKeyReadOnly()
    {
        try
        {
            return Registry.LocalMachine.OpenSubKey(PolicySubKey, writable: false);
        }
        catch
        {
            return null;
        }
    }

    private static bool TryReadDword(RegistryKey key, string valueName, out uint result)
    {
        object? raw = key.GetValue(valueName);
        if (raw is int i)
        {
            result = unchecked((uint)i);
            return true;
        }

        if (raw is long l)
        {
            result = unchecked((uint)l);
            return true;
        }

        result = 0;
        return false;
    }

    private static bool TryReadString(RegistryKey key, string valueName, out string? result)
    {
        if (key.GetValue(valueName) is string s)
        {
            result = s;
            return true;
        }

        result = null;
        return false;
    }

    private static bool TryReadMultiString(RegistryKey key, string valueName, out string[]? result)
    {
        if (key.GetValue(valueName) is string[] arr)
        {
            result = arr.Where(s => !string.IsNullOrWhiteSpace(s)).ToArray();
            return true;
        }

        result = null;
        return false;
    }
}
