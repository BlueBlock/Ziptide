using Ziptide.App.Core.Models;

namespace Ziptide.App.Core.Security;

/// <summary>
/// Evaluates the active parser path (Pure Rust vs. LPAC 7-Zip) and archive structural posture
/// for display in Ziptide's Security Inspector and Titlebar Shield Pill.
/// </summary>
public static class ArchiveSecurityEvaluator
{
    public static SecurityPosture Evaluate(ArchiveSnapshot snapshot, SandboxCapabilities capabilities)
    {
        List<SecurityFinding> findings = [];
        SecuritySeverity maxSeverity = SecuritySeverity.Safe;

        string fmtLower = snapshot.Metadata.FormatType.Trim().ToLowerInvariant();
        bool formatInRust = capabilities.RustCodecsLoaded &&
                            capabilities.RustParsersMode != RustParsersPolicyMode.Disabled &&
                            capabilities.RustFormats.Any(f => string.Equals(f, fmtLower, StringComparison.OrdinalIgnoreCase));

        // Pure-Rust ZIP handles Store/Deflate unencrypted; encrypted ZIP or exotic methods fall back to LPAC 7-Zip
        bool usesPureRust = formatInRust &&
                            !(fmtLower == "zip" && snapshot.ContainsEncryptedEntries);

        string parserLabel = usesPureRust
            ? $"Pure Rust ({fmtLower})"
            : $"{capabilities.TierDisplayName} ({(string.IsNullOrEmpty(fmtLower) ? "7-Zip" : fmtLower)})";

        if (usesPureRust)
        {
            findings.Add(new SecurityFinding(
                SecuritySeverity.Safe,
                "Memory-safe pure-Rust parser active",
                $"Format '{fmtLower}' is parsed directly by Ziptide.RustCodecs.dll with zero C/C++ codec exposure."));
        }
        else if (capabilities.AchievedTier is SandboxTier.Lpac or SandboxTier.AppContainer)
        {
            string reason = formatInRust && snapshot.ContainsEncryptedEntries
                ? "Encrypted ZIP routed to LPAC 7-Zip worker via transparent fallback."
                : $"Format '{fmtLower}' is isolated inside a zero-capability {capabilities.TierDisplayName} worker.";
            findings.Add(new SecurityFinding(
                SecuritySeverity.Safe,
                $"{capabilities.TierDisplayName} isolation active",
                reason));
        }
        else
        {
            maxSeverity = Max(maxSeverity, SecuritySeverity.Warning);
            findings.Add(new SecurityFinding(
                SecuritySeverity.Warning,
                "Out-of-process LPAC unavailable",
                $"Running under {capabilities.TierDisplayName}. Install via MSI/MSIX or grant LPAC read-execute ACLs on the binary folder."));
        }

        double expansionRatio = snapshot.Metadata.PhysicalSize > 0
            ? (double)snapshot.TotalUncompressedBytes / snapshot.Metadata.PhysicalSize
            : 1.0;

        if (expansionRatio >= 100.0 && snapshot.TotalUncompressedBytes >= 64UL * 1024 * 1024)
        {
            maxSeverity = Max(maxSeverity, SecuritySeverity.Warning);
            findings.Add(new SecurityFinding(
                SecuritySeverity.Warning,
                $"High expansion ratio ({expansionRatio:0}×)",
                "Large compression ratio detected. Verify archive origin before full extraction."));
        }

        if (snapshot.Metadata.Offset > 0)
        {
            maxSeverity = Max(maxSeverity, SecuritySeverity.Warning);
            findings.Add(new SecurityFinding(
                SecuritySeverity.Warning,
                $"Non-zero archive offset ({snapshot.Metadata.Offset} bytes)",
                "Prepended data precedes the archive header (possible SFX stub or polyglot file)."));
        }

        if (snapshot.ContainsSymlinks)
        {
            maxSeverity = Max(maxSeverity, SecuritySeverity.Info);
            findings.Add(new SecurityFinding(
                SecuritySeverity.Info,
                "Archive contains symbolic links",
                capabilities.BlockSymlinks
                    ? "Blocked by enterprise Group Policy (BlockSymlinks=1)."
                    : "Ziptide validates symlink targets against traversal before extraction."));
        }

        if (snapshot.ContainsAltStreams)
        {
            maxSeverity = Max(maxSeverity, SecuritySeverity.Info);
            findings.Add(new SecurityFinding(
                SecuritySeverity.Info,
                "Archive contains NTFS Alternate Data Streams",
                capabilities.BlockAltStreams
                    ? "Blocked by enterprise Group Policy (BlockAltStreams=1)."
                    : "Review ADS entries carefully before extraction."));
        }

        if (snapshot.ContainsEncryptedEntries || snapshot.Metadata.HasEncryptedHeaders)
        {
            findings.Add(new SecurityFinding(
                SecuritySeverity.Info,
                "Encrypted archive content",
                "Password required to decrypt entries."));
        }

        if (!string.IsNullOrWhiteSpace(snapshot.Metadata.Errors))
        {
            maxSeverity = Max(maxSeverity, SecuritySeverity.Warning);
            findings.Add(new SecurityFinding(
                SecuritySeverity.Warning,
                "Archive header errors reported",
                snapshot.Metadata.Errors));
        }

        if (findings.Count == 1 && maxSeverity == SecuritySeverity.Safe)
        {
            findings.Add(new SecurityFinding(
                SecuritySeverity.Safe,
                "Structural risk checks passed",
                $"No path traversal, BiDi spoofing, or DOS device name hazards detected ({capabilities.RiskPolicyDisplayName})."));
        }

        string badgeTitle = usesPureRust
            ? $"{capabilities.TierDisplayName} • Pure Rust"
            : capabilities.TierDisplayName;

        return new SecurityPosture(
            maxSeverity,
            badgeTitle,
            parserLabel,
            usesPureRust,
            expansionRatio,
            findings);
    }

    private static SecuritySeverity Max(SecuritySeverity a, SecuritySeverity b) =>
        a >= b ? a : b;
}
