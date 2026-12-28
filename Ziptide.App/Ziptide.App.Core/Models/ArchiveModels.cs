namespace Ziptide.App.Core.Models;

public enum SandboxTier
{
    InProcessGuarded = 0,
    RestrictedToken = 1,
    AppContainer = 2,
    Lpac = 3,
}

public enum SandboxPolicyMode
{
    Disabled = 0,
    Auto = 1,
    Enforce = 2,
}

public enum RiskPolicyMode
{
    Off = 0,
    BlockCritical = 1,
    BlockSuspicious = 2,
}

public enum RustParsersPolicyMode
{
    Disabled = 0,
    Prefer = 1,
    StrictOnly = 2,
}

public enum SecuritySeverity
{
    Safe = 0,
    Info = 1,
    Warning = 2,
    Blocked = 3,
}

public enum OverwriteMode
{
    AskOrRename = 0,
    OverwriteAll = 1,
    SkipExisting = 2,
    AutoRename = 3,
}

public enum SortColumn
{
    Name = 0,
    Size = 1,
    PackedSize = 2,
    Ratio = 3,
    Modified = 4,
    Method = 5,
    Attributes = 6,
}

public enum CompressionPresetKind
{
    StandardZip = 0,
    Ultra7z = 1,
    FastZstdTar = 2,
    Encrypted7z = 3,
    StoreZip = 4,
}

public sealed record CompressionPreset(
    CompressionPresetKind Kind,
    string Title,
    string Subtitle,
    string Format,
    string Extension,
    int Level,
    string Method,
    bool RequiresPassword);

public sealed record SandboxCapabilities(
    SandboxPolicyMode PolicyMode,
    SandboxTier AchievedTier,
    RiskPolicyMode RiskPolicy,
    uint MaxWorkerMemoryMB,
    uint MaxExtractionSizeMB,
    uint MaxExpansionRatio,
    bool BlockSymlinks,
    bool BlockAltStreams,
    RustParsersPolicyMode RustParsersMode,
    bool RustCodecsLoaded,
    IReadOnlyList<string> RustFormats,
    bool BrokerAvailable,
    string? ProbeError = null)
{
    public static SandboxCapabilities Unavailable(string reason) => new(
        SandboxPolicyMode.Auto,
        SandboxTier.InProcessGuarded,
        RiskPolicyMode.BlockCritical,
        0,
        0,
        0,
        false,
        false,
        RustParsersPolicyMode.Prefer,
        false,
        Array.Empty<string>(),
        false,
        reason);

    public string TierDisplayName => AchievedTier switch
    {
        SandboxTier.Lpac => "LPAC Sandbox",
        SandboxTier.AppContainer => "AppContainer",
        SandboxTier.RestrictedToken => "Restricted Token",
        _ => "Guarded In-Process",
    };

    public string RiskPolicyDisplayName => RiskPolicy switch
    {
        RiskPolicyMode.Off => "Off",
        RiskPolicyMode.BlockCritical => "BlockCritical",
        RiskPolicyMode.BlockSuspicious => "BlockSuspicious",
        _ => RiskPolicy.ToString(),
    };

    public string RustParsersDisplayName => RustParsersMode switch
    {
        RustParsersPolicyMode.Disabled => "Disabled",
        RustParsersPolicyMode.Prefer => "Prefer",
        RustParsersPolicyMode.StrictOnly => "StrictOnly",
        _ => RustParsersMode.ToString(),
    };
}

public sealed record ArchiveEntry(
    string FullPath,
    string Name,
    string ParentPath,
    bool IsDirectory,
    ulong Size,
    ulong PackedSize,
    DateTimeOffset? Modified,
    string Attributes,
    bool IsEncrypted,
    string Method,
    string Crc,
    string? SymlinkTarget,
    bool IsAlternateStream,
    int BlockIndex);

public sealed record ArchiveMetadata(
    string ArchivePath,
    string FormatType,
    ulong PhysicalSize,
    ulong HeadersSize,
    bool IsSolid,
    int Blocks,
    ulong Offset,
    string? MethodSummary,
    bool HasEncryptedHeaders,
    string? Errors,
    string? Warnings);

public sealed record ArchiveSnapshot(
    ArchiveMetadata Metadata,
    IReadOnlyList<ArchiveEntry> Entries,
    ulong TotalUncompressedBytes,
    ulong TotalPackedBytes,
    int FileCount,
    int FolderCount,
    bool ContainsEncryptedEntries,
    bool ContainsSymlinks,
    bool ContainsAltStreams);

public sealed record ArchiveTreeItem(
    string FullPath,
    string DisplayName,
    string Extension,
    bool IsDirectory,
    ulong Size,
    ulong PackedSize,
    DateTimeOffset? Modified,
    string Attributes,
    bool IsEncrypted,
    string Method,
    string Crc,
    string? SymlinkTarget,
    bool IsAlternateStream,
    int NestedItemCount,
    ArchiveEntry? RawEntry);

public sealed record SecurityFinding(
    SecuritySeverity Severity,
    string Title,
    string Detail);

public sealed record SecurityPosture(
    SecuritySeverity OverallSeverity,
    string BadgeTitle,
    string ParserLabel,
    bool UsesPureRust,
    double ExpansionRatio,
    IReadOnlyList<SecurityFinding> Findings);

public sealed record ArchiveOperationProgress(
    int Percent,
    string StatusText,
    string? CurrentItem = null,
    bool IsIndeterminate = false);

public sealed record ArchiveOperationResult(
    bool Succeeded,
    int ExitCode,
    string Summary,
    string? BlockedByPolicyReason = null,
    string? StdOut = null,
    string? StdErr = null);

public sealed record ExtractOptions(
    string ArchivePath,
    string DestinationDirectory,
    IReadOnlyList<string>? SelectedEntryPaths = null,
    OverwriteMode Overwrite = OverwriteMode.OverwriteAll,
    bool CreateSubfolder = false,
    string? Password = null);

public sealed record CreateArchiveOptions(
    string OutputArchivePath,
    IReadOnlyList<string> InputPaths,
    string Format = "zip",
    int CompressionLevel = 5,
    string? Method = null,
    string? Password = null,
    bool EncryptHeaders = false);

public sealed record FileHashResult(
    bool Succeeded,
    string FileName,
    string? Sha256,
    string? Crc32,
    string? ErrorMessage = null);
