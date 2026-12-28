using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Ziptide.App.Core.Updates;

[JsonConverter(typeof(JsonStringEnumConverter<UpdateStatusKind>))]
public enum UpdateStatusKind
{
    UpToDate,
    UpdateAvailable,
    DisabledByPolicy,
    Error,
}

public sealed record ParsedHttpUrl(
    bool IsHttps,
    string Host,
    ushort Port,
    string PathAndQuery);

public sealed record UpdatePolicySettings(
    bool DisableUpdateCheck,
    bool DisableSelfUpdate,
    string? UpdateFeedUrl,
    bool DisableUpdateCheckFromGpo,
    bool DisableSelfUpdateFromGpo,
    bool UpdateFeedUrlFromGpo);

public sealed record UpdateCheckResult
{
    public required UpdateStatusKind Status { get; init; }
    public required string CurrentVersion { get; init; }
    public string? LatestVersion { get; init; }
    public required bool UpdateAvailable { get; init; }
    public string? ReleaseUrl { get; init; }
    public string? MsiDownloadUrl { get; init; }
    public string? MsiAssetName { get; init; }
    public string? MsiSha256 { get; init; }
    public string? Sha256SumsUrl { get; init; }
    public bool SelfUpdateSupported { get; init; }
    public string? SelfUpdateDisabledReason { get; init; }
    public string? WingetCommand { get; init; }
    public required string FeedUrl { get; init; }
    public required bool IsCustomFeed { get; init; }
    public required string Architecture { get; init; }
    public string? NotesSummary { get; init; }
    public string? PublishedAt { get; init; }
    public required long CheckedAtUnixS { get; init; }
    public required bool FromCache { get; init; }
    public string? Error { get; init; }

    public int ExitCode => Status switch
    {
        UpdateStatusKind.UpToDate => 0,
        UpdateStatusKind.UpdateAvailable => 1,
        _ => 2,
    };

    public bool HasVerifiedMsiSource =>
        !string.IsNullOrWhiteSpace(MsiDownloadUrl) &&
        !string.IsNullOrWhiteSpace(MsiAssetName) &&
        (!string.IsNullOrWhiteSpace(MsiSha256) || !string.IsNullOrWhiteSpace(Sha256SumsUrl));

    public static UpdateCheckResult Disabled(
        string currentVersion,
        string feedUrl,
        bool isCustomFeed,
        string architecture,
        long nowUnixS,
        string? reason = null)
    {
        string msg = reason ?? "Update checks are disabled by Group Policy or configuration (DisableUpdateCheck=1).";
        return new UpdateCheckResult
        {
            Status = UpdateStatusKind.DisabledByPolicy,
            CurrentVersion = UpdateFeedParser.NormalizeVersion(currentVersion),
            UpdateAvailable = false,
            SelfUpdateSupported = false,
            SelfUpdateDisabledReason = msg,
            FeedUrl = feedUrl,
            IsCustomFeed = isCustomFeed,
            Architecture = architecture,
            CheckedAtUnixS = nowUnixS,
            FromCache = false,
            Error = msg,
        };
    }

    public static UpdateCheckResult FromError(
        string currentVersion,
        string feedUrl,
        bool isCustomFeed,
        string architecture,
        long nowUnixS,
        string errorMessage) =>
        new()
        {
            Status = UpdateStatusKind.Error,
            CurrentVersion = UpdateFeedParser.NormalizeVersion(currentVersion),
            UpdateAvailable = false,
            SelfUpdateSupported = false,
            FeedUrl = feedUrl,
            IsCustomFeed = isCustomFeed,
            Architecture = architecture,
            CheckedAtUnixS = nowUnixS,
            FromCache = false,
            Error = errorMessage,
        };
}

public sealed record InstallUpdateResult(
    string InstalledFromVersion,
    string TargetVersion,
    string MsiAssetName,
    string MsiDownloadUrl,
    string? MsiPath,
    string? MsiLogPath,
    string Sha256,
    bool DryRun,
    bool Launched,
    string Message);

public sealed record UpdateCheckCache(
    long CheckedAtUnixS,
    string FeedUrl,
    string CurrentVersion,
    string Architecture,
    string LatestVersion,
    string ReleaseUrl,
    string? MsiDownloadUrl,
    string? MsiAssetName,
    string? MsiSha256,
    string? Sha256SumsUrl,
    string? WingetId,
    string? NotesSummary,
    string? PublishedAt)
{
    public bool IsFresh(
        long nowUnixS,
        string expectedFeedUrl,
        string expectedCurrentVersion,
        string expectedArchitecture,
        long ttlSeconds = UpdateFeedParser.UpdateCacheTtlSeconds) =>
        nowUnixS >= CheckedAtUnixS &&
        (nowUnixS - CheckedAtUnixS) < ttlSeconds &&
        string.Equals(FeedUrl, expectedFeedUrl, StringComparison.Ordinal) &&
        string.Equals(Architecture, expectedArchitecture, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(
            UpdateFeedParser.NormalizeVersion(CurrentVersion),
            UpdateFeedParser.NormalizeVersion(expectedCurrentVersion),
            StringComparison.OrdinalIgnoreCase);

    public UpdateCheckResult ToResult(bool isCustomFeed)
    {
        bool updateAvailable = UpdateFeedParser.IsNewerVersion(CurrentVersion, LatestVersion);
        string? wingetCmd = !string.IsNullOrWhiteSpace(WingetId) && UpdateFeedParser.IsSafeWingetId(WingetId)
            ? $"winget upgrade {WingetId}"
            : null;

        UpdateCheckResult result = new()
        {
            Status = updateAvailable ? UpdateStatusKind.UpdateAvailable : UpdateStatusKind.UpToDate,
            CurrentVersion = UpdateFeedParser.NormalizeVersion(CurrentVersion),
            LatestVersion = UpdateFeedParser.NormalizeVersion(LatestVersion),
            UpdateAvailable = updateAvailable,
            ReleaseUrl = ReleaseUrl,
            MsiDownloadUrl = MsiDownloadUrl,
            MsiAssetName = MsiAssetName,
            MsiSha256 = MsiSha256,
            Sha256SumsUrl = Sha256SumsUrl,
            WingetCommand = wingetCmd,
            FeedUrl = FeedUrl,
            IsCustomFeed = isCustomFeed,
            Architecture = Architecture,
            NotesSummary = NotesSummary,
            PublishedAt = PublishedAt,
            CheckedAtUnixS = CheckedAtUnixS,
            FromCache = true,
        };

        return result with { SelfUpdateSupported = result.HasVerifiedMsiSource };
    }
}

public sealed record SemVer(ulong Major, ulong Minor, ulong Patch, ulong Revision, string? Prerelease)
    : IComparable<SemVer>
{
    public int CompareTo(SemVer? other)
    {
        if (other is null)
        {
            return 1;
        }

        int cmp = Major.CompareTo(other.Major);
        if (cmp != 0)
        {
            return cmp;
        }

        cmp = Minor.CompareTo(other.Minor);
        if (cmp != 0)
        {
            return cmp;
        }

        cmp = Patch.CompareTo(other.Patch);
        if (cmp != 0)
        {
            return cmp;
        }

        cmp = Revision.CompareTo(other.Revision);
        if (cmp != 0)
        {
            return cmp;
        }

        return (Prerelease, other.Prerelease) switch
        {
            (null, null) => 0,
            (null, not null) => 1,
            (not null, null) => -1,
            (string a, string b) => string.CompareOrdinal(a, b),
        };
    }

    public static bool operator <(SemVer? left, SemVer? right) =>
        left is null ? right is not null : left.CompareTo(right) < 0;

    public static bool operator <=(SemVer? left, SemVer? right) =>
        left is null || left.CompareTo(right) <= 0;

    public static bool operator >(SemVer? left, SemVer? right) =>
        left is not null && left.CompareTo(right) > 0;

    public static bool operator >=(SemVer? left, SemVer? right) =>
        left is null ? right is null : left.CompareTo(right) >= 0;
}

/// <summary>
/// Pure update feed parser, SemVer comparator, SHA256SUMS verifier, and URL trust validator.
/// Supports both the public GitHub Releases API JSON and lightweight Enterprise JSON manifests.
/// </summary>
public static class UpdateFeedParser
{
    public const string DefaultUpdateFeedUrl = "https://api.github.com/repos/BlueBlock/Ziptide/releases/latest";
    public const string DefaultReleasesPageUrl = "https://github.com/BlueBlock/Ziptide/releases/latest";
    public const string DefaultWingetId = "BlueBlock.Ziptide";
    public const long UpdateCacheTtlSeconds = 86_400;

    public static (string FeedUrl, bool IsCustomFeed) ResolveFeedUrl(string? configured)
    {
        string? trimmed = configured?.Trim();
        if (!string.IsNullOrEmpty(trimmed))
        {
            return (trimmed, !string.Equals(trimmed, DefaultUpdateFeedUrl, StringComparison.Ordinal));
        }

        return (DefaultUpdateFeedUrl, false);
    }

    public static string NormalizeVersion(string raw)
    {
        string trimmed = raw.Trim();
        if (trimmed.Length > 0 && (trimmed[0] == 'v' || trimmed[0] == 'V'))
        {
            return trimmed[1..];
        }

        return trimmed;
    }

    public static SemVer? ParseSemVer(string raw)
    {
        string clean = NormalizeVersion(raw);
        if (string.IsNullOrEmpty(clean))
        {
            return null;
        }

        int plusIdx = clean.IndexOf('+');
        string withoutBuild = plusIdx >= 0 ? clean[..plusIdx] : clean;

        string core;
        string? prerelease = null;
        int dashIdx = withoutBuild.IndexOf('-');
        if (dashIdx >= 0)
        {
            core = withoutBuild[..dashIdx];
            prerelease = withoutBuild[(dashIdx + 1)..];
            if (string.IsNullOrEmpty(prerelease))
            {
                return null;
            }
        }
        else
        {
            core = withoutBuild;
        }

        string[] parts = core.Split('.');
        if (parts.Length is < 2 or > 4)
        {
            return null;
        }

        if (!ulong.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out ulong major) ||
            !ulong.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out ulong minor))
        {
            return null;
        }

        ulong patch = 0;
        if (parts.Length >= 3 && !ulong.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out patch))
        {
            return null;
        }

        ulong revision = 0;
        if (parts.Length == 4 && !ulong.TryParse(parts[3], NumberStyles.None, CultureInfo.InvariantCulture, out revision))
        {
            return null;
        }

        return new SemVer(major, minor, patch, revision, prerelease);
    }

    public static bool IsNewerVersion(string current, string latest)
    {
        SemVer? cur = ParseSemVer(current);
        SemVer? lat = ParseSemVer(latest);
        return cur is not null && lat is not null && lat.CompareTo(cur) > 0;
    }

    public static bool TryValidateHttpUrl(string raw, bool allowHttp, out ParsedHttpUrl? parsed, out string? error)
    {
        parsed = null;
        string trimmed = raw.Trim();
        if (string.IsNullOrEmpty(trimmed) || trimmed.Length > 2048)
        {
            error = "URL is empty or exceeds 2048 characters.";
            return false;
        }

        foreach (char c in trimmed)
        {
            if (char.IsControl(c) || char.IsWhiteSpace(c) || c is '"' or '\'')
            {
                error = "URL contains invalid whitespace, quotes, or control characters.";
                return false;
            }
        }

        bool isHttps;
        string rest;
        if (trimmed.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            isHttps = true;
            rest = trimmed["https://".Length..];
        }
        else if (trimmed.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
        {
            if (!allowHttp)
            {
                error = "Only https:// URLs are permitted.";
                return false;
            }

            isHttps = false;
            rest = trimmed["http://".Length..];
        }
        else
        {
            error = "URL must start with https:// (or http:// when explicitly permitted).";
            return false;
        }

        int sepIdx = rest.IndexOfAny(['/', '?']);
        string authority;
        string pathAndQuery;
        if (sepIdx >= 0)
        {
            authority = rest[..sepIdx];
            string suffix = rest[sepIdx..];
            pathAndQuery = suffix.StartsWith('?') ? "/" + suffix : suffix;
        }
        else
        {
            authority = rest;
            pathAndQuery = "/";
        }

        if (string.IsNullOrEmpty(authority) || authority.Contains('@'))
        {
            error = "URL authority is empty or contains disallowed credentials.";
            return false;
        }

        ushort defaultPort = isHttps ? (ushort)443 : (ushort)80;
        string host;
        ushort port;
        if (authority.StartsWith('['))
        {
            int endBracket = authority.IndexOf(']');
            if (endBracket < 0)
            {
                error = "Malformed IPv6 host literal.";
                return false;
            }

            host = authority[1..endBracket];
            string after = authority[(endBracket + 1)..];
            if (after.StartsWith(':'))
            {
                if (!ushort.TryParse(after[1..], NumberStyles.None, CultureInfo.InvariantCulture, out port) || port == 0)
                {
                    error = "Invalid port number in URL.";
                    return false;
                }
            }
            else if (string.IsNullOrEmpty(after))
            {
                port = defaultPort;
            }
            else
            {
                error = "Unexpected characters after IPv6 literal.";
                return false;
            }
        }
        else
        {
            int lastColon = authority.LastIndexOf(':');
            if (lastColon >= 0)
            {
                host = authority[..lastColon];
                if (!ushort.TryParse(authority[(lastColon + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out port) || port == 0)
                {
                    error = "Invalid port number in URL.";
                    return false;
                }
            }
            else
            {
                host = authority;
                port = defaultPort;
            }
        }

        if (string.IsNullOrEmpty(host))
        {
            error = "URL host is empty.";
            return false;
        }

        parsed = new ParsedHttpUrl(isHttps, host, port, pathAndQuery);
        error = null;
        return true;
    }

    public static bool TryValidateReleaseUrl(string url, string feedUrl, bool isCustomFeed, out string? safeUrl, out string? error)
    {
        bool allowHttp = isCustomFeed && feedUrl.Trim().StartsWith("http://", StringComparison.OrdinalIgnoreCase);
        if (!TryValidateHttpUrl(url, allowHttp, out _, out error))
        {
            safeUrl = null;
            return false;
        }

        safeUrl = url.Trim();
        return true;
    }

    public static bool TryValidateDownloadUrl(
        string url,
        string feedUrl,
        bool isCustomFeed,
        out ParsedHttpUrl? parsed,
        out string? error)
    {
        bool allowHttp = isCustomFeed && feedUrl.Trim().StartsWith("http://", StringComparison.OrdinalIgnoreCase);
        if (!TryValidateHttpUrl(url, allowHttp, out parsed, out error) || parsed is null)
        {
            return false;
        }

        if (!isCustomFeed)
        {
            if (!parsed.IsHttps)
            {
                parsed = null;
                error = "Default GitHub update downloads require https://.";
                return false;
            }

            string host = parsed.Host.ToLowerInvariant();
            bool allowedGitHub =
                host is "github.com" or "api.github.com" ||
                host.EndsWith(".githubusercontent.com", StringComparison.Ordinal);
            if (!allowedGitHub)
            {
                parsed = null;
                error = $"Refused download host '{host}' (not an allowed GitHub release host).";
                return false;
            }
        }

        return true;
    }

    public static string? NormalizeSha256Hex(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        string clean = raw.Trim();
        if (clean.Length != 64)
        {
            return null;
        }

        foreach (char c in clean)
        {
            if (!Uri.IsHexDigit(c))
            {
                return null;
            }
        }

        return clean.ToLowerInvariant();
    }

    public static string? SanitizeMsiFilename(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        string trimmed = raw.Trim();
        if (trimmed.Length > 160 ||
            trimmed.Contains("..", StringComparison.Ordinal) ||
            trimmed.Contains('/') ||
            trimmed.Contains('\\') ||
            !trimmed.EndsWith(".msi", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        foreach (char c in trimmed)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_'))
            {
                return null;
            }
        }

        return trimmed;
    }

    public static string? ParseSha256SumsForAsset(string sumsText, string assetName)
    {
        string target = assetName.Trim().ToLowerInvariant();
        if (string.IsNullOrEmpty(target))
        {
            return null;
        }

        foreach (string rawLine in sumsText.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            string trimmed = rawLine.Trim();
            if (string.IsNullOrEmpty(trimmed) || trimmed.StartsWith('#'))
            {
                continue;
            }

            string[] parts = trimmed.Split((char[]?)null, 2, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2)
            {
                continue;
            }

            string? hash = NormalizeSha256Hex(parts[0]);
            if (hash is null)
            {
                continue;
            }

            string fileToken = parts[1].Trim().TrimStart('*');
            int slash = fileToken.LastIndexOfAny(['/', '\\']);
            string baseName = (slash >= 0 ? fileToken[(slash + 1)..] : fileToken).ToLowerInvariant();
            if (string.Equals(baseName, target, StringComparison.Ordinal))
            {
                return hash;
            }
        }

        return null;
    }

    public static bool IsSafeWingetId(string? id)
    {
        if (string.IsNullOrWhiteSpace(id) || id.Length > 128)
        {
            return false;
        }

        foreach (char c in id)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_'))
            {
                return false;
            }
        }

        return true;
    }

    public static bool TryParseUpdateFeedJson(
        string body,
        string feedUrl,
        bool isCustomFeed,
        string currentVersion,
        string architecture,
        long nowUnixS,
        out UpdateCheckResult? result,
        out UpdateCheckCache? cache,
        out string? error)
    {
        result = null;
        cache = null;
        string normArch = string.Equals(architecture, "arm64", StringComparison.OrdinalIgnoreCase) ? "arm64" : "x64";

        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(body);
        }
        catch (JsonException ex)
        {
            error = $"Invalid update feed JSON: {ex.Message}";
            return false;
        }

        using (doc)
        {
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                error = "Update feed root must be a JSON object.";
                return false;
            }

            JsonElement root = doc.RootElement;
            if (TryGetBool(root, "draft", out bool isDraft) && isDraft)
            {
                error = "Latest feed entry is marked as draft.";
                return false;
            }

            string? rawVersion = TryGetNonEmptyString(root, "tag_name") ?? TryGetNonEmptyString(root, "version");
            if (string.IsNullOrWhiteSpace(rawVersion))
            {
                error = "Update feed JSON missing 'tag_name' or 'version'.";
                return false;
            }

            if (ParseSemVer(rawVersion) is null)
            {
                error = $"Update feed advertised invalid version '{rawVersion}'.";
                return false;
            }

            string latestVersion = NormalizeVersion(rawVersion);
            string fallbackUrl = isCustomFeed ? feedUrl : DefaultReleasesPageUrl;
            string rawReleaseUrl =
                TryGetNonEmptyString(root, "html_url") ??
                TryGetNonEmptyString(root, "release_url") ??
                TryGetNonEmptyString(root, "url") ??
                fallbackUrl;

            if (!TryValidateReleaseUrl(rawReleaseUrl, feedUrl, isCustomFeed, out string? releaseUrl, out error) ||
                releaseUrl is null)
            {
                return false;
            }

            string? wingetId = TryGetNonEmptyString(root, "winget_id");
            if (wingetId is not null && !IsSafeWingetId(wingetId))
            {
                wingetId = null;
            }

            if (wingetId is null && !isCustomFeed)
            {
                wingetId = DefaultWingetId;
            }

            string? rawNotes =
                TryGetNonEmptyString(root, "notes_summary") ??
                TryGetNonEmptyString(root, "notes") ??
                TryGetNonEmptyString(root, "body");
            string? notesSummary = ExtractNotesSummary(rawNotes);

            string? publishedAt = TryGetNonEmptyString(root, "published_at");
            if (publishedAt is not null && publishedAt.Length > 64)
            {
                publishedAt = null;
            }

            (string? msiUrl, string? msiName, string? msiSha256, string? shaSumsUrl) =
                ExtractInstallerAssets(root, feedUrl, isCustomFeed, normArch);

            cache = new UpdateCheckCache(
                nowUnixS,
                feedUrl,
                NormalizeVersion(currentVersion),
                normArch,
                latestVersion,
                releaseUrl,
                msiUrl,
                msiName,
                msiSha256,
                shaSumsUrl,
                wingetId,
                notesSummary,
                publishedAt);

            bool updateAvailable = IsNewerVersion(currentVersion, latestVersion);
            string? wingetCmd = wingetId is not null ? $"winget upgrade {wingetId}" : null;

            UpdateCheckResult built = new()
            {
                Status = updateAvailable ? UpdateStatusKind.UpdateAvailable : UpdateStatusKind.UpToDate,
                CurrentVersion = NormalizeVersion(currentVersion),
                LatestVersion = latestVersion,
                UpdateAvailable = updateAvailable,
                ReleaseUrl = releaseUrl,
                MsiDownloadUrl = msiUrl,
                MsiAssetName = msiName,
                MsiSha256 = msiSha256,
                Sha256SumsUrl = shaSumsUrl,
                WingetCommand = wingetCmd,
                FeedUrl = feedUrl,
                IsCustomFeed = isCustomFeed,
                Architecture = normArch,
                NotesSummary = notesSummary,
                PublishedAt = publishedAt,
                CheckedAtUnixS = nowUnixS,
                FromCache = false,
            };

            result = built with { SelfUpdateSupported = built.HasVerifiedMsiSource };
            error = null;
            return true;
        }
    }

    private static (string? MsiUrl, string? MsiName, string? MsiSha256, string? ShaSumsUrl) ExtractInstallerAssets(
        JsonElement root,
        string feedUrl,
        bool isCustomFeed,
        string arch)
    {
        string? msiUrl = null;
        string? msiName = null;
        string? msiSha256 = null;
        string? shaSumsUrl = null;

        // 1. Custom Enterprise manifest explicit keys (arch-specific first, then generic).
        string archUrlKey = $"msi_url_{arch}";
        string archHashKey = $"msi_sha256_{arch}";

        string? rawMsi = TryGetNonEmptyString(root, archUrlKey) ?? TryGetNonEmptyString(root, "msi_url");
        if (rawMsi is not null && TryValidateDownloadUrl(rawMsi, feedUrl, isCustomFeed, out _, out _))
        {
            string urlNoQuery = rawMsi.Split('?')[0];
            int lastSlash = urlNoQuery.LastIndexOf('/');
            string? derivedName = SanitizeMsiFilename(lastSlash >= 0 ? urlNoQuery[(lastSlash + 1)..] : urlNoQuery);
            string? explicitName = SanitizeMsiFilename(TryGetNonEmptyString(root, "msi_asset_name"));
            string? safeName = explicitName ?? derivedName;
            if (safeName is not null)
            {
                msiUrl = rawMsi;
                msiName = safeName;
            }
        }

        string? rawHash = TryGetNonEmptyString(root, archHashKey) ?? TryGetNonEmptyString(root, "msi_sha256");
        msiSha256 = NormalizeSha256Hex(rawHash);

        string? rawSums = TryGetNonEmptyString(root, "sha256sums_url");
        if (rawSums is not null && TryValidateDownloadUrl(rawSums, feedUrl, isCustomFeed, out _, out _))
        {
            shaSumsUrl = rawSums;
        }

        // 2. GitHub Releases API assets array (`Ziptide-*-<arch>.msi` + `SHA256SUMS.txt` or `SHA256SUMS`).
        if (root.TryGetProperty("assets", out JsonElement assetsEl) && assetsEl.ValueKind == JsonValueKind.Array)
        {
            string expectedSuffix = $"-{arch}.msi";
            foreach (JsonElement asset in assetsEl.EnumerateArray())
            {
                if (asset.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                string? name = TryGetNonEmptyString(asset, "name");
                string? dlUrl = TryGetNonEmptyString(asset, "browser_download_url");
                if (name is null || dlUrl is null)
                {
                    continue;
                }

                if (!TryValidateDownloadUrl(dlUrl, feedUrl, isCustomFeed, out _, out _))
                {
                    continue;
                }

                if (msiUrl is null && name.EndsWith(expectedSuffix, StringComparison.OrdinalIgnoreCase))
                {
                    string? safeName = SanitizeMsiFilename(name);
                    if (safeName is not null)
                    {
                        msiUrl = dlUrl;
                        msiName = safeName;
                    }
                }
                else if (shaSumsUrl is null &&
                         (name.Equals("SHA256SUMS.txt", StringComparison.OrdinalIgnoreCase) ||
                          name.Equals("SHA256SUMS", StringComparison.OrdinalIgnoreCase)))
                {
                    shaSumsUrl = dlUrl;
                }
            }
        }

        return (msiUrl, msiName, msiSha256, shaSumsUrl);
    }

    private static string? ExtractNotesSummary(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        foreach (string line in raw.Split(['\r', '\n']))
        {
            string trimmed = line.Trim().TrimStart('#').Trim();
            if (string.IsNullOrEmpty(trimmed))
            {
                continue;
            }

            char[] cleanChars = trimmed.Where(c => !char.IsControl(c)).Take(260).ToArray();
            if (cleanChars.Length > 0)
            {
                return new string(cleanChars);
            }
        }

        return null;
    }

    private static string? TryGetNonEmptyString(JsonElement obj, string prop)
    {
        if (obj.TryGetProperty(prop, out JsonElement el) && el.ValueKind == JsonValueKind.String)
        {
            string? val = el.GetString()?.Trim();
            if (!string.IsNullOrEmpty(val))
            {
                return val;
            }
        }

        return null;
    }

    private static bool TryGetBool(JsonElement obj, string prop, out bool value)
    {
        if (obj.TryGetProperty(prop, out JsonElement el) && el.ValueKind is JsonValueKind.True or JsonValueKind.False)
        {
            value = el.GetBoolean();
            return true;
        }

        value = false;
        return false;
    }
}
