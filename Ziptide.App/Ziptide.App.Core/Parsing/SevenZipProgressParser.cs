using System.Globalization;
using System.Text.RegularExpressions;
using Ziptide.App.Core.Models;

namespace Ziptide.App.Core.Parsing;

public static partial class SevenZipProgressParser
{
    [GeneratedRegex(@"^\s*(\d{1,3})%(?:\s+\d+)?(?:\s+[-+TU]\s+(.+))?$", RegexOptions.CultureInvariant)]
    private static partial Regex ProgressLineRegex();

    [GeneratedRegex(@"^SHA256\s+for\s+data:\s*([0-9A-Fa-f]{64})\s*$", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex Sha256DataRegex();

    [GeneratedRegex(@"^CRC32\s+for\s+data:\s*([0-9A-Fa-f]{8})\s*$", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex Crc32DataRegex();

    public static bool TryParseProgress(string line, out ArchiveOperationProgress progress)
    {
        Match m = ProgressLineRegex().Match(line);
        if (m.Success && int.TryParse(m.Groups[1].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int pct))
        {
            pct = Math.Clamp(pct, 0, 100);
            string? item = m.Groups[2].Success ? m.Groups[2].Value.Trim() : null;
            string status = string.IsNullOrEmpty(item) ? $"Processing… {pct}%" : $"{pct}% — {item}";
            progress = new ArchiveOperationProgress(pct, status, item, false);
            return true;
        }

        progress = default!;
        return false;
    }

    public static string? ExtractPolicyBlockReason(string stdErrOrOut)
    {
        if (string.IsNullOrWhiteSpace(stdErrOrOut))
        {
            return null;
        }

        const string marker = "Ziptide Security Policy:";
        using StringReader reader = new(stdErrOrOut);
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            int idx = line.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
            if (idx >= 0)
            {
                return line[(idx + marker.Length)..].Trim();
            }
        }

        return null;
    }

    public static (string? Sha256, string? Crc32) ParseHashOutput(string stdOut)
    {
        string? sha256 = null;
        string? crc32 = null;

        using StringReader reader = new(stdOut);
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            Match s = Sha256DataRegex().Match(line.Trim());
            if (s.Success)
            {
                sha256 = s.Groups[1].Value.ToLowerInvariant();
                continue;
            }

            Match c = Crc32DataRegex().Match(line.Trim());
            if (c.Success)
            {
                crc32 = c.Groups[1].Value.ToUpperInvariant();
            }
        }

        return (sha256, crc32);
    }
}
