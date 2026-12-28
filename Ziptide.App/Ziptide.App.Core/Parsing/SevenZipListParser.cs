using System.Globalization;
using Ziptide.App.Core.Models;

namespace Ziptide.App.Core.Parsing;

/// <summary>
/// Parses output from `ZiptideC l -slt -sccUTF-8` into a strongly-typed <see cref="ArchiveSnapshot"/>.
/// </summary>
public static class SevenZipListParser
{
    public static ArchiveSnapshot Parse(string archivePath, string sltOutput)
    {
        ArgumentNullException.ThrowIfNull(archivePath);
        ArgumentNullException.ThrowIfNull(sltOutput);

        string formatType = string.Empty;
        ulong physicalSize = 0;
        ulong headersSize = 0;
        bool isSolid = false;
        int blocks = 0;
        ulong offset = 0;
        string? methodSummary = null;
        string? errors = null;
        string? warnings = null;
        bool hasEncryptedHeaders = false;

        List<ArchiveEntry> entries = [];
        Dictionary<string, string> currentFields = new(StringComparer.OrdinalIgnoreCase);

        bool inArchiveHeader = false;
        bool inItemSection = false;

        using StringReader reader = new(sltOutput);
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            string trimmed = line.Trim();

            if (trimmed == "--")
            {
                inArchiveHeader = true;
                inItemSection = false;
                continue;
            }

            if (trimmed == "----------")
            {
                inArchiveHeader = false;
                inItemSection = true;
                currentFields.Clear();
                continue;
            }

            if (inArchiveHeader)
            {
                if (TrySplitKeyValue(line, out string key, out string val))
                {
                    switch (key)
                    {
                        case "Type":
                            formatType = val;
                            break;
                        case "Physical Size":
                            _ = ulong.TryParse(val, NumberStyles.Integer, CultureInfo.InvariantCulture, out physicalSize);
                            break;
                        case "Headers Size":
                            _ = ulong.TryParse(val, NumberStyles.Integer, CultureInfo.InvariantCulture, out headersSize);
                            break;
                        case "Solid":
                            isSolid = val == "+";
                            break;
                        case "Blocks":
                            _ = int.TryParse(val, NumberStyles.Integer, CultureInfo.InvariantCulture, out blocks);
                            break;
                        case "Offset":
                            _ = ulong.TryParse(val, NumberStyles.Integer, CultureInfo.InvariantCulture, out offset);
                            break;
                        case "Method":
                            methodSummary = val;
                            if (val.Contains("7zAES", StringComparison.OrdinalIgnoreCase))
                            {
                                hasEncryptedHeaders = true;
                            }
                            break;
                        case "Errors":
                            errors = val;
                            break;
                        case "Warnings":
                            warnings = val;
                            break;
                    }
                }
                continue;
            }

            if (!inItemSection)
            {
                continue;
            }

            if (string.IsNullOrWhiteSpace(line))
            {
                FlushCurrentItem(currentFields, entries);
                currentFields.Clear();
                continue;
            }

            if (TrySplitKeyValue(line, out string itemKey, out string itemVal))
            {
                if (string.Equals(itemKey, "Path", StringComparison.OrdinalIgnoreCase) &&
                    currentFields.ContainsKey("Path"))
                {
                    FlushCurrentItem(currentFields, entries);
                    currentFields.Clear();
                }

                currentFields[itemKey] = itemVal;
            }
        }

        if (inItemSection && currentFields.Count > 0)
        {
            FlushCurrentItem(currentFields, entries);
        }

        ulong totalUncompressed = 0;
        ulong totalPacked = 0;
        int fileCount = 0;
        int folderCount = 0;
        bool containsEncrypted = false;
        bool containsSymlinks = false;
        bool containsAltStreams = false;

        foreach (ArchiveEntry e in entries)
        {
            if (e.IsDirectory)
            {
                folderCount++;
            }
            else
            {
                fileCount++;
                totalUncompressed += e.Size;
                totalPacked += e.PackedSize;
            }

            if (e.IsEncrypted)
            {
                containsEncrypted = true;
            }

            if (!string.IsNullOrEmpty(e.SymlinkTarget))
            {
                containsSymlinks = true;
            }

            if (e.IsAlternateStream)
            {
                containsAltStreams = true;
            }
        }

        if (totalPacked == 0 && physicalSize > 0 && fileCount > 0)
        {
            totalPacked = physicalSize > headersSize ? physicalSize - headersSize : physicalSize;
        }

        if (string.IsNullOrEmpty(formatType))
        {
            formatType = Path.GetExtension(archivePath).TrimStart('.');
        }

        ArchiveMetadata metadata = new(
            archivePath,
            formatType,
            physicalSize,
            headersSize,
            isSolid,
            blocks,
            offset,
            methodSummary,
            hasEncryptedHeaders,
            errors,
            warnings);

        return new ArchiveSnapshot(
            metadata,
            entries,
            totalUncompressed,
            totalPacked,
            fileCount,
            folderCount,
            containsEncrypted,
            containsSymlinks,
            containsAltStreams);
    }

    private static bool TrySplitKeyValue(string line, out string key, out string value)
    {
        int eq = line.IndexOf(" = ", StringComparison.Ordinal);
        if (eq > 0)
        {
            key = line[..eq].Trim();
            value = line[(eq + 3)..].Trim();
            return true;
        }

        if (line.EndsWith(" =", StringComparison.Ordinal))
        {
            key = line[..^2].Trim();
            value = string.Empty;
            return true;
        }

        key = string.Empty;
        value = string.Empty;
        return false;
    }

    private static void FlushCurrentItem(Dictionary<string, string> fields, List<ArchiveEntry> entries)
    {
        if (!fields.TryGetValue("Path", out string? rawPath) || string.IsNullOrWhiteSpace(rawPath))
        {
            return;
        }

        string normalized = NormalizeArchivePath(rawPath);
        if (string.IsNullOrEmpty(normalized))
        {
            return;
        }

        bool isDir = fields.TryGetValue("Folder", out string? folderVal) && folderVal == "+";
        string attributes = fields.GetValueOrDefault("Attributes", string.Empty);
        if (!isDir && attributes.StartsWith('D'))
        {
            isDir = true;
        }

        _ = ulong.TryParse(fields.GetValueOrDefault("Size", "0"), NumberStyles.Integer, CultureInfo.InvariantCulture, out ulong size);
        _ = ulong.TryParse(fields.GetValueOrDefault("Packed Size", "0"), NumberStyles.Integer, CultureInfo.InvariantCulture, out ulong packedSize);

        DateTimeOffset? modified = null;
        if (fields.TryGetValue("Modified", out string? modStr) && !string.IsNullOrWhiteSpace(modStr))
        {
            if (DateTimeOffset.TryParse(modStr, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out DateTimeOffset parsed))
            {
                modified = parsed;
            }
        }

        bool isEncrypted = fields.TryGetValue("Encrypted", out string? encVal) && encVal == "+";
        string method = fields.GetValueOrDefault("Method", string.Empty);
        string crc = fields.GetValueOrDefault("CRC", string.Empty);
        string? symlink = fields.TryGetValue("Symbolic Link", out string? symVal) && !string.IsNullOrWhiteSpace(symVal)
            ? symVal
            : null;
        bool isAltStream = fields.TryGetValue("Alternate Stream", out string? adsVal) && adsVal == "+";
        _ = int.TryParse(fields.GetValueOrDefault("Block", "-1"), NumberStyles.Integer, CultureInfo.InvariantCulture, out int blockIdx);

        int lastSlash = normalized.LastIndexOf('/');
        string parent = lastSlash >= 0 ? normalized[..lastSlash] : string.Empty;
        string name = lastSlash >= 0 ? normalized[(lastSlash + 1)..] : normalized;

        entries.Add(new ArchiveEntry(
            normalized,
            name,
            parent,
            isDir,
            size,
            packedSize,
            modified,
            attributes,
            isEncrypted,
            method,
            crc,
            symlink,
            isAltStream,
            blockIdx));
    }

    public static string NormalizeArchivePath(string rawPath)
    {
        string normalized = rawPath.Replace('\\', '/').Trim();
        while (normalized.StartsWith("./", StringComparison.Ordinal))
        {
            normalized = normalized[2..];
        }

        return normalized.TrimEnd('/');
    }
}
