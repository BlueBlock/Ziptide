using Ziptide.App.Core.Models;

namespace Ziptide.App.Core.Vfs;

/// <summary>
/// Builds a virtual folder hierarchy, breadcrumb segments, search results, and sorted views
/// over a flat <see cref="ArchiveSnapshot"/>.
/// </summary>
public sealed class ArchiveVirtualFileSystem
{
    private sealed class MutableFolder
    {
        public string FullPath { get; init; } = string.Empty;
        public string Name { get; init; } = string.Empty;
        public ArchiveEntry? ExplicitEntry { get; set; }
        public ulong RecursiveSize { get; set; }
        public ulong RecursivePackedSize { get; set; }
        public int RecursiveFileCount { get; set; }
        public DateTimeOffset? LatestModified { get; set; }
        public Dictionary<string, MutableFolder> SubFolders { get; } = new(StringComparer.OrdinalIgnoreCase);
        public List<ArchiveEntry> Files { get; } = [];
    }

    private readonly MutableFolder _root = new() { FullPath = string.Empty, Name = string.Empty };
    private readonly ArchiveSnapshot _snapshot;

    public int TotalFolderCount { get; private set; }

    public ArchiveVirtualFileSystem(ArchiveSnapshot snapshot)
    {
        _snapshot = snapshot;
        BuildTree(snapshot.Entries);
    }

    public IReadOnlyList<string> GetBreadcrumbs(string currentPath)
    {
        string normalized = currentPath.Trim('/');
        if (string.IsNullOrEmpty(normalized))
        {
            return Array.Empty<string>();
        }

        return normalized.Split('/', StringSplitOptions.RemoveEmptyEntries);
    }

    public IReadOnlyList<ArchiveTreeItem> ListDirectory(
        string currentPath,
        string? searchQuery = null,
        SortColumn sortColumn = SortColumn.Name,
        bool ascending = true)
    {
        List<ArchiveTreeItem> items = [];

        if (!string.IsNullOrWhiteSpace(searchQuery))
        {
            string query = searchQuery.Trim();
            foreach (ArchiveEntry entry in _snapshot.Entries)
            {
                if (entry.Name.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                    entry.FullPath.Contains(query, StringComparison.OrdinalIgnoreCase))
                {
                    items.Add(ToTreeItem(entry, 0));
                }
            }
        }
        else
        {
            MutableFolder? folder = FindFolder(currentPath);
            if (folder is null)
            {
                return Array.Empty<ArchiveTreeItem>();
            }

            foreach (MutableFolder sub in folder.SubFolders.Values)
            {
                ArchiveEntry? exp = sub.ExplicitEntry;
                items.Add(new ArchiveTreeItem(
                    sub.FullPath,
                    sub.Name,
                    string.Empty,
                    true,
                    sub.RecursiveSize,
                    sub.RecursivePackedSize,
                    exp?.Modified ?? sub.LatestModified,
                    exp?.Attributes ?? "D",
                    exp?.IsEncrypted ?? false,
                    exp?.Method ?? string.Empty,
                    string.Empty,
                    exp?.SymlinkTarget,
                    exp?.IsAlternateStream ?? false,
                    sub.RecursiveFileCount,
                    exp));
            }

            foreach (ArchiveEntry file in folder.Files)
            {
                items.Add(ToTreeItem(file, 0));
            }
        }

        return SortItems(items, sortColumn, ascending);
    }

    private void BuildTree(IReadOnlyList<ArchiveEntry> entries)
    {
        foreach (ArchiveEntry entry in entries)
        {
            string[] segments = entry.FullPath.Split('/', StringSplitOptions.RemoveEmptyEntries);
            if (segments.Length == 0)
            {
                continue;
            }

            if (entry.IsDirectory)
            {
                MutableFolder target = EnsureFolderPath(segments);
                target.ExplicitEntry = entry;
                if (entry.Modified.HasValue && (!target.LatestModified.HasValue || entry.Modified > target.LatestModified))
                {
                    target.LatestModified = entry.Modified;
                }
            }
            else
            {
                MutableFolder parent = segments.Length > 1
                    ? EnsureFolderPath(segments.AsSpan(0, segments.Length - 1))
                    : _root;
                parent.Files.Add(entry);

                // Propagate recursive folder metrics up every ancestor
                MutableFolder cursor = _root;
                for (int i = 0; i < segments.Length - 1; i++)
                {
                    cursor = cursor.SubFolders[segments[i]];
                    cursor.RecursiveSize += entry.Size;
                    cursor.RecursivePackedSize += entry.PackedSize;
                    cursor.RecursiveFileCount++;
                    if (entry.Modified.HasValue && (!cursor.LatestModified.HasValue || entry.Modified > cursor.LatestModified))
                    {
                        cursor.LatestModified = entry.Modified;
                    }
                }
            }
        }
    }

    private MutableFolder EnsureFolderPath(ReadOnlySpan<string> segments)
    {
        MutableFolder current = _root;
        string built = string.Empty;
        foreach (string seg in segments)
        {
            built = string.IsNullOrEmpty(built) ? seg : $"{built}/{seg}";
            if (!current.SubFolders.TryGetValue(seg, out MutableFolder? next))
            {
                next = new MutableFolder { FullPath = built, Name = seg };
                current.SubFolders[seg] = next;
                TotalFolderCount++;
            }

            current = next;
        }

        return current;
    }

    private MutableFolder? FindFolder(string currentPath)
    {
        string normalized = currentPath.Trim('/');
        if (string.IsNullOrEmpty(normalized))
        {
            return _root;
        }

        MutableFolder current = _root;
        foreach (string seg in normalized.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            if (!current.SubFolders.TryGetValue(seg, out MutableFolder? next))
            {
                return null;
            }

            current = next;
        }

        return current;
    }

    private static ArchiveTreeItem ToTreeItem(ArchiveEntry entry, int nestedCount)
    {
        string ext = entry.IsDirectory ? string.Empty : Path.GetExtension(entry.Name).ToLowerInvariant();
        return new ArchiveTreeItem(
            entry.FullPath,
            entry.Name,
            ext,
            entry.IsDirectory,
            entry.Size,
            entry.PackedSize,
            entry.Modified,
            entry.Attributes,
            entry.IsEncrypted,
            entry.Method,
            entry.Crc,
            entry.SymlinkTarget,
            entry.IsAlternateStream,
            nestedCount,
            entry);
    }

    private static List<ArchiveTreeItem> SortItems(List<ArchiveTreeItem> items, SortColumn column, bool ascending)
    {
        items.Sort((a, b) =>
        {
            // Keep directories grouped before files like Windows Explorer
            if (a.IsDirectory != b.IsDirectory)
            {
                return a.IsDirectory ? -1 : 1;
            }

            int cmp = column switch
            {
                SortColumn.Name => StringComparer.OrdinalIgnoreCase.Compare(a.DisplayName, b.DisplayName),
                SortColumn.Size => a.Size.CompareTo(b.Size),
                SortColumn.PackedSize => a.PackedSize.CompareTo(b.PackedSize),
                SortColumn.Ratio => ComputeRatioValue(a).CompareTo(ComputeRatioValue(b)),
                SortColumn.Modified => Nullable.Compare(a.Modified, b.Modified),
                SortColumn.Method => StringComparer.OrdinalIgnoreCase.Compare(a.Method, b.Method),
                SortColumn.Attributes => StringComparer.OrdinalIgnoreCase.Compare(a.Attributes, b.Attributes),
                _ => StringComparer.OrdinalIgnoreCase.Compare(a.DisplayName, b.DisplayName),
            };

            if (cmp == 0)
            {
                cmp = StringComparer.OrdinalIgnoreCase.Compare(a.DisplayName, b.DisplayName);
            }

            return ascending ? cmp : -cmp;
        });

        return items;
    }

    private static double ComputeRatioValue(ArchiveTreeItem item) =>
        item.Size == 0 ? 0.0 : (double)item.PackedSize / item.Size;
}
