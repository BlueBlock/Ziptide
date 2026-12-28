using System.Globalization;
using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Media;
using Windows.UI;
using Ziptide.App.Core.Formatting;
using Ziptide.App.Core.Models;

namespace Ziptide.App.WinUI.Models;

public sealed class FileRowViewModel
{
    private static readonly SolidColorBrush FolderIconBrush = new(Color.FromArgb(255, 245, 185, 66));
    private static readonly SolidColorBrush ArchiveIconBrush = new(Color.FromArgb(255, 45, 212, 191));
    private static readonly SolidColorBrush CodeIconBrush = new(Color.FromArgb(255, 96, 165, 250));
    private static readonly SolidColorBrush MediaIconBrush = new(Color.FromArgb(255, 192, 132, 252));
    private static readonly SolidColorBrush DocIconBrush = new(Color.FromArgb(255, 148, 163, 184));
    private static readonly SolidColorBrush ExecIconBrush = new(Color.FromArgb(255, 251, 146, 60));

    public ArchiveTreeItem Item { get; }

    public string DisplayName => Item.DisplayName;
    public string FullPath => Item.FullPath;
    public bool IsDirectory => Item.IsDirectory;

    public string SecondaryMeta => Item.IsDirectory && Item.NestedItemCount > 0
        ? $"{Item.NestedItemCount} {(Item.NestedItemCount == 1 ? "item" : "items")}"
        : string.Empty;

    public Visibility SecondaryMetaVisibility =>
        string.IsNullOrEmpty(SecondaryMeta) ? Visibility.Collapsed : Visibility.Visible;

    public string SizeText => Item.IsDirectory && Item.Size == 0
        ? "—"
        : ByteSizeFormatter.Format(Item.Size);

    public string PackedSizeText => Item.IsDirectory && Item.PackedSize == 0
        ? "—"
        : ByteSizeFormatter.Format(Item.PackedSize);

    public string RatioText => ByteSizeFormatter.FormatRatio(Item.Size, Item.PackedSize);

    public string ModifiedText => Item.Modified.HasValue
        ? Item.Modified.Value.LocalDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture)
        : "—";

    public string MethodText => string.IsNullOrEmpty(Item.Method) ? "—" : Item.Method;

    public string AttributesText => string.IsNullOrEmpty(Item.Attributes) ? "—" : Item.Attributes;

    public Visibility LockVisibility => Item.IsEncrypted ? Visibility.Visible : Visibility.Collapsed;

    public Visibility SymlinkVisibility => !string.IsNullOrEmpty(Item.SymlinkTarget) ? Visibility.Visible : Visibility.Collapsed;

    public string IconGlyph { get; }

    public SolidColorBrush IconBrush { get; }

    public FileRowViewModel(ArchiveTreeItem item)
    {
        Item = item;
        (IconGlyph, IconBrush) = ResolveIcon(item);
    }

    private static (string Glyph, SolidColorBrush Brush) ResolveIcon(ArchiveTreeItem item)
    {
        if (item.IsDirectory)
        {
            return ("\uE8B7", FolderIconBrush);
        }

        return item.Extension switch
        {
            ".zip" or ".7z" or ".tar" or ".gz" or ".zst" or ".rar" or ".xz" or ".bz2" or ".cab" or ".iso" or ".wim"
                => ("\uF012", ArchiveIconBrush),
            ".cs" or ".rs" or ".cpp" or ".c" or ".h" or ".hpp" or ".ts" or ".js" or ".py" or ".ps1" or ".xaml" or ".xml" or ".json" or ".yaml" or ".yml" or ".toml"
                => ("\uE943", CodeIconBrush),
            ".png" or ".jpg" or ".jpeg" or ".gif" or ".webp" or ".bmp" or ".ico" or ".svg"
                => ("\uEB9F", MediaIconBrush),
            ".mp4" or ".mkv" or ".webm" or ".mov" or ".avi"
                => ("\uE714", MediaIconBrush),
            ".mp3" or ".wav" or ".flac" or ".ogg"
                => ("\uE8D6", MediaIconBrush),
            ".exe" or ".dll" or ".msi" or ".msix" or ".msixbundle" or ".bat" or ".cmd"
                => ("\uE756", ExecIconBrush),
            ".pdf" or ".md" or ".txt" or ".log" or ".csv" or ".docx" or ".xlsx"
                => ("\uE8A5", DocIconBrush),
            _ => ("\uE7C3", DocIconBrush),
        };
    }
}

public sealed class BreadcrumbSegment
{
    public string Label { get; init; } = string.Empty;
    public string Path { get; init; } = string.Empty;
}

public sealed class SecurityFindingViewModel
{
    public string Title { get; init; } = string.Empty;
    public string Detail { get; init; } = string.Empty;
    public string Glyph { get; init; } = "\uE73E";
    public SolidColorBrush AccentBrush { get; init; } = new(Colors.MediumSeaGreen);

    public static SecurityFindingViewModel From(SecurityFinding finding)
    {
        (string glyph, Color color) = finding.Severity switch
        {
            SecuritySeverity.Safe => ("\uEA18", Color.FromArgb(255, 16, 185, 129)),
            SecuritySeverity.Info => ("\uE946", Color.FromArgb(255, 56, 189, 248)),
            SecuritySeverity.Warning => ("\uE7BA", Color.FromArgb(255, 245, 158, 11)),
            _ => ("\uEA39", Color.FromArgb(255, 239, 68, 68)),
        };

        return new SecurityFindingViewModel
        {
            Title = finding.Title,
            Detail = finding.Detail,
            Glyph = glyph,
            AccentBrush = new SolidColorBrush(color),
        };
    }
}
