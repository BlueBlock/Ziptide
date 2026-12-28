using Ziptide.App.Core.Models;

namespace Ziptide.App.Core.Engine;

public interface IZiptideEngine
{
    string? ConsoleExecutablePath { get; }

    Task<SandboxCapabilities> ProbeCapabilitiesAsync(CancellationToken ct = default);

    Task<ArchiveSnapshot> OpenArchiveAsync(string archivePath, string? password = null, CancellationToken ct = default);

    Task<ArchiveOperationResult> ExtractAsync(
        ExtractOptions options,
        IProgress<ArchiveOperationProgress>? progress = null,
        CancellationToken ct = default);

    Task<ArchiveOperationResult> CreateArchiveAsync(
        CreateArchiveOptions options,
        IProgress<ArchiveOperationProgress>? progress = null,
        CancellationToken ct = default);

    Task<ArchiveOperationResult> AddFilesAsync(
        string archivePath,
        IReadOnlyList<string> inputPaths,
        string? password = null,
        IProgress<ArchiveOperationProgress>? progress = null,
        CancellationToken ct = default);

    Task<ArchiveOperationResult> DeleteEntriesAsync(
        string archivePath,
        IReadOnlyList<string> entryPaths,
        string? password = null,
        IProgress<ArchiveOperationProgress>? progress = null,
        CancellationToken ct = default);

    Task<ArchiveOperationResult> TestArchiveAsync(
        string archivePath,
        string? password = null,
        IProgress<ArchiveOperationProgress>? progress = null,
        CancellationToken ct = default);

    Task<FileHashResult> ComputeArchiveFileHashAsync(string filePath, CancellationToken ct = default);
}

public static class CommandLineBuilder
{
    public static IReadOnlyList<CompressionPreset> DefaultPresets { get; } =
    [
        new(CompressionPresetKind.StandardZip, "Standard ZIP", "Universal compatibility • Pure-Rust readable", "zip", ".zip", 5, "Deflate", false),
        new(CompressionPresetKind.Ultra7z, "Ultra 7z", "Smallest file size • LZMA2 compression", "7z", ".7z", 9, "LZMA2", false),
        new(CompressionPresetKind.FastZstdTar, "Fast Zstd", "High-speed modern compression • Pure-Rust readable", "zstd", ".zst", 3, "zstd", false),
        new(CompressionPresetKind.Encrypted7z, "Encrypted 7z", "AES-256 encryption with hidden file names", "7z", ".7z", 5, "LZMA2", true),
        new(CompressionPresetKind.StoreZip, "Store ZIP", "Instant packaging with zero recompression", "zip", ".zip", 0, "Copy", false),
    ];

    public static IReadOnlyList<string> BuildListArgs(string archivePath, string? password = null)
    {
        List<string> args = ["l", "-slt", "-sccUTF-8"];
        if (password is not null)
        {
            args.Add($"-p{password}");
        }
        else
        {
            // Prevent CLI from hanging on stdin waiting for password when listing
            args.Add("-p");
        }

        args.Add("--");
        args.Add(archivePath);
        return args;
    }

    public static IReadOnlyList<string> BuildExtractArgs(ExtractOptions options)
    {
        List<string> args = ["x", "-bsp1", "-bb1", "-sccUTF-8"];

        args.Add(options.Overwrite switch
        {
            OverwriteMode.OverwriteAll => "-aoa",
            OverwriteMode.SkipExisting => "-aos",
            OverwriteMode.AutoRename => "-aou",
            _ => "-aou",
        });

        string dest = options.DestinationDirectory;
        if (options.CreateSubfolder)
        {
            string stem = Path.GetFileNameWithoutExtension(options.ArchivePath);
            if (!string.IsNullOrWhiteSpace(stem))
            {
                dest = Path.Combine(dest, stem);
            }
        }

        args.Add($"-o{dest}");

        if (!string.IsNullOrEmpty(options.Password))
        {
            args.Add($"-p{options.Password}");
        }
        else
        {
            args.Add("-p");
        }

        args.Add("--");
        args.Add(options.ArchivePath);

        if (options.SelectedEntryPaths is { Count: > 0 })
        {
            foreach (string entry in options.SelectedEntryPaths)
            {
                args.Add(entry);
            }
        }

        return args;
    }

    public static IReadOnlyList<string> BuildCreateArgs(CreateArchiveOptions options)
    {
        List<string> args =
        [
            "a",
            "-bsp1",
            "-bb1",
            "-sccUTF-8",
            $"-t{options.Format}",
            $"-mx={Math.Clamp(options.CompressionLevel, 0, 9)}",
        ];

        if (!string.IsNullOrWhiteSpace(options.Method) &&
            !string.Equals(options.Format, "zstd", StringComparison.OrdinalIgnoreCase))
        {
            args.Add($"-mm={options.Method}");
        }

        if (!string.IsNullOrEmpty(options.Password))
        {
            args.Add($"-p{options.Password}");
            if (options.EncryptHeaders && string.Equals(options.Format, "7z", StringComparison.OrdinalIgnoreCase))
            {
                args.Add("-mhe=on");
            }
        }

        args.Add("--");
        args.Add(options.OutputArchivePath);
        foreach (string input in options.InputPaths)
        {
            args.Add(input);
        }

        return args;
    }

    public static IReadOnlyList<string> BuildAddArgs(string archivePath, IReadOnlyList<string> inputPaths, string? password = null)
    {
        List<string> args = ["a", "-bsp1", "-bb1", "-sccUTF-8"];
        if (!string.IsNullOrEmpty(password))
        {
            args.Add($"-p{password}");
        }

        args.Add("--");
        args.Add(archivePath);
        foreach (string input in inputPaths)
        {
            args.Add(input);
        }

        return args;
    }

    public static IReadOnlyList<string> BuildDeleteArgs(string archivePath, IReadOnlyList<string> entryPaths, string? password = null)
    {
        List<string> args = ["d", "-bsp1", "-bb1", "-sccUTF-8"];
        if (!string.IsNullOrEmpty(password))
        {
            args.Add($"-p{password}");
        }

        args.Add("--");
        args.Add(archivePath);
        foreach (string entry in entryPaths)
        {
            args.Add(entry);
        }

        return args;
    }

    public static IReadOnlyList<string> BuildTestArgs(string archivePath, string? password = null)
    {
        List<string> args = ["t", "-bsp1", "-bb1", "-sccUTF-8"];
        args.Add(!string.IsNullOrEmpty(password) ? $"-p{password}" : "-p");
        args.Add("--");
        args.Add(archivePath);
        return args;
    }

    public static IReadOnlyList<string> BuildHashArgs(string filePath) =>
        ["h", "-scrcSHA256", "-scrcCRC32", "-sccUTF-8", "--", filePath];
}
