using System.Diagnostics;
using System.Text;
using Ziptide.App.Core.Engine;
using Ziptide.App.Core.Models;
using Ziptide.App.Core.Parsing;

namespace Ziptide.App.Interop;

public sealed class ZiptideProcessEngine : IZiptideEngine
{
    private readonly ZiptideEngineLocator.EngineLocation? _location;

    public ZiptideProcessEngine(ZiptideEngineLocator.EngineLocation? location = null)
    {
        _location = location ?? ZiptideEngineLocator.Locate();
    }

    public string? ConsoleExecutablePath => _location?.ConsoleExePath;

    public string? EngineDirectory => _location?.EngineDirectory;

    public Task<SandboxCapabilities> ProbeCapabilitiesAsync(CancellationToken ct = default)
    {
        return Task.Run(() =>
        {
            ct.ThrowIfCancellationRequested();
            SandboxCapabilities direct = SandboxBrokerNative.Probe(_location?.EngineDirectory);
            if (direct.BrokerAvailable)
            {
                return direct;
            }

            // Fallback: parse `ZiptideC i` if running outside LPAC-ACL'd directory
            return direct;
        }, ct);
    }

    public async Task<ArchiveSnapshot> OpenArchiveAsync(
        string archivePath,
        string? password = null,
        CancellationToken ct = default)
    {
        if (!File.Exists(archivePath))
        {
            throw new FileNotFoundException($"Archive not found: {archivePath}", archivePath);
        }

        IReadOnlyList<string> args = CommandLineBuilder.BuildListArgs(archivePath, password);
        ArchiveOperationResult res = await RunCliAsync(args, null, ct);

        if (!string.IsNullOrEmpty(res.BlockedByPolicyReason))
        {
            throw new UnauthorizedAccessException($"Blocked by Ziptide Security Policy: {res.BlockedByPolicyReason}");
        }

        if (!res.Succeeded)
        {
            string err = string.IsNullOrWhiteSpace(res.StdErr) ? res.Summary : res.StdErr.Trim();
            if (err.Contains("Wrong password", StringComparison.OrdinalIgnoreCase) ||
                err.Contains("Can not open encrypted archive", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException("PASSWORD_REQUIRED:" + err);
            }

            throw new InvalidOperationException($"Could not open archive (exit code {res.ExitCode}): {err}");
        }

        return SevenZipListParser.Parse(archivePath, res.StdOut ?? string.Empty);
    }

    public Task<ArchiveOperationResult> ExtractAsync(
        ExtractOptions options,
        IProgress<ArchiveOperationProgress>? progress = null,
        CancellationToken ct = default)
    {
        Directory.CreateDirectory(options.DestinationDirectory);
        IReadOnlyList<string> args = CommandLineBuilder.BuildExtractArgs(options);
        return RunCliAsync(args, progress, ct);
    }

    public Task<ArchiveOperationResult> CreateArchiveAsync(
        CreateArchiveOptions options,
        IProgress<ArchiveOperationProgress>? progress = null,
        CancellationToken ct = default)
    {
        string? outDir = Path.GetDirectoryName(options.OutputArchivePath);
        if (!string.IsNullOrEmpty(outDir))
        {
            Directory.CreateDirectory(outDir);
        }

        IReadOnlyList<string> args = CommandLineBuilder.BuildCreateArgs(options);
        return RunCliAsync(args, progress, ct);
    }

    public Task<ArchiveOperationResult> AddFilesAsync(
        string archivePath,
        IReadOnlyList<string> inputPaths,
        string? password = null,
        IProgress<ArchiveOperationProgress>? progress = null,
        CancellationToken ct = default)
    {
        IReadOnlyList<string> args = CommandLineBuilder.BuildAddArgs(archivePath, inputPaths, password);
        return RunCliAsync(args, progress, ct);
    }

    public Task<ArchiveOperationResult> DeleteEntriesAsync(
        string archivePath,
        IReadOnlyList<string> entryPaths,
        string? password = null,
        IProgress<ArchiveOperationProgress>? progress = null,
        CancellationToken ct = default)
    {
        IReadOnlyList<string> args = CommandLineBuilder.BuildDeleteArgs(archivePath, entryPaths, password);
        return RunCliAsync(args, progress, ct);
    }

    public Task<ArchiveOperationResult> TestArchiveAsync(
        string archivePath,
        string? password = null,
        IProgress<ArchiveOperationProgress>? progress = null,
        CancellationToken ct = default)
    {
        IReadOnlyList<string> args = CommandLineBuilder.BuildTestArgs(archivePath, password);
        return RunCliAsync(args, progress, ct);
    }

    public async Task<FileHashResult> ComputeArchiveFileHashAsync(string filePath, CancellationToken ct = default)
    {
        IReadOnlyList<string> args = CommandLineBuilder.BuildHashArgs(filePath);
        ArchiveOperationResult res = await RunCliAsync(args, null, ct);
        if (!res.Succeeded)
        {
            return new FileHashResult(false, Path.GetFileName(filePath), null, null, res.StdErr ?? res.Summary);
        }

        (string? sha256, string? crc32) = SevenZipProgressParser.ParseHashOutput(res.StdOut ?? string.Empty);
        return new FileHashResult(sha256 is not null || crc32 is not null, Path.GetFileName(filePath), sha256, crc32);
    }

    public async Task<(bool Succeeded, string Content, bool Truncated, string? Error)> PreviewTextEntryAsync(
        string archivePath,
        string entryPath,
        string? password = null,
        int maxBytes = 65_536,
        CancellationToken ct = default)
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "ZiptidePreview_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            ExtractOptions opts = new(
                archivePath,
                tempDir,
                [entryPath],
                OverwriteMode.OverwriteAll,
                CreateSubfolder: false,
                Password: password);
            ArchiveOperationResult res = await ExtractAsync(opts, null, ct);
            if (!res.Succeeded)
            {
                return (false, string.Empty, false, res.BlockedByPolicyReason ?? res.StdErr ?? res.Summary);
            }

            string? extractedFile = Directory.EnumerateFiles(tempDir, "*", SearchOption.AllDirectories).FirstOrDefault();
            if (extractedFile is null)
            {
                return (false, string.Empty, false, "Could not locate extracted preview file.");
            }

            FileInfo fi = new(extractedFile);
            bool truncated = fi.Length > maxBytes;
            int toRead = (int)Math.Min(fi.Length, maxBytes);
            byte[] buf = new byte[toRead];
            await using FileStream fs = File.OpenRead(extractedFile);
            int got = await fs.ReadAsync(buf.AsMemory(0, toRead), ct);

            // Reject binary blobs containing NUL bytes
            if (buf.AsSpan(0, got).IndexOf((byte)0) >= 0)
            {
                return (false, string.Empty, false, "Binary file — extract to inspect with a dedicated viewer.");
            }

            string text = Encoding.UTF8.GetString(buf, 0, got);
            return (true, text, truncated, null);
        }
        finally
        {
            try
            {
                Directory.Delete(tempDir, recursive: true);
            }
            catch
            {
                // Ignore best-effort temp cleanup error
            }
        }
    }

    private async Task<ArchiveOperationResult> RunCliAsync(
        IReadOnlyList<string> args,
        IProgress<ArchiveOperationProgress>? progress,
        CancellationToken ct)
    {
        if (_location is null)
        {
            return new ArchiveOperationResult(false, -1, "ZiptideC.exe could not be located.");
        }

        ProcessStartInfo psi = new()
        {
            FileName = _location.ConsoleExePath,
            WorkingDirectory = _location.EngineDirectory,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };

        foreach (string arg in args)
        {
            psi.ArgumentList.Add(arg);
        }

        using Process proc = new() { StartInfo = psi };
        StringBuilder stdOut = new();
        StringBuilder stdErr = new();

        proc.Start();
        proc.StandardInput.Close();

        progress?.Report(new ArchiveOperationProgress(0, "Starting inside Ziptide sandbox…", null, true));

        Task readOutTask = ReadStreamLinesAsync(proc.StandardOutput, stdOut, progress, ct);
        Task readErrTask = ReadStreamLinesAsync(proc.StandardError, stdErr, null, ct);

        try
        {
            await proc.WaitForExitAsync(ct);
            await Task.WhenAll(readOutTask, readErrTask);
        }
        catch (OperationCanceledException)
        {
            try
            {
                if (!proc.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                }
            }
            catch
            {
                // Ignore race on exit
            }

            throw;
        }

        string outText = stdOut.ToString();
        string errText = stdErr.ToString();
        string? blockedReason = SevenZipProgressParser.ExtractPolicyBlockReason(errText)
            ?? SevenZipProgressParser.ExtractPolicyBlockReason(outText);

        bool ok = proc.ExitCode == 0 && blockedReason is null;
        string summary = ok
            ? "Completed successfully."
            : blockedReason is not null
                ? $"Blocked by Ziptide Security Policy: {blockedReason}"
                : $"Operation failed with exit code {proc.ExitCode}.";

        if (ok)
        {
            progress?.Report(new ArchiveOperationProgress(100, "Done", null, false));
        }

        return new ArchiveOperationResult(ok, proc.ExitCode, summary, blockedReason, outText, errText);
    }

    private static async Task ReadStreamLinesAsync(
        StreamReader reader,
        StringBuilder target,
        IProgress<ArchiveOperationProgress>? progress,
        CancellationToken ct)
    {
        char[] buffer = new char[4096];
        StringBuilder lineBuf = new();
        bool lastWasCr = false;
        int read;
        while ((read = await reader.ReadAsync(buffer.AsMemory(0, buffer.Length), ct)) > 0)
        {
            for (int i = 0; i < read; i++)
            {
                char ch = buffer[i];
                if (ch == '\r')
                {
                    string line = lineBuf.ToString();
                    lineBuf.Clear();
                    target.AppendLine(line);
                    if (progress is not null && line.Length > 0 && SevenZipProgressParser.TryParseProgress(line, out ArchiveOperationProgress p))
                    {
                        progress.Report(p);
                    }

                    lastWasCr = true;
                }
                else if (ch == '\n')
                {
                    if (lastWasCr)
                    {
                        lastWasCr = false;
                        continue;
                    }

                    string line = lineBuf.ToString();
                    lineBuf.Clear();
                    target.AppendLine(line);
                    if (progress is not null && line.Length > 0 && SevenZipProgressParser.TryParseProgress(line, out ArchiveOperationProgress p))
                    {
                        progress.Report(p);
                    }
                }
                else
                {
                    lastWasCr = false;
                    lineBuf.Append(ch);
                }
            }
        }

        if (lineBuf.Length > 0)
        {
            string tail = lineBuf.ToString();
            target.AppendLine(tail);
            if (progress is not null && SevenZipProgressParser.TryParseProgress(tail, out ArchiveOperationProgress p))
            {
                progress.Report(p);
            }
        }
    }
}
