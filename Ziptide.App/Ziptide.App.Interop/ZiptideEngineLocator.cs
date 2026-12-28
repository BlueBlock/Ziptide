namespace Ziptide.App.Interop;

/// <summary>
/// Locates Ziptide's native console executable (ZiptideC.exe / NanaZip.Universal.Console.exe)
/// and companion LPAC broker + Rust codecs directory across MSI, MSIX, portable, and repo dev layouts.
/// </summary>
public static class ZiptideEngineLocator
{
    public sealed record EngineLocation(string ConsoleExePath, string EngineDirectory);

    public static EngineLocation? Locate()
    {
        string baseDir = AppContext.BaseDirectory;
        string arch = Environment.Is64BitProcess
            ? (System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.Arm64 ? "ARM64" : "x64")
            : "x64";

        List<string> candidateDirs =
        [
            baseDir,
            Path.Combine(baseDir, "Engine"),
            Path.GetFullPath(Path.Combine(baseDir, "..")),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Ziptide"),
        ];

        // Walk up to locate repo Output\Binaries\Release\<arch> during local development
        DirectoryInfo? dir = new(baseDir);
        for (int depth = 0; depth < 8 && dir is not null; depth++)
        {
            string repoRelease = Path.Combine(dir.FullName, "Output", "Binaries", "Release", arch);
            if (Directory.Exists(repoRelease))
            {
                candidateDirs.Add(repoRelease);
                break;
            }

            dir = dir.Parent;
        }

        foreach (string candidate in candidateDirs)
        {
            if (string.IsNullOrWhiteSpace(candidate) || !Directory.Exists(candidate))
            {
                continue;
            }

            string ziptideC = Path.Combine(candidate, "ZiptideC.exe");
            if (File.Exists(ziptideC))
            {
                return new EngineLocation(ziptideC, candidate);
            }

            string nanaC = Path.Combine(candidate, "NanaZip.Universal.Console.exe");
            if (File.Exists(nanaC))
            {
                return new EngineLocation(nanaC, candidate);
            }
        }

        return null;
    }
}
