using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text.Json;
using Microsoft.Win32;
using Ziptide.App.Core.ShellMenu;

namespace Ziptide.App.Interop;

/// <summary>
/// Manages Ziptide's Windows 11 top-level (Sparse / Full MSIX IExplorerCommand) and classic
/// registry (HKLM / HKCU ExplorerCommandHandler) File Explorer context menu registrations.
/// </summary>
public static class ShellMenuManager
{
    private const string ClassicShellClsidKey = @"Software\Classes\CLSID\{E7B3C914-8D2A-4F65-B1C8-3E5A90D4F217}";
    private static readonly string[] ClassicShellScopes = [@"Software\Classes\*\shell\Ziptide", @"Software\Classes\Directory\shell\Ziptide", @"Software\Classes\Drive\shell\Ziptide"];

    public static string DefaultSparseStageDirectory =>
        Path.Combine(UiPreferencesStore.AppDataDirectory, "ShellPackage");

    public static ShellMenuStatus GetStatus()
    {
        ZiptideEngineLocator.EngineLocation? engine = ZiptideEngineLocator.Locate();
        string? engineDir = engine?.EngineDirectory;
        bool shellDllFound = !string.IsNullOrWhiteSpace(engineDir) &&
                             File.Exists(Path.Combine(engineDir, "NanaZip.ShellExtension.dll"));

        return new ShellMenuStatus(
            Win11TopLevel: QueryWin11PackageStatus(),
            ClassicHklmRegistered: CheckClassicRegistered(MenuScope.Machine),
            ClassicHkcuRegistered: CheckClassicRegistered(MenuScope.User),
            DeveloperModeEnabled: CheckDeveloperModeEnabled(),
            NativeMsixPackaging: OperatingSystem.IsWindows(),
            MakeAppxPath: FindWindowsSdkTool("makeappx.exe"),
            SignToolPath: FindWindowsSdkTool("signtool.exe"),
            EngineDirectory: engineDir,
            ShellExtensionDllFound: shellDllFound);
    }

    public static Task<ShellMenuStatus> GetStatusAsync(CancellationToken ct = default) =>
        Task.Run(GetStatus, ct);

    public static Task<ShellMenuActionResult> InstallSparseMenuAsync(
        SparseInstallOptions options,
        CancellationToken ct = default) =>
        Task.Run(() => InstallSparseMenu(options), ct);

    public static ShellMenuActionResult InstallSparseMenu(SparseInstallOptions options)
    {
        string binDir = options.BinDirectory;
        string dllPath = Path.Combine(binDir, "NanaZip.ShellExtension.dll");
        if (!File.Exists(dllPath))
        {
            throw new InvalidOperationException(
                $"NanaZip.ShellExtension.dll was not found in '{binDir}'. Ensure Ziptide is installed cleanly.");
        }

        // Check if Full MSIX is already installed (no need to register a duplicate Sparse shell package).
        Win11PackageStatus currentPkg = QueryWin11PackageStatus();
        if (currentPkg.Installed && !currentPkg.IsSparsePackage)
        {
            return new ShellMenuActionResult(
                "install",
                "full-msix (already active)",
                options.DryRun,
                $"Ziptide Full MSIX ({currentPkg.PackageFullName}) already provides the Windows 11 top-level context menu.",
                ["Detected active Full MSIX package; skipped redundant Sparse MSIX registration."]);
        }

        string exeRelPath = File.Exists(Path.Combine(binDir, "App", "Ziptide.App.exe"))
            ? @"App\Ziptide.App.exe"
            : "Ziptide.exe";
        string version = WinHttpUpdateClient.CurrentAppVersion;
        string arch = WinHttpUpdateClient.CurrentArchitecture;

        return options.Mode switch
        {
            SparseSigningMode.DevMode => InstallSparseDevMode(options, version, arch, exeRelPath),
            SparseSigningMode.SelfSign or SparseSigningMode.CertThumbprint => InstallSparseSigned(options, version, arch, exeRelPath),
            _ => throw new ArgumentOutOfRangeException(nameof(options), "Unsupported sparse signing mode."),
        };
    }

    private static ShellMenuActionResult InstallSparseDevMode(
        SparseInstallOptions options,
        string version,
        string arch,
        string exeRelPath)
    {
        if (!CheckDeveloperModeEnabled())
        {
            throw new InvalidOperationException(
                "Windows Developer Mode is disabled. Enable Developer Mode in Windows Settings, or use --self-sign / --cert-thumbprint.");
        }

        List<string> steps =
        [
            $"Stage loose AppxManifest.xml + Assets in {options.StageDirectory}",
            $"Run Add-AppxPackage -Register AppxManifest.xml -ExternalLocation {options.BinDirectory}",
        ];

        if (options.DryRun)
        {
            return new ShellMenuActionResult(
                "install",
                "sparse (dev-mode)",
                DryRun: true,
                "Dry-run: would register Windows 11 top-level Ziptide context menu in Developer Mode.",
                steps);
        }

        StageLooseSparseFiles(options.StageDirectory, SparseManifestBuilder.DevPublisher, version, arch, exeRelPath);
        RemoveExistingSparsePackage();

        string manifestPath = Path.Combine(options.StageDirectory, "AppxManifest.xml");
        RunPowerShellChecked(
            $"Add-AppxPackage -Register {PsSingleQuote(manifestPath)} -ExternalLocation {PsSingleQuote(options.BinDirectory)}");
        NotifyExplorerAssocChanged();

        return new ShellMenuActionResult(
            "install",
            "sparse (dev-mode)",
            DryRun: false,
            "Registered Windows 11 top-level Ziptide context menu (Sparse Developer Mode).",
            steps);
    }

    private static ShellMenuActionResult InstallSparseSigned(
        SparseInstallOptions options,
        string version,
        string arch,
        string exeRelPath)
    {
        List<string> steps = [];
        string publisher;
        string sha1Thumbprint;
        string modeLabel;

        if (options.Mode == SparseSigningMode.CertThumbprint)
        {
            if (string.IsNullOrWhiteSpace(options.CertThumbprint))
            {
                throw new InvalidOperationException("Provide a certificate thumbprint (--cert-thumbprint <hex>).");
            }

            (publisher, sha1Thumbprint) = ResolveCertSubjectAndSha1(options.CertThumbprint);
            modeLabel = "sparse (byoc-cert)";
        }
        else
        {
            steps.Add($"Ensure local self-signed Code Signing cert ({SparseManifestBuilder.SelfSignSubject}) exists in CurrentUser\\My");
            steps.Add("Ensure public certificate (.cer) is trusted in LocalMachine\\TrustedPeople (UAC prompt once if not elevated)");
            modeLabel = "sparse (self-sign)";

            if (options.DryRun)
            {
                steps.Add("Pack Ziptide-Sparse.msix natively via built-in Windows AppxPackaging.dll (zero Windows SDK)");
                steps.Add("Sign Ziptide-Sparse.msix natively via built-in Windows SignerSignEx2 + AppxSip.dll");
                steps.Add($"Register signed sparse package with -ExternalLocation {options.BinDirectory}");
                return new ShellMenuActionResult(
                    "install",
                    modeLabel,
                    DryRun: true,
                    "Dry-run: would create/reuse local self-signed cert, trust public .cer, pack, sign, and register sparse MSIX (zero Windows SDK).",
                    steps);
            }

            (publisher, sha1Thumbprint) = EnsureLocalSelfSignedCert();
        }

        string msixPath = Path.Combine(options.StageDirectory, "Ziptide-Sparse.msix");
        steps.Add($"Pack {msixPath} natively via built-in Windows AppxPackaging.dll (Publisher={publisher}, Arch={arch})");
        steps.Add($"Sign natively with SHA-256 via SignerSignEx2 + AppxSip.dll (thumbprint {sha1Thumbprint})");
        steps.Add($"Register Add-AppxPackage -Path {msixPath} -ExternalLocation {options.BinDirectory}");

        if (options.DryRun)
        {
            return new ShellMenuActionResult(
                "install",
                modeLabel,
                DryRun: true,
                "Dry-run: would pack, sign, and register Windows 11 sparse MSIX natively (zero Windows SDK).",
                steps);
        }

        Directory.CreateDirectory(options.StageDirectory);

        if (options.Mode == SparseSigningMode.SelfSign)
        {
            string cerPath = Path.Combine(options.StageDirectory, "Ziptide-Local-Shell.cer");
            EnsureSelfSignedCertTrusted(sha1Thumbprint, cerPath);
        }

        string manifestXml = SparseManifestBuilder.RenderSparseAppxManifest(publisher, version, arch, exeRelPath);
        NativeMsixPackager.PackSparseMsixNative(msixPath, manifestXml, LoadEmbeddedMsixAssets());
        NativeMsixPackager.SignMsixNative(msixPath, sha1Thumbprint);

        RemoveExistingSparsePackage();
        try
        {
            RunPowerShellChecked(
                $"Add-AppxPackage -Path {PsSingleQuote(msixPath)} -ExternalLocation {PsSingleQuote(options.BinDirectory)}");
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException(
                $"{ex.Message}\nHint: Ensure the signing certificate ({sha1Thumbprint}) is trusted in LocalMachine\\TrustedPeople or LocalMachine\\Root.",
                ex);
        }

        NotifyExplorerAssocChanged();

        return new ShellMenuActionResult(
            "install",
            modeLabel,
            DryRun: false,
            "Registered signed Windows 11 top-level Ziptide context menu.",
            steps);
    }

    public static ShellMenuActionResult InstallClassicMenu(MenuScope scope, string binDirectory, bool dryRun)
    {
        string dllPath = Path.Combine(binDirectory, "NanaZip.ShellExtension.dll");
        if (!File.Exists(dllPath))
        {
            throw new InvalidOperationException($"NanaZip.ShellExtension.dll not found in '{binDirectory}'.");
        }

        string hiveLabel = scope == MenuScope.Machine ? "HKLM" : "HKCU";
        List<string> steps =
        [
            $"Register COM CLSID {hiveLabel}\\{ClassicShellClsidKey} -> {dllPath}",
            $"Register ExplorerCommandHandler under {hiveLabel}\\Software\\Classes\\*\\shell\\Ziptide, Directory, and Drive",
        ];

        if (dryRun)
        {
            return new ShellMenuActionResult(
                "install",
                $"classic ({hiveLabel})",
                DryRun: true,
                $"Dry-run: would register classic Ziptide IExplorerCommand context menu in {hiveLabel}.",
                steps);
        }

        RegistryKey root = scope == MenuScope.Machine ? Registry.LocalMachine : Registry.CurrentUser;
        using (RegistryKey clsidKey = root.CreateSubKey(ClassicShellClsidKey, writable: true))
        {
            clsidKey.SetValue(string.Empty, "Ziptide Shell Extension", RegistryValueKind.String);
            using RegistryKey inproc = clsidKey.CreateSubKey("InprocServer32", writable: true);
            inproc.SetValue(string.Empty, dllPath, RegistryValueKind.String);
            inproc.SetValue("ThreadingModel", "Apartment", RegistryValueKind.String);
        }

        foreach (string subKey in ClassicShellScopes)
        {
            using RegistryKey verbKey = root.CreateSubKey(subKey, writable: true);
            verbKey.SetValue("ExplorerCommandHandler", SparseManifestBuilder.ClassicShellClsid, RegistryValueKind.String);
        }

        NotifyExplorerAssocChanged();

        return new ShellMenuActionResult(
            "install",
            $"classic ({hiveLabel})",
            DryRun: false,
            $"Registered classic cascading Ziptide context menu in {hiveLabel}.",
            steps);
    }

    public static Task<ShellMenuActionResult> UninstallShellMenuAsync(
        bool removeSparse,
        bool removeClassic,
        MenuScope scope,
        bool dryRun,
        CancellationToken ct = default) =>
        Task.Run(() => UninstallShellMenu(removeSparse, removeClassic, scope, dryRun), ct);

    public static ShellMenuActionResult UninstallShellMenu(
        bool removeSparse,
        bool removeClassic,
        MenuScope scope,
        bool dryRun)
    {
        List<string> steps = [];
        if (removeSparse)
        {
            steps.Add($"Remove Sparse AppxPackage '{SparseManifestBuilder.SparsePackageName}' if installed");
        }

        if (removeClassic)
        {
            string hiveLabel = scope == MenuScope.Machine ? "HKLM" : "HKCU";
            steps.Add($"Delete classic registry keys under {hiveLabel}\\Software\\Classes\\...\\shell\\Ziptide and CLSID");
        }

        if (dryRun)
        {
            return new ShellMenuActionResult(
                "uninstall",
                "selected",
                DryRun: true,
                "Dry-run: would remove selected Ziptide context menu registrations.",
                steps);
        }

        if (removeSparse)
        {
            RemoveExistingSparsePackage();
        }

        if (removeClassic)
        {
            RegistryKey root = scope == MenuScope.Machine ? Registry.LocalMachine : Registry.CurrentUser;
            foreach (string subKey in ClassicShellScopes)
            {
                root.DeleteSubKeyTree(subKey, throwOnMissingSubKey: false);
            }

            root.DeleteSubKeyTree(ClassicShellClsidKey, throwOnMissingSubKey: false);
        }

        NotifyExplorerAssocChanged();

        return new ShellMenuActionResult(
            "uninstall",
            "selected",
            DryRun: false,
            "Removed selected Ziptide context menu registrations.",
            steps);
    }

    public static IReadOnlyList<(string PackageRelativePath, string ContentType, byte[] Bytes)> LoadEmbeddedMsixAssets()
    {
        Assembly asm = typeof(ShellMenuManager).Assembly;
        return
        [
            (@"Assets\StoreLogo.png", "image/png", ReadEmbeddedResource(asm, "Ziptide.Assets.StoreLogo.png")),
            (@"Assets\Square44x44Logo.png", "image/png", ReadEmbeddedResource(asm, "Ziptide.Assets.Square44x44Logo.png")),
            (@"Assets\Square150x150Logo.png", "image/png", ReadEmbeddedResource(asm, "Ziptide.Assets.Square150x150Logo.png")),
        ];
    }

    private static byte[] ReadEmbeddedResource(Assembly asm, string resourceName)
    {
        using Stream stream = asm.GetManifestResourceStream(resourceName)
            ?? throw new InvalidOperationException($"Embedded asset '{resourceName}' missing from Ziptide.App.Interop.");
        using MemoryStream ms = new();
        stream.CopyTo(ms);
        return ms.ToArray();
    }

    private static void StageLooseSparseFiles(
        string stageDir,
        string publisher,
        string version,
        string arch,
        string exeRelPath)
    {
        string assetsDir = Path.Combine(stageDir, "Assets");
        Directory.CreateDirectory(assetsDir);

        foreach ((string relPath, _, byte[] bytes) in LoadEmbeddedMsixAssets())
        {
            string fullTarget = Path.Combine(stageDir, relPath);
            string? dir = Path.GetDirectoryName(fullTarget);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            File.WriteAllBytes(fullTarget, bytes);
        }

        string manifest = SparseManifestBuilder.RenderSparseAppxManifest(publisher, version, arch, exeRelPath);
        File.WriteAllText(Path.Combine(stageDir, "AppxManifest.xml"), manifest, new System.Text.UTF8Encoding(false));
    }

    private static Win11PackageStatus QueryWin11PackageStatus()
    {
        // Check Sparse package first, then Full Stable / Preview MSIX packages.
        string[] namesToCheck = [SparseManifestBuilder.SparsePackageName, .. SparseManifestBuilder.FullMsixPackageNames];
        string namesLiteral = string.Join(", ", namesToCheck.Select(PsSingleQuote));
        string script =
            $"$names = @({namesLiteral}); " +
            "foreach ($n in $names) { " +
            "  $p = Get-AppxPackage -Name $n -ErrorAction SilentlyContinue | Select-Object -First 1; " +
            "  if ($p) { @{ name=$p.Name; full=$p.PackageFullName; loc=$p.InstallLocation; sig=[string]$p.SignatureKind; dev=[bool]$p.IsDevelopmentMode } | ConvertTo-Json -Compress; break } " +
            "}";

        try
        {
            string output = RunPowerShellOutput(script).Trim();
            if (!string.IsNullOrEmpty(output))
            {
                using JsonDocument doc = JsonDocument.Parse(output);
                JsonElement root = doc.RootElement;
                string? pkgName = root.TryGetProperty("name", out JsonElement n) ? n.GetString() : null;
                string? full = root.TryGetProperty("full", out JsonElement f) ? f.GetString() : null;
                string? loc = root.TryGetProperty("loc", out JsonElement l) ? l.GetString() : null;
                string? sig = root.TryGetProperty("sig", out JsonElement s) ? s.GetString() : null;
                bool dev = root.TryGetProperty("dev", out JsonElement d) && d.ValueKind == JsonValueKind.True;
                bool isSparse = string.Equals(pkgName, SparseManifestBuilder.SparsePackageName, StringComparison.OrdinalIgnoreCase);

                return new Win11PackageStatus(true, pkgName, full, loc, sig, dev, isSparse);
            }
        }
        catch
        {
            // Non-fatal probe failure
        }

        return new Win11PackageStatus(false, null, null, null, null, false, false);
    }

    private static void RemoveExistingSparsePackage()
    {
        string script =
            $"Get-AppxPackage -Name {PsSingleQuote(SparseManifestBuilder.SparsePackageName)} -ErrorAction SilentlyContinue | " +
            "Remove-AppxPackage -ErrorAction SilentlyContinue";
        try
        {
            RunPowerShellOutput(script);
        }
        catch
        {
            // Best-effort cleanup
        }
    }

    private static (string Subject, string Sha1) ResolveCertSubjectAndSha1(string rawThumbprint)
    {
        string clean = SparseManifestBuilder.NormalizeThumbprint(rawThumbprint);
        string script =
            $"$t = '{clean}'; " +
            "$c = Get-ChildItem Cert:\\CurrentUser\\My, Cert:\\LocalMachine\\My -ErrorAction SilentlyContinue | " +
            "Where-Object { $_.HasPrivateKey -and ($_.Thumbprint -eq $t -or ([BitConverter]::ToString($_.GetCertHash([System.Security.Cryptography.HashAlgorithmName]::SHA256)) -replace '-','') -eq $t) } | " +
            "Select-Object -First 1; " +
            "if (-not $c) { throw 'Signing certificate with private key not found in CurrentUser\\My or LocalMachine\\My.' }; " +
            "@{ subject=$c.Subject; sha1=$c.Thumbprint } | ConvertTo-Json -Compress";

        string output = RunPowerShellChecked(script).Trim();
        using JsonDocument doc = JsonDocument.Parse(output);
        string subject = doc.RootElement.GetProperty("subject").GetString()
            ?? throw new InvalidOperationException("Certificate missing Subject.");
        string sha1 = doc.RootElement.GetProperty("sha1").GetString()
            ?? throw new InvalidOperationException("Certificate missing Thumbprint.");
        return (subject, sha1);
    }

    private static (string Subject, string Sha1) EnsureLocalSelfSignedCert()
    {
        string script =
            $"$subj = {PsSingleQuote(SparseManifestBuilder.SelfSignSubject)}; " +
            "$c = Get-ChildItem Cert:\\CurrentUser\\My -ErrorAction SilentlyContinue | " +
            "Where-Object { $_.Subject -eq $subj -and $_.HasPrivateKey } | Sort-Object NotAfter -Descending | Select-Object -First 1; " +
            "if (-not $c) { " +
            "  $c = New-SelfSignedCertificate -Type Custom -Subject $subj -KeyUsage DigitalSignature " +
            "    -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.3', '2.5.29.19={text}') " +
            "    -CertStoreLocation Cert:\\CurrentUser\\My -FriendlyName 'Ziptide Local Shell Signing' " +
            "}; " +
            "@{ subject=$c.Subject; sha1=$c.Thumbprint } | ConvertTo-Json -Compress";

        string output = RunPowerShellChecked(script).Trim();
        using JsonDocument doc = JsonDocument.Parse(output);
        string subject = doc.RootElement.GetProperty("subject").GetString()
            ?? throw new InvalidOperationException("Self-signed cert missing Subject.");
        string sha1 = doc.RootElement.GetProperty("sha1").GetString()
            ?? throw new InvalidOperationException("Self-signed cert missing Thumbprint.");
        return (subject, sha1);
    }

    private static void EnsureSelfSignedCertTrusted(string sha1Thumbprint, string cerPath)
    {
        string clean = SparseManifestBuilder.NormalizeThumbprint(sha1Thumbprint);
        string cerQuoted = PsSingleQuote(cerPath);
        string script =
            $"$t = '{clean}'; " +
            "$already = (Test-Path ('Cert:\\LocalMachine\\TrustedPeople\\' + $t)); " +
            "if ($already) { 'TRUSTED'; exit 0 }; " +
            "$c = Get-Item ('Cert:\\CurrentUser\\My\\' + $t) -ErrorAction Stop; " +
            $"Export-Certificate -Cert $c -FilePath {cerQuoted} -Force | Out-Null; " +
            "$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator); " +
            "if ($isAdmin) { " +
            $"  Import-Certificate -FilePath {cerQuoted} -CertStoreLocation Cert:\\LocalMachine\\TrustedPeople | Out-Null; 'TRUSTED' " +
            "} else { " +
            $"  $impCmd = \"Import-Certificate -FilePath ''\" + {cerQuoted}.Trim(\"'\") + \"'' -CertStoreLocation Cert:\\LocalMachine\\TrustedPeople | Out-Null\"; " +
            "  $p = Start-Process powershell.exe -Verb RunAs -WindowStyle Hidden -Wait -PassThru -ArgumentList @('-NoProfile','-NonInteractive','-Command', $impCmd); " +
            "  if ($p.ExitCode -ne 0 -or -not (Test-Path ('Cert:\\LocalMachine\\TrustedPeople\\' + $t))) { " +
            "    throw 'Administrator approval is required once to trust the local self-signed certificate in LocalMachine\\TrustedPeople.' " +
            "  }; 'TRUSTED' " +
            "}";

        _ = RunPowerShellChecked(script);
    }

    private static bool CheckClassicRegistered(MenuScope scope)
    {
        try
        {
            RegistryKey root = scope == MenuScope.Machine ? Registry.LocalMachine : Registry.CurrentUser;
            using RegistryKey? key = root.OpenSubKey(ClassicShellScopes[0], writable: false);
            return key is not null;
        }
        catch
        {
            return false;
        }
    }

    private static bool CheckDeveloperModeEnabled()
    {
        try
        {
            using RegistryKey? key = Registry.LocalMachine.OpenSubKey(
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock",
                writable: false);
            return key?.GetValue("AllowDevelopmentWithoutDevLicense") is int val && val != 0;
        }
        catch
        {
            return false;
        }
    }

    public static string? FindWindowsSdkTool(string exeName)
    {
        string kitsBin = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            "Windows Kits",
            "10",
            "bin");
        if (!Directory.Exists(kitsBin))
        {
            return null;
        }

        foreach (string verDir in Directory.EnumerateDirectories(kitsBin).OrderByDescending(static p => p, StringComparer.OrdinalIgnoreCase))
        {
            string candidate = Path.Combine(verDir, "x64", exeName);
            if (File.Exists(candidate))
            {
                return candidate;
            }
        }

        return null;
    }

    private static string PsSingleQuote(string value) => "'" + value.Replace("'", "''", StringComparison.Ordinal) + "'";

    private static string RunPowerShellOutput(string script)
    {
        string psExe = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
        ProcessStartInfo psi = new()
        {
            FileName = File.Exists(psExe) ? psExe : "powershell.exe",
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        psi.ArgumentList.Add("-NoProfile");
        psi.ArgumentList.Add("-NonInteractive");
        psi.ArgumentList.Add("-ExecutionPolicy");
        psi.ArgumentList.Add("Bypass");
        psi.ArgumentList.Add("-Command");
        psi.ArgumentList.Add(script);

        using Process proc = Process.Start(psi)
            ?? throw new InvalidOperationException("Failed to launch Windows PowerShell.");
        string stdout = proc.StandardOutput.ReadToEnd();
        _ = proc.StandardError.ReadToEnd();
        proc.WaitForExit(30_000);
        return stdout;
    }

    private static string RunPowerShellChecked(string script)
    {
        string psExe = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
        ProcessStartInfo psi = new()
        {
            FileName = File.Exists(psExe) ? psExe : "powershell.exe",
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        psi.ArgumentList.Add("-NoProfile");
        psi.ArgumentList.Add("-NonInteractive");
        psi.ArgumentList.Add("-ExecutionPolicy");
        psi.ArgumentList.Add("Bypass");
        psi.ArgumentList.Add("-Command");
        psi.ArgumentList.Add(script);

        using Process proc = Process.Start(psi)
            ?? throw new InvalidOperationException("Failed to launch Windows PowerShell.");
        string stdout = proc.StandardOutput.ReadToEnd();
        string stderr = proc.StandardError.ReadToEnd();
        if (!proc.WaitForExit(60_000))
        {
            try { proc.Kill(entireProcessTree: true); } catch { }
            throw new TimeoutException("PowerShell shell-menu step timed out after 60s.");
        }

        if (proc.ExitCode != 0)
        {
            string msg = string.IsNullOrWhiteSpace(stderr) ? stdout.Trim() : stderr.Trim();
            throw new InvalidOperationException(string.IsNullOrWhiteSpace(msg)
                ? $"PowerShell exited with code {proc.ExitCode}."
                : msg);
        }

        return stdout;
    }

    private static void NotifyExplorerAssocChanged()
    {
        SHChangeNotify(0x08000000, 0x0000, IntPtr.Zero, IntPtr.Zero);
    }

    [DllImport("shell32.dll")]
    private static extern void SHChangeNotify(int wEventId, uint uFlags, IntPtr dwItem1, IntPtr dwItem2);
}
