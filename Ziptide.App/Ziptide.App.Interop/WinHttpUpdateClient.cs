using System.Diagnostics;
using System.Globalization;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Ziptide.App.Core.Updates;

namespace Ziptide.App.Interop;

/// <summary>
/// Privacy-respecting update check and opt-in SHA-256 verified MSI updater via native Windows
/// WinHTTP and Windows CNG (IncrementalHash / bcrypt.dll) — zero extra HTTP/crypto packages.
///
/// - Honors OS proxy settings (WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY) and Windows Trusted Root CAs
///   so corporate proxies and internal ADCS UpdateFeedUrl endpoints work out of the box.
/// - Blocks HTTPS -> HTTP redirect downgrades explicitly.
/// - Sends zero telemetry, machine IDs, or archive metadata (only User-Agent: Ziptide/&lt;ver&gt;).
/// - Caches checks for 24h in %LOCALAPPDATA%\BlueBlock\Ziptide\update-cache.json.
/// - Never touches archive/sandbox/codec binaries; used strictly by Ziptide.App and ZiptideCtl.
/// </summary>
public static class WinHttpUpdateClient
{
    private const int MaxResponseBytes = 256 * 1024;
    private const long MaxMsiBytes = 128L * 1024 * 1024;

    private static readonly JsonSerializerOptions CacheJsonOpts = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
    };

    public static string CurrentAppVersion
    {
        get
        {
            Assembly asm = typeof(WinHttpUpdateClient).Assembly;
            string? info = asm.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
            if (!string.IsNullOrWhiteSpace(info))
            {
                int plus = info.IndexOf('+');
                string clean = plus >= 0 ? info[..plus] : info;
                if (UpdateFeedParser.ParseSemVer(clean) is not null)
                {
                    return UpdateFeedParser.NormalizeVersion(clean);
                }
            }

            Version? ver = asm.GetName().Version;
            return ver is not null ? $"{ver.Major}.{ver.Minor}.{Math.Max(0, ver.Build)}" : "1.0.0";
        }
    }

    public static string CurrentArchitecture =>
        RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? "arm64" : "x64";

    public static string UpdateCacheFilePath =>
        Path.Combine(UiPreferencesStore.AppDataDirectory, "update-cache.json");

    public static string UpdatesStagingDirectory =>
        Path.Combine(UiPreferencesStore.AppDataDirectory, "updates");

    public static bool IsRunningFromWindowsApps()
    {
        string? exe = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(exe))
        {
            exe = AppContext.BaseDirectory;
        }

        return exe.Contains(@"\WindowsApps\", StringComparison.OrdinalIgnoreCase) ||
               exe.Contains("/WindowsApps/", StringComparison.OrdinalIgnoreCase);
    }

    public static Task<UpdateCheckResult> CheckForUpdatesAsync(
        UpdatePolicySettings policy,
        bool forceRefresh,
        CancellationToken ct = default) =>
        Task.Run(() => CheckForUpdates(policy, CurrentAppVersion, CurrentArchitecture, forceRefresh), ct);

    public static UpdateCheckResult CheckForUpdates(
        UpdatePolicySettings policy,
        string currentVersion,
        string architecture,
        bool forceRefresh)
    {
        long nowUnixS = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        (string feedUrl, bool isCustomFeed) = UpdateFeedParser.ResolveFeedUrl(policy.UpdateFeedUrl);

        if (policy.DisableUpdateCheck)
        {
            return UpdateCheckResult.Disabled(currentVersion, feedUrl, isCustomFeed, architecture, nowUnixS);
        }

        if (!UpdateFeedParser.TryValidateHttpUrl(feedUrl, isCustomFeed, out ParsedHttpUrl? parsedFeed, out string? urlErr) ||
            parsedFeed is null)
        {
            return UpdateCheckResult.FromError(
                currentVersion,
                feedUrl,
                isCustomFeed,
                architecture,
                nowUnixS,
                $"Invalid update feed URL: {urlErr}");
        }

        if (!forceRefresh)
        {
            UpdateCheckCache? cached = LoadCache();
            if (cached is not null && cached.IsFresh(nowUnixS, feedUrl, currentVersion, architecture))
            {
                return ApplySelfUpdateCapability(cached.ToResult(isCustomFeed), policy);
            }
        }

        string body;
        try
        {
            body = WinHttpGetString(parsedFeed, currentVersion, acceptJson: true);
        }
        catch (Exception ex)
        {
            return UpdateCheckResult.FromError(currentVersion, feedUrl, isCustomFeed, architecture, nowUnixS, ex.Message);
        }

        if (!UpdateFeedParser.TryParseUpdateFeedJson(
                body,
                feedUrl,
                isCustomFeed,
                currentVersion,
                architecture,
                nowUnixS,
                out UpdateCheckResult? parsedResult,
                out UpdateCheckCache? newCache,
                out string? parseErr) ||
            parsedResult is null ||
            newCache is null)
        {
            return UpdateCheckResult.FromError(
                currentVersion,
                feedUrl,
                isCustomFeed,
                architecture,
                nowUnixS,
                parseErr ?? "Failed to parse update feed.");
        }

        SaveCache(newCache);
        return ApplySelfUpdateCapability(parsedResult, policy);
    }

    public static Task<InstallUpdateResult> InstallUpdateAsync(
        UpdatePolicySettings policy,
        bool dryRun,
        string? relaunchAppPath = null,
        string? relaunchArchivePath = null,
        CancellationToken ct = default) =>
        Task.Run(() => InstallUpdate(
            policy,
            CurrentAppVersion,
            CurrentArchitecture,
            dryRun,
            relaunchAppPath,
            relaunchArchivePath), ct);

    public static InstallUpdateResult InstallUpdate(
        UpdatePolicySettings policy,
        string currentVersion,
        string architecture,
        bool dryRun,
        string? relaunchAppPath = null,
        string? relaunchArchivePath = null)
    {
        if (policy.DisableUpdateCheck)
        {
            throw new InvalidOperationException(
                "Blocked by Group Policy (DisableUpdateCheck=1): update checks and installs are disabled.");
        }

        if (policy.DisableSelfUpdate)
        {
            throw new InvalidOperationException(
                "Blocked by Group Policy (DisableSelfUpdate=1): in-app and CLI MSI downloads are disabled.");
        }

        if (IsRunningFromWindowsApps())
        {
            throw new InvalidOperationException(
                "Ziptide is running as a Full MSIX / WindowsApps package; update it via Intune, DISM, or your signed MSIX deployment.");
        }

        UpdateCheckResult check = CheckForUpdates(policy, currentVersion, architecture, forceRefresh: true);
        if (check.Status is UpdateStatusKind.DisabledByPolicy or UpdateStatusKind.Error)
        {
            throw new InvalidOperationException(check.Error ?? "Unable to reach update feed.");
        }

        if (check.Status == UpdateStatusKind.UpToDate)
        {
            string latest = check.LatestVersion ?? check.CurrentVersion;
            return new InstallUpdateResult(
                check.CurrentVersion,
                latest,
                check.MsiAssetName ?? string.Empty,
                check.MsiDownloadUrl ?? string.Empty,
                null,
                null,
                check.MsiSha256 ?? string.Empty,
                dryRun,
                false,
                $"Ziptide v{check.CurrentVersion} is already up to date (latest: v{latest}).");
        }

        if (!check.SelfUpdateSupported)
        {
            throw new InvalidOperationException(
                check.SelfUpdateDisabledReason ??
                $"This release feed does not provide a SHA-256 verified {architecture} MSI installer.");
        }

        string targetVersion = check.LatestVersion
            ?? throw new InvalidOperationException("Update feed did not report a target version.");
        string msiUrl = check.MsiDownloadUrl
            ?? throw new InvalidOperationException($"Update feed did not include a {architecture} MSI download URL.");
        string rawName = check.MsiAssetName
            ?? throw new InvalidOperationException("Update feed did not include a valid MSI filename.");
        string assetName = UpdateFeedParser.SanitizeMsiFilename(rawName)
            ?? throw new InvalidOperationException($"Refused unsafe MSI filename '{rawName}'.");

        if (!UpdateFeedParser.TryValidateDownloadUrl(msiUrl, check.FeedUrl, check.IsCustomFeed, out ParsedHttpUrl? parsedMsi, out string? dlErr) ||
            parsedMsi is null)
        {
            throw new InvalidOperationException(dlErr ?? "Refused untrusted MSI download URL.");
        }

        string expectedSha256 = ResolveExpectedSha256(check, assetName, currentVersion);

        if (dryRun)
        {
            return new InstallUpdateResult(
                check.CurrentVersion,
                targetVersion,
                assetName,
                msiUrl,
                null,
                null,
                expectedSha256,
                true,
                false,
                $"Dry run: ready to download and verify v{targetVersion} ({assetName}) before launching msiexec.");
        }

        Directory.CreateDirectory(UpdatesStagingDirectory);
        string tmpPath = Path.Combine(UpdatesStagingDirectory, assetName + ".download");
        string finalPath = Path.Combine(UpdatesStagingDirectory, assetName);
        TryDeleteFile(tmpPath);

        string computedSha256;
        try
        {
            computedSha256 = WinHttpDownloadAndSha256(parsedMsi, currentVersion, tmpPath);
        }
        catch
        {
            TryDeleteFile(tmpPath);
            throw;
        }

        if (!string.Equals(computedSha256, expectedSha256, StringComparison.OrdinalIgnoreCase))
        {
            TryDeleteFile(tmpPath);
            throw new InvalidOperationException(
                $"SHA-256 verification failed for {assetName} (expected {expectedSha256}, got {computedSha256}). Refused to run installer.");
        }

        TryDeleteFile(finalPath);
        File.Move(tmpPath, finalPath, overwrite: true);
        CleanupOldMsiFiles(UpdatesStagingDirectory, assetName);

        string logPath = Path.Combine(UpdatesStagingDirectory, "msi-upgrade.log");
        string msiexecPath = Path.Combine(Environment.SystemDirectory, "msiexec.exe");

        bool willRelaunch = !string.IsNullOrWhiteSpace(relaunchAppPath) && File.Exists(relaunchAppPath);
        if (willRelaunch)
        {
            string psPath = Path.Combine(
                Environment.SystemDirectory,
                "WindowsPowerShell",
                "v1.0",
                "powershell.exe");

            if (File.Exists(psPath))
            {
                ProcessStartInfo helperPsi = new()
                {
                    FileName = psPath,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                };
                helperPsi.ArgumentList.Add("-NoProfile");
                helperPsi.ArgumentList.Add("-NonInteractive");
                helperPsi.ArgumentList.Add("-WindowStyle");
                helperPsi.ArgumentList.Add("Hidden");
                helperPsi.ArgumentList.Add("-ExecutionPolicy");
                helperPsi.ArgumentList.Add("Bypass");
                helperPsi.ArgumentList.Add("-Command");
                helperPsi.ArgumentList.Add(UpdateRelaunchHelper.PostInstallRelaunchScript);

                helperPsi.Environment["ZIPTIDE_WAIT_PID"] = Environment.ProcessId.ToString(CultureInfo.InvariantCulture);
                helperPsi.Environment["ZIPTIDE_MSIEXEC"] = msiexecPath;
                helperPsi.Environment["ZIPTIDE_MSI_ARGS"] = UpdateRelaunchHelper.BuildMsiExecArgumentString(finalPath, logPath);
                helperPsi.Environment["ZIPTIDE_APP_EXE"] = relaunchAppPath!;
                string relaunchArgs = UpdateRelaunchHelper.BuildRestartManagerCommandLine(relaunchArchivePath);
                if (!string.IsNullOrWhiteSpace(relaunchArchivePath) && !string.IsNullOrEmpty(relaunchArgs))
                {
                    helperPsi.Environment["ZIPTIDE_OPEN_ARCHIVE"] = relaunchArchivePath;
                    helperPsi.Environment["ZIPTIDE_RELAUNCH_ARGS"] = relaunchArgs;
                }
                else
                {
                    helperPsi.Environment.Remove("ZIPTIDE_OPEN_ARCHIVE");
                    helperPsi.Environment.Remove("ZIPTIDE_RELAUNCH_ARGS");
                }

                Process.Start(helperPsi);

                return new InstallUpdateResult(
                    check.CurrentVersion,
                    targetVersion,
                    assetName,
                    msiUrl,
                    finalPath,
                    logPath,
                    computedSha256,
                    false,
                    true,
                    $"SHA-256 verified ({computedSha256[..12]}…). Launching Windows Installer for v{targetVersion} — Ziptide will close now and reopen automatically when finished.");
            }
        }

        ProcessStartInfo psi = new()
        {
            FileName = msiexecPath,
            UseShellExecute = false,
        };
        psi.ArgumentList.Add("/i");
        psi.ArgumentList.Add(finalPath);
        psi.ArgumentList.Add("/qb");
        psi.ArgumentList.Add("/norestart");
        psi.ArgumentList.Add("/L*v");
        psi.ArgumentList.Add(logPath);

        Process.Start(psi);

        return new InstallUpdateResult(
            check.CurrentVersion,
            targetVersion,
            assetName,
            msiUrl,
            finalPath,
            logPath,
            computedSha256,
            false,
            true,
            $"SHA-256 verified ({computedSha256[..12]}…). Launched Windows Installer for v{targetVersion} — exiting Ziptide so files can update cleanly.");
    }

    public static void OpenReleaseUrl(string url, UpdatePolicySettings policy)
    {
        (string feedUrl, bool isCustomFeed) = UpdateFeedParser.ResolveFeedUrl(policy.UpdateFeedUrl);
        if (!UpdateFeedParser.TryValidateReleaseUrl(url, feedUrl, isCustomFeed, out string? safeUrl, out string? err) ||
            safeUrl is null)
        {
            throw new InvalidOperationException(err ?? "Refused unsafe release URL.");
        }

        Process.Start(new ProcessStartInfo
        {
            FileName = safeUrl,
            UseShellExecute = true,
        });
    }

    public static UpdateCheckResult ApplySelfUpdateCapability(UpdateCheckResult result, UpdatePolicySettings policy)
    {
        if (policy.DisableUpdateCheck)
        {
            return result with
            {
                SelfUpdateSupported = false,
                SelfUpdateDisabledReason = "Disabled by Group Policy (DisableUpdateCheck=1).",
            };
        }

        if (policy.DisableSelfUpdate)
        {
            return result with
            {
                SelfUpdateSupported = false,
                SelfUpdateDisabledReason = "In-app installer downloads are disabled by Group Policy (DisableSelfUpdate=1).",
            };
        }

        if (IsRunningFromWindowsApps())
        {
            return result with
            {
                SelfUpdateSupported = false,
                SelfUpdateDisabledReason = "Managed by Full MSIX / WindowsApps deployment.",
            };
        }

        if (!result.HasVerifiedMsiSource)
        {
            return result with
            {
                SelfUpdateSupported = false,
                SelfUpdateDisabledReason = $"Update feed did not include both a {result.Architecture} MSI installer and a SHA-256 checksum.",
            };
        }

        return result with
        {
            SelfUpdateSupported = true,
            SelfUpdateDisabledReason = null,
        };
    }

    private static string ResolveExpectedSha256(UpdateCheckResult check, string assetName, string currentVersion)
    {
        if (!string.IsNullOrWhiteSpace(check.MsiSha256))
        {
            return check.MsiSha256;
        }

        string sumsUrl = check.Sha256SumsUrl
            ?? throw new InvalidOperationException("No SHA-256 checksum or SHA256SUMS.txt asset available for verification.");

        if (!UpdateFeedParser.TryValidateDownloadUrl(sumsUrl, check.FeedUrl, check.IsCustomFeed, out ParsedHttpUrl? parsedSums, out string? err) ||
            parsedSums is null)
        {
            throw new InvalidOperationException(err ?? "Refused untrusted SHA256SUMS download URL.");
        }

        string sumsText = WinHttpGetString(parsedSums, currentVersion, acceptJson: false);
        return UpdateFeedParser.ParseSha256SumsForAsset(sumsText, assetName)
            ?? throw new InvalidOperationException($"SHA256SUMS did not contain a valid SHA-256 entry for {assetName}.");
    }

    private static void CleanupOldMsiFiles(string dir, string keepName)
    {
        try
        {
            foreach (string file in Directory.EnumerateFiles(dir))
            {
                string name = Path.GetFileName(file);
                if (!name.Equals(keepName, StringComparison.OrdinalIgnoreCase) &&
                    (name.EndsWith(".msi", StringComparison.OrdinalIgnoreCase) ||
                     name.EndsWith(".download", StringComparison.OrdinalIgnoreCase)))
                {
                    TryDeleteFile(file);
                }
            }
        }
        catch
        {
            // Non-fatal cleanup
        }
    }

    private static void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch
        {
            // Best-effort cleanup
        }
    }

    private static UpdateCheckCache? LoadCache()
    {
        try
        {
            if (!File.Exists(UpdateCacheFilePath))
            {
                return null;
            }

            string json = File.ReadAllText(UpdateCacheFilePath, Encoding.UTF8);
            return JsonSerializer.Deserialize<UpdateCheckCache>(json, CacheJsonOpts);
        }
        catch
        {
            return null;
        }
    }

    private static void SaveCache(UpdateCheckCache cache)
    {
        try
        {
            Directory.CreateDirectory(UiPreferencesStore.AppDataDirectory);
            string tmp = UpdateCacheFilePath + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(cache, CacheJsonOpts), Encoding.UTF8);
            File.Move(tmp, UpdateCacheFilePath, overwrite: true);
        }
        catch
        {
            // Non-fatal cache write error
        }
    }

    // -------------------------------------------------------------------------
    // Native WinHTTP P/Invoke (OS proxy + OS Trusted Root store, zero NuGet deps)
    // -------------------------------------------------------------------------

    private const uint WinHttpAccessTypeAutomaticProxy = 4;
    private const uint WinHttpFlagSecure = 0x00800000;
    private const uint WinHttpOptionRedirectPolicy = 88;
    private const uint WinHttpRedirectDisallowHttpsToHttp = 0x1;
    private const uint WinHttpAddReqFlagAdd = 0x20000000;
    private const uint WinHttpQueryStatusCode = 19;
    private const uint WinHttpQueryFlagNumber = 0x20000000;

    [DllImport("winhttp.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr WinHttpOpen(
        string pszAgentW,
        uint dwAccessType,
        string? pszProxyW,
        string? pszProxyBypassW,
        uint dwFlags);

    [DllImport("winhttp.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WinHttpSetTimeouts(
        IntPtr hInternet,
        int nResolveTimeout,
        int nConnectTimeout,
        int nSendTimeout,
        int nReceiveTimeout);

    [DllImport("winhttp.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr WinHttpConnect(
        IntPtr hSession,
        string pswzServerName,
        ushort nServerPort,
        uint dwReserved);

    [DllImport("winhttp.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr WinHttpOpenRequest(
        IntPtr hConnect,
        string pwszVerb,
        string pwszObjectName,
        string? pwszVersion,
        string? pwszReferrer,
        IntPtr ppwszAcceptTypes,
        uint dwFlags);

    [DllImport("winhttp.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WinHttpSetOption(
        IntPtr hInternet,
        uint dwOption,
        ref uint lpBuffer,
        uint dwBufferLength);

    [DllImport("winhttp.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WinHttpAddRequestHeaders(
        IntPtr hRequest,
        string lpszHeaders,
        int dwHeadersLength,
        uint dwModifiers);

    [DllImport("winhttp.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WinHttpSendRequest(
        IntPtr hRequest,
        string? lpszHeaders,
        uint dwHeadersLength,
        IntPtr lpOptional,
        uint dwOptionalLength,
        uint dwTotalLength,
        nuint dwContext);

    [DllImport("winhttp.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WinHttpReceiveResponse(IntPtr hRequest, IntPtr lpReserved);

    [DllImport("winhttp.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WinHttpQueryHeaders(
        IntPtr hRequest,
        uint dwInfoLevel,
        string? pwszName,
        ref uint lpBuffer,
        ref uint lpdwBufferLength,
        IntPtr lpdwIndex);

    [DllImport("winhttp.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WinHttpQueryDataAvailable(IntPtr hRequest, out uint lpdwNumberOfBytesAvailable);

    [DllImport("winhttp.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WinHttpReadData(
        IntPtr hRequest,
        [Out] byte[] lpBuffer,
        uint dwNumberOfBytesToRead,
        out uint lpdwNumberOfBytesRead);

    [DllImport("winhttp.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WinHttpCloseHandle(IntPtr hInternet);

    private static (IntPtr Session, IntPtr Connect, IntPtr Request) OpenWinHttpRequest(
        ParsedHttpUrl url,
        string currentVersion,
        bool acceptJson,
        int resolveMs,
        int connectMs,
        int sendMs,
        int receiveMs)
    {
        IntPtr session = WinHttpOpen($"Ziptide/{currentVersion}", WinHttpAccessTypeAutomaticProxy, null, null, 0);
        if (session == IntPtr.Zero)
        {
            throw new InvalidOperationException($"WinHttpOpen failed (Win32 {Marshal.GetLastWin32Error()}).");
        }

        IntPtr connect = IntPtr.Zero;
        IntPtr request = IntPtr.Zero;
        try
        {
            WinHttpSetTimeouts(session, resolveMs, connectMs, sendMs, receiveMs);

            connect = WinHttpConnect(session, url.Host, url.Port, 0);
            if (connect == IntPtr.Zero)
            {
                throw new InvalidOperationException($"WinHttpConnect failed for {url.Host} (Win32 {Marshal.GetLastWin32Error()}).");
            }

            uint flags = url.IsHttps ? WinHttpFlagSecure : 0;
            request = WinHttpOpenRequest(connect, "GET", url.PathAndQuery, null, null, IntPtr.Zero, flags);
            if (request == IntPtr.Zero)
            {
                throw new InvalidOperationException($"WinHttpOpenRequest failed (Win32 {Marshal.GetLastWin32Error()}).");
            }

            uint redirPolicy = WinHttpRedirectDisallowHttpsToHttp;
            WinHttpSetOption(request, WinHttpOptionRedirectPolicy, ref redirPolicy, sizeof(uint));

            if (acceptJson)
            {
                const string hdr = "Accept: application/vnd.github+json, application/json\r\n";
                WinHttpAddRequestHeaders(request, hdr, hdr.Length, WinHttpAddReqFlagAdd);
            }

            if (!WinHttpSendRequest(request, null, 0, IntPtr.Zero, 0, 0, 0))
            {
                throw new InvalidOperationException($"Unable to reach {url.Host} (Win32 {Marshal.GetLastWin32Error()}).");
            }

            if (!WinHttpReceiveResponse(request, IntPtr.Zero))
            {
                throw new InvalidOperationException($"No response from {url.Host} (Win32 {Marshal.GetLastWin32Error()}).");
            }

            uint statusCode = 0;
            uint statusLen = sizeof(uint);
            if (!WinHttpQueryHeaders(
                    request,
                    WinHttpQueryStatusCode | WinHttpQueryFlagNumber,
                    null,
                    ref statusCode,
                    ref statusLen,
                    IntPtr.Zero))
            {
                throw new InvalidOperationException($"Failed reading HTTP status (Win32 {Marshal.GetLastWin32Error()}).");
            }

            if (statusCode != 200)
            {
                throw new InvalidOperationException($"Update server returned HTTP {statusCode}.");
            }

            return (session, connect, request);
        }
        catch
        {
            if (request != IntPtr.Zero) WinHttpCloseHandle(request);
            if (connect != IntPtr.Zero) WinHttpCloseHandle(connect);
            WinHttpCloseHandle(session);
            throw;
        }
    }

    private static string WinHttpGetString(ParsedHttpUrl url, string currentVersion, bool acceptJson)
    {
        (IntPtr session, IntPtr connect, IntPtr request) = OpenWinHttpRequest(
            url,
            currentVersion,
            acceptJson,
            resolveMs: 3_000,
            connectMs: 3_000,
            sendMs: 3_000,
            receiveMs: 5_000);

        try
        {
            using MemoryStream ms = new();
            while (true)
            {
                if (!WinHttpQueryDataAvailable(request, out uint avail))
                {
                    throw new InvalidOperationException($"WinHttpQueryDataAvailable failed (Win32 {Marshal.GetLastWin32Error()}).");
                }

                if (avail == 0)
                {
                    break;
                }

                if (ms.Length + avail > MaxResponseBytes)
                {
                    throw new InvalidOperationException("Update feed response exceeded 256 KB safety limit.");
                }

                byte[] chunk = new byte[avail];
                if (!WinHttpReadData(request, chunk, avail, out uint read))
                {
                    throw new InvalidOperationException($"WinHttpReadData failed (Win32 {Marshal.GetLastWin32Error()}).");
                }

                if (read == 0)
                {
                    break;
                }

                ms.Write(chunk, 0, (int)read);
            }

            return Encoding.UTF8.GetString(ms.ToArray());
        }
        finally
        {
            WinHttpCloseHandle(request);
            WinHttpCloseHandle(connect);
            WinHttpCloseHandle(session);
        }
    }

    private static string WinHttpDownloadAndSha256(ParsedHttpUrl url, string currentVersion, string destPath)
    {
        (IntPtr session, IntPtr connect, IntPtr request) = OpenWinHttpRequest(
            url,
            currentVersion,
            acceptJson: false,
            resolveMs: 5_000,
            connectMs: 10_000,
            sendMs: 10_000,
            receiveMs: 30_000);

        try
        {
            using FileStream fs = new(destPath, FileMode.Create, FileAccess.Write, FileShare.None);
            using IncrementalHash hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

            long totalBytes = 0;
            byte[] buf = new byte[64 * 1024];
            while (true)
            {
                if (!WinHttpQueryDataAvailable(request, out uint avail))
                {
                    throw new InvalidOperationException($"WinHttpQueryDataAvailable failed (Win32 {Marshal.GetLastWin32Error()}).");
                }

                if (avail == 0)
                {
                    break;
                }

                uint toRead = (uint)Math.Min(avail, (uint)buf.Length);
                if (!WinHttpReadData(request, buf, toRead, out uint read))
                {
                    throw new InvalidOperationException($"WinHttpReadData failed (Win32 {Marshal.GetLastWin32Error()}).");
                }

                if (read == 0)
                {
                    break;
                }

                totalBytes += read;
                if (totalBytes > MaxMsiBytes)
                {
                    throw new InvalidOperationException("Installer download exceeded 128 MB safety limit.");
                }

                fs.Write(buf, 0, (int)read);
                hasher.AppendData(buf, 0, (int)read);
            }

            if (totalBytes == 0)
            {
                throw new InvalidOperationException("Downloaded installer was empty (0 bytes).");
            }

            fs.Flush();
            return Convert.ToHexString(hasher.GetHashAndReset()).ToLowerInvariant();
        }
        finally
        {
            WinHttpCloseHandle(request);
            WinHttpCloseHandle(connect);
            WinHttpCloseHandle(session);
        }
    }
}
