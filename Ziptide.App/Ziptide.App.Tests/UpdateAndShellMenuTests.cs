using Microsoft.VisualStudio.TestTools.UnitTesting;
using Ziptide.App.Core.ShellMenu;
using Ziptide.App.Core.Updates;
using Ziptide.App.Interop;

namespace Ziptide.App.Tests;

[TestClass]
public sealed class UpdateAndShellMenuTests
{
    private const string SampleSha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    [TestMethod]
    public void UpdateFeedParser_ComparesSemVerAndFourPartVersions()
    {
        Assert.IsTrue(UpdateFeedParser.IsNewerVersion("1.0.0", "v1.0.1"));
        Assert.IsTrue(UpdateFeedParser.IsNewerVersion("1.0.350", "1.1.0"));
        Assert.IsTrue(UpdateFeedParser.IsNewerVersion("1.1.0-rc.1", "1.1.0"));
        Assert.IsFalse(UpdateFeedParser.IsNewerVersion("1.0.0", "v1.0.0"));
        Assert.IsFalse(UpdateFeedParser.IsNewerVersion("1.2.0", "1.1.9"));
        Assert.IsFalse(UpdateFeedParser.IsNewerVersion("1.1.0", "1.1.0-rc.1"));
    }

    [TestMethod]
    public void UpdateFeedParser_ParsesGitHubReleaseForX64AndArm64()
    {
        const string githubJson = """
            {
              "tag_name": "v1.2.0",
              "html_url": "https://github.com/BlueBlock/Ziptide/releases/tag/v1.2.0",
              "published_at": "2026-12-28T12:00:00Z",
              "body": "## Ziptide v1.2.0\nAdded zero-SDK Win11 Sparse MSIX & verified updates.",
              "assets": [
                {
                  "name": "Ziptide-1.2.0-x64.msi",
                  "browser_download_url": "https://github.com/BlueBlock/Ziptide/releases/download/v1.2.0/Ziptide-1.2.0-x64.msi"
                },
                {
                  "name": "Ziptide-1.2.0-arm64.msi",
                  "browser_download_url": "https://github.com/BlueBlock/Ziptide/releases/download/v1.2.0/Ziptide-1.2.0-arm64.msi"
                },
                {
                  "name": "SHA256SUMS.txt",
                  "browser_download_url": "https://github.com/BlueBlock/Ziptide/releases/download/v1.2.0/SHA256SUMS.txt"
                }
              ]
            }
            """;

        bool okX64 = UpdateFeedParser.TryParseUpdateFeedJson(
            githubJson,
            UpdateFeedParser.DefaultUpdateFeedUrl,
            isCustomFeed: false,
            currentVersion: "1.0.0",
            architecture: "x64",
            nowUnixS: 1_700_000_000,
            out UpdateCheckResult? x64Res,
            out UpdateCheckCache? x64Cache,
            out string? errX64);

        Assert.IsTrue(okX64, errX64);
        Assert.IsNotNull(x64Res);
        Assert.IsNotNull(x64Cache);
        Assert.AreEqual(UpdateStatusKind.UpdateAvailable, x64Res.Status);
        Assert.AreEqual(1, x64Res.ExitCode);
        Assert.AreEqual("1.2.0", x64Res.LatestVersion);
        Assert.AreEqual("Ziptide-1.2.0-x64.msi", x64Res.MsiAssetName);
        Assert.IsTrue(x64Res.SelfUpdateSupported);
        Assert.AreEqual("winget upgrade BlueBlock.Ziptide", x64Res.WingetCommand);
        Assert.IsTrue(x64Cache.IsFresh(1_700_001_000, UpdateFeedParser.DefaultUpdateFeedUrl, "1.0.0", "x64"));
        Assert.IsFalse(x64Cache.IsFresh(1_700_001_000, UpdateFeedParser.DefaultUpdateFeedUrl, "1.0.0", "arm64"));
        Assert.IsFalse(x64Cache.IsFresh(1_700_090_000, UpdateFeedParser.DefaultUpdateFeedUrl, "1.0.0", "x64"));

        bool okArm = UpdateFeedParser.TryParseUpdateFeedJson(
            githubJson,
            UpdateFeedParser.DefaultUpdateFeedUrl,
            isCustomFeed: false,
            currentVersion: "1.2.0",
            architecture: "arm64",
            nowUnixS: 1_700_000_000,
            out UpdateCheckResult? armRes,
            out _,
            out string? errArm);

        Assert.IsTrue(okArm, errArm);
        Assert.IsNotNull(armRes);
        Assert.AreEqual(UpdateStatusKind.UpToDate, armRes.Status);
        Assert.AreEqual(0, armRes.ExitCode);
        Assert.AreEqual("Ziptide-1.2.0-arm64.msi", armRes.MsiAssetName);
    }

    [TestMethod]
    public void UpdateFeedParser_ParsesCustomEnterpriseManifestAndRejectsUntrustedHosts()
    {
        string enterpriseJson = $$"""
            {
              "version": "1.3.0",
              "release_url": "https://updates.corp.invalid/ziptide/v1.3.0",
              "msi_url_arm64": "https://updates.corp.invalid/ziptide/Ziptide-1.3.0-arm64.msi",
              "msi_sha256_arm64": "{{SampleSha256}}",
              "notes_summary": "Approved internal corporate release"
            }
            """;

        bool ok = UpdateFeedParser.TryParseUpdateFeedJson(
            enterpriseJson,
            "https://updates.corp.invalid/ziptide/latest.json",
            isCustomFeed: true,
            currentVersion: "1.2.0",
            architecture: "arm64",
            nowUnixS: 1_700_000_000,
            out UpdateCheckResult? res,
            out _,
            out string? err);

        Assert.IsTrue(ok, err);
        Assert.IsNotNull(res);
        Assert.AreEqual("Ziptide-1.3.0-arm64.msi", res.MsiAssetName);
        Assert.AreEqual(SampleSha256, res.MsiSha256);
        Assert.IsTrue(res.SelfUpdateSupported);

        // Untrusted third-party download host must be rejected on default GitHub feed
        Assert.IsFalse(UpdateFeedParser.TryValidateDownloadUrl(
            "https://evil.example.invalid/Ziptide-1.3.0-x64.msi",
            UpdateFeedParser.DefaultUpdateFeedUrl,
            isCustomFeed: false,
            out _,
            out _));

        // Non-HTTP(S) schemes and credentials in URLs must always be rejected
        Assert.IsFalse(UpdateFeedParser.TryValidateHttpUrl("javascript:alert(1)", allowHttp: true, out _, out _));
        Assert.IsFalse(UpdateFeedParser.TryValidateHttpUrl("https://user:pass@github.com/test", allowHttp: false, out _, out _));
        Assert.IsNull(UpdateFeedParser.SanitizeMsiFilename(@"..\evil.msi"));
        Assert.AreEqual("Ziptide-1.3.0-x64.msi", UpdateFeedParser.SanitizeMsiFilename("Ziptide-1.3.0-x64.msi"));
    }

    [TestMethod]
    public void UpdateFeedParser_ParsesSha256SumsWithBinaryPrefix()
    {
        string sums = $"""
            # Generated by CI
            {SampleSha256}  *Ziptide-1.2.0-x64.msi
            ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff  Ziptide-1.2.0-arm64.msi
            """;

        Assert.AreEqual(SampleSha256, UpdateFeedParser.ParseSha256SumsForAsset(sums, "Ziptide-1.2.0-x64.msi"));
        Assert.IsNull(UpdateFeedParser.ParseSha256SumsForAsset(sums, "Ziptide-9.9.9-x64.msi"));
    }

    [TestMethod]
    public void UpdateRelaunchHelper_FormatsRestartManagerAndMsiArgsSafely()
    {
        Assert.AreEqual(0x0000_0003u, UpdateRelaunchHelper.RestartOnUpdateOnlyFlags);
        Assert.AreEqual(string.Empty, UpdateRelaunchHelper.BuildRestartManagerCommandLine(null));
        Assert.AreEqual(string.Empty, UpdateRelaunchHelper.BuildRestartManagerCommandLine("   "));
        Assert.AreEqual(string.Empty, UpdateRelaunchHelper.BuildRestartManagerCommandLine("C:\\evil\r\n.zip"));

        Assert.AreEqual(
            "-open \"C:\\My Archives\\release 1.2.zip\"",
            UpdateRelaunchHelper.BuildRestartManagerCommandLine(@"  C:\My Archives\release 1.2.zip  "));

        // Verify CommandLineToArgvW backslash-before-quote and trailing-backslash escaping
        Assert.AreEqual("\"a\\\"b\"", UpdateRelaunchHelper.QuoteWindowsArgument("a\"b"));
        Assert.AreEqual("\"C:\\folder with space\\\\\"", UpdateRelaunchHelper.QuoteWindowsArgument(@"C:\folder with space\"));

        string msiArgs = UpdateRelaunchHelper.BuildMsiExecArgumentString(
            @"C:\Users\First Last\AppData\Local\BlueBlock\Ziptide\updates\Ziptide-1.2.0-x64.msi",
            @"C:\Users\First Last\AppData\Local\BlueBlock\Ziptide\updates\msi-upgrade.log");
        Assert.AreEqual(
            "/i \"C:\\Users\\First Last\\AppData\\Local\\BlueBlock\\Ziptide\\updates\\Ziptide-1.2.0-x64.msi\" /qb /norestart /L*v \"C:\\Users\\First Last\\AppData\\Local\\BlueBlock\\Ziptide\\updates\\msi-upgrade.log\"",
            msiArgs);

        // Relaunch script must only read inputs from environment variables and gate on exit code 0/3010
        Assert.IsTrue(UpdateRelaunchHelper.PostInstallRelaunchScript.Contains("$env:ZIPTIDE_MSI_ARGS", StringComparison.Ordinal));
        Assert.IsTrue(UpdateRelaunchHelper.PostInstallRelaunchScript.Contains("$env:ZIPTIDE_RELAUNCH_ARGS", StringComparison.Ordinal));
        Assert.IsTrue(UpdateRelaunchHelper.PostInstallRelaunchScript.Contains("-eq 0 -or $p.ExitCode -eq 3010", StringComparison.Ordinal));
    }

    [TestMethod]
    public void SparseManifestBuilder_EscapesPublisherAndRendersValidXml()
    {
        string xml = SparseManifestBuilder.RenderSparseAppxManifest(
            "CN=Contoso & Co <IT>",
            "v1.2.3",
            "arm64");

        Assert.IsTrue(xml.Contains("Name=\"BlueBlock.Ziptide.Shell\"", StringComparison.Ordinal));
        Assert.IsTrue(xml.Contains("Publisher=\"CN=Contoso &amp; Co &lt;IT&gt;\"", StringComparison.Ordinal));
        Assert.IsTrue(xml.Contains("Version=\"1.2.3.0\"", StringComparison.Ordinal));
        Assert.IsTrue(xml.Contains("ProcessorArchitecture=\"arm64\"", StringComparison.Ordinal));
        Assert.IsTrue(xml.Contains("<uap10:AllowExternalContent>true</uap10:AllowExternalContent>", StringComparison.Ordinal));
        Assert.IsTrue(xml.Contains(SparseManifestBuilder.SparseShellClsid, StringComparison.Ordinal));
        Assert.AreEqual("AABBCCDD", SparseManifestBuilder.NormalizeThumbprint("aa:bb cc-dd"));
    }

    [TestMethod]
    public void NativeMsixPackager_PacksAndReadsBackValidSparseMsixWithoutSdk()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        string tempDir = Path.Combine(Path.GetTempPath(), $"ziptide-native-msix-test-{Environment.ProcessId}-{Guid.NewGuid():N}");
        string msixPath = Path.Combine(tempDir, "Ziptide-Sparse.msix");
        try
        {
            string manifest = SparseManifestBuilder.RenderSparseAppxManifest("CN=Ziptide Test", "1.0.5", "x64");
            NativeMsixPackager.PackSparseMsixNative(msixPath, manifest, ShellMenuManager.LoadEmbeddedMsixAssets());

            Assert.IsTrue(File.Exists(msixPath), "Sparse MSIX should be created natively via AppxPackaging.dll");
            Assert.IsTrue(new FileInfo(msixPath).Length > 2048, "Packed Sparse MSIX should contain manifest and PNG assets");

            (string pkgName, string publisher) = NativeMsixPackager.InspectMsixPackageNative(msixPath);
            Assert.AreEqual(SparseManifestBuilder.SparsePackageName, pkgName);
            Assert.AreEqual("CN=Ziptide Test", publisher);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }
}
