using Microsoft.VisualStudio.TestTools.UnitTesting;
using Ziptide.App.Core.Engine;
using Ziptide.App.Core.Formatting;
using Ziptide.App.Core.Models;
using Ziptide.App.Core.Parsing;
using Ziptide.App.Core.Security;
using Ziptide.App.Core.Vfs;

namespace Ziptide.App.Tests;

[TestClass]
public sealed class CoreTests
{
    private const string SampleSltOutput = """
        Ziptide 1.0 , version 1.0 (x64) : (c) BlueBlock.

        Listing archive: C:\temp\demo.zip

        --
        Path = C:\temp\demo.zip
        Type = zip
        Physical Size = 2048
        Headers Size = 256
        Offset = 0

        ----------
        Path = src\main.rs
        Folder = -
        Size = 4096
        Packed Size = 1024
        Modified = 2026-12-27 03:15:00
        Attributes = A
        Encrypted = -
        CRC = 1A2B3C4D
        Method = Deflate

        Path = src\nested\helper.rs
        Folder = -
        Size = 2048
        Packed Size = 512
        Modified = 2026-12-27 03:16:00
        Attributes = A
        Encrypted = -
        CRC = 5E6F7A8B
        Method = Deflate

        Path = README.md
        Folder = -
        Size = 512
        Packed Size = 256
        Modified = 2026-12-27 03:10:00
        Attributes = A
        Encrypted = -
        CRC = 9C0D1E2F
        Method = Store
        """;

    [TestMethod]
    public void SevenZipListParser_ParsesArchiveHeaderAndEntries()
    {
        ArchiveSnapshot snap = SevenZipListParser.Parse(@"C:\temp\demo.zip", SampleSltOutput);

        Assert.AreEqual("zip", snap.Metadata.FormatType);
        Assert.AreEqual(2048UL, snap.Metadata.PhysicalSize);
        Assert.AreEqual(3, snap.FileCount);
        Assert.AreEqual(6656UL, snap.TotalUncompressedBytes);
        Assert.AreEqual(1792UL, snap.TotalPackedBytes);
        Assert.IsFalse(snap.ContainsEncryptedEntries);
        Assert.AreEqual("src/main.rs", snap.Entries[0].FullPath);
        Assert.AreEqual("main.rs", snap.Entries[0].Name);
        Assert.AreEqual("src", snap.Entries[0].ParentPath);
    }

    [TestMethod]
    public void ArchiveVirtualFileSystem_AggregatesFoldersAndSupportsSearch()
    {
        ArchiveSnapshot snap = SevenZipListParser.Parse(@"C:\temp\demo.zip", SampleSltOutput);
        ArchiveVirtualFileSystem vfs = new(snap);
        Assert.AreEqual(2, vfs.TotalFolderCount);

        IReadOnlyList<ArchiveTreeItem> root = vfs.ListDirectory(string.Empty);
        Assert.AreEqual(2, root.Count);
        Assert.IsTrue(root[0].IsDirectory);
        Assert.AreEqual("src", root[0].DisplayName);
        Assert.AreEqual(6144UL, root[0].Size);
        Assert.AreEqual(2, root[0].NestedItemCount);
        Assert.AreEqual("README.md", root[1].DisplayName);

        IReadOnlyList<ArchiveTreeItem> srcDir = vfs.ListDirectory("src");
        Assert.AreEqual(2, srcDir.Count);
        Assert.AreEqual("nested", srcDir[0].DisplayName);
        Assert.AreEqual("main.rs", srcDir[1].DisplayName);

        IReadOnlyList<ArchiveTreeItem> search = vfs.ListDirectory(string.Empty, searchQuery: "helper");
        Assert.AreEqual(1, search.Count);
        Assert.AreEqual("src/nested/helper.rs", search[0].FullPath);
    }

    [TestMethod]
    public void ArchiveSecurityEvaluator_DetectsPureRustVsLpacFallback()
    {
        ArchiveSnapshot snap = SevenZipListParser.Parse(@"C:\temp\demo.zip", SampleSltOutput);
        SandboxCapabilities caps = new(
            SandboxPolicyMode.Auto,
            SandboxTier.Lpac,
            RiskPolicyMode.BlockCritical,
            0, 0, 0, false, false,
            RustParsersPolicyMode.Prefer,
            true,
            ["zip", "tar", "gzip", "zstd"],
            true);

        SecurityPosture posture = ArchiveSecurityEvaluator.Evaluate(snap, caps);
        Assert.IsTrue(posture.UsesPureRust);
        Assert.AreEqual(SecuritySeverity.Safe, posture.OverallSeverity);
        Assert.AreEqual("LPAC Sandbox • Pure Rust", posture.BadgeTitle);

        // Encrypted ZIP should report LPAC 7-Zip fallback instead of Pure Rust
        ArchiveSnapshot encryptedZip = snap with { ContainsEncryptedEntries = true };
        SecurityPosture encPosture = ArchiveSecurityEvaluator.Evaluate(encryptedZip, caps);
        Assert.IsFalse(encPosture.UsesPureRust);
        Assert.AreEqual("LPAC Sandbox", encPosture.BadgeTitle);
    }

    [TestMethod]
    public void SevenZipProgressParser_ParsesPercentPolicyAndHashes()
    {
        Assert.IsTrue(SevenZipProgressParser.TryParseProgress("  42% 3 - src/main.rs", out ArchiveOperationProgress prog));
        Assert.AreEqual(42, prog.Percent);
        Assert.AreEqual("src/main.rs", prog.CurrentItem);

        string? blockReason = SevenZipProgressParser.ExtractPolicyBlockReason(
            "Ziptide Security Policy: Blocked archive entry containing path traversal ('..'): ../evil.txt\r\nERROR: Access is denied.");
        Assert.AreEqual("Blocked archive entry containing path traversal ('..'): ../evil.txt", blockReason);

        (string? sha, string? crc) = SevenZipProgressParser.ParseHashOutput(
            "CRC32  for data:              A1B2C3D4\r\nSHA256 for data:              0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
        Assert.AreEqual("A1B2C3D4", crc);
        Assert.AreEqual("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", sha);
    }

    [TestMethod]
    public void CommandLineBuilder_UsesDoubleDashAndSafeArguments()
    {
        IReadOnlyList<string> args = CommandLineBuilder.BuildExtractArgs(new ExtractOptions(
            @"C:\temp\my archive.zip",
            @"C:\out",
            ["src/main.rs"],
            OverwriteMode.SkipExisting,
            CreateSubfolder: true));

        Assert.IsTrue(args.Contains("-aos"));
        Assert.IsTrue(args.Contains(@"-oC:\out\my archive"));
        Assert.IsTrue(args.Contains("--"));
        Assert.IsTrue(args.Contains("src/main.rs"));
    }

    [TestMethod]
    public void SevenZipListParser_ParsesEntriesWithoutBlankLineSeparators()
    {
        string compact = SampleSltOutput.Replace("\r\n\r\n", "\r\n").Replace("\n\n", "\n");
        ArchiveSnapshot snap = SevenZipListParser.Parse(@"C:\temp\demo.zip", compact);
        Assert.AreEqual(3, snap.FileCount);
    }

    [TestMethod]
    public void ByteSizeFormatter_FormatsHumanReadableValues()
    {
        Assert.AreEqual("0 B", ByteSizeFormatter.Format(0));
        Assert.AreEqual("98 B", ByteSizeFormatter.Format(98));
        Assert.AreEqual("1.50 KB", ByteSizeFormatter.Format(1536));
        Assert.AreEqual("25%", ByteSizeFormatter.FormatRatio(4096, 1024));
    }
}
