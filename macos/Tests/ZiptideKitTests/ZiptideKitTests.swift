import Foundation
import XCTest
@testable import ZiptideKit

final class ZiptideKitTests: XCTestCase {
    func testSltParserAndFolderBrowser() {
        let sample = """
        Path = /tmp/demo.7z
        Type = 7z
        Physical Size = 12345

        ----------
        Path = project
        Folder = +
        Size = 0
        Packed Size = 0
        Modified = 2026-12-29 10:00:00
        Attributes = D

        Path = project/readme.txt
        Folder = -
        Size = 512
        Packed Size = 256
        Modified = 2026-12-29 10:00:01
        Encrypted = -

        Path = project/secret.txt
        Folder = -
        Size = 1024
        Packed Size = 600
        Modified = 2026-12-29 10:00:02
        Encrypted = +
        """

        let snap = SltParser.parseListing(sltOutput: sample, archivePath: "/tmp/demo.7z")
        XCTAssertEqual(snap.metadata.archiveType, "7z")
        XCTAssertEqual(snap.metadata.physicalSize, 12345)
        XCTAssertEqual(snap.metadata.fileCount, 2)
        XCTAssertEqual(snap.metadata.folderCount, 1)
        XCTAssertEqual(snap.metadata.encryptedEntryCount, 1)
        XCTAssertEqual(snap.metadata.totalUncompressedSize, 1536)

        let rootItems = ArchiveFolderBrowser.items(in: snap.entries, folder: "", searchQuery: "")
        XCTAssertEqual(rootItems.count, 1)
        XCTAssertEqual(rootItems[0].name, "project")
        XCTAssertTrue(rootItems[0].isFolder)

        let subItems = ArchiveFolderBrowser.items(in: snap.entries, folder: "project", searchQuery: "")
        XCTAssertEqual(subItems.count, 2)
        XCTAssertEqual(subItems.map(\.name), ["readme.txt", "secret.txt"])

        let filtered = ArchiveFolderBrowser.items(in: snap.entries, folder: "", searchQuery: "secret")
        XCTAssertEqual(filtered.count, 1)
        XCTAssertEqual(filtered[0].fullPath, "project/secret.txt")
    }

    func testSecurityInspectorFlagsZipSlipBidiSymlinkAndDoubleExtension() {
        let entries = [
            ArchiveEntry(rawPath: "../evil.txt", isFolder: false, size: 10, packedSize: 10),
            ArchiveEntry(rawPath: "/etc/passwd", isFolder: false, size: 10, packedSize: 10),
            ArchiveEntry(rawPath: "invoice\u{202E}fdp.sh", isFolder: false, size: 10, packedSize: 10),
            ArchiveEntry(rawPath: "escape_link", isFolder: false, size: 0, packedSize: 0, attributes: "l", symlinkTarget: "../../etc/hosts"),
            ArchiveEntry(rawPath: "report.pdf.command", isFolder: false, size: 20, packedSize: 20),
        ]
        let meta = ArchiveMetadata(
            archivePath: "/tmp/malicious.zip",
            archiveType: "zip",
            physicalSize: 1000,
            totalUncompressedSize: 200 * 1024 * 1024,
            totalPackedSize: 1000,
            fileCount: 5,
            folderCount: 0,
            encryptedEntryCount: 0,
            isCompoundTar: false
        )

        let findings = SecurityInspector.analyze(metadata: meta, entries: entries)
        let categories = Set(findings.map(\.category))
        XCTAssertTrue(categories.contains("Path Traversal (Zip-Slip)"))
        XCTAssertTrue(categories.contains("Absolute Path"))
        XCTAssertTrue(categories.contains("Unicode BiDi Spoofing"))
        XCTAssertTrue(categories.contains("Symbolic Link"))
        XCTAssertTrue(categories.contains("Double-Extension Lure"))
        XCTAssertTrue(categories.contains("High Expansion Ratio"))
        XCTAssertEqual(findings.first?.severity, .critical)
    }

    func testSmartExtractPlannerSingleVsMultiRootAndCompoundTarStem() {
        XCTAssertEqual(SltParser.stripArchiveStem(fileName: "release-1.2.tar.zst"), "release-1.2")
        XCTAssertEqual(SltParser.stripArchiveStem(fileName: "backup.tar.gz"), "backup")
        XCTAssertEqual(SltParser.stripArchiveStem(fileName: "docs.7z"), "docs")
        XCTAssertTrue(SltParser.isCompoundTar(path: "/tmp/a.tar.zst"))
        XCTAssertFalse(SltParser.isCompoundTar(path: "/tmp/a.7z"))

        let parent = URL(fileURLWithPath: "/tmp/downloads")
        let archive = parent.appendingPathComponent("bundle.tar.zst")

        // Single-root archive extracts straight into parent
        let singleEntries = [
            ArchiveEntry(rawPath: "my_app", isFolder: true, size: 0, packedSize: 0),
            ArchiveEntry(rawPath: "my_app/README.md", isFolder: false, size: 12, packedSize: 12),
        ]
        let singlePlan = SmartExtractPlanner.plan(archiveURL: archive, entries: singleEntries, exists: { _ in false })
        XCTAssertTrue(singlePlan.isSingleRoot)
        XCTAssertEqual(singlePlan.destinationDirectory.standardizedFileURL.path, parent.standardizedFileURL.path)
        XCTAssertEqual(singlePlan.rootName, "my_app")

        // Multi-root archive wraps into <stem>/ and avoids collisions
        let multiEntries = [
            ArchiveEntry(rawPath: "a.txt", isFolder: false, size: 5, packedSize: 5),
            ArchiveEntry(rawPath: "b.txt", isFolder: false, size: 5, packedSize: 5),
        ]
        let multiPlan = SmartExtractPlanner.plan(
            archiveURL: archive,
            entries: multiEntries,
            exists: { $0.lastPathComponent == "bundle" }
        )
        XCTAssertFalse(multiPlan.isSingleRoot)
        XCTAssertEqual(multiPlan.destinationDirectory.lastPathComponent, "bundle-2")
    }

    func testQuickLookHtmlRendererEscapesAndHasZeroExternalCDNs() {
        let entries = [
            ArchiveEntry(rawPath: "<script>alert(1)</script>.txt", isFolder: false, size: 42, packedSize: 21, encrypted: true),
        ]
        let meta = ArchiveMetadata(
            archivePath: "/tmp/test & <demo>.7z",
            archiveType: "7z",
            physicalSize: 100,
            totalUncompressedSize: 42,
            totalPackedSize: 21,
            fileCount: 1,
            folderCount: 0,
            encryptedEntryCount: 1,
            isCompoundTar: false
        )
        let snap = ArchiveSnapshot(metadata: meta, entries: entries, findings: SecurityInspector.analyze(metadata: meta, entries: entries))
        let html = QuickLookHtmlRenderer.render(snapshot: snap)

        XCTAssertFalse(html.contains("<script>alert(1)</script>"))
        XCTAssertTrue(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;.txt"))
        XCTAssertTrue(html.contains("test &amp; &lt;demo&gt;.7z"))
        XCTAssertTrue(html.contains("prefers-color-scheme: dark"))
        XCTAssertFalse(html.contains("http://"))
        XCTAssertFalse(html.contains("https://"))
    }

    func testPreviewStripsAnsiEscapes() {
        let raw = "\u{1B}[31mRED\u{1B}[0m hello\nworld"
        let doc = PreviewContent(entryPath: "notes.txt", totalSize: 24, bytes: Data(raw.utf8), truncated: false)
        XCTAssertFalse(doc.isBinary)
        XCTAssertEqual(doc.text, "RED hello\nworld")
    }

    func testLiveZiptideEngineRoundTripWhenEngineConfigured() throws {
        guard let binPath = ProcessInfo.processInfo.environment["ZIPTIDE_BIN"],
              FileManager.default.isExecutableFile(atPath: binPath) else {
            throw XCTSkip("ZIPTIDE_BIN not set; skipping live engine round-trip test")
        }

        let engine = ZiptideEngine(executableURL: URL(fileURLWithPath: binPath))
        let ver = try engine.version()
        XCTAssertTrue(ver.hasPrefix("Ziptide "))

        let policy = try engine.probePolicyStatus()
        XCTAssertFalse(policy.source.isEmpty)

        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("ziptide-mac-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let srcDir = tmp.appendingPathComponent("demo_folder")
        try FileManager.default.createDirectory(at: srcDir, withIntermediateDirectories: true)
        let helloFile = srcDir.appendingPathComponent("hello.txt")
        try "Hello macOS Ziptide!".write(to: helloFile, atomically: true, encoding: .utf8)

        // Round-trip .tar.zst + .7z
        let tzst = tmp.appendingPathComponent("demo.tar.zst")
        try engine.createArchive(sources: [srcDir], destinationURL: tzst, preset: .tarZst, level: 3)
        let snapTzst = try engine.openArchive(at: tzst)
        XCTAssertTrue(snapTzst.metadata.isCompoundTar)
        XCTAssertTrue(snapTzst.entries.contains { $0.normalizedPath == "demo_folder/hello.txt" })

        let helloEntry = try XCTUnwrap(snapTzst.entries.first { $0.normalizedPath == "demo_folder/hello.txt" })
        let preview = try engine.previewEntry(archiveURL: tzst, entry: helloEntry)
        XCTAssertEqual(preview.text, "Hello macOS Ziptide!")

        let extractDir = tmp.appendingPathComponent("out_tzst")
        try engine.extract(archiveURL: tzst, to: extractDir)
        let extracted = try String(contentsOf: extractDir.appendingPathComponent("demo_folder/hello.txt"), encoding: .utf8)
        XCTAssertEqual(extracted, "Hello macOS Ziptide!")

        let hashes = engine.computeHashes(at: tzst, algorithms: ["SHA256"])
        XCTAssertEqual(hashes.count, 1)
        XCTAssertEqual(hashes[0].hexValue.count, 64)
    }
}
