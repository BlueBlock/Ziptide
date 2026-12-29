import AppKit
import Foundation
import SwiftUI
import ZiptideKit

@MainActor
public final class ZiptideAppState: ObservableObject {
    @Published public var snapshot: ArchiveSnapshot?
    @Published public var currentFolder: String = ""
    @Published public var searchQuery: String = ""
    @Published public var selectedEntryID: String?
    @Published public var preview: PreviewContent?
    @Published public var showHexPreview: Bool = false

    @Published public var policyStatus: PolicyStatus?
    @Published public var engineVersion: String = "Ziptide"
    @Published public var recentArchives: [URL] = []

    @Published public var isBusy: Bool = false
    @Published public var statusMessage: String = "Ready — zero-telemetry archive engine"
    @Published public var errorMessage: String?

    @Published public var showCreateSheet: Bool = false
    @Published public var createSources: [URL] = []
    @Published public var showChecksumSheet: Bool = false
    @Published public var checksumTargetName: String = ""
    @Published public var checksums: [HashDigest] = []
    @Published public var showPolicySheet: Bool = false
    @Published public var showPasswordSheet: Bool = false
    @Published public var pendingPasswordURL: URL?

    private var activePassword: String?
    private var engine: ZiptideEngine?
    private let recentDefaultsKey = "ZiptideRecentArchivePaths"

    public init() {
        loadRecents()
        bootstrapEngine()
    }

    public var visibleItems: [FolderDisplayItem] {
        guard let snapshot else { return [] }
        return ArchiveFolderBrowser.items(
            in: snapshot.entries,
            folder: currentFolder,
            searchQuery: searchQuery
        )
    }

    public var breadcrumbs: [(label: String, path: String)] {
        var crumbs: [(String, String)] = [("Root", "")]
        if currentFolder.isEmpty { return crumbs }
        var acc = ""
        for part in currentFolder.split(separator: "/") {
            acc = acc.isEmpty ? String(part) : "\(acc)/\(part)"
            crumbs.append((String(part), acc))
        }
        return crumbs
    }

    public func bootstrapEngine() {
        do {
            let eng = try ZiptideEngine.locate()
            self.engine = eng
            Task.detached(priority: .userInitiated) {
                let ver = (try? eng.version()) ?? "Ziptide"
                let policy = try? eng.probePolicyStatus()
                await MainActor.run {
                    self.engineVersion = ver
                    self.policyStatus = policy
                    if let p = policy {
                        self.statusMessage = "Ready • \(p.source)"
                    }
                }
            }
        } catch {
            self.errorMessage = error.localizedDescription
            self.statusMessage = "Engine unavailable"
        }
    }

    public func openArchivePanel() {
        let panel = NSOpenPanel()
        panel.title = "Open Archive"
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        if panel.runModal() == .OK, let url = panel.url {
            openArchive(url: url)
        }
    }

    public func openCreateArchivePanel() {
        let panel = NSOpenPanel()
        panel.title = "Select Files or Folders to Compress"
        panel.canChooseFiles = true
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = true
        if panel.runModal() == .OK, !panel.urls.isEmpty {
            createSources = panel.urls
            showCreateSheet = true
        }
    }

    public func handleDroppedURLs(_ urls: [URL]) {
        guard !urls.isEmpty else { return }
        if urls.count == 1, SltParser.isArchivePath(urls[0].path) {
            openArchive(url: urls[0])
        } else {
            createSources = urls
            showCreateSheet = true
        }
    }

    public func openArchive(url: URL, password: String? = nil) {
        guard let engine else {
            errorMessage = ZiptideEngineError.engineNotFound.localizedDescription
            return
        }
        isBusy = true
        errorMessage = nil
        statusMessage = "Inspecting \(url.lastPathComponent)…"

        Task.detached(priority: .userInitiated) {
            do {
                let snap = try engine.openArchive(at: url, password: password)
                await MainActor.run {
                    self.snapshot = snap
                    self.activePassword = password
                    self.currentFolder = ""
                    self.searchQuery = ""
                    self.selectedEntryID = nil
                    self.preview = nil
                    self.isBusy = false
                    self.recordRecent(url)
                    self.statusMessage = "\(url.lastPathComponent) • \(snap.metadata.fileCount) files, \(snap.metadata.folderCount) folders (\(ByteSizeFormatter.format(snap.metadata.totalUncompressedSize)))"
                }
            } catch {
                await MainActor.run {
                    self.isBusy = false
                    let msg = error.localizedDescription
                    if msg.localizedCaseInsensitiveContains("Wrong password") ||
                        msg.localizedCaseInsensitiveContains("Can not open encrypted") {
                        self.pendingPasswordURL = url
                        self.showPasswordSheet = true
                        self.statusMessage = "Archive headers are encrypted — password required"
                    } else {
                        self.errorMessage = msg
                        self.statusMessage = "Failed to open \(url.lastPathComponent)"
                    }
                }
            }
        }
    }

    public func closeArchive() {
        snapshot = nil
        activePassword = nil
        currentFolder = ""
        searchQuery = ""
        selectedEntryID = nil
        preview = nil
        errorMessage = nil
        statusMessage = policyStatus.map { "Ready • \($0.source)" } ?? "Ready"
    }

    public func activateItem(_ item: FolderDisplayItem) {
        if item.isFolder {
            currentFolder = item.fullPath
            searchQuery = ""
            selectedEntryID = nil
            preview = nil
        } else if let entry = item.entry {
            loadPreview(for: entry)
        }
    }

    public func navigateUp() {
        guard !currentFolder.isEmpty else { return }
        if let idx = currentFolder.lastIndex(of: "/") {
            currentFolder = String(currentFolder[..<idx])
        } else {
            currentFolder = ""
        }
        selectedEntryID = nil
        preview = nil
    }

    public func loadPreview(for entry: ArchiveEntry) {
        guard let engine, let archivePath = snapshot?.metadata.archivePath, !entry.isFolder else {
            preview = nil
            return
        }
        let archiveURL = URL(fileURLWithPath: archivePath)
        let pw = activePassword
        Task.detached(priority: .userInitiated) {
            do {
                let content = try engine.previewEntry(archiveURL: archiveURL, entry: entry, password: pw)
                await MainActor.run {
                    self.preview = content
                }
            } catch {
                await MainActor.run {
                    self.errorMessage = error.localizedDescription
                }
            }
        }
    }

    public func smartExtractCurrentArchive() {
        guard let archivePath = snapshot?.metadata.archivePath else { return }
        smartExtract(urls: [URL(fileURLWithPath: archivePath)], password: activePassword)
    }

    public func extractCurrentToChosenFolder() {
        guard let engine, let archivePath = snapshot?.metadata.archivePath else { return }
        let panel = NSOpenPanel()
        panel.title = "Choose Extraction Destination"
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.canCreateDirectories = true
        panel.allowsMultipleSelection = false
        guard panel.runModal() == .OK, let dest = panel.url else { return }

        let archiveURL = URL(fileURLWithPath: archivePath)
        let pw = activePassword
        isBusy = true
        errorMessage = nil
        statusMessage = "Extracting \(archiveURL.lastPathComponent)…"

        Task.detached(priority: .userInitiated) {
            do {
                try engine.extract(archiveURL: archiveURL, to: dest, password: pw)
                await MainActor.run {
                    self.isBusy = false
                    self.statusMessage = "Extracted to \(dest.path)"
                    NSWorkspace.shared.activateFileViewerSelecting([dest])
                }
            } catch {
                await MainActor.run {
                    self.isBusy = false
                    self.errorMessage = error.localizedDescription
                    self.statusMessage = "Extraction failed"
                }
            }
        }
    }

    public func smartExtract(urls: [URL], password: String? = nil) {
        guard let engine, !urls.isEmpty else { return }
        isBusy = true
        errorMessage = nil
        statusMessage = "Smart extracting \(urls.count) archive\(urls.count == 1 ? "" : "s")…"

        Task.detached(priority: .userInitiated) {
            var lastDest: URL?
            do {
                for url in urls {
                    let plan = try engine.smartExtract(archiveURL: url, password: password)
                    lastDest = plan.isSingleRoot && plan.rootName != nil
                        ? plan.destinationDirectory.appendingPathComponent(plan.rootName!)
                        : plan.destinationDirectory
                }
                await MainActor.run {
                    self.isBusy = false
                    if let dest = lastDest {
                        self.statusMessage = "Smart extracted to \(dest.path)"
                        NSWorkspace.shared.activateFileViewerSelecting([dest])
                    }
                }
            } catch {
                await MainActor.run {
                    self.isBusy = false
                    self.errorMessage = error.localizedDescription
                    self.statusMessage = "Smart extraction failed"
                }
            }
        }
    }

    public func extractToFolder(urls: [URL]) {
        guard let engine, !urls.isEmpty else { return }
        isBusy = true
        errorMessage = nil
        statusMessage = "Extracting to folder…"

        Task.detached(priority: .userInitiated) {
            var lastDest: URL?
            do {
                for url in urls {
                    lastDest = try engine.extractToFolder(archiveURL: url)
                }
                await MainActor.run {
                    self.isBusy = false
                    if let dest = lastDest {
                        self.statusMessage = "Extracted to \(dest.path)"
                        NSWorkspace.shared.activateFileViewerSelecting([dest])
                    }
                }
            } catch {
                await MainActor.run {
                    self.isBusy = false
                    self.errorMessage = error.localizedDescription
                    self.statusMessage = "Extraction failed"
                }
            }
        }
    }

    public func createArchive(
        sources: [URL],
        preset: CompressionPreset,
        level: Int,
        password: String?,
        encryptHeaders: Bool
    ) {
        guard let engine, let first = sources.first else { return }
        let parent = first.deletingLastPathComponent()
        let stem = sources.count == 1
            ? first.lastPathComponent
            : (parent.lastPathComponent.isEmpty ? "Archive" : parent.lastPathComponent)
        let dest = SmartExtractPlanner.uniqueURL(in: parent, stem: stem, suffix: preset.fileExtension)

        isBusy = true
        errorMessage = nil
        statusMessage = "Creating \(dest.lastPathComponent)…"

        Task.detached(priority: .userInitiated) {
            do {
                try engine.createArchive(
                    sources: sources,
                    destinationURL: dest,
                    preset: preset,
                    level: level,
                    password: password,
                    encryptHeaders: encryptHeaders
                )
                await MainActor.run {
                    self.isBusy = false
                    self.statusMessage = "Created \(dest.lastPathComponent)"
                    NSWorkspace.shared.activateFileViewerSelecting([dest])
                    self.openArchive(url: dest, password: password)
                }
            } catch {
                await MainActor.run {
                    self.isBusy = false
                    self.errorMessage = error.localizedDescription
                    self.statusMessage = "Archive creation failed"
                }
            }
        }
    }

    public func testCurrentArchive() {
        guard let engine, let archivePath = snapshot?.metadata.archivePath else { return }
        let url = URL(fileURLWithPath: archivePath)
        let pw = activePassword
        isBusy = true
        errorMessage = nil
        statusMessage = "Testing integrity of \(url.lastPathComponent)…"

        Task.detached(priority: .userInitiated) {
            do {
                let msg = try engine.testArchive(at: url, password: pw)
                await MainActor.run {
                    self.isBusy = false
                    self.statusMessage = msg
                }
            } catch {
                await MainActor.run {
                    self.isBusy = false
                    self.errorMessage = error.localizedDescription
                    self.statusMessage = "Integrity check failed"
                }
            }
        }
    }

    public func inspectChecksums(for url: URL) {
        guard let engine else { return }
        isBusy = true
        errorMessage = nil
        checksumTargetName = url.lastPathComponent
        statusMessage = "Computing cryptographic hashes for \(url.lastPathComponent)…"

        Task.detached(priority: .userInitiated) {
            let digests = engine.computeHashes(at: url)
            await MainActor.run {
                self.isBusy = false
                self.checksums = digests
                self.showChecksumSheet = true
                if let sha = digests.first(where: { $0.algorithm == "SHA256" }) {
                    self.statusMessage = "SHA-256: \(sha.hexValue.prefix(16))…"
                } else {
                    self.statusMessage = "Computed \(digests.count) hashes"
                }
            }
        }
    }

    public func inspectCurrentChecksums() {
        guard let path = snapshot?.metadata.archivePath else { return }
        inspectChecksums(for: URL(fileURLWithPath: path))
    }

    public func copyToClipboard(_ text: String) {
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(text, forType: .string)
        statusMessage = "Copied to clipboard"
    }

    private func loadRecents() {
        let raw = UserDefaults.standard.stringArray(forKey: recentDefaultsKey) ?? []
        recentArchives = raw
            .map { URL(fileURLWithPath: $0) }
            .filter { FileManager.default.fileExists(atPath: $0.path) }
    }

    private func recordRecent(_ url: URL) {
        var paths = UserDefaults.standard.stringArray(forKey: recentDefaultsKey) ?? []
        paths.removeAll { $0 == url.path }
        paths.insert(url.path, at: 0)
        if paths.count > 10 { paths = Array(paths.prefix(10)) }
        UserDefaults.standard.set(paths, forKey: recentDefaultsKey)
        recentArchives = paths.map { URL(fileURLWithPath: $0) }
    }
}
