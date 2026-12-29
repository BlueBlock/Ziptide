import AppKit
import SwiftUI
import ZiptideKit

@main
struct ZiptideMacApp: App {
    @NSApplicationDelegateAdaptor(ZiptideAppDelegate.self) var appDelegate
    @StateObject private var appState = ZiptideAppState()

    var body: some Scene {
        WindowGroup {
            ContentView(state: appState)
                .frame(minWidth: 820, minHeight: 540)
                .onAppear {
                    appDelegate.attach(state: appState)
                }
        }
        .commands {
            CommandGroup(replacing: .newItem) {
                Button("Open Archive…") {
                    appState.openArchivePanel()
                }
                .keyboardShortcut("o", modifiers: .command)

                Button("New Archive…") {
                    appState.openCreateArchivePanel()
                }
                .keyboardShortcut("n", modifiers: .command)

                Divider()

                Button("Smart Extract") {
                    appState.smartExtractCurrentArchive()
                }
                .keyboardShortcut("e", modifiers: .command)
                .disabled(appState.snapshot == nil)

                Button("Extract To…") {
                    appState.extractCurrentToChosenFolder()
                }
                .keyboardShortcut("e", modifiers: [.command, .shift])
                .disabled(appState.snapshot == nil)

                Button("Test Integrity") {
                    appState.testCurrentArchive()
                }
                .keyboardShortcut("t", modifiers: .command)
                .disabled(appState.snapshot == nil)

                Button("Checksums…") {
                    appState.inspectCurrentChecksums()
                }
                .keyboardShortcut("i", modifiers: [.command, .shift])
                .disabled(appState.snapshot == nil)
            }

            CommandMenu("Security") {
                Button("Enterprise MDM Policy Status…") {
                    appState.showPolicySheet = true
                }
                .keyboardShortcut("p", modifiers: [.command, .shift])
            }
        }
    }
}

@MainActor
final class ZiptideAppDelegate: NSObject, NSApplicationDelegate {
    private weak var state: ZiptideAppState?
    private var pendingOpenURLs: [URL] = []

    func attach(state: ZiptideAppState) {
        self.state = state
        NSApp.servicesProvider = self
        if !pendingOpenURLs.isEmpty {
            let urls = pendingOpenURLs
            pendingOpenURLs.removeAll()
            handleIncoming(urls: urls)
        }
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.servicesProvider = self
        NSUpdateDynamicServices()

        // Support optional CLI quick-action flags from Finder Quick Actions or scripts
        let args = Array(CommandLine.arguments.dropFirst())
        if let first = args.first, first.hasPrefix("--") {
            let paths = Array(args.dropFirst()).map { URL(fileURLWithPath: $0) }
            if !paths.isEmpty {
                DispatchQueue.main.async {
                    self.runQuickActionFlag(flag: first, urls: paths)
                }
            }
        } else if let first = args.first, !first.hasPrefix("-"), FileManager.default.fileExists(atPath: first) {
            pendingOpenURLs.append(URL(fileURLWithPath: first))
        }
    }

    func application(_ application: NSApplication, open urls: [URL]) {
        if state != nil {
            handleIncoming(urls: urls)
        } else {
            pendingOpenURLs.append(contentsOf: urls)
        }
    }

    private func handleIncoming(urls: [URL]) {
        guard let state, let first = urls.first else { return }
        if urls.count == 1 && SltParser.isArchivePath(first.path) {
            state.openArchive(url: first)
        } else {
            state.handleDroppedURLs(urls)
        }
    }

    private func runQuickActionFlag(flag: String, urls: [URL]) {
        guard let state else { return }
        switch flag {
        case "--smart-extract":
            state.smartExtract(urls: urls)
        case "--extract-to-folder":
            state.extractToFolder(urls: urls)
        case "--compress-tar-zst":
            state.createArchive(sources: urls, preset: .tarZst, level: 5, password: nil, encryptHeaders: false)
        case "--compress-7z":
            state.createArchive(sources: urls, preset: .sevenZip, level: 5, password: nil, encryptHeaders: true)
        case "--compress-zip":
            state.createArchive(sources: urls, preset: .zip, level: 5, password: nil, encryptHeaders: false)
        case "--checksum":
            if let first = urls.first { state.inspectChecksums(for: first) }
        default:
            handleIncoming(urls: urls)
        }
    }

    // MARK: - Native Finder Services / Quick Actions (Info.plist NSServices)

    private func urlsFromPasteboard(_ pboard: NSPasteboard) -> [URL] {
        guard let items = pboard.readObjects(forClasses: [NSURL.self], options: [
            .urlReadingFileURLsOnly: true,
        ]) as? [URL] else {
            return []
        }
        return items
    }

    @objc func serviceSmartExtract(_ pboard: NSPasteboard, userData: String?, error: AutoreleasingUnsafeMutablePointer<NSString?>) {
        let urls = urlsFromPasteboard(pboard)
        guard !urls.isEmpty else { return }
        NSApp.activate(ignoringOtherApps: true)
        state?.smartExtract(urls: urls)
    }

    @objc func serviceExtractToFolder(_ pboard: NSPasteboard, userData: String?, error: AutoreleasingUnsafeMutablePointer<NSString?>) {
        let urls = urlsFromPasteboard(pboard)
        guard !urls.isEmpty else { return }
        NSApp.activate(ignoringOtherApps: true)
        state?.extractToFolder(urls: urls)
    }

    @objc func serviceCompressTarZst(_ pboard: NSPasteboard, userData: String?, error: AutoreleasingUnsafeMutablePointer<NSString?>) {
        let urls = urlsFromPasteboard(pboard)
        guard !urls.isEmpty else { return }
        NSApp.activate(ignoringOtherApps: true)
        state?.createArchive(sources: urls, preset: .tarZst, level: 5, password: nil, encryptHeaders: false)
    }

    @objc func serviceCompress7z(_ pboard: NSPasteboard, userData: String?, error: AutoreleasingUnsafeMutablePointer<NSString?>) {
        let urls = urlsFromPasteboard(pboard)
        guard !urls.isEmpty else { return }
        NSApp.activate(ignoringOtherApps: true)
        state?.createArchive(sources: urls, preset: .sevenZip, level: 5, password: nil, encryptHeaders: true)
    }

    @objc func serviceCompressZip(_ pboard: NSPasteboard, userData: String?, error: AutoreleasingUnsafeMutablePointer<NSString?>) {
        let urls = urlsFromPasteboard(pboard)
        guard !urls.isEmpty else { return }
        NSApp.activate(ignoringOtherApps: true)
        state?.createArchive(sources: urls, preset: .zip, level: 5, password: nil, encryptHeaders: false)
    }

    @objc func serviceVerifyChecksum(_ pboard: NSPasteboard, userData: String?, error: AutoreleasingUnsafeMutablePointer<NSString?>) {
        let urls = urlsFromPasteboard(pboard)
        guard let first = urls.first else { return }
        NSApp.activate(ignoringOtherApps: true)
        state?.inspectChecksums(for: first)
    }
}
