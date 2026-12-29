import AppKit
import SwiftUI
import UniformTypeIdentifiers
import ZiptideKit

struct ContentView: View {
    @ObservedObject var state: ZiptideAppState
    @State private var isDropTargeted = false

    var body: some View {
        VStack(spacing: 0) {
            if let error = state.errorMessage {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundColor(.orange)
                    Text(error)
                        .font(.callout)
                        .lineLimit(2)
                    Spacer()
                    Button("Dismiss") { state.errorMessage = nil }
                        .buttonStyle(.borderless)
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 8)
                .background(Color.orange.opacity(0.14))
                Divider()
            }

            if let snapshot = state.snapshot {
                archiveBrowser(snapshot: snapshot)
            } else {
                welcomeView
            }

            Divider()
            statusBar
        }
        .toolbar {
            ToolbarItemGroup(placement: .automatic) {
                Button { state.openArchivePanel() } label: {
                    Label("Open", systemImage: "folder")
                }
                Button { state.openCreateArchivePanel() } label: {
                    Label("Compress", systemImage: "archivebox.fill")
                }

                if state.snapshot != nil {
                    Button { state.smartExtractCurrentArchive() } label: {
                        Label("Smart Extract", systemImage: "arrow.down.doc")
                    }
                    Button { state.extractCurrentToChosenFolder() } label: {
                        Label("Extract To…", systemImage: "folder.badge.plus")
                    }
                    Button { state.testCurrentArchive() } label: {
                        Label("Test", systemImage: "checkmark.shield")
                    }
                    Button { state.inspectCurrentChecksums() } label: {
                        Label("Hashes", systemImage: "number")
                    }
                    Button { state.closeArchive() } label: {
                        Label("Close", systemImage: "xmark.circle")
                    }
                }

                Button { state.showPolicySheet = true } label: {
                    Label("Policy", systemImage: "lock.shield")
                }
            }
        }
        .onDrop(of: [.fileURL], isTargeted: $isDropTargeted) { providers in
            loadDroppedFileURLs(from: providers)
            return true
        }
        .sheet(isPresented: $state.showCreateSheet) {
            CreateArchiveSheet(sources: state.createSources) { preset, level, password, encryptHeaders in
                state.showCreateSheet = false
                state.createArchive(
                    sources: state.createSources,
                    preset: preset,
                    level: level,
                    password: password,
                    encryptHeaders: encryptHeaders
                )
            }
        }
        .sheet(isPresented: $state.showChecksumSheet) {
            ChecksumSheet(
                fileName: state.checksumTargetName,
                digests: state.checksums,
                onCopy: { state.copyToClipboard($0) }
            )
        }
        .sheet(isPresented: $state.showPolicySheet) {
            PolicySheet(engineVersion: state.engineVersion, policy: state.policyStatus)
        }
        .sheet(isPresented: $state.showPasswordSheet) {
            PasswordSheet(fileName: state.pendingPasswordURL?.lastPathComponent ?? "Archive") { password in
                state.showPasswordSheet = false
                if let url = state.pendingPasswordURL {
                    state.openArchive(url: url, password: password)
                }
            }
        }
    }

    private var welcomeView: some View {
        VStack(spacing: 20) {
            Spacer()
            VStack(spacing: 12) {
                Image(systemName: "archivebox.circle.fill")
                    .font(.system(size: 54))
                    .foregroundStyle(.tint)
                Text("Ziptide")
                    .font(.largeTitle.weight(.bold))
                Text("Zero-telemetry archive manager with smart extraction, quarantine propagation, and enterprise MDM governance.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 480)
            }

            HStack(spacing: 12) {
                Button("Open Archive…") { state.openArchivePanel() }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                Button("Compress Files…") { state.openCreateArchivePanel() }
                    .buttonStyle(.bordered)
                    .controlSize(.large)
            }

            RoundedRectangle(cornerRadius: 12)
                .strokeBorder(
                    isDropTargeted ? Color.accentColor : Color.secondary.opacity(0.35),
                    style: StrokeStyle(lineWidth: 2, dash: [7, 5])
                )
                .background(
                    RoundedRectangle(cornerRadius: 12)
                        .fill(isDropTargeted ? Color.accentColor.opacity(0.08) : Color.clear)
                )
                .overlay(
                    VStack(spacing: 4) {
                        Text("Drop an archive here to inspect & extract")
                            .font(.headline)
                        Text("Drop regular files or folders to compress (.tar.zst, .7z, .zip)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                )
                .frame(maxWidth: 480, maxHeight: 96)

            if !state.recentArchives.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Recent Archives")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    ForEach(state.recentArchives.prefix(5), id: \.path) { url in
                        Button {
                            state.openArchive(url: url)
                        } label: {
                            HStack {
                                Image(systemName: "doc.zipper")
                                Text(url.lastPathComponent)
                                Spacer()
                                Text(url.deletingLastPathComponent().lastPathComponent)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(12)
                .frame(maxWidth: 480)
                .background(Color(nsColor: .controlBackgroundColor))
                .cornerRadius(10)
            }

            Spacer()
        }
        .padding(24)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func archiveBrowser(snapshot: ArchiveSnapshot) -> some View {
        VStack(spacing: 0) {
            // Breadcrumb + search header
            HStack(spacing: 10) {
                Button { state.navigateUp() } label: {
                    Image(systemName: "chevron.left")
                }
                .buttonStyle(.borderless)
                .disabled(state.currentFolder.isEmpty)

                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 4) {
                        ForEach(Array(state.breadcrumbs.enumerated()), id: \.offset) { idx, crumb in
                            if idx > 0 {
                                Text("/")
                                    .foregroundStyle(.tertiary)
                            }
                            Button(crumb.label) {
                                state.currentFolder = crumb.path
                                state.searchQuery = ""
                            }
                            .buttonStyle(.borderless)
                            .fontWeight(idx == state.breadcrumbs.count - 1 ? .semibold : .regular)
                        }
                    }
                }

                Spacer()

                securityBadge(severity: snapshot.highestSeverity)

                TextField("Filter entries…", text: $state.searchQuery)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 200)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .background(Color(nsColor: .windowBackgroundColor))

            Divider()

            HSplitView {
                // Entry list
                List(selection: $state.selectedEntryID) {
                    ForEach(state.visibleItems) { item in
                        HStack(spacing: 8) {
                            Image(systemName: item.isFolder ? "folder.fill" : (item.encrypted ? "lock.doc" : "doc"))
                                .foregroundStyle(item.isFolder ? Color.accentColor : Color.secondary)
                                .frame(width: 16)
                            Text(item.name)
                                .lineLimit(1)
                                .truncationMode(.middle)
                            Spacer()
                            Text(item.isFolder ? "—" : ByteSizeFormatter.format(item.size))
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                                .frame(width: 82, alignment: .trailing)
                            Text(item.modified.isEmpty ? "—" : item.modified)
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                                .frame(width: 132, alignment: .trailing)
                        }
                        .contentShape(Rectangle())
                        .onTapGesture(count: 2) {
                            state.activateItem(item)
                        }
                        .onTapGesture {
                            state.selectedEntryID = item.id
                            if let entry = item.entry, !item.isFolder {
                                state.loadPreview(for: entry)
                            }
                        }
                        .tag(item.id)
                    }
                }
                .listStyle(.inset(alternatesRowBackgrounds: true))
                .frame(minWidth: 420)

                // Right inspector: Security findings + 256 KiB bounded preview
                inspectorPane(snapshot: snapshot)
                    .frame(minWidth: 280, idealWidth: 340)
            }
        }
    }

    private func inspectorPane(snapshot: ArchiveSnapshot) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 6) {
                Text(URL(fileURLWithPath: snapshot.metadata.archivePath).lastPathComponent)
                    .font(.headline)
                    .lineLimit(2)
                HStack(spacing: 12) {
                    Text(snapshot.metadata.archiveType)
                    Text("•")
                    Text("\(snapshot.metadata.fileCount) files")
                    Text("•")
                    Text(ByteSizeFormatter.format(snapshot.metadata.physicalSize))
                }
                .font(.caption)
                .foregroundStyle(.secondary)

                if !snapshot.findings.isEmpty {
                    Divider().padding(.vertical, 4)
                    Text("Security Findings (\(snapshot.findings.count))")
                        .font(.caption.weight(.semibold))
                    ForEach(snapshot.findings.prefix(6)) { finding in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(finding.category)
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(colorFor(severity: finding.severity))
                            Text(finding.detail)
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                        .padding(.vertical, 2)
                    }
                }
            }
            .padding(12)

            Divider()

            HStack {
                Text("Read-Only Preview (≤ 256 KiB)")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                if state.preview != nil {
                    Picker("", selection: $state.showHexPreview) {
                        Text("Text").tag(false)
                        Text("Hex").tag(true)
                    }
                    .pickerStyle(.segmented)
                    .frame(width: 110)
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 6)

            if let preview = state.preview {
                ScrollView([.vertical, .horizontal]) {
                    Text((state.showHexPreview || preview.isBinary) ? preview.hexDump : preview.text)
                        .font(.system(size: 11.5, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(10)
                }
                .background(Color(nsColor: .textBackgroundColor))
            } else {
                VStack {
                    Spacer()
                    Text("Select a file to inspect safely in memory without extracting to disk.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .padding()
                    Spacer()
                }
                .frame(maxWidth: .infinity)
            }
        }
    }

    private var statusBar: some View {
        HStack(spacing: 8) {
            if state.isBusy {
                ProgressView()
                    .controlSize(.small)
            }
            Text(state.statusMessage)
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(1)
            Spacer()
            Text(state.engineVersion)
                .font(.caption)
                .foregroundStyle(.tertiary)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 6)
    }

    private func securityBadge(severity: SecuritySeverity) -> some View {
        Text(severity.label)
            .font(.caption.weight(.semibold))
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .background(colorFor(severity: severity).opacity(0.16))
            .foregroundStyle(colorFor(severity: severity))
            .clipShape(Capsule())
    }

    private func colorFor(severity: SecuritySeverity) -> Color {
        switch severity {
        case .safe: return .green
        case .info: return .blue
        case .warning: return .orange
        case .critical: return .red
        }
    }

    private func loadDroppedFileURLs(from providers: [NSItemProvider]) {
        let group = DispatchGroup()
        var urls: [URL] = []
        let lock = NSLock()

        for provider in providers {
            if provider.hasItemConformingToTypeIdentifier(UTType.fileURL.identifier) {
                group.enter()
                provider.loadItem(forTypeIdentifier: UTType.fileURL.identifier, options: nil) { item, _ in
                    defer { group.leave() }
                    var resolved: URL?
                    if let data = item as? Data {
                        resolved = URL(dataRepresentation: data, relativeTo: nil)
                    } else if let url = item as? URL {
                        resolved = url
                    }
                    if let resolved {
                        lock.lock()
                        urls.append(resolved)
                        lock.unlock()
                    }
                }
            }
        }

        group.notify(queue: .main) {
            state.handleDroppedURLs(urls)
        }
    }
}

private struct CreateArchiveSheet: View {
    let sources: [URL]
    let onCreate: (CompressionPreset, Int, String?, Bool) -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var preset: CompressionPreset = .tarZst
    @State private var level: Int = 5
    @State private var password: String = ""
    @State private var encryptHeaders: Bool = true

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Create Archive")
                .font(.title2.weight(.semibold))
            Text("Compressing \(sources.count) item\(sources.count == 1 ? "" : "s") into \(sources.first?.deletingLastPathComponent().lastPathComponent ?? "folder")")
                .font(.callout)
                .foregroundStyle(.secondary)

            Form {
                Picker("Format", selection: $preset) {
                    ForEach(CompressionPreset.allCases) { p in
                        Text(p.displayName).tag(p)
                    }
                }
                Stepper("Compression Level: \(level)", value: $level, in: 1...9)

                if preset.supportsEncryption {
                    SecureField("Optional Password", text: $password)
                    if preset.supportsHeaderEncryption {
                        Toggle("Encrypt filenames (-mhe=on)", isOn: $encryptHeaders)
                    }
                }
            }

            HStack {
                Spacer()
                Button("Cancel") { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button("Create") {
                    onCreate(preset, level, password.isEmpty ? nil : password, encryptHeaders)
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 420)
    }
}

private struct ChecksumSheet: View {
    let fileName: String
    let digests: [HashDigest]
    let onCopy: (String) -> Void
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Checksums — \(fileName)")
                .font(.title3.weight(.semibold))
            ForEach(digests) { digest in
                HStack(alignment: .firstTextBaseline) {
                    Text(digest.algorithm)
                        .font(.caption.weight(.semibold))
                        .frame(width: 72, alignment: .leading)
                    Text(digest.hexValue)
                        .font(.system(size: 11.5, design: .monospaced))
                        .textSelection(.enabled)
                        .lineLimit(2)
                    Spacer()
                    Button("Copy") { onCopy(digest.hexValue) }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                }
            }
            HStack {
                Spacer()
                Button("Done") { dismiss() }
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 560)
    }
}

private struct PolicySheet: View {
    let engineVersion: String
    let policy: PolicyStatus?
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Enterprise MDM Policy & Mitigations")
                .font(.title3.weight(.semibold))
            Text(engineVersion)
                .font(.caption)
                .foregroundStyle(.secondary)

            if let p = policy {
                Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 6) {
                    policyRow("Policy Source", p.source)
                    policyRow("Quarantine xattr", p.quarantineModeDescription)
                    policyRow("Block Symlinks", p.blockSymlinksOnExtract ? "Enforced" : "Allowed")
                    policyRow("Max Extract Size", p.maxExtractionSizeMb == 0 ? "Unlimited" : "\(p.maxExtractionSizeMb) MiB")
                    policyRow("Max Ratio", p.maxExpansionRatio == 0 ? "Unlimited" : "\(p.maxExpansionRatio)x")
                    policyRow("Blocked Handlers", p.blockedHandlers.isEmpty ? "(none)" : p.blockedHandlers.joined(separator: ", "))
                    policyRow("Blocked Codecs", p.blockedCodecs.isEmpty ? "(none)" : p.blockedCodecs.joined(separator: ", "))
                }
                .font(.callout)
            } else {
                Text("Unable to probe engine policy status.")
                    .foregroundStyle(.secondary)
            }

            HStack {
                Spacer()
                Button("Close") { dismiss() }
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 520)
    }

    private func policyRow(_ label: String, _ value: String) -> some View {
        GridRow {
            Text(label)
                .foregroundStyle(.secondary)
            Text(value)
                .textSelection(.enabled)
        }
    }
}

private struct PasswordSheet: View {
    let fileName: String
    let onUnlock: (String) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var password: String = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Password Required")
                .font(.title3.weight(.semibold))
            Text("Enter the password to open \(fileName):")
                .font(.callout)
                .foregroundStyle(.secondary)
            SecureField("Archive password", text: $password)
                .textFieldStyle(.roundedBorder)
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button("Unlock") { onUnlock(password) }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                    .disabled(password.isEmpty)
            }
        }
        .padding(20)
        .frame(width: 380)
    }
}
