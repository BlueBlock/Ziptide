import Foundation

public enum SltParser {
    public static let compoundTarSuffixes: [String] = [
        ".tar.zstd", ".tar.zst", ".tar.gz", ".tar.xz", ".tar.bz2",
        ".tar.lz4", ".tar.lzma", ".tar.lz", ".tar.br",
        ".tzst", ".tgz", ".txz", ".tbz2", ".tbz", ".tlz",
    ]

    public static let supportedArchiveSuffixes: [String] = compoundTarSuffixes + [
        ".7z", ".zip", ".rar", ".tar", ".gz", ".bz2", ".xz",
        ".zst", ".zstd", ".lz4", ".lz", ".lzma", ".br",
        ".iso", ".cab", ".wim", ".deb", ".rpm",
        ".cbz", ".cbr", ".cpio", ".squashfs", ".jar", ".arj", ".lha", ".lzh", ".xar",
    ]

    public static func isCompoundTar(path: String) -> Bool {
        let lower = URL(fileURLWithPath: path).lastPathComponent.lowercased()
        return compoundTarSuffixes.contains { lower.hasSuffix($0) }
    }

    public static func isArchivePath(_ path: String) -> Bool {
        let lower = URL(fileURLWithPath: path).lastPathComponent.lowercased()
        return supportedArchiveSuffixes.contains { lower.hasSuffix($0) }
    }

    public static func stripArchiveStem(fileName: String) -> String {
        let lower = fileName.lowercased()
        for suffix in compoundTarSuffixes {
            if lower.hasSuffix(suffix) && fileName.count > suffix.count {
                return String(fileName.dropLast(suffix.count))
            }
        }
        if let dot = fileName.lastIndex(of: "."), dot != fileName.startIndex {
            return String(fileName[..<dot])
        }
        return "\(fileName)-extracted"
    }

    public static func parseListing(
        sltOutput: String,
        archivePath: String,
        physicalSizeFallback: UInt64 = 0,
        isCompoundTar: Bool = false
    ) -> ArchiveSnapshot {
        let lines = sltOutput.components(separatedBy: .newlines)
        var inEntries = false
        var archiveType = isCompoundTar ? "tar (compressed)" : ""
        var physicalSize = physicalSizeFallback

        var entries: [ArchiveEntry] = []
        var current: [String: String] = [:]

        func flushCurrent() {
            guard let rawPath = current["Path"], !rawPath.isEmpty else {
                current.removeAll(keepingCapacity: true)
                return
            }
            let attrs = current["Attributes"] ?? ""
            let folderFlag = current["Folder"] ?? ""
            let isFolder = folderFlag == "+" || attrs.hasPrefix("D") || attrs.hasPrefix("d")
            let size = UInt64(current["Size"] ?? "") ?? 0
            let packed = UInt64(current["Packed Size"] ?? "") ?? 0
            let modified = current["Modified"] ?? ""
            let encrypted = (current["Encrypted"] ?? "") == "+"
            let method = current["Method"] ?? ""
            let crc = current["CRC"] ?? ""
            let sym = current["Symbolic Link"]
            let hard = current["Hard Link"]

            entries.append(ArchiveEntry(
                rawPath: rawPath,
                isFolder: isFolder,
                size: size,
                packedSize: packed,
                modified: modified,
                attributes: attrs,
                encrypted: encrypted,
                method: method,
                crc: crc,
                symlinkTarget: (sym?.isEmpty == false) ? sym : nil,
                hardlinkTarget: (hard?.isEmpty == false) ? hard : nil
            ))
            current.removeAll(keepingCapacity: true)
        }

        for rawLine in lines {
            let line = rawLine.trimmingCharacters(in: CharacterSet(charactersIn: "\r"))
            if !inEntries {
                if line.hasPrefix("----------") {
                    inEntries = true
                    continue
                }
                if let eq = line.range(of: " = ") {
                    let key = String(line[..<eq.lowerBound]).trimmingCharacters(in: .whitespaces)
                    let val = String(line[eq.upperBound...]).trimmingCharacters(in: .whitespaces)
                    if key == "Type" && !val.isEmpty {
                        archiveType = isCompoundTar ? "\(val) (compound)" : val
                    } else if key == "Physical Size", let parsed = UInt64(val), parsed > 0 {
                        if !isCompoundTar || physicalSize == 0 {
                            physicalSize = parsed
                        }
                    }
                }
                continue
            }

            if line.isEmpty {
                flushCurrent()
                continue
            }

            if let eq = line.range(of: " = ") {
                let key = String(line[..<eq.lowerBound]).trimmingCharacters(in: .whitespaces)
                let val = String(line[eq.upperBound...]).trimmingCharacters(in: .whitespaces)
                current[key] = val
            }
        }
        flushCurrent()

        var totalSize: UInt64 = 0
        var totalPacked: UInt64 = 0
        var fileCount = 0
        var folderCount = 0
        var encryptedCount = 0

        for e in entries {
            if e.isFolder {
                folderCount += 1
            } else {
                fileCount += 1
                totalSize = totalSize &+ e.size
                totalPacked = totalPacked &+ e.packedSize
            }
            if e.encrypted {
                encryptedCount += 1
            }
        }

        let metadata = ArchiveMetadata(
            archivePath: archivePath,
            archiveType: archiveType.isEmpty ? "Archive" : archiveType,
            physicalSize: physicalSize,
            totalUncompressedSize: totalSize,
            totalPackedSize: totalPacked,
            fileCount: fileCount,
            folderCount: folderCount,
            encryptedEntryCount: encryptedCount,
            isCompoundTar: isCompoundTar
        )

        let findings = SecurityInspector.analyze(metadata: metadata, entries: entries)
        return ArchiveSnapshot(metadata: metadata, entries: entries, findings: findings)
    }

    public static func parseHashDigest(output: String, algorithm: String) -> String? {
        let prefix = "\(algorithm.uppercased()) FOR DATA:"
        for rawLine in output.components(separatedBy: .newlines) {
            let trimmed = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.uppercased().hasPrefix(prefix) {
                let rest = trimmed.dropFirst(prefix.count).trimmingCharacters(in: .whitespaces)
                if let firstToken = rest.split(whereSeparator: { $0.isWhitespace }).first, !firstToken.isEmpty {
                    return String(firstToken)
                }
            }
        }
        return nil
    }
}

public struct FolderDisplayItem: Identifiable, Hashable, Sendable {
    public let id: String
    public let name: String
    public let fullPath: String
    public let isFolder: Bool
    public let size: UInt64
    public let packedSize: UInt64
    public let modified: String
    public let encrypted: Bool
    public let entry: ArchiveEntry?

    public init(
        name: String,
        fullPath: String,
        isFolder: Bool,
        size: UInt64,
        packedSize: UInt64,
        modified: String,
        encrypted: Bool,
        entry: ArchiveEntry?
    ) {
        self.id = "\(isFolder ? "D" : "F"):\(fullPath)"
        self.name = name
        self.fullPath = fullPath
        self.isFolder = isFolder
        self.size = size
        self.packedSize = packedSize
        self.modified = modified
        self.encrypted = encrypted
        self.entry = entry
    }
}

public enum ArchiveFolderBrowser {
    public static func items(
        in entries: [ArchiveEntry],
        folder: String,
        searchQuery: String
    ) -> [FolderDisplayItem] {
        let query = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if !query.isEmpty {
            return entries
                .filter { $0.normalizedPath.lowercased().contains(query) }
                .map { entry in
                    FolderDisplayItem(
                        name: entry.normalizedPath,
                        fullPath: entry.normalizedPath,
                        isFolder: entry.isFolder,
                        size: entry.size,
                        packedSize: entry.packedSize,
                        modified: entry.modified,
                        encrypted: entry.encrypted,
                        entry: entry
                    )
                }
                .sorted { a, b in
                    if a.isFolder != b.isFolder { return a.isFolder }
                    return a.name.localizedCaseInsensitiveCompare(b.name) == .orderedAscending
                }
        }

        let cleanFolder = folder.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        let prefix = cleanFolder.isEmpty ? "" : "\(cleanFolder)/"

        var folders: [String: (size: UInt64, packed: UInt64, modified: String, encrypted: Bool, entry: ArchiveEntry?)] = [:]
        var files: [FolderDisplayItem] = []

        for entry in entries {
            let p = entry.normalizedPath
            if p.isEmpty { continue }
            if !prefix.isEmpty && !p.hasPrefix(prefix) { continue }
            let rest = prefix.isEmpty ? p : String(p.dropFirst(prefix.count))
            if rest.isEmpty { continue }

            if let slash = rest.firstIndex(of: "/") {
                let childName = String(rest[..<slash])
                var agg = folders[childName] ?? (0, 0, entry.modified, false, nil)
                if !entry.isFolder {
                    agg.size = agg.size &+ entry.size
                    agg.packed = agg.packed &+ entry.packedSize
                }
                if entry.encrypted { agg.encrypted = true }
                folders[childName] = agg
            } else if entry.isFolder {
                var agg = folders[rest] ?? (0, 0, entry.modified, entry.encrypted, entry)
                agg.entry = entry
                if agg.modified.isEmpty { agg.modified = entry.modified }
                folders[rest] = agg
            } else {
                files.append(FolderDisplayItem(
                    name: rest,
                    fullPath: p,
                    isFolder: false,
                    size: entry.size,
                    packedSize: entry.packedSize,
                    modified: entry.modified,
                    encrypted: entry.encrypted,
                    entry: entry
                ))
            }
        }

        let mappedFolders: [FolderDisplayItem] = folders.map { name, info in
            let full = cleanFolder.isEmpty ? name : "\(cleanFolder)/\(name)"
            return FolderDisplayItem(
                name: name,
                fullPath: full,
                isFolder: true,
                size: info.size,
                packedSize: info.packed,
                modified: info.modified,
                encrypted: info.encrypted,
                entry: info.entry
            )
        }
        let folderItems = mappedFolders.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }

        let sortedFiles = files.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
        return folderItems + sortedFiles
    }
}
