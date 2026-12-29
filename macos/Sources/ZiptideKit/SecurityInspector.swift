import Foundation

public enum SecurityInspector {
    private static let bidiScalars: Set<UInt32> = [
        0x200E, 0x200F, // LRM, RLM
        0x202A, 0x202B, 0x202C, 0x202D, 0x202E, // LRE, RLE, PDF, LRO, RLO
        0x2066, 0x2067, 0x2068, 0x2069, // LRI, RLI, FSI, PDI
    ]

    private static let decoyExtensions: Set<String> = [
        "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "png", "jpg", "jpeg", "gif", "mp4",
    ]

    private static let executableExtensions: Set<String> = [
        "app", "command", "pkg", "dmg", "sh", "zsh", "bash", "py", "rb", "pl",
        "scpt", "applescript", "exe", "bat", "cmd", "ps1", "vbs", "js", "msi", "scr", "com",
    ]

    public static func analyze(metadata: ArchiveMetadata, entries: [ArchiveEntry]) -> [SecurityFinding] {
        var findings: [SecurityFinding] = []

        for entry in entries {
            let raw = entry.rawPath
            let slashNorm = raw.replacingOccurrences(of: "\\", with: "/")

            // 1. Absolute / UNC / drive paths
            if slashNorm.hasPrefix("/") || raw.hasPrefix("\\\\") || hasDrivePrefix(raw) {
                findings.append(SecurityFinding(
                    severity: .critical,
                    category: "Absolute Path",
                    entryPath: raw,
                    detail: "Entry uses an absolute or root-anchored path."
                ))
            }

            // 2. Zip-Slip path traversal ("..")
            let components = slashNorm.split(separator: "/")
            if components.contains("..") {
                findings.append(SecurityFinding(
                    severity: .critical,
                    category: "Path Traversal (Zip-Slip)",
                    entryPath: raw,
                    detail: "Entry contains '..' parent directory traversal segment."
                ))
            }

            // 3. Unicode BiDi override spoofing
            if raw.unicodeScalars.contains(where: { bidiScalars.contains($0.value) }) {
                findings.append(SecurityFinding(
                    severity: .critical,
                    category: "Unicode BiDi Spoofing",
                    entryPath: raw,
                    detail: "Entry filename contains bidirectional override control characters."
                ))
            }

            // 4. Symlink / hardlink inspection
            if entry.isSymlink || entry.isHardlink {
                let target = entry.symlinkTarget ?? entry.hardlinkTarget ?? ""
                let targetNorm = target.replacingOccurrences(of: "\\", with: "/")
                let escapes = targetNorm.hasPrefix("/") || targetNorm.split(separator: "/").contains("..")
                findings.append(SecurityFinding(
                    severity: escapes ? .critical : .warning,
                    category: entry.isSymlink ? "Symbolic Link" : "Hard Link",
                    entryPath: raw,
                    detail: escapes
                        ? "Link target '\(target)' escapes extraction root."
                        : "Archive contains a filesystem link\(target.isEmpty ? "" : " -> \(target)")."
                ))
            }

            // 5. Double-extension lure (e.g. invoice.pdf.command)
            if !entry.isFolder {
                let parts = entry.fileName.lowercased().split(separator: ".").map(String.init)
                if parts.count >= 3 {
                    let prev = parts[parts.count - 2]
                    let last = parts[parts.count - 1]
                    if decoyExtensions.contains(prev) && executableExtensions.contains(last) {
                        findings.append(SecurityFinding(
                            severity: .warning,
                            category: "Double-Extension Lure",
                            entryPath: raw,
                            detail: "Disguised executable extension '.\(prev).\(last)'."
                        ))
                    }
                }
            }
        }

        // 6. Zip-bomb expansion ratio check
        if metadata.totalUncompressedSize >= 50 * 1024 * 1024 && metadata.expansionRatio >= 100.0 {
            findings.append(SecurityFinding(
                severity: .warning,
                category: "High Expansion Ratio",
                entryPath: metadata.archivePath,
                detail: String(
                    format: "Uncompressed size (%@) is %.0fx larger than archive size (%@).",
                    ByteSizeFormatter.format(metadata.totalUncompressedSize),
                    metadata.expansionRatio,
                    ByteSizeFormatter.format(metadata.physicalSize)
                )
            ))
        }

        // 7. Encrypted entries informational notice
        if metadata.encryptedEntryCount > 0 {
            findings.append(SecurityFinding(
                severity: .info,
                category: "Encrypted Content",
                entryPath: metadata.archivePath,
                detail: "\(metadata.encryptedEntryCount) encrypted entr\(metadata.encryptedEntryCount == 1 ? "y" : "ies") require a password to extract."
            ))
        }

        return findings.sorted { $0.severity > $1.severity }
    }

    private static func hasDrivePrefix(_ raw: String) -> Bool {
        let chars = Array(raw)
        return chars.count >= 2 && chars[0].isASCII && chars[0].isLetter && chars[1] == ":"
    }
}
