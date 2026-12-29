import Foundation

public struct ArchiveEntry: Identifiable, Hashable, Sendable {
    public let id: String
    public let rawPath: String
    public let normalizedPath: String
    public let isFolder: Bool
    public let size: UInt64
    public let packedSize: UInt64
    public let modified: String
    public let attributes: String
    public let encrypted: Bool
    public let method: String
    public let crc: String
    public let symlinkTarget: String?
    public let hardlinkTarget: String?

    public init(
        rawPath: String,
        isFolder: Bool,
        size: UInt64,
        packedSize: UInt64,
        modified: String = "",
        attributes: String = "",
        encrypted: Bool = false,
        method: String = "",
        crc: String = "",
        symlinkTarget: String? = nil,
        hardlinkTarget: String? = nil
    ) {
        self.rawPath = rawPath
        let norm = rawPath
            .replacingOccurrences(of: "\\", with: "/")
            .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        self.normalizedPath = norm
        self.id = rawPath
        self.isFolder = isFolder
        self.size = size
        self.packedSize = packedSize
        self.modified = modified
        self.attributes = attributes
        self.encrypted = encrypted
        self.method = method
        self.crc = crc
        self.symlinkTarget = symlinkTarget
        self.hardlinkTarget = hardlinkTarget
    }

    public var isSymlink: Bool {
        if let s = symlinkTarget, !s.isEmpty { return true }
        return attributes.hasPrefix("l")
    }

    public var isHardlink: Bool {
        if let h = hardlinkTarget, !h.isEmpty { return true }
        return false
    }

    public var fileName: String {
        if let idx = normalizedPath.lastIndex(of: "/") {
            return String(normalizedPath[normalizedPath.index(after: idx)...])
        }
        return normalizedPath
    }
}

public struct ArchiveMetadata: Equatable, Sendable {
    public let archivePath: String
    public let archiveType: String
    public let physicalSize: UInt64
    public let totalUncompressedSize: UInt64
    public let totalPackedSize: UInt64
    public let fileCount: Int
    public let folderCount: Int
    public let encryptedEntryCount: Int
    public let isCompoundTar: Bool

    public init(
        archivePath: String,
        archiveType: String,
        physicalSize: UInt64,
        totalUncompressedSize: UInt64,
        totalPackedSize: UInt64,
        fileCount: Int,
        folderCount: Int,
        encryptedEntryCount: Int,
        isCompoundTar: Bool
    ) {
        self.archivePath = archivePath
        self.archiveType = archiveType
        self.physicalSize = physicalSize
        self.totalUncompressedSize = totalUncompressedSize
        self.totalPackedSize = totalPackedSize
        self.fileCount = fileCount
        self.folderCount = folderCount
        self.encryptedEntryCount = encryptedEntryCount
        self.isCompoundTar = isCompoundTar
    }

    public var compressionRatioPercent: Double {
        guard totalUncompressedSize > 0 else { return 0 }
        let basis = totalPackedSize > 0 ? totalPackedSize : physicalSize
        guard basis > 0 else { return 0 }
        return (Double(basis) / Double(totalUncompressedSize)) * 100.0
    }

    public var expansionRatio: Double {
        let basis = physicalSize > 0 ? physicalSize : totalPackedSize
        guard basis > 0 else { return 0 }
        return Double(totalUncompressedSize) / Double(basis)
    }
}

public struct ArchiveSnapshot: Sendable {
    public let metadata: ArchiveMetadata
    public let entries: [ArchiveEntry]
    public let findings: [SecurityFinding]

    public init(metadata: ArchiveMetadata, entries: [ArchiveEntry], findings: [SecurityFinding]) {
        self.metadata = metadata
        self.entries = entries
        self.findings = findings
    }

    public var highestSeverity: SecuritySeverity {
        findings.map(\.severity).max() ?? .safe
    }
}

public enum SecuritySeverity: Int, Comparable, Sendable {
    case safe = 0
    case info = 1
    case warning = 2
    case critical = 3

    public static func < (lhs: SecuritySeverity, rhs: SecuritySeverity) -> Bool {
        lhs.rawValue < rhs.rawValue
    }

    public var label: String {
        switch self {
        case .safe: return "Clean"
        case .info: return "Info"
        case .warning: return "Caution"
        case .critical: return "Blocked / High Risk"
        }
    }
}

public struct SecurityFinding: Identifiable, Hashable, Sendable {
    public let id: String
    public let severity: SecuritySeverity
    public let category: String
    public let entryPath: String
    public let detail: String

    public init(severity: SecuritySeverity, category: String, entryPath: String, detail: String) {
        self.id = "\(severity.rawValue):\(category):\(entryPath):\(detail)"
        self.severity = severity
        self.category = category
        self.entryPath = entryPath
        self.detail = detail
    }
}

public struct PolicyStatus: Decodable, Equatable, Sendable {
    public let source: String
    public let dynamicCodeMitigation: String
    public let childProcessMitigation: String
    public let writeZoneIdExtract: UInt32
    public let blockSymlinksOnExtract: Bool
    public let maxExtractionSizeMb: UInt32
    public let maxExpansionRatio: UInt32
    public let allowedHandlers: [String]
    public let blockedHandlers: [String]
    public let allowedCodecs: [String]
    public let blockedCodecs: [String]

    enum CodingKeys: String, CodingKey {
        case source = "policy_source"
        case dynamicCodeMitigation = "dynamic_code_mitigation"
        case childProcessMitigation = "child_process_mitigation"
        case writeZoneIdExtract = "write_zone_id_extract"
        case blockSymlinksOnExtract = "block_symlinks_on_extract"
        case maxExtractionSizeMb = "max_extraction_size_mb"
        case maxExpansionRatio = "max_expansion_ratio"
        case allowedHandlers = "allowed_handlers"
        case blockedHandlers = "blocked_handlers"
        case allowedCodecs = "allowed_codecs"
        case blockedCodecs = "blocked_codecs"
    }

    public init(
        source: String,
        dynamicCodeMitigation: String,
        childProcessMitigation: String,
        writeZoneIdExtract: UInt32,
        blockSymlinksOnExtract: Bool,
        maxExtractionSizeMb: UInt32,
        maxExpansionRatio: UInt32,
        allowedHandlers: [String],
        blockedHandlers: [String],
        allowedCodecs: [String],
        blockedCodecs: [String]
    ) {
        self.source = source
        self.dynamicCodeMitigation = dynamicCodeMitigation
        self.childProcessMitigation = childProcessMitigation
        self.writeZoneIdExtract = writeZoneIdExtract
        self.blockSymlinksOnExtract = blockSymlinksOnExtract
        self.maxExtractionSizeMb = maxExtractionSizeMb
        self.maxExpansionRatio = maxExpansionRatio
        self.allowedHandlers = allowedHandlers
        self.blockedHandlers = blockedHandlers
        self.allowedCodecs = allowedCodecs
        self.blockedCodecs = blockedCodecs
    }

    public var quarantineModeDescription: String {
        switch writeZoneIdExtract {
        case 0: return "Disabled (0)"
        case 2: return "Unsafe Files Only (2)"
        default: return "All Extracted Files (1)"
        }
    }
}

public struct HashDigest: Identifiable, Hashable, Sendable {
    public var id: String { algorithm }
    public let algorithm: String
    public let hexValue: String

    public init(algorithm: String, hexValue: String) {
        self.algorithm = algorithm
        self.hexValue = hexValue
    }
}

public struct PreviewContent: Sendable {
    public let entryPath: String
    public let totalSize: UInt64
    public let bytes: Data
    public let truncated: Bool
    public let isBinary: Bool
    public let text: String
    public let hexDump: String

    public static let maxPreviewBytes = 256 * 1024

    public init(entryPath: String, totalSize: UInt64, bytes: Data, truncated: Bool) {
        self.entryPath = entryPath
        self.totalSize = totalSize
        self.bytes = bytes
        self.truncated = truncated

        let sample = bytes.prefix(4096)
        let hasNul = sample.contains(0)
        if !hasNul, let utf8 = String(data: bytes, encoding: .utf8) {
            self.isBinary = false
            self.text = PreviewContent.stripTerminalEscapes(utf8)
        } else {
            self.isBinary = true
            self.text = ""
        }
        self.hexDump = PreviewContent.formatHexDump(bytes.prefix(16384))
    }

    public static func stripTerminalEscapes(_ input: String) -> String {
        // Strip ANSI CSI/OSC escape sequences and C0 controls (except tab/newline)
        var result = ""
        result.reserveCapacity(input.count)
        let scalars = Array(input.unicodeScalars)
        var i = 0
        while i < scalars.count {
            let s = scalars[i]
            if s.value == 0x1B {
                i += 1
                if i < scalars.count && scalars[i].value == 0x5B { // '[' CSI
                    i += 1
                    while i < scalars.count {
                        let v = scalars[i].value
                        i += 1
                        if v >= 0x40 && v <= 0x7E { break }
                    }
                } else if i < scalars.count && scalars[i].value == 0x5D { // ']' OSC
                    i += 1
                    while i < scalars.count {
                        let v = scalars[i].value
                        i += 1
                        if v == 0x07 { break }
                        if v == 0x1B && i < scalars.count && scalars[i].value == 0x5C {
                            i += 1
                            break
                        }
                    }
                }
                continue
            }
            if s.value < 0x20 && s.value != 0x09 && s.value != 0x0A && s.value != 0x0D {
                i += 1
                continue
            }
            result.unicodeScalars.append(s)
            i += 1
        }
        return result
    }

    public static func formatHexDump(_ slice: Data.SubSequence) -> String {
        var lines: [String] = []
        let bytes = Array(slice)
        var offset = 0
        while offset < bytes.count {
            let chunkEnd = min(offset + 16, bytes.count)
            let chunk = bytes[offset..<chunkEnd]
            let hexPart = (0..<16).map { idx -> String in
                if idx < chunk.count {
                    return String(format: "%02x", chunk[chunk.startIndex + idx])
                }
                return "  "
            }
            let leftHex = hexPart[0..<8].joined(separator: " ")
            let rightHex = hexPart[8..<16].joined(separator: " ")
            let ascii = chunk.map { b -> String in
                (b >= 0x20 && b <= 0x7E) ? String(UnicodeScalar(b)) : "."
            }.joined()
            lines.append(String(format: "%08x  %@  %@  |%@|", offset, leftHex, rightHex, ascii))
            offset += 16
        }
        return lines.joined(separator: "\n")
    }
}

public enum CompressionPreset: String, CaseIterable, Identifiable, Sendable {
    case tarZst = "tar.zst"
    case sevenZip = "7z"
    case zip = "zip"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .tarZst: return "Zstandard Tar (.tar.zst)"
        case .sevenZip: return "7-Zip (.7z)"
        case .zip: return "ZIP (.zip)"
        }
    }

    public var fileExtension: String {
        ".\(rawValue)"
    }

    public var supportsEncryption: Bool {
        self == .sevenZip || self == .zip
    }

    public var supportsHeaderEncryption: Bool {
        self == .sevenZip
    }
}

public enum ByteSizeFormatter {
    public static func format(_ bytes: UInt64) -> String {
        let units = ["B", "KiB", "MiB", "GiB", "TiB"]
        var value = Double(bytes)
        var unitIdx = 0
        while value >= 1024.0 && unitIdx < units.count - 1 {
            value /= 1024.0
            unitIdx += 1
        }
        if unitIdx == 0 {
            return "\(bytes) B"
        }
        return String(format: "%.1f %@", value, units[unitIdx])
    }
}
