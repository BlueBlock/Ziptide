import Foundation

public struct SmartExtractPlan: Equatable, Sendable {
    public let destinationDirectory: URL
    public let isSingleRoot: Bool
    public let rootName: String?

    public init(destinationDirectory: URL, isSingleRoot: Bool, rootName: String?) {
        self.destinationDirectory = destinationDirectory
        self.isSingleRoot = isSingleRoot
        self.rootName = rootName
    }
}

public enum SmartExtractPlanner {
    /// Determines whether an archive has a single safe top-level item (directory or file).
    /// - Single root: extract directly into `parentDirectory` (avoids `project/project` nesting).
    /// - Multi-root ("tarbomb") or unsafe entries: wrap into a fresh `<archive-stem>/` folder.
    public static func plan(
        archiveURL: URL,
        entries: [ArchiveEntry],
        parentDirectory: URL? = nil,
        exists: (URL) -> Bool = { FileManager.default.fileExists(atPath: $0.path) }
    ) -> SmartExtractPlan {
        let parent = parentDirectory ?? archiveURL.deletingLastPathComponent()
        let stem = SltParser.stripArchiveStem(fileName: archiveURL.lastPathComponent)

        var topLevels: Set<String> = []
        var unsafe = false

        for entry in entries {
            let norm = entry.rawPath.replacingOccurrences(of: "\\", with: "/")
            let trimmed = norm.hasPrefix("./") ? String(norm.dropFirst(2)) : norm
            if trimmed.isEmpty || trimmed == "." { continue }
            if trimmed.hasPrefix("/") || trimmed.split(separator: "/").contains("..") {
                unsafe = true
                break
            }
            if let first = trimmed.split(separator: "/").first {
                topLevels.insert(String(first))
            }
        }

        if !unsafe && topLevels.count == 1, let single = topLevels.first {
            return SmartExtractPlan(
                destinationDirectory: parent,
                isSingleRoot: true,
                rootName: single
            )
        }

        let uniqueDir = uniqueURL(in: parent, stem: stem, suffix: "", exists: exists)
        return SmartExtractPlan(
            destinationDirectory: uniqueDir,
            isSingleRoot: false,
            rootName: nil
        )
    }

    public static func uniqueURL(
        in directory: URL,
        stem: String,
        suffix: String,
        exists: (URL) -> Bool = { FileManager.default.fileExists(atPath: $0.path) }
    ) -> URL {
        let base = directory.appendingPathComponent("\(stem)\(suffix)")
        if !exists(base) { return base }
        var idx = 2
        while true {
            let candidate = directory.appendingPathComponent("\(stem)-\(idx)\(suffix)")
            if !exists(candidate) { return candidate }
            idx += 1
        }
    }
}
