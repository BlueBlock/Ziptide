import Foundation

public enum ZiptideEngineError: LocalizedError, Sendable {
    case engineNotFound
    case commandFailed(code: Int32, message: String)
    case invalidInput(String)

    public var errorDescription: String? {
        switch self {
        case .engineNotFound:
            return "Could not locate the Ziptide core engine binary ('ziptide')."
        case let .commandFailed(code, message):
            return message.isEmpty ? "Ziptide engine exited with code \(code)." : message
        case let .invalidInput(msg):
            return msg
        }
    }
}

public final class ZiptideEngine: @unchecked Sendable {
    public let executableURL: URL

    public init(executableURL: URL) {
        self.executableURL = executableURL
    }

    /// Locates the bundled `ziptide` engine inside `Ziptide.app` (or Quick Look `.appex`),
    /// falling back to `ZIPTIDE_BIN`, Homebrew, or `/usr/local/bin/ziptide`.
    public static func locate(bundle: Bundle = .main) throws -> ZiptideEngine {
        var candidates: [URL] = []

        if let envBin = ProcessInfo.processInfo.environment["ZIPTIDE_BIN"], !envBin.isEmpty {
            candidates.append(URL(fileURLWithPath: envBin))
        }

        let bundleURL = bundle.bundleURL
        // Inside Ziptide.app/Contents/Helpers/ziptide
        candidates.append(bundleURL.appendingPathComponent("Contents/Helpers/ziptide"))
        // Inside ZiptideQuickLook.appex/Contents/Helpers/ziptide
        candidates.append(bundleURL.appendingPathComponent("Contents/Helpers/ziptide"))
        // Parent app when running from Ziptide.app/Contents/PlugIns/ZiptideQuickLook.appex
        candidates.append(
            bundleURL
                .deletingLastPathComponent() // PlugIns
                .deletingLastPathComponent() // Contents
                .appendingPathComponent("Helpers/ziptide")
        )
        // Sibling next to executable (e.g. dev builds)
        if let exe = bundle.executableURL {
            candidates.append(exe.deletingLastPathComponent().appendingPathComponent("ziptide"))
        }

        candidates.append(URL(fileURLWithPath: "/opt/homebrew/bin/ziptide"))
        candidates.append(URL(fileURLWithPath: "/usr/local/bin/ziptide"))
        candidates.append(URL(fileURLWithPath: "/usr/bin/ziptide"))

        let fm = FileManager.default
        for url in candidates {
            if fm.isExecutableFile(atPath: url.path) {
                return ZiptideEngine(executableURL: url)
            }
        }
        throw ZiptideEngineError.engineNotFound
    }

    public func version() throws -> String {
        let res = try run(arguments: ["--version"])
        return res.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    public func probePolicyStatus() throws -> PolicyStatus {
        let res = try run(arguments: ["--policy-status", "--json"])
        let data = Data(res.stdout.utf8)
        return try JSONDecoder().decode(PolicyStatus.self, from: data)
    }

    public func openArchive(at url: URL, password: String? = nil) throws -> ArchiveSnapshot {
        let attrs = try? FileManager.default.attributesOfItem(atPath: url.path)
        let physSize = (attrs?[.size] as? NSNumber)?.uint64Value ?? 0
        let compound = SltParser.isCompoundTar(path: url.path)

        let sltOutput: String
        if compound {
            sltOutput = try runCompoundTarListing(archiveURL: url, password: password)
        } else {
            var args = ["l", "-slt", "-bd"]
            if let pw = password, !pw.isEmpty {
                args.append("-p\(pw)")
            } else {
                args.append("-p")
            }
            args.append("--")
            args.append(url.path)
            sltOutput = try run(arguments: args).stdout
        }

        return SltParser.parseListing(
            sltOutput: sltOutput,
            archivePath: url.path,
            physicalSizeFallback: physSize,
            isCompoundTar: compound
        )
    }

    public func previewEntry(
        archiveURL: URL,
        entry: ArchiveEntry,
        password: String? = nil,
        maxBytes: Int = PreviewContent.maxPreviewBytes
    ) throws -> PreviewContent {
        guard !entry.isFolder else {
            return PreviewContent(entryPath: entry.normalizedPath, totalSize: 0, bytes: Data(), truncated: false)
        }

        let compound = SltParser.isCompoundTar(path: archiveURL.path)
        if compound {
            let (data, truncated) = try runCompoundTarPreview(
                archiveURL: archiveURL,
                entryRawPath: entry.rawPath,
                password: password,
                maxBytes: maxBytes
            )
            return PreviewContent(
                entryPath: entry.normalizedPath,
                totalSize: entry.size,
                bytes: data,
                truncated: truncated
            )
        }

        var args = ["x", "-so", "-bd", "-y", "-spd"]
        if let pw = password, !pw.isEmpty {
            args.append("-p\(pw)")
        } else {
            args.append("-p")
        }
        args.append("--")
        args.append(archiveURL.path)
        args.append(entry.rawPath)

        let (data, truncated) = try runBoundedStdout(arguments: args, maxBytes: maxBytes)
        return PreviewContent(
            entryPath: entry.normalizedPath,
            totalSize: entry.size,
            bytes: data,
            truncated: truncated
        )
    }

    public func smartExtract(archiveURL: URL, password: String? = nil) throws -> SmartExtractPlan {
        let snapshot = try openArchive(at: archiveURL, password: password)
        let plan = SmartExtractPlanner.plan(archiveURL: archiveURL, entries: snapshot.entries)
        try extract(archiveURL: archiveURL, to: plan.destinationDirectory, password: password)
        return plan
    }

    public func extractToFolder(archiveURL: URL, password: String? = nil) throws -> URL {
        let parent = archiveURL.deletingLastPathComponent()
        let stem = SltParser.stripArchiveStem(fileName: archiveURL.lastPathComponent)
        let dest = SmartExtractPlanner.uniqueURL(in: parent, stem: stem, suffix: "")
        try extract(archiveURL: archiveURL, to: dest, password: password)
        return dest
    }

    public func extract(
        archiveURL: URL,
        to destinationDirectory: URL,
        selectedRawPaths: [String] = [],
        password: String? = nil
    ) throws {
        try FileManager.default.createDirectory(at: destinationDirectory, withIntermediateDirectories: true)

        if SltParser.isCompoundTar(path: archiveURL.path) {
            try runCompoundTarExtract(
                archiveURL: archiveURL,
                to: destinationDirectory,
                selectedRawPaths: selectedRawPaths,
                password: password
            )
            return
        }

        var args = ["x", "-bd", "-y"]
        if !selectedRawPaths.isEmpty {
            args.append("-spd")
        }
        if let pw = password, !pw.isEmpty {
            args.append("-p\(pw)")
        }
        args.append("-o\(destinationDirectory.path)")
        args.append("--")
        args.append(archiveURL.path)
        args.append(contentsOf: selectedRawPaths)

        _ = try run(arguments: args)
    }

    public func createArchive(
        sources: [URL],
        destinationURL: URL,
        preset: CompressionPreset,
        level: Int = 5,
        password: String? = nil,
        encryptHeaders: Bool = true
    ) throws {
        guard let first = sources.first else {
            throw ZiptideEngineError.invalidInput("No source files selected.")
        }
        let baseDir = first.deletingLastPathComponent().standardizedFileURL
        let clampedLevel = max(0, min(9, level))

        var relInputs: [String] = []
        for src in sources {
            let std = src.standardizedFileURL
            if std.deletingLastPathComponent() == baseDir {
                let name = std.lastPathComponent
                relInputs.append(name.hasPrefix("-") ? "./\(name)" : name)
            } else {
                relInputs.append(std.path)
            }
        }

        if preset == .tarZst {
            try runCompoundTarZstCreate(
                workingDirectory: baseDir,
                relativeInputs: relInputs,
                destinationURL: destinationURL,
                level: clampedLevel
            )
            return
        }

        var args = ["a", "-bd", "-y", "-t\(preset.rawValue)", "-mx=\(clampedLevel)"]
        if let pw = password, !pw.isEmpty, preset.supportsEncryption {
            args.append("-p\(pw)")
            if encryptHeaders && preset.supportsHeaderEncryption {
                args.append("-mhe=on")
            }
        }
        args.append("--")
        args.append(destinationURL.path)
        args.append(contentsOf: relInputs)

        _ = try run(arguments: args, workingDirectory: baseDir)
    }

    public func testArchive(at url: URL, password: String? = nil) throws -> String {
        var args = ["t", "-bd", "-y"]
        if let pw = password, !pw.isEmpty {
            args.append("-p\(pw)")
        } else {
            args.append("-p")
        }
        args.append("--")
        args.append(url.path)
        _ = try run(arguments: args)
        return "Integrity test passed: Everything is Ok"
    }

    public func computeHashes(
        at url: URL,
        algorithms: [String] = ["SHA256", "SHA512", "CRC32", "BLAKE2sp", "BLAKE3", "XXH64"]
    ) -> [HashDigest] {
        var results: [HashDigest] = []
        for alg in algorithms {
            if let res = try? run(arguments: ["h", "-bd", "-scrc\(alg)", "--", url.path]),
               let digest = SltParser.parseHashDigest(output: res.stdout, algorithm: alg) {
                results.append(HashDigest(algorithm: alg, hexValue: digest))
            }
        }
        return results
    }

    // MARK: - Subprocess Execution (Zero Shell, Argv Only)

    private struct RunResult {
        let stdout: String
        let stderr: String
    }

    private func run(arguments: [String], workingDirectory: URL? = nil) throws -> RunResult {
        let process = Process()
        process.executableURL = executableURL
        process.arguments = arguments
        if let wd = workingDirectory {
            process.currentDirectoryURL = wd
        }
        let outPipe = Pipe()
        let errPipe = Pipe()
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = outPipe
        process.standardError = errPipe

        try process.run()

        // Drain stdout and stderr concurrently to avoid pipe buffer deadlocks
        let group = DispatchGroup()
        var outData = Data()
        var errData = Data()

        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            outData = outPipe.fileHandleForReading.readDataToEndOfFile()
            group.leave()
        }
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            errData = errPipe.fileHandleForReading.readDataToEndOfFile()
            group.leave()
        }

        process.waitUntilExit()
        group.wait()

        let stdout = String(data: outData, encoding: .utf8) ?? String(decoding: outData, as: UTF8.self)
        let stderr = String(data: errData, encoding: .utf8) ?? String(decoding: errData, as: UTF8.self)

        if process.terminationStatus != 0 {
            throw ZiptideEngineError.commandFailed(
                code: process.terminationStatus,
                message: Self.extractErrorLine(stdout: stdout, stderr: stderr)
            )
        }
        return RunResult(stdout: stdout, stderr: stderr)
    }

    private func runBoundedStdout(arguments: [String], maxBytes: Int) throws -> (Data, Bool) {
        let process = Process()
        process.executableURL = executableURL
        process.arguments = arguments
        let outPipe = Pipe()
        let errPipe = Pipe()
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = outPipe
        process.standardError = errPipe

        try process.run()

        let reader = outPipe.fileHandleForReading
        var buffer = Data()
        buffer.reserveCapacity(min(maxBytes, 65536))
        var truncated = false

        while true {
            let chunk = reader.availableData
            if chunk.isEmpty { break }
            let remaining = maxBytes - buffer.count
            if chunk.count > remaining {
                buffer.append(chunk.prefix(remaining))
                truncated = true
                process.terminate()
                break
            }
            buffer.append(chunk)
        }

        try? reader.close()
        let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()

        if !truncated && process.terminationStatus != 0 && buffer.isEmpty {
            let stderr = String(decoding: errData, as: UTF8.self)
            throw ZiptideEngineError.commandFailed(
                code: process.terminationStatus,
                message: Self.extractErrorLine(stdout: "", stderr: stderr)
            )
        }

        return (buffer, truncated)
    }

    // MARK: - Streaming Compound .tar.* Pipelines

    private func runCompoundTarListing(archiveURL: URL, password: String?) throws -> String {
        let pipe = Pipe()
        let outer = Process()
        outer.executableURL = executableURL
        var outerArgs = ["x", "-so", "-bd"]
        if let pw = password, !pw.isEmpty { outerArgs.append("-p\(pw)") } else { outerArgs.append("-p") }
        outerArgs.append("--")
        outerArgs.append(archiveURL.path)
        outer.arguments = outerArgs
        outer.standardInput = FileHandle.nullDevice
        outer.standardOutput = pipe
        let outerErr = Pipe()
        outer.standardError = outerErr

        let inner = Process()
        inner.executableURL = executableURL
        inner.arguments = ["l", "-slt", "-ttar", "-si", "-bd"]
        inner.standardInput = pipe
        let innerOut = Pipe()
        let innerErr = Pipe()
        inner.standardOutput = innerOut
        inner.standardError = innerErr

        try outer.run()
        try inner.run()
        // Close parent's write handle so inner receives EOF when outer exits
        try? pipe.fileHandleForWriting.close()

        let group = DispatchGroup()
        var outData = Data()
        var err1 = Data()
        var err2 = Data()

        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            outData = innerOut.fileHandleForReading.readDataToEndOfFile()
            group.leave()
        }
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            err1 = outerErr.fileHandleForReading.readDataToEndOfFile()
            group.leave()
        }
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            err2 = innerErr.fileHandleForReading.readDataToEndOfFile()
            group.leave()
        }

        outer.waitUntilExit()
        inner.waitUntilExit()
        group.wait()

        if outer.terminationStatus != 0 || inner.terminationStatus != 0 {
            let msg = Self.extractErrorLine(
                stdout: String(decoding: err1, as: UTF8.self),
                stderr: String(decoding: err2, as: UTF8.self)
            )
            throw ZiptideEngineError.commandFailed(
                code: inner.terminationStatus != 0 ? inner.terminationStatus : outer.terminationStatus,
                message: msg
            )
        }
        return String(decoding: outData, as: UTF8.self)
    }

    private func runCompoundTarPreview(
        archiveURL: URL,
        entryRawPath: String,
        password: String?,
        maxBytes: Int
    ) throws -> (Data, Bool) {
        let pipe = Pipe()
        let outer = Process()
        outer.executableURL = executableURL
        var outerArgs = ["x", "-so", "-bd"]
        if let pw = password, !pw.isEmpty { outerArgs.append("-p\(pw)") } else { outerArgs.append("-p") }
        outerArgs.append("--")
        outerArgs.append(archiveURL.path)
        outer.arguments = outerArgs
        outer.standardInput = FileHandle.nullDevice
        outer.standardOutput = pipe
        outer.standardError = FileHandle.nullDevice

        let inner = Process()
        inner.executableURL = executableURL
        inner.arguments = ["x", "-so", "-ttar", "-si", "-bd", "-y", "-spd", "--", entryRawPath]
        inner.standardInput = pipe
        let innerOut = Pipe()
        inner.standardOutput = innerOut
        inner.standardError = FileHandle.nullDevice

        try outer.run()
        try inner.run()
        try? pipe.fileHandleForWriting.close()

        let reader = innerOut.fileHandleForReading
        var buf = Data()
        buf.reserveCapacity(min(maxBytes, 65536))
        var truncated = false

        while true {
            let chunk = reader.availableData
            if chunk.isEmpty { break }
            let remaining = maxBytes - buf.count
            if chunk.count > remaining {
                buf.append(chunk.prefix(remaining))
                truncated = true
                inner.terminate()
                outer.terminate()
                break
            }
            buf.append(chunk)
        }

        try? reader.close()
        inner.waitUntilExit()
        outer.waitUntilExit()
        return (buf, truncated)
    }

    private func runCompoundTarExtract(
        archiveURL: URL,
        to destinationDirectory: URL,
        selectedRawPaths: [String],
        password: String?
    ) throws {
        let pipe = Pipe()
        let outer = Process()
        outer.executableURL = executableURL
        var outerArgs = ["x", "-so", "-bd"]
        if let pw = password, !pw.isEmpty { outerArgs.append("-p\(pw)") } else { outerArgs.append("-p") }
        outerArgs.append("--")
        outerArgs.append(archiveURL.path)
        outer.arguments = outerArgs
        outer.standardInput = FileHandle.nullDevice
        outer.standardOutput = pipe
        let outerErr = Pipe()
        outer.standardError = outerErr

        let inner = Process()
        inner.executableURL = executableURL
        var innerArgs = ["x", "-ttar", "-si", "-bd", "-y"]
        if !selectedRawPaths.isEmpty {
            innerArgs.append("-spd")
        }
        innerArgs.append("-o\(destinationDirectory.path)")
        if !selectedRawPaths.isEmpty {
            innerArgs.append("--")
            innerArgs.append(contentsOf: selectedRawPaths)
        }
        inner.arguments = innerArgs
        inner.standardInput = pipe
        let innerOut = Pipe()
        let innerErr = Pipe()
        inner.standardOutput = innerOut
        inner.standardError = innerErr

        try outer.run()
        try inner.run()
        try? pipe.fileHandleForWriting.close()

        let group = DispatchGroup()
        var err1 = Data()
        var err2 = Data()
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            _ = innerOut.fileHandleForReading.readDataToEndOfFile()
            group.leave()
        }
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            err1 = outerErr.fileHandleForReading.readDataToEndOfFile()
            group.leave()
        }
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            err2 = innerErr.fileHandleForReading.readDataToEndOfFile()
            group.leave()
        }

        outer.waitUntilExit()
        inner.waitUntilExit()
        group.wait()

        if outer.terminationStatus != 0 || inner.terminationStatus != 0 {
            throw ZiptideEngineError.commandFailed(
                code: inner.terminationStatus != 0 ? inner.terminationStatus : outer.terminationStatus,
                message: Self.extractErrorLine(
                    stdout: String(decoding: err1, as: UTF8.self),
                    stderr: String(decoding: err2, as: UTF8.self)
                )
            )
        }
    }

    private func runCompoundTarZstCreate(
        workingDirectory: URL,
        relativeInputs: [String],
        destinationURL: URL,
        level: Int
    ) throws {
        let pipe = Pipe()
        let tarProc = Process()
        tarProc.executableURL = executableURL
        tarProc.currentDirectoryURL = workingDirectory
        tarProc.arguments = ["a", "-ttar", "-so", "-bd", "--", "archive.tar"] + relativeInputs
        tarProc.standardInput = FileHandle.nullDevice
        tarProc.standardOutput = pipe
        let err1Pipe = Pipe()
        tarProc.standardError = err1Pipe

        let zstProc = Process()
        zstProc.executableURL = executableURL
        zstProc.currentDirectoryURL = workingDirectory
        zstProc.arguments = ["a", "-tzstd", "-si", "-bd", "-y", "-mx=\(level)", "--", destinationURL.path]
        zstProc.standardInput = pipe
        let out2Pipe = Pipe()
        let err2Pipe = Pipe()
        zstProc.standardOutput = out2Pipe
        zstProc.standardError = err2Pipe

        try tarProc.run()
        try zstProc.run()
        try? pipe.fileHandleForWriting.close()

        let group = DispatchGroup()
        var err1 = Data()
        var err2 = Data()
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            _ = out2Pipe.fileHandleForReading.readDataToEndOfFile()
            group.leave()
        }
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            err1 = err1Pipe.fileHandleForReading.readDataToEndOfFile()
            group.leave()
        }
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            err2 = err2Pipe.fileHandleForReading.readDataToEndOfFile()
            group.leave()
        }

        tarProc.waitUntilExit()
        zstProc.waitUntilExit()
        group.wait()

        if tarProc.terminationStatus != 0 || zstProc.terminationStatus != 0 {
            throw ZiptideEngineError.commandFailed(
                code: zstProc.terminationStatus != 0 ? zstProc.terminationStatus : tarProc.terminationStatus,
                message: Self.extractErrorLine(
                    stdout: String(decoding: err1, as: UTF8.self),
                    stderr: String(decoding: err2, as: UTF8.self)
                )
            )
        }
    }

    private static func extractErrorLine(stdout: String, stderr: String) -> String {
        for source in [stderr, stdout] {
            for line in source.components(separatedBy: .newlines) {
                let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmed.hasPrefix("ERROR:") || trimmed.contains("Blocked by") || trimmed.contains("Wrong password") {
                    return trimmed
                }
            }
        }
        let fallback = stderr.trimmingCharacters(in: .whitespacesAndNewlines)
        return fallback.isEmpty ? stdout.trimmingCharacters(in: .whitespacesAndNewlines) : fallback
    }
}
