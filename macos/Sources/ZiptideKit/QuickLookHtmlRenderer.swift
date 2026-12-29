import Foundation

/// Renders a self-contained, zero-CDN HTML preview of an archive for the macOS
/// Quick Look Preview Extension (press Space on any archive in Finder).
public enum QuickLookHtmlRenderer {
    public static func render(snapshot: ArchiveSnapshot, maxEntries: Int = 400) -> String {
        let meta = snapshot.metadata
        let fileName = escapeHTML(URL(fileURLWithPath: meta.archivePath).lastPathComponent)
        let formatLabel = escapeHTML(meta.archiveType)
        let ratioText = meta.totalUncompressedSize > 0
            ? String(format: "%.1f%%", meta.compressionRatioPercent)
            : "—"

        let severity = snapshot.highestSeverity
        let badgeClass: String
        switch severity {
        case .safe: badgeClass = "badge-safe"
        case .info: badgeClass = "badge-info"
        case .warning: badgeClass = "badge-warn"
        case .critical: badgeClass = "badge-crit"
        }

        var findingsHTML = ""
        if !snapshot.findings.isEmpty {
            let items = snapshot.findings.prefix(12).map { finding -> String in
                "<li><strong>\(escapeHTML(finding.category))</strong>: \(escapeHTML(finding.detail)) <code>\(escapeHTML(finding.entryPath))</code></li>"
            }.joined(separator: "\n")
            findingsHTML = """
            <section class="findings">
              <h2>Security Inspection (\(snapshot.findings.count))</h2>
              <ul>\(items)</ul>
            </section>
            """
        }

        let sortedEntries = snapshot.entries.sorted { a, b in
            if a.isFolder != b.isFolder { return a.isFolder }
            return a.normalizedPath.localizedCaseInsensitiveCompare(b.normalizedPath) == .orderedAscending
        }

        let visibleEntries = sortedEntries.prefix(maxEntries)
        let rowsHTML = visibleEntries.map { entry -> String in
            let icon = entry.isFolder ? "📁" : (entry.encrypted ? "🔒" : "📄")
            let sizeStr = entry.isFolder ? "—" : ByteSizeFormatter.format(entry.size)
            let packedStr = entry.isFolder ? "—" : (entry.packedSize > 0 ? ByteSizeFormatter.format(entry.packedSize) : "—")
            let mod = entry.modified.isEmpty ? "—" : escapeHTML(entry.modified)
            return """
            <tr>
              <td class="path">\(icon) \(escapeHTML(entry.normalizedPath))</td>
              <td class="num">\(escapeHTML(sizeStr))</td>
              <td class="num">\(escapeHTML(packedStr))</td>
              <td class="mod">\(mod)</td>
            </tr>
            """
        }.joined(separator: "\n")

        let truncationNotice = sortedEntries.count > maxEntries
            ? "<p class=\"truncated\">Showing first \(maxEntries) of \(sortedEntries.count) entries. Open in Ziptide for full search and preview.</p>"
            : ""

        return """
        <!DOCTYPE html>
        <html lang="en">
        <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>\(fileName) — Ziptide Quick Look</title>
        <style>
          :root {
            color-scheme: light dark;
            --bg: #ffffff;
            --surface: #f5f5f7;
            --border: #d2d2d7;
            --fg: #1d1d1f;
            --muted: #6e6e73;
            --safe-bg: #e7f6ec; --safe-fg: #126b36;
            --info-bg: #e8f1fd; --info-fg: #0b57d0;
            --warn-bg: #fef4e2; --warn-fg: #9a5b00;
            --crit-bg: #fdebec; --crit-fg: #b42318;
          }
          @media (prefers-color-scheme: dark) {
            :root {
              --bg: #1e1e1e;
              --surface: #2a2a2c;
              --border: #3d3d40;
              --fg: #f5f5f7;
              --muted: #a1a1a6;
              --safe-bg: #133122; --safe-fg: #6ce9a6;
              --info-bg: #142847; --info-fg: #84caff;
              --warn-bg: #3b2a0e; --warn-fg: #fec84b;
              --crit-bg: #3f1619; --crit-fg: #fda29b;
            }
          }
          * { box-sizing: border-box; }
          body {
            margin: 0;
            padding: 18px 20px;
            background: var(--bg);
            color: var(--fg);
            font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", sans-serif;
            font-size: 13px;
            line-height: 1.45;
          }
          header {
            display: flex;
            justify-content: space-between;
            align-items: baseline;
            gap: 12px;
            margin-bottom: 12px;
          }
          h1 { margin: 0; font-size: 17px; font-weight: 600; word-break: break-word; }
          .badge {
            padding: 3px 10px;
            border-radius: 999px;
            font-size: 11.5px;
            font-weight: 600;
            white-space: nowrap;
          }
          .badge-safe { background: var(--safe-bg); color: var(--safe-fg); }
          .badge-info { background: var(--info-bg); color: var(--info-fg); }
          .badge-warn { background: var(--warn-bg); color: var(--warn-fg); }
          .badge-crit { background: var(--crit-bg); color: var(--crit-fg); }
          .stats {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(120px, 1fr));
            gap: 8px;
            margin-bottom: 14px;
          }
          .stat {
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 8px 10px;
          }
          .stat-label { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; }
          .stat-val { font-size: 14px; font-weight: 600; margin-top: 2px; }
          .findings {
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 10px 14px;
            margin-bottom: 14px;
          }
          .findings h2 { margin: 0 0 6px 0; font-size: 12.5px; }
          .findings ul { margin: 0; padding-left: 18px; }
          .findings li { margin: 3px 0; }
          code { font-family: "SF Mono", Menlo, monospace; font-size: 11.5px; }
          table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
          th, td { padding: 6px 8px; border-bottom: 1px solid var(--border); text-align: left; }
          th { color: var(--muted); font-weight: 600; font-size: 11px; text-transform: uppercase; position: sticky; top: 0; background: var(--bg); }
          td.path { font-family: "SF Mono", Menlo, monospace; font-size: 12px; word-break: break-all; }
          td.num, th.num { text-align: right; white-space: nowrap; }
          td.mod { color: var(--muted); white-space: nowrap; }
          .truncated { color: var(--muted); margin-top: 10px; font-size: 12px; }
        </style>
        </head>
        <body>
          <header>
            <h1>\(fileName)</h1>
            <span class="badge \(badgeClass)">\(escapeHTML(severity.label))</span>
          </header>
          <div class="stats">
            <div class="stat"><div class="stat-label">Format</div><div class="stat-val">\(formatLabel)</div></div>
            <div class="stat"><div class="stat-label">Contents</div><div class="stat-val">\(meta.fileCount) files, \(meta.folderCount) folders</div></div>
            <div class="stat"><div class="stat-label">Uncompressed</div><div class="stat-val">\(escapeHTML(ByteSizeFormatter.format(meta.totalUncompressedSize)))</div></div>
            <div class="stat"><div class="stat-label">Archive Size</div><div class="stat-val">\(escapeHTML(ByteSizeFormatter.format(meta.physicalSize))) (\(ratioText))</div></div>
            <div class="stat"><div class="stat-label">Encrypted</div><div class="stat-val">\(meta.encryptedEntryCount > 0 ? "\(meta.encryptedEntryCount) items" : "No")</div></div>
          </div>
          \(findingsHTML)
          <table>
            <thead>
              <tr>
                <th>Path</th>
                <th class="num">Size</th>
                <th class="num">Packed</th>
                <th>Modified</th>
              </tr>
            </thead>
            <tbody>
              \(rowsHTML)
            </tbody>
          </table>
          \(truncationNotice)
        </body>
        </html>
        """
    }

    public static func escapeHTML(_ value: String) -> String {
        var out = ""
        out.reserveCapacity(value.count)
        for ch in value {
            switch ch {
            case "&": out += "&amp;"
            case "<": out += "&lt;"
            case ">": out += "&gt;"
            case "\"": out += "&quot;"
            case "'": out += "&#39;"
            default: out.append(ch)
            }
        }
        return out
    }
}
