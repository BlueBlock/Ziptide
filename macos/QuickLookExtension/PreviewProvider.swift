import Foundation
import QuickLookUI
import UniformTypeIdentifiers
#if canImport(ZiptideKit)
import ZiptideKit
#endif

/// Data-based Quick Look Preview Extension for Ziptide.
/// Pressing Space on any supported archive in Finder renders its directory tree,
/// file sizes, encryption status, compression ratio, and security inspection
/// without extracting anything to disk.
@objc(ZiptideQuickLookProvider)
public final class PreviewProvider: QLPreviewProvider, QLPreviewingController {
    public func providePreview(for request: QLFilePreviewRequest) async throws -> QLPreviewReply {
        let archiveURL = request.fileURL
        let html: String

        do {
            let engine = try ZiptideEngine.locate(bundle: Bundle(for: PreviewProvider.self))
            let snapshot = try engine.openArchive(at: archiveURL)
            html = QuickLookHtmlRenderer.render(snapshot: snapshot)
        } catch {
            let safeName = QuickLookHtmlRenderer.escapeHTML(archiveURL.lastPathComponent)
            let safeErr = QuickLookHtmlRenderer.escapeHTML(error.localizedDescription)
            html = """
            <!DOCTYPE html>
            <html><head><meta charset="utf-8"><style>
            :root { color-scheme: light dark; }
            body { font-family: -apple-system, sans-serif; padding: 24px; }
            </style></head><body>
            <h2>\(safeName)</h2>
            <p>Unable to inspect archive: \(safeErr)</p>
            </body></html>
            """
        }

        let data = Data(html.utf8)
        let reply = QLPreviewReply(
            dataOfContentType: .html,
            contentSize: CGSize(width: 820, height: 640)
        ) { _ in
            data
        }
        reply.stringEncoding = .utf8
        return reply
    }
}
