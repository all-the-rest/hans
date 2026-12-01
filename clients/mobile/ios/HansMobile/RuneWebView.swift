import SwiftUI
import WebKit

/// Hosts the built static Rune site in a WKWebView. No native UI is
/// reimplemented: the view comes entirely from the bundled `hans_rune_ui`
/// client (app.js + app_bg.wasm + index.html).
struct RuneWebView: UIViewRepresentable {
    static let scheme = "hans-app"
    static let host = "asset"

    let credentials: RuntimeCredentials

    func makeCoordinator() -> Coordinator {
        Coordinator()
    }

    func makeUIView(context: Context) -> WKWebView {
        let configuration = WKWebViewConfiguration()
        configuration.preferences.javaScriptEnabled = true
        configuration.defaultWebpagePreferences.allowsContentJavaScript = true
        configuration.allowsInlineMediaPlayback = true
        // The bundle uses `import('./app.js')`. WebKit blocks ES modules from
        // file:// URLs, so serve the app-bundle directory under a custom
        // scheme instead of `loadFileURL(_:allowingReadAccessTo:)`.
        configuration.setURLSchemeHandler(
            RuneAssetSchemeHandler(),
            forURLScheme: Self.scheme
        )

        let webView = WKWebView(frame: .zero, configuration: configuration)
        webView.navigationDelegate = context.coordinator
        webView.scrollView.contentInsetAdjustmentBehavior = .automatic
        context.coordinator.loadIfNeeded(credentials, into: webView)
        return webView
    }

    func updateUIView(_ webView: WKWebView, context: Context) {
        context.coordinator.loadIfNeeded(credentials, into: webView)
    }

    static func makeURL(for credentials: RuntimeCredentials) -> URL? {
        var components = URLComponents()
        components.scheme = scheme
        components.host = host
        components.path = "/index.html"
        // The bundled index.html removes `password` (and its `auth_token`
        // alias) from location.search before importing app.js, then calls
        // app.start(password). Build the query from runtime memory values;
        // never log or persist the resulting URL.
        components.queryItems = [
            URLQueryItem(name: "server", value: credentials.server),
            URLQueryItem(name: "user", value: credentials.user),
            URLQueryItem(name: "password", value: credentials.password)
        ]
        return components.url
    }

    final class Coordinator: NSObject, WKNavigationDelegate {
        private var loadedURL: String?

        func loadIfNeeded(_ credentials: RuntimeCredentials, into webView: WKWebView) {
            guard let url = RuneWebView.makeURL(for: credentials),
                  loadedURL != url.absoluteString
            else { return }
            loadedURL = url.absoluteString
            webView.load(URLRequest(url: url))
        }

        func webView(_ webView: WKWebView,
                     didFail navigation: WKNavigation!,
                     withError error: Error) {
            NSLog("Rune WebView navigation failed: \(error.localizedDescription)")
        }
    }
}

/// Serves files from the `RuneWeb` folder reference inside the app bundle.
/// Apple frameworks only; no third-party networking dependency.
final class RuneAssetSchemeHandler: NSObject, WKURLSchemeHandler {
    private let root: URL? = Bundle.main.url(forResource: "RuneWeb", withExtension: nil)

    func webView(_ webView: WKWebView, start urlSchemeTask: WKURLSchemeTask) {
        guard let requestURL = urlSchemeTask.request.url,
              let root = root
        else {
            urlSchemeTask.didFailWithError(Self.error("bundle root missing"))
            return
        }

        let relative = requestURL.path.isEmpty
            ? "index.html"
            : String(requestURL.path.dropFirst())
        let file = root.appendingPathComponent(relative).standardizedFileURL
        guard file.path.hasPrefix(root.standardizedFileURL.path + "/") else {
            urlSchemeTask.didFailWithError(Self.error("path outside bundle"))
            return
        }

        do {
            let data = try Data(contentsOf: file)
            let response = URLResponse(
                url: requestURL,
                mimeType: Self.mimeType(for: file.pathExtension),
                expectedContentLength: data.count,
                textEncodingName: nil
            )
            urlSchemeTask.didReceive(response)
            urlSchemeTask.didReceive(data)
            urlSchemeTask.didFinish()
        } catch {
            urlSchemeTask.didFailWithError(error)
        }
    }

    func webView(_ webView: WKWebView, stop urlSchemeTask: WKURLSchemeTask) {}

    private static func mimeType(for ext: String) -> String {
        switch ext.lowercased() {
        case "html": return "text/html"
        case "js", "mjs": return "text/javascript"
        case "wasm": return "application/wasm"
        case "json": return "application/json"
        case "ttf": return "font/ttf"
        case "css": return "text/css"
        case "svg": return "image/svg+xml"
        default: return "application/octet-stream"
        }
    }

    private static func error(_ message: String) -> Error {
        NSError(domain: "de.hans.mobile.assets", code: 1,
                userInfo: [NSLocalizedDescriptionKey: message])
    }
}
