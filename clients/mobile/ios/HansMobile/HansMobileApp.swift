import SwiftUI

/// Minimal iOS shell for the shared Rune web client.
/// The only view code here is the credential form; everything else is the
/// bundled `hans_rune_ui` web client rendered in `RuneWebView`.
@main
struct HansMobileApp: App {
    @StateObject private var session = AppSession()

    var body: some Scene {
        WindowGroup {
            ContentView(session: session)
        }
    }
}
