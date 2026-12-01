# Mobile scaffold (iOS + Android)

This directory is a **minimal native shell** for future iOS and Android apps. It
does not contain a second UI: it hosts the existing static Rune web client
(`clients/web-rune/target/web`) in `WKWebView` / Android `WebView`. All views,
state and multi-server logic come from the shared `hans_rune_ui` crate; the
native code only provides a window, runtime credentials and bundle storage.

Nothing here is built or signed on the development host: there is no Xcode, no
Android SDK and no signing identity. The checks in `scripts/check.sh` are the
only executable gates here.

## Layout

| Path | Purpose |
|---|---|
| `ios/HansMobile/HansMobileApp.swift` | SwiftUI `@main` app entry. |
| `ios/HansMobile/ContentView.swift` | SwiftUI form: server / user / password, profile picker, connect. |
| `ios/HansMobile/AppSession.swift` | Runtime-only credentials and non-secret profile list. |
| `ios/HansMobile/RuneWebView.swift` | `UIViewRepresentable` wrapping `WKWebView` plus a `WKURLSchemeHandler` that serves the bundled site. |
| `ios/HansMobile/Info.plist` | Bundle metadata and deep-link scheme; ATS notes. |
| `ios/HansMobile.xcodeproj/project.pbxproj` | Minimal single-target Xcode project (untested: no Xcode here). |
| `android/app/src/main/java/de/hans/mobile/MainActivity.kt` | Minimal Kotlin `Activity` with runtime credential form and `WebView`. |
| `android/app/src/main/assets/RuneWeb/` | Copied web bundle target (created by the copy script). |
| `android/app/src/main/AndroidManifest.xml` | `INTERNET` permission only, launcher activity. |
| `android/app/build.gradle`, `android/build.gradle`, `android/settings.gradle` | Minimal Gradle configuration. |
| `scripts/copy-web-bundle.sh` | Copies the built web bundle into both platforms. |
| `scripts/check.sh` | Static checks runnable on this host. |

## Build and copy the web bundle

The bundle is produced by `clients/web-rune/scripts/build-web.sh` into
`clients/web-rune/target/web` (`index.html`, `app.js`, `app_bg.wasm`,
`app.d.ts`, `app_bg.wasm.d.ts`, `Inter-*.ttf`, `snippets/`). Then:

```sh
clients/mobile/scripts/copy-web-bundle.sh --dry-run   # print the plan only
clients/mobile/scripts/copy-web-bundle.sh            # actually copy
```

The script copies into:

- `ios/HansMobile/RuneWeb/` — add this folder to the Xcode target as a
  **folder reference** (blue folder), not as a group, so its contents keep
  their relative paths in the app bundle.
- `android/app/src/main/assets/RuneWeb/` — already the standard Android
  assets location.

It fails with `error: Rune web bundle not found at ...` if the bundle is
missing or incomplete. Set `HANS_WEB_BUNDLE=/path/to/bundle` to copy from a
different directory. No credentials, tokens or secrets are read or written by
this script.

## Credential rule (hard requirement)

Server URL, username and password are entered **at runtime only**, in the
native form (`SecureField` on iOS, password-input `EditText` on Android). They
are held in process memory for the lifetime of the session and cleared on
disconnect.

- **Never** hardcode a server URL, username or password in Swift, Kotlin, XML,
  Gradle files, scripts or copied bundle assets.
- **Never** write credentials to source, assets, `UserDefaults`,
  `SharedPreferences`, logs, crash reports, analytics or page URLs that
  outlive the session.
- **Never** log the credential-bearing URL. Native code builds it from memory
  values and passes it straight to the WebView.
- Strings in memory cannot be reliably zeroized on either platform; the shell
  therefore keeps their lifetime short and never persists them. This is not a
  secure enclave: a future production build should move entry into a Keychain /
  Keystore-backed flow and a page-level `start(password)` bridge.
- The password is handed to the page through the query contract the Rune page
  already implements: `?server=<url>&user=<name>&password=<secret>`. The
  bundled `index.html` removes `password` and its `auth_token` alias from
  `location.search` with `history.replaceState` **at document start, before it
  imports `app.js`**, then calls `app.start(password)`. It lives only in page
  memory and in the `Authorization` header of the page's fetches. WebViews
  have no visible address bar; the password is not left in history or
  referrers. This is the "URL query" bridge variant; a future bridge could
  call a page-level `start(password)` hook instead and drop the query entirely.

`scripts/check.sh` enforces the "no `password=<value>` literal in source" rule
mechanically for Swift/Kotlin/Gradle/XML/JS/shell sources (Markdown docs are
excluded, since they describe the contract).

## Multiple servers / profiles

The host keeps a list of non-secret profiles that mirrors
`hans_rune_ui::ServerProfile`:

| Field | iOS | Android | Persisted? |
|---|---|---|---|
| `name` | `ServerProfile.name` | `ServerProfile.name` | yes (non-secret) |
| `url` | `ServerProfile.url` | `ServerProfile.url` | yes (non-secret) |
| `username` | `ServerProfile.username` | `ServerProfile.username` | yes (non-secret) |
| `lastUsed` | `ServerProfile.lastUsed` | `ServerProfile.lastUsed` | yes (non-secret) |
| password | **no such field** | **no such field** | **never** |

Only http(s) URLs without embedded userinfo are accepted; the same validation
as the shared crate. The scanned scaffold keeps profiles in memory; persisting
them to `UserDefaults` / `SharedPreferences` is safe because they contain no
secret. The web client itself already persists profiles under
`hans.rune.profiles.v1` plus `hans.rune.active.v1` in `localStorage`, and
`WebApi::switch_profile` keeps the password in memory while saving only the
non-secret profile. Both WebViews therefore enable `localStorage`
(`WKPreferences`/`domStorageEnabled`). Select a profile in the form, enter its
password at runtime, and the shell rebuilds the URL for that server.

## Platform specifics and open gates

**iOS.** `WKWebView` is configured with JavaScript and inline media playback.
The bundle is served through a `WKURLSchemeHandler` for `hans-app://asset/`
instead of a raw `file://` load: the built `index.html` uses an ES module
(`import('./app.js')`) and WebKit blocks module imports from `file://` origins.
The scheme handler reads files from `RuneWeb/` in the app bundle, rejects path
traversal and maps MIME types (`text/html`, `text/javascript`,
`application/wasm`, `font/ttf`). A `loadFileURL(_:allowingReadAccessTo:)`
alternative is noted in `RuneWebView.swift` but is not the default. Safe-area
insets use the web view's scroll-view behaviour (`viewport-fit=cover` is in the
bundle's HTML). Only Apple frameworks are used; there are no third-party iOS
dependencies.

**Android.** `WebViewAssetLoader` from `androidx.webkit` serves
`https://hans.app/assets/RuneWeb/...` from the app's assets, giving a stable
origin for ES modules and the wasm fetch. `javaScriptEnabled` and
`domStorageEnabled` are on; `allowFileAccess` is off. The manifest declares
only `android.permission.INTERNET`, required to reach the chosen server.
`network_security_config.xml` disables cleartext by default; if the chosen
server is a plain-HTTP dev host, add that single host there (do not open it
globally).

**CORS.** The Rune client sends cross-origin `fetch` requests with an
`Authorization: Basic ...` header and a JSON `Content-Type` on POST. The chosen
server must answer preflight `OPTIONS` for `https://hans.app` (Android) /
`hans-app://asset` (iOS), allow the `authorization` and `content-type` headers,
and return the matching `Access-Control-Allow-Origin`. Without that, the page
loads but every API call fails.

**ATS.** For HTTPS servers no exception is needed. For a plain-HTTP dev server
add a scoped `NSExceptionDomains` entry in `Info.plist` during development;
never ship `NSAllowsArbitraryLoads = true`.

**Explicit gates on this host:** no Xcode/Simulator, no Android SDK/emulator,
no signing identities or store credentials, no device. WebGPU support inside
`WKWebView` and Android `WebView` is **unverified** here; when unavailable the
shared Rune client's existing fallback rendering is used. The substitute
evidence is the 390×844 Playwright layout test and the headless Rune WebGPU
snapshot (`docs/evidence/rune-webgpu-smoke.json`) — neither is a device test.
See `docs/mobile-design.md`.

## Static checks

```sh
sh -n clients/mobile/scripts/*.sh
clients/mobile/scripts/check.sh
git diff --check
```

`check.sh` verifies: shell syntax of both scripts; all required scaffold files
present; no `password=<value>` literals in source; no key/token secret
patterns; the copy script fails clearly with `not found` when the bundle is
absent; and that dry-run succeeds when a bundle exists (otherwise it prints a
skip line). Example output:

```
ok: shell syntax (all scripts)
ok: required files present
ok: no inline password literals in source
ok: no secret patterns
ok: bundle-copy error path fails clearly
ok: bundle-copy dry-run succeeds with an existing bundle
PASS: clients/mobile static checks (no iOS/Android build performed)

If the bundle has not been built yet, the last line is instead:

```
skip: no built web bundle at clients/web-rune/target/web (dry-run success path not checked)
```
```

It never builds, signs, opens a simulator or emulator, or touches the network.
