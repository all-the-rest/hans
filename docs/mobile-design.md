# Mobile- und Mehrserver-Design (Issue #15)

Stand: 2026-11-30. Diese Notiz hält die Entscheidung für iOS/Android und die
Grenze zwischen geteiltem Code und nativer Schale fest. Sie baut auf Issue #12
auf: der Browser-/WebGPU-Smoke des Rune-Web-Bundels ist mit
`docs/evidence/rune-webgpu-smoke.json` grün; echte Geräte-Smokes ersetzt er
**nicht**.

## Entscheidung

Die mobilen Clients werden **keine eigenen Views**. Sie laden denselben
Rune-wasm-Client wie der Browser, eingebettet in `WKWebView` (iOS) bzw.
`Android WebView`. Der View kommt ausschließlich aus `hans_rune_ui`; eine
zweite UI-Implementierung (SwiftUI/Compose oder ein zweites HTML-Template)
wird nicht gebaut. Issue #15 fordert Mehrserver-Fähigkeit für *alle* Clients,
deshalb liegt das Profilmodell im geteilten Crate und nicht in einer App.

Begründung: Der Rune-View ist bereits plattformunabhängig (Modell, Baum,
Transcript, Poll). Eine native Kopie würde bei jeder Änderung divergieren und
müsste Auth, Subagent-Baum und Widget-Karten erneut implementieren. WebGPU ist
in aktuellen WKWebView-/Android-WebView-Versionen verfügbar; wo es fehlt,
bleibt das bestehende Fallback-Rendering des Rune-Clients sichtbar.

## Geteilt (ein Codepfad)

- `clients/desktop-rune/src/lib.rs` (`hans_rune_ui`): `State`, View, Poll,
  `AppSpec`, `HansApi`, `ApiUpdate`, `build_rows`/`to_lines`, `ui-blocks`.
- `ServerProfile` mit `name`, `url`, `username`, `last_used`. Nur http(s)-URLs
  ohne eingebettete Zugangsdaten sind gültig; **Passwörter werden nie
  gespeichert**. Desktop: JSON-Datei, deren Pfad die App übergibt
  (`load_profiles`/`save_profiles`). Web: `localStorage` über js-sys/wasm-bindgen.
- Profilwahl im geteilten Sidebar-View: `State::set_profiles` /
  `State::select_profile`; ein Profil verhält sich wie heute (kein zweiter
  Klick nötig, bestehende Sitzung und Reload bleiben erhalten). Der Wechsel
  geht über die optionale `HansApi::switch_profile`-Methode an den Transport.
- `assets/ui.html` ist das eingebettete Fallback-UI (ohne Rune/WebGPU). Seine
  responsive Änderung betrifft nur diese Datei: unter 768 px wird die
  Sitzungsliste zur Drawer-Overlay, der Transcript behält die volle Breite.
  Der geteilte Rune-View wird dadurch nicht dupliziert.

## Nativ (nur Schale)

- App-Projekt und Bundle: `WKWebView`/`Android WebView`, wasm-/JS-Artefakte,
  App-Icon, Berechtigungen, Safe-Area-Insets und URL-Scheme-Deep-Links.
- Übergabe des Passworts an `start(password)` beim Start (aus Keychain /
  Android Keystore), danach Entfernung aus der Adresse; Profil-URL, User und
  `last_used` liegen im geteilten Profil, das Geheimnis bleibt in der Schale.
- Persistenz-Bridge: Pfad der Profil-JSON-Datei an `load_profiles` /
  `save_profiles` geben (Desktop) bzw. `localStorage` der WebView freischalten.
- Store-Build und Signierung, Versionierung, Update-Prüfung und
  Freigabe-Metadaten (`Info.plist`, `AndroidManifest.xml`).

## Scaffold

Seit 2026-12-01 gibt es ein echtes, minimales App-Scaffold unter
`clients/mobile/` (siehe `clients/mobile/README.md`):

- iOS: `ios/HansMobile/HansMobileApp.swift` (SwiftUI-Einstieg),
  `ContentView.swift` (Zugangsdatenformular), `AppSession.swift`
  (Credentials nur zur Laufzeit, nicht-geheime Profile), `RuneWebView.swift`
  (`WKWebView` + `WKURLSchemeHandler` für das gebündelte `RuneWeb/`),
  `Info.plist` und `ios/HansMobile.xcodeproj/project.pbxproj`.
- Android: `android/app/src/main/java/de/hans/mobile/MainActivity.kt`
  (Kotlin-`Activity`, `WebViewAssetLoader` für `assets/RuneWeb/`),
  `AndroidManifest.xml`, `network_security_config.xml` sowie
  `android/settings.gradle`, `android/build.gradle` und
  `android/app/build.gradle`.
- Bundel und Prüfung: `scripts/copy-web-bundle.sh` kopiert
  `clients/web-rune/target/web` in beide Plattformen; `scripts/check.sh`
  prüft statisch Shell-Syntax, Dateien, fehlende Passwort-Literale und den
  Fehlerpfad des Kopierskripts.

Server-URL, Benutzer und Passwort werden nur zur Laufzeit in der nativen Schale
eingegeben und über die Query `?server=&user=&password=` an die Seite
übergeben, die das Passwort schon vor dem Import von `app.js` aus der Adresse
entfernt. Profile spiegeln `ServerProfile` (`name`, `url`, `username`,
`last_used`) ohne Passwortfeld.

Ehrliches Gate: Auf diesem Host gibt es kein Xcode, kein Android SDK, keine
Signaturidentität und kein Gerät; es wird hier nichts gebaut oder signiert.
Ob WebGPU in `WKWebView` bzw. Android `WebView` verfügbar ist, ist ungeprüft;
der 390×844-Playwright-Test und der Headless-Rune-Snapshot
(`docs/evidence/rune-webgpu-smoke.json`) sind die Ersatzbelege, keine
Gerätetests.

## Offene Gates

| Gate | Stand | Grund / nächster Schritt |
|---|---|---|
| App-Scaffold gebaut / signiert | offen | `clients/mobile/` ist Quellcode und statisch geprüft; Xcode, Android SDK, Identitäten und Geräte fehlen auf diesem Host. |
| App-Store-Signierung und Notarization (iOS), Play-Signing (Android) | offen | Braucht Developer-Programm, Signing-Identitäten/CI-Secrets und echte Store-Builds; nicht auf diesem Host prüfbar. |
| Echter WebGPU-Smoke auf Geräten | offen | Chromium/Lavapipe ist grün (#12, `docs/evidence/rune-webgpu-smoke.json`); Simulatoren, WKWebView/Android WebView und echte GPUs sind hier nicht verfügbar. Der 390×844-Test beweist Layout/DOM, nicht Geräte-WebGPU. |
| Touch- und WebView-Verhalten | offen | Der Playwright-Test nutzt einen 390×844-Viewport in Chromium, keine echte WKWebView/Android-WebView, keine Gesten, kein Keychain. |
| Mehrserver im Mobilen | offen | Geteiltes Modell und Persistenz sind implementiert; der native Start muss Profile aus der Schale laden und `switch_profile` mit dem Passwort aus dem Keystore aufrufen. |

Verweise: [#12](https://github.com/all-the-rest/hans/issues/12)
(Browser-/WebGPU-Smoke), [#15](https://github.com/all-the-rest/hans/issues/15)
(Mobile- und Mehrserver-Design).
