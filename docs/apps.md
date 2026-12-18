# Sandboxed Apps im Web-UI (Milestone 1)

Stand: 2026-11-30. Issue #21, Milestone 1. Diese Seite beschreibt den
eingebetteten Fallback-Client `assets/ui.html` — **nicht** die Rune-Clients.

## Was gebaut wurde

Der Server sendet während eines Laufs SSE-Ereignisse der Form
`{"type":"ui","message":{...,"blocks":[...]}}`. Ein Block mit `"kind":"applet"`
hat Stable-`id`, optional `title`/`height` und eine `src`, die das Schema in
`ui-blocks/` auf `http(s)` validiert. `assets/ui.html` rendert solche Blöcke
jetzt als Karte im Transkript:

- `iframe sandbox="allow-scripts"` — **kein** `allow-same-origin`. Die App läuft
  daher unter einer opaken Origin: keine Cookies, kein `localStorage`, kein
  Zugriff auf das DOM der Seite, keine anderen Tabs.
- `referrerpolicy="no-referrer"` und ein explizites `allow` (nur
  `clipboard-write; fullscreen; autoplay`; keine Kamera, kein Mikrofon).
- CSP-Meta der Seite: `frame-src https:`, `object-src 'none'`, `base-uri 'none'`,
  `form-action 'self'`. Modelltext wird nie als Code ausgewertet; `src` wird
  über `new URL()` geprüft und nur bei `https:` geframpt.
- Alles andere (`http:`, `data:`, kaputte URL, Load-Fehler/Timeout) zeigt eine
  Fallback-Karte mit der URL an. Es gibt keinen Serverzustand für Widgets und
  keine neuen Form-Endpunkte.
- Die Karte ist `min-width:0; max-width:100%`; der Desktop-Plan und der
  `<768px`-Drawer aus #15 bleiben unverändert (`e2e/tests/mobile.spec.js`).

## Vertrauensgrenze

Der Applet-Code ist **unvertrauenswürdig** — er kommt von einer externen URL
und kann vom Modell ausgewählt werden. Die Grenze ist der Browser, nicht der
Server:

1. Die App erhält keine Hans-Secrets, keine Basic-Auth-Daten, keine Cookies und
   keine Session-ID. Die Nachrichten-ID wird ausschließlich vom Host beim Senden
   in den Pfad gesetzt, nie an die App übergeben.
2. Der einzige akzeptierte Kanal ist `postMessage` mit **exakt** der Form
   `{hansApp: 1, appId, action: 'message', payload: {content}}`. Zusätzliche
   Felder, falsche `action`, falscher `appId`, ein anderes `origin` als die
   opake `"null"`-Origin oder eine Nachricht, die nicht vom `contentWindow`
   genau dieses iframes stammt, werden verworfen. `content` muss ein String
   sein (max. 4000 Zeichen).
3. Der Host setzt daraus eine **normale** Nutzer-Nachricht an
   `POST /api/sessions/:id/messages`. Damit bleiben Ownership-Prüfung,
   Ratenlimits und Audit-Log unverändert; es gibt keinen Widget-Sonderpfad.
   Antwortet der Server mit HTTP 409 (Lauf noch aktiv), zeigt die Karte und das
   Transkript den Fehler sichtbar an; ein Retry passiert nur durch den Nutzer.
4. "Kein Netzwerk aus der Sandbox" war die Ausgangslage; mit
   `sandbox.allowNetwork` gilt sie nicht mehr allgemein. Für das Applet bleibt
   unabhängig davon: kein Zugriff auf den Hans-Server oder dessen Daten.
   Hans-APIs bleiben zusätzlich durch Auth und CORS geschützt. Der HTTPS-Load
   der App selbst ist der einzige netzwerkfähige Schritt des Applets; eine
   restriktivere CSP *im geframten Dokument* kann diese Seite nicht erzwingen
   (siehe Gate unten). Agenten-Kommandos können bei aktivierter Option
   ebenfalls Ziele im Netz erreichen — siehe Restrisiko in
   `docs/architecture.md`.

## Nachweis

`e2e/tests/app.spec.js` routet eine Fake-HTTPS-App, speist einen `ui`-SSE-Event
über den Seiten-Hook ein und prüft Attribute, den `POST`-Body, die 409-Anzeige,
die Ablehnung gefälschter Nachrichten und die Fallback-Karte für `http:`. Die
Suite bleibt bei 6 Tests grün.

## Offene Gates

- **Server-CSP:** `src/http.rs` setzt auf `/` jetzt
  `frame-src https:` zusätzlich zur Meta-Policy. Beide Policies werden
  geschnitten; der E2E-Test nutzt den **echten** Header (kein Header-Dropping)
  und beweist damit die Produktionskonfiguration. Nur https-Applets sind
  erlaubt; für http gilt die Fallback-Karte.
- **Rune / WKWebView:** Der Rune-Canvas (`clients/desktop-rune`,
  `clients/web-rune`) hat **kein DOM** und rendert daher keine beliebige HTML-
  App; er zeigt wie die TUI nur eine Applet-Karte und öffnet `src` extern im
  Browser. WKWebView/iOS bzw. macOS könnte HTML tatsächlich hosten, ist aber
  nicht Teil dieses Milestones: Sandbox-Flags, postMessage-Brücke, CSP,
  App-Review und Gerätetests sind vorher als eigenes Gate zu prüfen. Hier wird
  **nicht** behauptet, Rune renderte arbiträres HTML.
## Milestone 2 — App-Bundles und revisionierbare Dokumente (Issue #22)

Stand: 2026-12-01. Server und Schema sind implementiert; das Wire-Schema ist
**Version 3**. Es gibt keine neuen Rechte: beide Tools bleiben auf `general`
und `build` beschränkt, `plan` bekommt sie nicht, Code Mode und der generische
Sandbox-Executor führen sie nicht aus. Es werden 14 Tool-Schemata angeboten
(`general`/`build` 14, `plan` 4; `task` kommt bei erlaubter Tiefe hinzu) — seit #93
ist `mcp_config_propose` dabei (`plan` bleibt bei 4).

### Admin-Allowlist und `app_bundle`

Der Administrator pinnt geprüfte Bundles in `hans.json`:

```json
{
  "web": {
    "appBundles": [
      {
        "src": "https://cdn.example.invalid/app-v1.js",
        "version": "v1.2.3",
        "sha256": "<64 lowercase hex characters>"
      }
    ]
  }
}
```

`appBundles` ist optional (Default `[]`). `src` muss https sein, `version` 1..64
Zeichen, `sha256` genau 64 lowercase Hex-Zeichen; die Liste wird beim
Konfigurationsladen validiert. Das Tool `app_bundle(src, version, sha256,
title?, height?)` verlangt eine **exakte** Übereinstimmung aller drei Werte mit
einem Eintrag — bei Abweichung oder leerer Liste gibt es einen beschreibenden
Tool-Fehler (fail closed). Der Server lädt die URL nicht und berechnet keinen
Hash zur Laufzeit; der Admin hat den Hash beim Konfigurieren geprüft. Bei
Erfolg speichert der Server eine `ui`-Nachricht mit genau einem `applet`-Block,
der `version` und `sha256` gesetzt trägt. Die Konfiguration enthält keine
Secrets; die Beispiel-URL ist absichtlich ungültig (`*.invalid`).

### Dokumente, Revisionen und Diffs

`document(id, title, content)` speichert eine `ui`-Nachricht mit genau einem
`document`-Block (`id`, `title`, `revision`, `content`; 1..128 / 1..200 / >= 1 /
max. 200.000 Zeichen, `key()` = `document:<id>`). Die Revision ist
`1 + Anzahl früherer ui-Nachrichten derselben Session mit einem document-Block
gleicher id`. Actor ist der authentifizierte Benutzer; die Zählung läuft über
die owner-scoped Store-Methoden. Es gibt **keinen Serverzustand für Widgets** —
jede Revision ist eine normale Nachricht, und Accept/Reject sind ganz gewöhnliche
Nutzer-Nachrichten über den bestehenden POST-Pfad (mit Auth, Ownership,
Ratenlimit und Audit-Log). `ui_blocks::diff::line_diff(old, new)` liefert
deterministisch einen lesbaren Unified-Style-Textvergleich mit drei Kontextzeilen.

### Renderer

Der Browser-Fallback aus Milestone 1 frampt weiterhin nur geprüftes https in
`sandbox="allow-scripts"`; Metadaten ändern nichts an dieser Vertrauensgrenze.
Rune (Canvas) hat kein DOM und zeigt daher wie die TUI eine Applet-Karte und
öffnet `src` extern im Browser; ein DOM-Host darf das Bundle später einbetten,
evaluiert aber keinen Modelltext als Code. Dokumente und Diffs sind reiner Text
und werden von allen Clients nativ dargestellt. Tests: `tests/apps_m2.rs`
(Validierung, Allowlist-Fehler, Revisionen pro Session und Benutzer, Diff,
Tool-Schemata) sowie die Unit-Tests in `ui-blocks/`.
