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
4. "Kein Netzwerk aus der Sandbox" bedeutet hier: kein Zugriff auf den
   Hans-Server oder dessen Daten aus dem Applet. Hans-APIs bleiben zusätzlich
   durch Auth und CORS geschützt. Der HTTPS-Load der App selbst ist der einzige
   netzwerkfähige Schritt; eine restriktivere CSP *im geframten Dokument* kann
   diese Seite nicht erzwingen (siehe Gate unten).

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
- **Milestone 2 — revisionierbare Dokumente/Diffs:** explizit **offen**. weder
  implementiert noch durch diesen Milestone abgedeckt; eigene Spezifikation,
  eigene Autorisierung und eigene Tests nötig.
