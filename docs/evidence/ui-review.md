# UI Review — Hans — 2026-12-01 (Welle 7)

Capture: `cd e2e && E2E_PORT=8941 HANS_BIN=../target/debug/hans pnpm run test:screenshots`
(6/6 `@screenshot` tests, 1 Worker, `@playwright/test` 1.63) · Output:
`e2e/test-results/ui-screenshots`, kopiert nach `docs/evidence/ui-review/`.
Rune-Ansicht: Headless-Snapshot/Tree (siehe unten).

Verdict: Review-Runde 1 CHANGES REQUIRED (1 `high`, 1 `medium`), Runde 2
CHANGES REQUIRED (1 neues `medium`: kollidierende Block-Keys); alle drei
Funde behoben und erneut geprüft. Runde 3 steht aus; keine offenen
`critical`/`high`-Funde.

## Welle 7 — Stop-Steuerung und Block-Replay

| Id | Severity | Status | Owner | Ticket | File:Line | Screenshot | Finding | Suggested fix |
|----|----------|--------|-------|--------|-----------|------------|---------|---------------|
| F-4 | high | fixed 2026-12-01 | Hans Maintainers | #26 | `assets/ui.html:1265` | `ui-review/filled/desktop/home.png`, `ui-review/filled/mobile/home.png` (nach Fix) | Gespeicherte `task`-Ergebnisse wurden zur Subagent-Karte promoviert; der Early Return in `renderStored` schloss die zugehörige Tool-Karte nicht. Das Transkript zeigte dauerhaft „tool · task · running…“ neben der fertigen Karte (Regression gegen den Baseline-Screenshot). | `finishToolCall(message.tool_call_id, …)` auch im Block-Pfad für `role:"tool"`; Regressionstest in `e2e/tests/block-replay.spec.js` prüft „done“, genau eine Subagent-Karte und kein „running…“. |
| F-3 | medium | fixed 2026-12-01 | Hans Maintainers | #25 | `assets/ui.html:227,253` | `ui-review/empty/mobile/transcript.png`, `ui-review/filled/mobile/home.png` (nach Fix) | Zwei Buttons im Composer ließen den Platzhalter bei 390px umbrechen und abschneiden; außerdem war der inaktive Second Button verwirrend. | Nur der nutzbare Button wird gezeigt (`Senden` im Leerlauf, `Stopp` im Lauf), `min-height: 76px` im 390px-Viewport; kompletter Platzhalter sichtbar, kein horizontaler Überlauf. |
| F-5 | medium | fixed 2026-12-01 | Hans Maintainers | #26 | `assets/ui.html:1019-1032,1322` | funktionaler Regressionstest (kein eigenes Screenshot nötig: keine visuelle Layoutänderung) | Unkeyte Blöcke wurden pro Render-Aufruf mit `kind#index` dedupliziert; zwei verschiedene `ui`-Nachrichten/Events mit identischem Index ließen die zweite Nachricht verschwinden (z. B. `BETA widget` im Live-Pfad und im gespeicherten Transkript). | Keyed Blöcke deduplizieren weiter global; unkeyte erhalten einen Nachrichten-/Event-Scope (`event:n`, `stored:<id>`). Regressionstest in `e2e/tests/block-replay.spec.js` prüft zwei verschiedene unkeyte Texte in beiden Pfaden. |
| — | — | checked | — | — | — | `ui-review/filled/desktop/home.png` | Kein Defekt: nur `Send` sichtbar, Transkript mit `tool · task · done`, einer `subagent`-Karte und Antwort-Blöcken vollständig replayt, Dark-Theme-Kontrast und Abstände konsistent. | — |
| — | — | checked | — | — | — | `ui-review/filled/mobile/home.png`, `ui-review/empty/mobile/transcript.png` | Kein Defekt nach F-3/F-4: Drawer geschlossen, Transkript und Composer frei, nur ein Aktionsbutton, kompletter Platzhalter im 390px-Viewport ohne Clipping. | — |

Funktional gedeckt durch `e2e/tests/interrupt.spec.js` (wechselnder Button,
Stop, Status, 404, kein hängenbleibender Busy-Zustand, 390px) und
`e2e/tests/block-replay.spec.js` (ein Renderer für SSE und gespeicherte Blöcke,
keine Duplikate bei identischer ID, getrennte unkeyte Blöcke, Buttons
bedienbar, geschlossene `task`-Tool-Karte). Die
visuellen Artefakte zeigen den Zustand *nach* den Fixes; ein „vorher"-Bild
wird nicht behauptet.

## Welle 8 — Netzwerk-Hinweis (#27)

`sandbox.allowNetwork` ist default-aus; der Screenshot-Harness nutzt diesen
Default, deshalb bleibt der Leerzustand-Hinweis „Network access is disabled by
design“ und die visuelle Evidenz unverändert. Bei aktivem Flag liefert
`/api/me.sandboxNetwork` den config-abhängigen Hinweis; die Durchsetzung ist in
`tests/isolation.rs` und das Flag in `src/config.rs` geprüft, der API-Feldwert
selbst hat keinen separaten Test. Bewusst keine eigene Screenshot-Route.

## Methode

Separate Config `e2e/playwright.screenshots.config.js` (nie Teil der normalen
E2E-Suite), manifestgesteuert über `e2e/tests/screenshots/ui-review.config.js`.
Jede Kombination aus Route × State × Viewport prüft `expectedTitle = "Hans"`,
danach einen zustands-spezifischen Selektor, und schreibt Sections
(80-%-Schritt, Sampling erste 4 / letzte 2 Positionen) plus eine Coverage-JSON.
Fünf der sechs Seiten sind kurz (1 Scroll-Position) und erhielten zusätzlich
eine Full-Page-Übersicht; `filled/mobile/applet` hat 2 Scroll-Sektionen und
deshalb bewusst keine Full-Page-Übersicht (siehe `applet.json`).
Desktop 1440×900, Mobil 390×844 (off-canvas Drawer aus #15).

Die Bilder vor den Fixes lagen ausschließlich im gitignierten Output-
Verzeichnis und wurden durch die Re-Captures überschrieben. Ein veraltetes
`filled/mobile/applet.png` aus der Baseline (nicht mehr vom Harness erzeugt)
wurde entfernt; committet sind ausschließlich die Nach-Fix-Artefakte. Die
Fundbeschreibung stützt sich auf die damals visuell geprüften Bilder, der Fix
ist an den committeten Artefakten direkt sichtbar (kein „vorher"-Bild wird
behauptet).

## Filled · Desktop

| Id | Severity | Status | Owner | Ticket | File:Line | Screenshot | Finding | Suggested fix |
|----|----------|--------|-------|--------|-----------|------------|---------|---------------|
| — | — | checked | — | — | — | `ui-review/filled/desktop/home.png` | Kein Defekt: Agentenauswahl, Subagenten-Bar, Transkript und Composer sind klar getrennt, Kontrast und Abstände konsistent. | — |
| — | — | checked | — | — | — | `ui-review/filled/desktop/applet.png` | Kein Defekt: `applet`-Karte rendert mit sichtbarem iframe und „sandbox"-Label, kein Überlauf. | — |

## Filled · Mobile (390×844)

| Id | Severity | Status | Owner | Ticket | File:Line | Screenshot | Finding | Suggested fix |
|----|----------|--------|-------|--------|-----------|------------|---------|---------------|
| F-2 | medium | fixed 2026-11-30, Welle 7 überarbeitet | Hans Maintainers | #15, #25 | `assets/ui.html:253` | `ui-review/filled/mobile/home.png` (nach Fix) | Der Platzhalter des Composers war unterhalb des Viewports abgeschnitten; Welle 7 änderte die Button-Anordnung erneut. | Damals `min-height: 88px`; in Welle 7 mit dem einzelnen Aktionsbutton `min-height: 76px`; nach dem Re-Capture ist der komplette Platzhalter sichtbar. |
| — | — | checked | — | — | — | `ui-review/filled/mobile/applet-sec0.png`, `ui-review/filled/mobile/applet-sec1.png` | Kein Defekt: Applet-Karte und Button passen in 390px, kein horizontaler Überlauf, Tap-Target groß genug. Zwei Sektionen, keine Full-Page-Übersicht. | — |

## Empty · Desktop

| Id | Severity | Status | Owner | Ticket | File:Line | Screenshot | Finding | Suggested fix |
|----|----------|--------|-------|--------|-----------|------------|---------|---------------|
| — | — | checked | — | — | — | `ui-review/empty/desktop/transcript.png` | Kein Defekt: bewusster Leerzustand („A private workspace per user") mit konkreten Hinweisen, kein Spinner-Artefakt. | — |

## Empty · Mobile (390×844)

| Id | Severity | Status | Owner | Ticket | File:Line | Screenshot | Finding | Suggested fix |
|----|----------|--------|-------|--------|-----------|------------|---------|---------------|
| F-1 | medium | fixed 2026-11-30 | Hans Maintainers | #15 | `assets/ui.html:1311` | `ui-review/empty/mobile/transcript.png` (nach Fix) | Nach `+ New` blieb der Off-Canvas-Drawer offen und verdeckte Leerzustand und Composer. | `setDrawer(false)` in `newSession()` ergänzt (analog zu `openSession()`); nach dem Re-Capture sind Transkript und Composer frei. |
| — | — | checked | — | — | — | `ui-review/empty/mobile/transcript.png` | Kein Defekt nach Fix: Leerzustand vollständig lesbar, Composer erreichbar. | — |

## Rune-Ansicht (geteilter `hans_rune_ui`-View)

Visuell geprüft: `docs/evidence/rune-ui-snapshot.png` (2200×1520, Lavapipe)
und `docs/evidence/rune-ui-tree.json`. Der Baum weist alle sieben Block-Kinds
aus: `text` („hello"), `tool` („shell · Done" + „Show output"), `subagent`
(„Open session →"), `progress` („Work · 1/1" mit Balken), `actions` („Go"),
`question` („Welche Schritte?" mit Checkbox, Freitext „Antwort…", „Send
answer") und `applet` („Explorer" mit https-URL). Kontrast und Hierarchie sind
im Dark-Theme konsistent; keine Überlappung oder Clipping. Die deutschen Labels
stammen aus dem Mock-Fixture, nicht aus der UI-Lokalisierung (`info`, kein Fund).

**Gate (offen, kein Code-Defekt):** Ein Pixel-Capture des *echten WebGPU-
Pfads* ist auf diesem Host nicht reproduzierbar: `page.screenshot()`, CDP
`Page.captureScreenshot` und der Chromium-CLI-Screenshot hängen unter Lavapipe
(120 s / >600 s / 90 s, `Failed to create SharedImageStub`). Mit SwiftShader
(`--use-gl=angle --use-angle=swiftshader`) funktioniert der Screenshot,
allerdings meldet Rune `WebGPU adapter unavailable … (fallback)` und zeichnet
auf CPU — das ist zusätzliche, aber **nicht** gleichwertige Evidenz. Der
DOM-/WebGPU-Smoke bleibt grün (`docs/evidence/rune-webgpu-smoke.json`,
`passed: true`, 2 Canvases, `errors: []`); die visuelle Referenz für den
echten Renderpfad bleibt der Headless-Snapshot. Echte Geräte-/WKWebView-/
Android-WebView-Captures fehlen (#15).

## Open follow-ups

- Echte Geräte-Captures (WKWebView, Android WebView) und Store-Signierung: #15.
- App-Widgets Meilenstein 2 (Bundle-Hash, Rune-Default-Styling, Dokument-Revisionen): #22.
