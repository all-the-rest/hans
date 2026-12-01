# UI Review — Hans — 2026-11-30

Capture: `cd e2e && E2E_PORT=8912 HANS_BIN=../target/debug/hans pnpm run test:screenshots`
(6/6 `@screenshot` tests, 1 Worker, `@playwright/test` 1.63) · Output:
`e2e/test-results/ui-screenshots`, kopiert nach `docs/evidence/ui-review/`.
Rune-Ansicht: Headless-Snapshot/Tree (siehe unten).

Verdict: **APPROVED** (nach den beiden Fixes; keine `critical`/`high`-Funde offen).

## Methode

Separate Config `e2e/playwright.screenshots.config.js` (nie Teil der normalen
E2E-Suite), manifestgesteuert über `e2e/tests/screenshots/ui-review.config.js`.
Jede Kombination aus Route × State × Viewport prüft `expectedTitle = "Hans"`,
danach einen zustands-spezifischen Selektor, und schreibt Sections
(80-%-Schritt, Sampling erste 4 / letzte 2 Positionen) plus eine Coverage-JSON.
Alle sechs Seiten sind kurz (1 Scroll-Position) und erhielten zusätzlich eine
Full-Page-Übersicht. Desktop 1440×900, Mobil 390×844 (off-canvas Drawer aus #15).

Die Bilder vor den beiden Fixes lagen ausschließlich im gitignierten Output-
Verzeichnis und wurden durch die Re-Captures überschrieben. Committet sind
daher ausschließlich die Nach-Fix-Artefakte; die Fundbeschreibung stützt sich
auf die damals visuell geprüften Bilder, der Fix ist an den committeten
Artefakten direkt sichtbar (kein „vorher"-Bild wird behauptet).

## Filled · Desktop

| Id | Severity | Status | Owner | Ticket | File:Line | Screenshot | Finding | Suggested fix |
|----|----------|--------|-------|--------|-----------|------------|---------|---------------|
| — | — | checked | — | — | — | `ui-review/filled/desktop/home.png` | Kein Defekt: Agentenauswahl, Subagenten-Bar, Transkript und Composer sind klar getrennt, Kontrast und Abstände konsistent. | — |
| — | — | checked | — | — | — | `ui-review/filled/desktop/applet.png` | Kein Defekt: `applet`-Karte rendert mit sichtbarem iframe und „sandbox"-Label, kein Überlauf. | — |

## Filled · Mobile (390×844)

| Id | Severity | Status | Owner | Ticket | File:Line | Screenshot | Finding | Suggested fix |
|----|----------|--------|-------|--------|-----------|------------|---------|---------------|
| F-2 | medium | fixed 2026-11-30 | Hans Maintainers | #15 | `assets/ui.html:181-183` | `ui-review/filled/mobile/home.png` (nach Fix) | Der Platzhalter des Composers brach auf drei Zeilen um und war unterhalb des Viewports abgeschnitten. | `#input { min-height: 88px; }` in der `@media (max-width: 767px)`-Regel; nach dem Re-Capture sind alle drei Zeilen sichtbar. |
| — | — | checked | — | — | — | `ui-review/filled/mobile/applet.png` | Kein Defekt: Applet-Karte und Button passen in 390px, kein horizontaler Überlauf, Tap-Target groß genug. | — |

## Empty · Desktop

| Id | Severity | Status | Owner | Ticket | File:Line | Screenshot | Finding | Suggested fix |
|----|----------|--------|-------|--------|-----------|------------|---------|---------------|
| — | — | checked | — | — | — | `ui-review/empty/desktop/transcript.png` | Kein Defekt: bewusster Leerzustand („A private workspace per user") mit konkreten Hinweisen, kein Spinner-Artefakt. | — |

## Empty · Mobile (390×844)

| Id | Severity | Status | Owner | Ticket | File:Line | Screenshot | Finding | Suggested fix |
|----|----------|--------|-------|--------|-----------|------------|---------|---------------|
| F-1 | medium | fixed 2026-11-30 | Hans Maintainers | #15 | `assets/ui.html:631` | `ui-review/empty/mobile/transcript.png` (nach Fix) | Nach `+ New` blieb der Off-Canvas-Drawer offen und verdeckte Leerzustand und Composer. | `setDrawer(false)` in `newSession()` ergänzt (analog zu `openSession()`); nach dem Re-Capture sind Transkript und Composer frei. |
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
