# UI Blocks — eine geteilte Widget-Sprache für alle Clients

Hans ist vor v1: es gibt keine Kompatibilitätsschuld. Deshalb ist die
Transkript-Darstellung ab v0.4 **strukturiert**, nicht mehr nur Fließtext. Ein
Block ist ein getaggtes JSON-Objekt mit `"kind"`. Der Server erzeugt Blöcke
(aus Nachrichten, Tool-Calls und Subagenten) oder nimmt sie über das `ui`-Tool
von einem Agenten entgegen. Alle Clients rendern dieselben Blöcke mit
nativen Widgets:

- `clients/desktop-rune` + `clients/web-rune` über die gemeinsame Library
  `hans_rune_ui` (ein View, Desktop-Fenster oder WebGPU-Canvas).
- `clients/tui` über `clients/tui/src/blocks.js` und echte OpenTUI-Renderables.

Die eingebettete `assets/ui.html` bleibt als Fallback erhalten, wurde aber in
#21 um Applet-Karten und die `postMessage`-Brücke erweitert; die
Web-Oberfläche ist der Rune-Port, keine zweite HTML-Implementierung.

Die kanonischen Rust-Typen liegen in `ui-blocks/` (`SCHEMA_VERSION = 2` — die
`question` ist eine pre-1.0-Änderung ohne Rückwärtskompatibilität), die
JavaScript-Gegenstücke in `clients/tui/src/blocks.js`. Wer die Felder ändert,
muss beide und die Tests in beiden Sprachen ändern.

## Die sieben Blöcke

| `kind` | Zweck | Interaktion |
|---|---|---|
| `text` | Prosa, leichte Markdown-Formatierung, Quellenangaben | Quellen-Chips öffnen die URL |
| `tool` | Tool-Call mit Argumenten, Status, Ergebnis, Dauer | Aufklappen des Ergebnisses, Fehler farblich markiert |
| `subagent` | Kind-Session, Agent, Beschreibung, Status | Karte öffnet die Kind-Session direkt |
| `progress` | Schrittliste mit Balken und aktuellem Schritt | rein visuell, live aktualisierbar |
| `actions` | Auswahlknöpfe | `value` wird als normale Nutzer-Nachricht gesendet, `url` öffnet einen Link |
| `question` | strukturierte Antwort: Radio (`multiple: false`) oder Checkboxen (`multiple: true`), optional Freitext | Auswahl lokal pro `Block::key()`; „Send answer“ sendet die Werte als normale Nutzer-Nachricht |
| `applet` | kleines interaktives Programm (z. B. eine eigenständige React-App) | Rune-Karte öffnet `src`, TUI kopiert die URL; kein JS wird vom Server/Terminal/Canvas ausgeführt |

Gemeinsame Felder: `id` (stabiler Schlüssel für Element-Trees und Stream-Updates),
`status` (`pending`, `running`, `done`, `error`). Quellen (`sources`) haben
`label`, `http(s)`-`url` und optional `quote`. Aktionen haben `id`, `label`,
`style` (`quiet`, `primary`, `danger`) und entweder `value` oder `url`.
`question` hat zusätzlich `header?`, `prompt`, `multiple`, `allowFreeform` und
`options` (`id`, `label`, sowie `value?` **oder** `url?`, `http(s)` nur bei URL).
Validierung: 1..=8 Optionen (`MAX_OPTIONS`), eindeutige Options-IDs, höchstens
64 Blöcke (`MAX_BLOCKS`). Eine URL-Option ist ein Link, kein Antwortwert.

## Das `question`-Schema

```json
{
  "kind": "question",
  "id": "next",
  "header": "Vorgehen",
  "prompt": "Welche Schritte soll ich ausführen?",
  "multiple": true,
  "allowFreeform": false,
  "options": [
    { "id": "t", "label": "Tests ergänzen", "value": "tests" },
    { "id": "d", "label": "Doku aktualisieren", "value": "docs" },
    { "id": "s", "label": "Nur skizzieren", "value": "plan" },
    { "id": "web", "label": "Details im Web", "url": "https://example.test/details" }
  ]
}
```

`multiple: false` verlangt **genau einen** Antwortwert, `multiple: true` erlaubt
0..n verschiedene Werte. `ui_blocks::question_answer` (und
`questionValues` in `blocks.js`) bringt gewählte Werte in Optionsreihenfolge und
entfernt Duplikate; unbekannte Werte und Freitext ohne `allowFreeform` sind
Fehler. Bei Single-Select ersetzt nicht leerer Freitext die Auswahl, bei
Multi-Select wird er einmal angehängt. Ohne Freitext und ohne mindestens eine
Wert-Option ist der Block ungültig.

## Beispiele

Nachrichten in `GET /api/sessions/:id` haben ein optionales `blocks`-Feld.
Klassische Felder (`role`, `content`, `tool_calls`, `name`) bleiben zusätzlich
erhalten, damit Suche, Export und Audit einfach bleiben.

```json
{
  "role": "assistant",
  "content": "Ich habe die Datei geprüft.",
  "blocks": [
    {
      "kind": "text",
      "text": "Ich habe die Datei geprüft, siehe [Quelle](https://example.test/src)",
      "sources": [
        { "label": "src/agent.rs:42", "url": "https://example.test/src", "quote": "fn run(...)" }
      ]
    },
    {
      "kind": "tool",
      "id": "call_7",
      "name": "read_file",
      "arguments": { "path": "src/agent.rs" },
      "status": "done",
      "output": "…",
      "duration_ms": 18
    }
  ]
}
```

Ein Agent kann eigene Widgets ausgeben — zum Beispiel eine Auswahl, einen
Fortschritt und ein applet-artiges Programm:

```json
{
  "kind": "actions",
  "id": "next",
  "prompt": "Wie soll ich weitermachen?",
  "options": [
    { "id": "go", "label": "Weiter", "value": "Weiter", "style": "primary" },
    { "id": "stop", "label": "Stopp", "value": "Stopp", "style": "danger" }
  ]
}
```

```json
{
  "kind": "progress",
  "id": "review",
  "label": "Review",
  "steps": [
    { "label": "lesen", "status": "done" },
    { "label": "prüfen", "status": "running" },
    { "label": "testen", "status": "pending" }
  ],
  "current": 2,
  "total": 3
}
```

```json
{
  "kind": "applet",
  "id": "explorer",
  "title": "Workspace Explorer",
  "src": "https://example.test/app",
  "height": 320
}
```

## Das `ui`-Tool

Das eingebaute Tool `ui({ blocks: [...] })` nimmt eine JSON-Array von Blöcken
entgegen, validiert es (`ui-blocks::validate_blocks`: Höchstzahl, Längen,
`http(s)`-URLs, keine doppelten Action-IDs) und speichert es als Nachricht mit
`role: "ui"`. Während des Laufs geht zusätzlich ein SSE-Ereignis vom Typ `ui`
mit den Blöcken an alle verbundenen Clients, damit Buttons und Fortschritt
sofort erscheinen.

Der Aufruf ist ein No-op für den Agenten: er verändert keine Dateien und startet
keine Prozesse. Er existiert nur, damit das Modell Interaktionsoberflächen
beschreiben kann. Die Clients führen Aktionen über die *normalen* APIs aus —
damit bleiben Ownership-Prüfung, Ratenlimits und Audit-Log unverändert.

## Antwortweg einer `question`

Es gibt keinen serverseitigen Widget- oder Form-State. Auswahl und Freitext
leben lokal, keyed by `Block::key()` (`block-question-<id>` in beiden Clients).
„Send answer“ serialisiert die Werte mit `question_message` bzw.
`questionMessage` und schickt sie über `HansApi::send` (Rune, auch Web) bzw.
`client.sendMessage` (TUI) an `POST /api/sessions/:id/messages`:

```text
question:next → ["tests","docs"]
```

JSON-kodierte Werte erhalten Anführungszeichen und Nicht-ASCII-Zeichen korrekt.
Die Antwort ist damit eine gewöhnliche Folgenachricht; Auth, Ownership,
Ratenlimits und Audit bleiben unverändert. Lehnt die API einen Klick während
eines laufenden Turns mit **409** ab, zeigt die TUI den Fehler explizit an
(`answer rejected (409, turn still running): …`) statt ihn zu schlucken.
Ein blockierendes `question`-Tool mit Pending-State („Tier 2“) bleibt
zurückgestellt (vgl. #19).

## Client-Entscheidung: OpenTUI bleibt

Issue #20 enthält einen Vorschlag, `clients/tui` zu verwerfen. **Dieser
Vorschlag ist nicht genehmigt.** Der OpenTUI-Client mit Subagenten- und
MCP-Unterstützung bleibt Teil von Hans; alle sieben Block-Kinds werden in der
geteilten Rune-View *und* in der TUI gerendert. Eine spätere Retirement-Branch
würde eine explizite Nutzerentscheidung voraussetzen — sie ist nicht aus dieser
Parity-Arbeit ableitbar. Wer die damalige Begründung (SSH/TTY-Verlust,
Release-Text, CI/Doku-Umstellungen) prüfen will, findet sie in #20; die dort
aufgeführten Löschschritte sind hier **nicht** ausgeführt.

## Parität: gleiche sieben Blöcke in Rune und TUI

| `kind` | Rune-View (`hans_rune_ui`) | OpenTUI (`tui.js`) |
|---|---|---|
| `text` | Textkarte + Quellen-Chips | Text-Renderable + Quellenzeilen |
| `tool` | aufklappbare Karte | fokussierbare Karte |
| `subagent` | „Open session“-Karte | fokussierbare Karte, Enter öffnet Session |
| `progress` | Balken + Schrittliste | Balkenkarte |
| `actions` | echte Buttons/Links | fokussierbare Buttons |
| `question` | Radio/Checkbox, Freitextfeld, „Send answer“, stabile `Block::key()`-Keys | fokussierbare Radio-/Checkbox-Boxen, Freitextfeld, „Send answer“, Tab/Enter |
| `applet` | Link-Karte | fokussierbare Link-Karte (URL in Zwischenablage) |

Die eingebaute `assets/ui.html` bleibt Fallback, wurde aber um Applet-Karten erweitert; die
Web-Oberfläche ist der Rune-Port, keine zweite HTML-Implementierung. Der
Web-Client kompiliert dieselbe `hans_rune_ui`-Library; der browser-/WebGPU-Smoke
liegt in `docs/evidence/rune-webgpu-smoke.json` (`passed: true`, `webgpu: true`).
Der SSE-Applier (`applyEvent`) bleibt in der TUI; die Rune-Clients lesen die
Blöcke über den gemeinsamen `HansApi`-Poll (5 s) aus
`GET /api/sessions/:id`.

### Nachweisbare Prüfungen (exakte Kommandos und Auszüge)

```text
cd ui-blocks && cargo test
  running 7 tests … test result: ok. 7 passed; 0 failed

cd clients/desktop-rune && RUSTFLAGS="-L /tmp/rune-libs" cargo test
  running 9 tests … test result: ok. 9 passed; 0 failed

cd clients/tui && pnpm test
  ℹ tests 19 … ℹ pass 19 … ℹ fail 0
```

Der Rune-Headless-Tree (lavapipe, Mock-Server mit allen sieben Blöcken):

```text
cd clients/desktop-rune
HANS_URL=http://127.0.0.1:8917 HANS_USER=admin HANS_PASSWORD=x \
LD_LIBRARY_PATH=/tmp/vk/usr/lib/x86_64-linux-gnu \
VK_ICD_FILENAMES=/tmp/vk/icd/lvp.json VK_DRIVER_FILES=/tmp/vk/icd/lvp.json \
./target/debug/hans-desktop-rune --tree /tmp/opencode/rune-tree.json --settle
  layout nodes 50, glyphs 310
  keys: block-text-0, block-tool-2/toggle, block-subagent-3/open,
        block-progress-4/fill, block-actions-5/action-go,
        block-question-q/option-t, block-question-q/freeform,
        block-question-q/send, block-applet-7/open
```

Screenshot derselben Szene: `/tmp/opencode/rune-snap.png` (`--snap`, lavapipe).
Die TUI wurde zusätzlich in einem PTY gegen denselben Mock-Server gestartet
(`script -qec "node --experimental-ffi /tmp/opencode/tui-render-check.mjs"`);
der Renderable-Check meldet für alle sieben Karten `true`:

```text
TUI_RENDER_CHECK block-text-text-0=true block-tool-c1=true
block-subagent-ses_child=true block-progress-p=true block-actions-a=true
block-question-q=true block-applet-app=true block-question-q-t=true
block-question-q-freeform=true block-question-q-send=true
```

`pnpm test` prüft zusätzlich den echten SSE-Frame
`{"type":"ui","message":{"blocks":[…question…]}}`, die Antwort-Serialisierung
und die sichtbare 409-Meldung.

## Features erkunden

1. `hans serve` starten und einen Client verbinden (siehe die README des
   Clients: `clients/tui`, `clients/desktop-rune` oder `clients/web-rune`).
2. Im Chat um ein Widget bitten, z. B. „Zeige mir den Fortschritt als Liste und
   frag mich danach, ob ich weitermachen soll.“ Der Agent ruft `ui` auf.
3. In der TUI erscheinen echte Knöpfe — mit `tab` zwischen Composer,
   Sessionliste, Aktionen und Question-Optionen wechseln, mit `enter`
   bestätigen (Checkboxen auch mit `space`). „Send answer“ sendet die Auswahl
   als gewöhnliche Nutzer-Nachricht an dieselbe Session. Applet-Links werden
   in die Zwischenablage kopiert (die TUI hat keinen OS-Linkstarter).
4. Im Rune-Desktop/-Web erscheinen dieselben Karten; Question-Optionen sind
   Radio-/Checkbox-Widgets mit Freitextfeld und „Send answer“. Subagent-Karten
   springen per Klick in die Kind-Session, Quellen- und Applet-Karten öffnen
   Links.
5. Wer die Rohdaten sehen will: `GET /api/sessions/:id` zeigt die `blocks`
   zusätzlich zum textuellen Inhalt.

## Grenzen

- Applet-Blöcke erlauben keine Ausführung von JavaScript im Server, im Terminal
  oder im Rune-Canvas. Sie öffnen eine externe Seite. Ein DOM-basierter Host
  könnte sie später einbetten; das ist nicht Teil dieses Schemas.
- `actions` sind bewusst einfach: `value` wird als Textnachricht gesendet.
  Komplexe Workflows gehören in eigene Server-Routen mit eigener Autorisierung.
- `question` speichert nur lokale Auswahl; es gibt keinen serverseitigen
  Pending-State und keine Validierung der Antwort durch den Server. Ein
  blockierendes Frage-Tool ist als offener Punkt (#19, „Tier 2“) zurückgestellt.
- **Offenes Gate:** echte Apps im iframe (HTML/JS mit eigenem Styling und
  lokalem App-State, später Dokument-Revisionen mit Diff) sind **#21** und
  nicht Teil dieser nativen Baseline. `applet` bleibt nur eine externe
  Link-Karte; es wird kein JS im Server, Terminal oder Rune-Canvas ausgeführt.
- Markdown ist eine *leichte* Darstellung (Überschriften, Listen, Inline-Code,
  Code-Blöcke), kein vollständiger CommonMark-Parser — auf der TUI aus
  Platzgründen erst recht nicht.
