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

Die eingebettete `assets/ui.html` bleibt als Fallback unverändert; die
Web-Oberfläche ist der Rune-Port, keine zweite HTML-Implementierung.

Die kanonischen Rust-Typen liegen in `ui-blocks/` (`SCHEMA_VERSION = 1`), die
JavaScript-Gegenstücke in `clients/tui/src/blocks.js`. Wer die Felder ändert,
muss beide und die Tests in beiden Sprachen ändern.

## Die sechs Blöcke

| `kind` | Zweck | Interaktion |
|---|---|---|
| `text` | Prosa, leichte Markdown-Formatierung, Quellenangaben | Quellen-Chips öffnen die URL |
| `tool` | Tool-Call mit Argumenten, Status, Ergebnis, Dauer | Aufklappen des Ergebnisses, Fehler farblich markiert |
| `subagent` | Kind-Session, Agent, Beschreibung, Status | Karte öffnet die Kind-Session direkt |
| `progress` | Schrittliste mit Balken und aktuellem Schritt | rein visuell, live aktualisierbar |
| `actions` | Auswahlknöpfe | `value` wird als normale Nutzer-Nachricht gesendet, `url` öffnet einen Link |
| `applet` | kleines interaktives Programm (z. B. eine eigenständige React-App) | Rune-Karte öffnet `src`, TUI kopiert die URL; kein JS wird vom Server/Terminal/Canvas ausgeführt |

Gemeinsame Felder: `id` (stabiler Schlüssel für Element-Trees und Stream-Updates),
`status` (`pending`, `running`, `done`, `error`). Quellen (`sources`) haben
`label`, `http(s)`-`url` und optional `quote`. Aktionen haben `id`, `label`,
`style` (`quiet`, `primary`, `danger`) und entweder `value` oder `url`.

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

## Features erkunden

1. `hans serve` starten und einen Client verbinden (siehe die README des
   Clients: `clients/tui`, `clients/desktop-rune` oder `clients/web-rune`).
2. Im Chat um ein Widget bitten, z. B. „Zeige mir den Fortschritt als Liste und
   frag mich danach, ob ich weitermachen soll.“ Der Agent ruft `ui` auf.
3. In der TUI erscheinen echte Knöpfe — mit `tab` zwischen Composer,
   Sessionliste und Aktionen wechseln, mit `enter` bestätigen. Die Auswahl wird
   als gewöhnliche Nutzer-Nachricht an dieselbe Session gesendet. Applet-Links
   werden in die Zwischenablage kopiert (die TUI hat keinen OS-Linkstarter).
4. Im Rune-Desktop/-Web erscheinen dieselben Karten; Subagent-Karten springen
   per Klick in die Kind-Session, Quellen- und Applet-Karten öffnen Links.
5. Wer die Rohdaten sehen will: `GET /api/sessions/:id` zeigt die `blocks`
   zusätzlich zum textuellen Inhalt.

## Grenzen

- Applet-Blöcke erlauben keine Ausführung von JavaScript im Server, im Terminal
  oder im Rune-Canvas. Sie öffnen eine externe Seite. Ein DOM-basierter Host
  könnte sie später einbetten; das ist nicht Teil dieses Schemas.
- `actions` sind bewusst einfach: `value` wird als Textnachricht gesendet.
  Komplexe Workflows gehören in eigene Server-Routen mit eigener Autorisierung.
- Markdown ist eine *leichte* Darstellung (Überschriften, Listen, Inline-Code,
  Code-Blöcke), kein vollständiger CommonMark-Parser — auf der TUI aus
  Platzgründen erst recht nicht.
