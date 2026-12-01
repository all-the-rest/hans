# Status v0.4.0 — Agenten, Subagenten und Clients

Stand: 2026-12-01, Branch `main`, v0.4.0 gepusht und CI-grün, Welle 7 im
Build-Verify-Flow. Dieses Dokument beschreibt nur, was im Arbeitsbaum
tatsächlich implementiert und getestet ist; geplante Punkte stehen unter
„Offen“.

## Tickets

| # | Titel | Status |
|---|---|---|
| [#2](https://github.com/all-the-rest/hans/issues/2) | Benannte Agenten mit eigenen Prompts und Tool-Rechten | **implementiert, getestet** |
| [#3](https://github.com/all-the-rest/hans/issues/3) | Subagents: `task`-Tool, Kind-Sessions, direkte Kommunikation | **implementiert, getestet** |
| [#4](https://github.com/all-the-rest/hans/issues/4) | Web-UI: Agenten-Auswahl, Subagent-Baum, Live-Status | **implementiert + HTTP-UI-Test** |
| [#5](https://github.com/all-the-rest/hans/issues/5) | TUI-Client auf Basis von OpenTUI | **implementiert, 9 Node-Tests + Live-Smoke** |
| [#6](https://github.com/all-the-rest/hans/issues/6) | Desktop-GUI auf Basis von Rune | **implementiert**, Build + Headless-Snapshot/-Tree grün |
| [#7](https://github.com/all-the-rest/hans/issues/7) | Doku, v0.4.0-Release und CI für die Clients | **implementiert**, Gates grün; CI-Jobs `tui` + `rune-clients` |
| [#8](https://github.com/all-the-rest/hans/issues/8) | Traceability der Ausgangsanforderungen | Übersicht |
| [#9](https://github.com/all-the-rest/hans/issues/9) | MCP-Unterstützung (stdio + HTTP/SSE) | **implementiert, Unit- + Ende-zu-Ende-Test** |
| [#10](https://github.com/all-the-rest/hans/issues/10) | Web-Client als Rune-Web-Port (Code-Sharing) | **implementiert**, wasm32-Check + gemeinsamer Runtime-Test + Browser-Smoke grün |
| [#11](https://github.com/all-the-rest/hans/issues/11) | TUI an `anomalyco/opentui` ausrichten | **implementiert**, 17/17 Tests, Pin 0.9.10 bestätigt |
| [#12](https://github.com/all-the-rest/hans/issues/12) | Browser-/WebGPU-Smoke des Rune-Web-Clients | **implementiert**, wasm-Bundle + Chromium/WebGPU-Smoke grün |
| [#13](https://github.com/all-the-rest/hans/issues/13) | Unit-/E2E-Tests in CI und Ratchet-Gates | **implementiert**, Playwright 8/8, Ratchet 3/3 |
| [#14](https://github.com/all-the-rest/hans/issues/14) | OpenTunnel-SDK für Remote-Zugriff | **implementiert**, 5/5 Adapter-Tests; Live-Smoke ohne Credentials offen |
| [#15](https://github.com/all-the-rest/hans/issues/15) | Mobile- und Mehrserver-Design für alle Clients | **implementiert**, 390px-Playwright grün; Store-Signierung offen |
| [#16](https://github.com/all-the-rest/hans/issues/16) | Privatsphäre der User-Daten nachweisen | **implementiert**, `docs/privacy.md` + Negativtests |
| [#17](https://github.com/all-the-rest/hans/issues/17) | Prompt-Injection-Simulation gegen Ausbruch/fremde Daten | **implementiert**, 2 Rust-Tests + 1 Playwright-Test |
| [#18](https://github.com/all-the-rest/hans/issues/18) | Provider-Formate OpenAI/Anthropic/Jev | **implementiert**, 9 Protokoll-Tests + 3 Provider-Unit-Tests |
| [#19](https://github.com/all-the-rest/hans/issues/19) | OpenCode-Toolparität | **implementiert**, 9 Parity-Tests in 2 Dateien; 10 Tool-Schemata, `plan` mit 4 |
| [#20](https://github.com/all-the-rest/hans/issues/20) | Native interaktive Widgets im geteilten Rune-View | **implementiert**, `question` in Rune + TUI, 7/7 ui-blocks, 10/10 Rune, 19/19 TUI; TUI bleibt |
| [#21](https://github.com/all-the-rest/hans/issues/21) | App-SDK-artige Widget-Engine (Milestone 1) | **implementiert**, sandboxed Applet-iframe + Bridge, 8/8 Playwright |
| [#22](https://github.com/all-the-rest/hans/issues/22) | App-Widgets Milestone 2 | **implementiert**, Bundle-Tool mit Admin-Allowliste, `document`-Blöcke mit Revisionen/Diff, Rune/TUI/HTML; 8/8 Playwright |
| [#23](https://github.com/all-the-rest/hans/issues/23) | Testabdeckung Fake-Modell-Interaktionen | **implementiert**, 8 Tests: Tool-Sequenz + SSE-Reihenfolge, `shell:`/`write:`/`code:`, unbekannter Tool-Name, Historie, `ui`, `task`, Abbruch |
| [#24](https://github.com/all-the-rest/hans/issues/24) | User-Isolation über HTTP | **implementiert**, 8 Tests: fremde Sessions/Suche/Mutationen, Workspace-Grenzen, Rename, Revisionen, `ui`-Blöcke, Ratenlimits, Cancel-Isolation |
| [#25](https://github.com/all-the-rest/hans/issues/25) | UX: Stop-Steuerung | **implementiert**, ein wechselnder Aktionsbutton (Senden im Leerlauf, Stopp im Lauf), sichtbare Statusmeldungen, saubere Busy-Rücksetzung; `e2e/tests/interrupt.spec.js` |
| [#26](https://github.com/all-the-rest/hans/issues/26) | UI-Blöcke beim Neuladen | **implementiert**, ein Renderer für alle acht Block-Kinds in SSE und Transkript, idempotent bei identischer ID, nachrichten-/event-scopierte Keys für unkeyte Blöcke, `task`-Tool-Karte wird geschlossen; `e2e/tests/block-replay.spec.js` |
| [#27](https://github.com/all-the-rest/hans/issues/27) | Agent/Sandbox: Internet inkl. Downloads | **implementiert**, fail-closed `sandbox.allowNetwork`, AF_INET/AF_INET6 + CONNECT_TCP nur bei Flag, `curl`-Downloads, config-abhängige Prompts/UI, 3 neue Isolationstests + 1 Config-Unit-Test; Restrisiko ohne Zieladressprüfung dokumentiert |
| [#29](https://github.com/all-the-rest/hans/issues/29) | Geteilte Ordner (fail-closed) | **implementiert**, `sandbox.sharedFolders` mit zentraler `validate_shared_folder` beim Start und im Helper nach UID-Drop, rw-Landlock-Regel pro Ordner; jeder Ordner ist für ALLE Sandbox-User lesbar und schreibbar, keine per-User-/Inhaltsrichtlinie; `local` verweigert nicht-leere Listen, Netzwerk-Isolation aus #27 unverändert; 11 neue Tests (5 Config, 5 Isolation, 1 Tool-Parität) |
| [#30](https://github.com/all-the-rest/hans/issues/30) | Freigabe einzelner Chats pro Session | **implementiert**, fail-closed `sharing` (Default aus), namentliche Leserechte oder `allowPublic` für authentifizierte Benutzer, Owner-only-Verwaltung, Entschlüsselung mit Owner-Key, read-only für Empfänger; 4 HTTP-, 3 DB- und 2 Config-Tests plus Playwright-Spec |

## Umgesetzt in #2 — Agenten

- `src/agents.rs` definiert die Registry `general`, `build`, `plan` mit
  Beschreibung, Zusatz-Prompt, Tool-Allowlist und `canSpawn`.
  - `general`/`build`: alle Tools (`shell`, `read_file`, `write_file`,
    `edit_file`, `list_files`, `code`).
  - `plan`: nur `read_file` und `list_files`; ein Modell, das trotzdem
    `write_file` aufruft, erhält ein Fehlerergebnis.
  - Stand #19: 10 Schemata für `general`/`build` (zusätzlich `glob`, `grep`,
    `rename_session`), 4 lesende Tools für `plan`.
- `sessions.agent` (Default `general`) inklusive Migration bestehender
  v0.3.0-Datenbanken (`ALTER TABLE` nur, wenn die Spalte fehlt).
- `GET /api/agents` liefert die Registry, `POST /api/sessions` akzeptiert
  `agent` und lehnt unbekannte IDs mit `400` ab.
- Die Agent-Schleife wählt System-Prompt und Tool-Definitionen über den Agenten
  und prüft die Allowlist **vor** der Ausführung.
- `agent.maxSubagentDepth` (Default 2, erlaubt 0–8) steuert, ob `task`
  angeboten wird.

## Umgesetzt in #3 — Subagenten

- `sessions.parent_id` bindet Kind-Sessions an die Eltern-Session; die
  Serialisierung nennt das Feld `parentId`.
- Tool `task({ description, prompt, agent? })`: erzeugt eine Kind-Session,
  reserviert sie gegen parallele Läufe, führt die Agent-Schleife mit eigener
  Historie aus und liefert die Endantwort als Tool-Ergebnis.
- Tiefenlimit: auf der letzten erlaubten Ebene wird `task` nicht angeboten; ein
  trotzdem ausgelöster Aufruf endet als Fehlerergebnis mit „depth limit“.
- Gemeinsame Cancellation: der Subagent prüft denselben `AtomicBool` wie die
  Eltern-Schleife und stoppt bei Client-Disconnect/Timeout.
- SSE-Ereignisse `subagent` mit `action` = `start`, `step`, `tool`,
  `tool_result`, `finish` (inkl. `sessionId`, `agent`, `ok`).
- `GET /api/sessions/:id/children` listet die Kind-Sessions.
- Kind-Sessions sind normale Sessions: `POST /api/sessions/:id/messages`
  funktioniert ohne Sonderfall, der Benutzer kann direkt mit ihnen sprechen.
- `DELETE` einer Eltern-Session löscht per rekursivem CTE auch alle
  Kind-Sessions und deren Nachrichten.

## Umgesetzt in #4 — Web-UI

`assets/ui.html` (weiterhin eine Datei ohne Build-Schritt, per `include_str!`
eingebettet):

- Agenten-Auswahl (`GET /api/agents`) für neue Sessions.
- Agent-Badge an jeder Session; Kind-Sessions werden mit `↳` unter der
  Eltern-Session eingerückt (rekursiv, auch bei verschachtelten Ebenen).
- Subagenten-Leiste über dem Chat (`GET /api/sessions/:id/children`) mit
  Sprung in die Kind-Session.
- Live-Anzeige der `subagent`-SSE-Ereignisse (Start, Schritt, Tool, Ende) und
  Aktualisierung von Session-Liste und Subagenten-Leiste nach dem Lauf.

## Umgesetzt in #19 — OpenCode-Toolparität

| Tool | `general`/`build` | `plan` | Grenze |
|---|---|---|---|
| `shell(command, workdir?, timeout?)` | ja | nein | UID/Landlock, `timeout` ≤ `commandTimeoutMs`, geprüftes `workdir` |
| `read_file`, `list_files` | ja | ja | Workspace, Ausgabe gekürzt |
| `glob(pattern, path?, hidden?, limit?)` | ja | ja | `find`, 100/1000 Treffer |
| `grep(pattern, path?, include?, literal?, caseSensitive?, limit?)` | ja | ja | `grep -r -I`, 100/1000 Treffer |
| `write_file`, `edit_file(..., replaceAll?)`, `code` | ja | nein | 1 MiB/Datei, VM-Limits |
| `rename_session(title)` | ja | nein | owner-scoped Store, Actor = authentifizierter User |
| `task`, `ui` | ja (`task` mit Tiefe) | nein | bestehende Policy |

`GET /api/sessions?search=&parentID=` filtert nur die eigenen Sessions,
`POST /api/sessions/:id/interrupt` setzt nach Ownership-Prüfung dasselbe
Cancel-Flag wie ein Disconnect; ein fremder Session-Header ist ein `404`.

Bewusst ausgeschlossen: `webfetch`/`websearch`/`generate_image` (kein Netz und keine Bildgenerierung in der Sandbox), benutzerkonfigurierbare MCP-Server (MCP bleibt Admin-Vertrauensgrenze), Worktrees/`session.move` (UID-/Inode-Bindung an ein Verzeichnis), Browser-Namespace (keine Browser-Automatisierung im Server), Attachments/References (Nachrichten tragen nur Text und UI-Blöcke).

Gezählt: 12 angebotene Schemata (plus bedingtes `task`), 12 Tools für
`general` und `build`, 4 für `plan`, 12 Code-Mode-Globals im Agentenlauf
(7 Sandbox + 5 sessiongebunden), 16 Parity-Tests in drei Dateien und 133
bestandene Tests insgesamt (65 Unit-, 5 App-M2-, 8 CLI-, 14 Feature-,
6 HTTP-, 8 Isolations-, 2 Injection-, 9 Provider-, 16 Parity-Tests; 0 Fehler).
Die Parity-Suite ist in drei Dateien unter 400 Zeilen aufgeteilt: 5
Tool-Tests in `tests/tools_parity.rs`, 4 API-/Policy-Tests in
`tests/tools_parity_api.rs`, 7 Code-Mode-Tests in `tests/codemode_parity.rs`
(Globals, Owner-Scope, `plan`, Tiefenlimit, Abbruch, `ToolError`).

## Verifikation (Kommandoausgaben)

```text
$ cargo test --lib
test result: ok. 61 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out

$ cargo test --test features
test result: ok. 14 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```

Die HTTP-Tests decken ab:

- `agents_are_listed_and_sessions_bind_an_agent` — Registry, `plan`-Session,
  `400` bei unbekanntem Agenten, `write_file` wird für `plan` abgewiesen und
  die Datei entsteht nicht.
- `a_task_call_creates_a_child_session_and_returns_its_answer` — `task`
  erzeugt eine Kind-Session mit `parentId`/`agent`, liefert die Kindantwort,
  die Kind-Session ist lesbar, `children` listet sie, und eine direkte Nachricht
  an das Kind funktioniert.
- `subagent_depth_limit_is_enforced` — bei `maxSubagentDepth: 0` startet kein
  Subagent und das Tool-Ergebnis ist ein Fehler.

Neue Unit-Tests: `src/agents.rs` (Registry, `plan` ohne Schreibrechte),
`src/tools.rs` (Allowlist-Filter, `task`-Schema), `src/db.rs`
(Agent/Feld-Persistenz, Migration alter DBs, Cascade-Delete).

## TUI (#5)

`clients/tui` ist ein eigenständiges Node-Paket:

- Login per Basic Auth aus `HANS_URL`/`HANS_USER`/`HANS_PASSWORD`.
- Session-Liste mit eingerückten Subagenten, Agenten-Badge und Agentenwechsel.
- Chat mit SSE-Streaming (`user`, `assistant`, `tool_call`, `tool_result`,
  `subagent`, `error`, `done`).
- Reine Helfer (`authHeader`, `buildUrl`, `parseSseChunk`, `sessionRows`,
  `describeEvent`, `HansClient`) sind ohne TTY testbar.

```text
$ cd clients/tui && pnpm test
tests 9, pass 9, fail 0
```

Live gegen `hans serve` (fake provider): `{"user":"alice","agents":["general","build","plan"],"agent":"plan","events":["user","step","assistant","done"]}`.
Ein PTY-Smoke hat Sidebar, Agentenzeile, Session `hello [plan]`, Transkript
(`you · hello`, `Echo: hello`) und Composer gerendert.

## Desktop-GUI (#6)

`clients/desktop-rune` ist ein eigenes Cargo-Workspace mit Rune (Rev
`45e2375524e64ba4b45ea3f1800056c8a6774f91`):

- Session-Liste mit eingerückten Subagenten, Transkript, Reload-Button.
- HTTP-Zugriff über die Hans-API, Basic Auth aus denselben Env-Variablen.
- GPU-freier `Runtime`-Test prüft Elternzeile, Subagentenzeile, Transkript und
  Reload.
- Headless-Snapshot über Rune `--snap`; auf diesem Host mit Mesa-lavapipe
  (software Vulkan) verifiziert. Der Snapshot gegen einen echten `hans serve`
  (fake provider mit `task`-Skript) zeigt die Session mit `[general]`, die
  eingerückte Kind-Session `[build]`, Tool-Call/-Ergebnis und das Transkript.
  Artefakte: `/tmp/hans-desktop.png`, `/tmp/hans-desktop-subagent.png`.

## MCP (#9)

`src/mcp.rs` implementiert den MCP-Client für stdio- und HTTP-Server
(newline-delimited JSON-RPC 2.0):

- Zwei Transports: stdio (newline-JSON-RPC) und HTTP (`url`, JSON-POST,
  Antwort als JSON oder SSE). `initialize` → `notifications/initialized` →
  `tools/list`, danach `tools/call` mit Timeout (`mcp.timeoutMs`, Default 30 s)
  und Abbruch über das Cancellation-Flag der Session.
- Tool-Namen `mcp__<server>__<tool>`; die Allowlist `mcp.agents` wird beim
  Anbieten der Schemata **und** vor jedem Aufruf geprüft.
- Alle konfigurierten Server starten mit Hans. Bei Fehlern wird die Verbindung
  verworfen und mit exponentiellem Backoff (500 ms → 30 s) neu gestartet; ein
  toter Server blockiert den Start nicht.
- Jeder Aufruf erscheint im Audit-Log mit Server, Tool, Dauer und Erfolg (ohne
  Payloads).
- `hans mcp-echo` ist ein eingebauter Testserver (`add`-Tool).

Evidenz:

```text
$ cargo test --lib mcp
running 9 tests ... test result: ok. 9 passed; 0 failed
# u.a. SSE-Antworten nach id, HTTP-tools/list + tools/call,
# Reconnect nach absturz mit Backoff

$ cargo test --test features mcp_tools
test mcp_tools_are_scoped_to_the_agents_that_may_use_them ... ok
```

Der Ende-zu-Ende-Test startet `hans mcp-echo` als echten Kindprozess, ruft
`mcp__echo__add(19, 23)` auf, erwartet `42` als Tool-Ergebnis und prüft
anschließend, dass derselbe Aufruf für den `plan`-Agenten mit
„not available to the plan agent“ abgelehnt wird.

## Web-Port auf Rune (#10, aufbauend auf #6)

- `clients/desktop-rune` ist jetzt Lib + Bin. `src/lib.rs` (`hans_rune_ui`)
  enthält `SessionSummary`/`SessionDetail`/`Message`/`ToolCall`, `Row`/`Line`/
  `Kind`, `build_rows`, `to_lines`, `State`, `view`, `sidebar`, `main_pane`,
  `kind_color` und `app_spec` (5-Sekunden-Poll). `src/main.rs` ist nur noch der
  native Einstieg: `Api` implementiert `HansApi` per `ureq` mit Basic Auth aus
  `HANS_URL`/`HANS_USER`/`HANS_PASSWORD`. `ureq`/`base64` sind unter
  `cfg(not(target_arch = "wasm32"))` eingegrenzt, damit die Lib für wasm32
  übersetzbar bleibt.
- Die Plattform-Schicht ist ein Trait: `HansApi::refresh(selected)` +
  `HansApi::take() -> ApiUpdate`. Native Antworten liegen synchron in einer
  `UpdateQueue`, der Browser schiebt `ApiUpdate`s aus `spawn_local`-Fetches
  später hinein. `State::reload` zieht die Queue ab und wendet Sessions und
  Transkript an; Statusmeldungen (`reload failed: …`, `open failed: …`,
  `N sessions · M subagents`) sind unverändert. Element-Keys (`session-<id>`,
  `transcript`, `reload`, `sessions`) bleiben identisch.
- `clients/web-rune` ist ein eigenes Cargo-Workspace (`hans-web-rune`,
  `cdylib`) mit derselben Rune-Revision und demselben `[patch.crates-io]`.
  `#[wasm_bindgen] pub fn start(password)` ruft `rune::task::start_runners()`
  und `rune::run(app_spec(init))`. `WebApi` liest `?server=`/`?user=` und das
  von `index.html` aus der URL entfernte Passwort, sendet `Authorization:
  Basic …` per `fetch` und meldet Results als `ApiUpdate`. `index.html` ist
  statisch; `scripts/build-web.sh` baut wasm32 + wasm-bindgen (`--out-name
  app`) und legt die Seite in ein auslieferbares Verzeichnis. Das Server-Binary
  bleibt Node-frei, `assets/ui.html` bleibt unangetasteter Fallback.

### Evidenz (exakt ausgeführte Kommandos)

`cargo` liegt auf diesem Host nicht im Standard-`PATH`; alle Aufrufe mit
`export PATH=$HOME/.cargo/bin:$PATH;`.

```text
$ cd /projects/hans/clients/desktop-rune && RUSTFLAGS="-L /tmp/rune-libs" cargo test -j 2
   Compiling hans-desktop-rune v0.1.0 (/projects/hans/clients/desktop-rune)
    Finished `test` profile [unoptimized + debuginfo] target(s) in 7.28s
     Running unittests src/lib.rs (target/debug/build/hans-desktop-rune/eeadbdc080462d48/out/hans_rune_ui-eeadbdc080462d48)

running 3 tests
test tests::build_rows_indents_children_and_orders_roots ... ok
test tests::selecting_a_subagent_uses_its_own_transcript ... ok
test tests::renders_sessions_subagents_and_transcript ... ok

test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.15s

     Running unittests src/main.rs (target/debug/build/hans-desktop-rune/ee3cf5c70720edbe/out/hans_desktop_rune-ee3cf5c70720edbe)

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests hans_rune_ui

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

$ cd /projects/hans/clients/web-rune && RUSTFLAGS="-L /tmp/rune-libs" cargo check --target wasm32-unknown-unknown -j 2
    Checking hans-desktop-rune v0.1.0 (/projects/hans/clients/desktop-rune)
    Checking hans-web-rune v0.1.0 (/projects/hans/clients/web-rune)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 1.72s
```

Der GPU-freie `Runtime`-Test nutzt jetzt einen deterministischen `HansApi`-
Fixture (Elternsession + eingerückter Subagent, Transkript, Reload) und läuft
in der gemeinsamen Lib. Zusätzlich headless gegen den laufenden `hans serve`
(`:8901`, `alice`/`test-password`, Mesa-lavapipe):

```text
$ cd /projects/hans/clients/desktop-rune && LD_LIBRARY_PATH=/tmp/vk/usr/lib/x86_64-linux-gnu VK_ICD_FILENAMES=/tmp/vk/icd/lvp.json VK_DRIVER_FILES=/tmp/vk/icd/lvp.json HANS_URL=http://127.0.0.1:8901 HANS_USER=alice HANS_PASSWORD=test-password RUSTFLAGS="-L /tmp/rune-libs" cargo run -- --snap /tmp/hans-web-shared.png --tree /tmp/hans-web-shared.tree --settle
   Compiling hans-desktop-rune v0.1.0 (/projects/hans/clients/desktop-rune)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 7.45s
     Running `target/debug/hans-desktop-rune --snap /tmp/hans-web-shared.png --tree /tmp/hans-web-shared.tree --settle`
rune: `init` blocked 1969 ms (CPU 2 ms) on the main thread: move IO off it with `rune::Latest` or a thread. (debug builds only; RUNE_PERF_WARN=0 silences)
rune: 1 frames at 60 fps, gpu init 860.0 ms, first frame 193.96 ms, frame cpu mean 193.957 ms p50 193.957 p95 193.957 max 193.957, 436 instances
rune: frame cpu p99 193.957 ms, over budget 0 of 0 frames after the first (16.67 ms a frame at 60 fps)
rune: animating frames 0 (cpu p50 0.000 p95 0.000 ms), at-rest frames 0 (the window draws none; forced cpu p50 0.000 p95 0.000 ms), layout nodes 20, glyphs 431
```

Der Tree enthält die Keys `session-ses_69ec6c7ac99e8c1faabe31ad`
(`delegate the inspection  [general]`), `session-ses_1b76db645967798e35565040`
(`  inspect workspace  [build]`), `transcript` (`you: delegate the inspection`,
`⚙ task(…)`, `↳ task: …`, `child answer`, `parent done`) und `reload`; das
Snapshot liegt unter `/tmp/hans-web-shared.png`.

**Erledigt:** `wasm-bindgen` 0.2.130 ist installiert; das Bundle wird mit
`clients/web-rune/scripts/build-web.sh` gebaut und in Chromium/WebGPU gegen
`hans serve` geprüft. Der Lauf rendert zwei Canvases ohne Konsolenfehler und
entfernt das Passwort aus der Adresse; Evidenz:
`docs/evidence/rune-webgpu-smoke.json`. Das Bundleskript kopiert inzwischen
auch die `Inter-*.ttf` des gepinnten Rune-Reviews (sonst 404s). Offen bleiben
echte Geräte/WKWebView/Android WebView und Store-Signierung (#15).
CORS: `src/http.rs` ergänzt `Access-Control-Allow-Origin` nur für exakt in
`web.corsOrigins` gelistete Origins und beantwortet `OPTIONS` vor der Auth.
Ohne Eintrag werden keine CORS-Header gesendet; Wildcards sind in der
Konfigurationsvalidierung verboten. Test: `cors_is_opt_in_and_exact`
(`tests/features.rs`) prüft erlaubte, abgelehnte und Preflight-Anfragen.

## E2E und Ratchet (#13)

- E2E (pnpm, `@playwright/test` 1.63, `fullyParallel`, benannter Lock): 8/8
  grün gegen `hans serve` mit fake provider (Agenten, Subagenten, Chat,
  390px-Drawer, Injection, Applet-Bridge, Dokument-Revisionen); CI-Job `e2e`
  mit 2 Workern.
- `ratchet check --no-ratchet`: 3/3 grün (`no-ignored-e2e-tests` 0 ≤ 0,
  `source-file-max-lines` 1424 ≤ 1427, `unverified-commits` 0 ≤ 5). Regeln und
  offene Flächen: `docs/gates.md`.

## Typed UI Blocks in allen Clients (Folge von #10)

Der Transkript-View ist jetzt strukturiert. `ui-blocks` definiert inzwischen
acht Blockarten (`text`, `tool`, `subagent`, `progress`, `actions`,
`question`, `applet`, `document` — sieben davon zum Zeitpunkt von Welle 3); der
Server leitet Blöcke aus Nachrichten/Tool-Calls ab (`Message.blocks`, kein neues
DB-Feld) und das neue Tool `ui` speichert modell gelieferte Blöcke als
`role: "ui"`-Nachricht und sendet ein SSE-`ui`-Event. Rune-Desktop/-Web rendern
Karten mit echten Buttons, Fortschrittsbalken und Quellen-Chips; die TUI baut
dieselben Blöcke aus `clients/tui/src/blocks.js` mit OpenTUI-Renderables
(`tab`/`enter` für Aktionen). Aktionen laufen über die bestehende
Nachrichten-API. Schema und Beispiele: `docs/ui-blocks.md`.

Evidenz:

```text
$ cd ui-blocks && cargo test -j 2
test result: ok. 4 passed; 0 failed

$ cd clients/tui && npm test
tests 17, pass 17, fail 0
$ node --check src/tui.js && node --check src/blocks.js   # ok

$ cd clients/desktop-rune && RUSTFLAGS="-L /tmp/rune-libs" cargo test -j 2
test result: ok. 8 passed; 0 failed   (inkl. renders_interactive_block_widgets)

$ cd clients/web-rune && RUSTFLAGS="-L /tmp/rune-libs" cargo check --target wasm32-unknown-unknown -j 2
Finished `dev` profile

$ curl -sS -N -u alice:test-password -H 'content-type: application/json' \
    -d '{"content":"zeige widgets"}' http://127.0.0.1:8909/api/sessions/<id>/messages
data: {"type":"ui","message":{"role":"ui", ... "blocks":[{"kind":"text",...},{"kind":"progress",...},{"kind":"actions",...}]}}
```

Der Headless-Snapshot des gemeinsamen Views gegen diesen Server zeigt die
Karten (`/tmp/hans-ui-blocks.png`, `/tmp/hans-ui-blocks.tree`). Der
Browser-Smoke des Rune-Web-Clients ist mit
`docs/evidence/rune-webgpu-smoke.json` grün; Applet-Blöcke öffnen in Rune einen
Link und werden in der TUI in die Zwischenablage kopiert — eingebettetes JS
wird bewusst nicht ausgeführt.

## Welle 2 und Browser-Smoke

[Stand der Welle-2-Gates: `FMT_OK`, `CLIPPY_OK`, `TEST_OK`, `DIFFCHECK_OK`, Ratchet `COHERENT 3/3`.]

- Wasm-Bundle: `clients/web-rune/scripts/build-web.sh` (mit `wasm-bindgen`
  0.2.130) erzeugt `app.js`, `app_bg.wasm`, `index.html`; die Seite ruft
  `await app.default()` vor `start(password)` — ohne diese Initialisierung
  schlug der Smoke mit `__wbindgen_malloc` fehl.
- Browser-/WebGPU-Smoke: Chromium mit `--enable-unsafe-webgpu`,
  `--use-angle=vulkan` und Lavapipe lädt das Bundle von `127.0.0.1:8903`,
  verbindet sich mit `hans serve` auf `:8902` (exakter CORS-Origin), rendert
  zwei Canvases, entfernt das Passwort aus der Adresse und meldet **keine**
  Page-/Console-Fehler. Evidenz: `docs/evidence/rune-webgpu-smoke.json`.
- `#14`: `clients/tunnel` mit 5/5 Node-Tests; Live-Tunnel bleibt ohne
  Profil-Credentials offen.
- `#15`: geteiltes `ServerProfile` in `hans_rune_ui`, 390px-Drawer in
  `assets/ui.html`, Playwright-Mobile-Test; iOS/Android laut
  `docs/mobile-design.md` über WKWebView/Android WebView ohne zweiten View.
- `#17`: `tests/fixtures/injections.json` als offener Katalog; 2 Rust-Tests
  (5 Injection-Fälle, 4 strukturierte Tool-Versuche) und 1 Browser-Test.
- `#18`: OpenAI/Anthropic/Jev-Adapter, 9 Protokoll-Tests; siehe
  `docs/provider-formats.md`.
- `#19`: `glob`, `grep`, `replaceAll`, `shell workdir/timeout`, Session-Rename
  und owner-scoped Suche/Interrupt; Entscheidungen in `docs/architecture.md`.
- `#20`: `question`-Block mit Single/Multi-Select, in Rune-View **und**
  OpenTUI-TUI; die vorgeschlagene TUI-Abschaltung ist nicht freigegeben.
- `#21`: Applet-iframe mit Sandbox/CSP und `postMessage`-Brücke.
- `#22`: Admin-Allowliste für App-Bundles (Version + sha256, nur https) und
  `document`-Blöcke mit Revisionen, Diff und Accept/Reject als normalen
  Nachrichten; `docs/apps.md` beschreibt das Modell.
- `#29`: `sandbox.sharedFolders` als striktes Array, zentrale Validierung beim
  Start und im Helper, rw-Landlock-Regel pro freigegebenem Ordner. Jeder
  konfigurierte Ordner ist für ALLE Sandbox-Benutzer lesbar und schreibbar —
  keine per-User- oder Inhaltsrichtlinie. `local` verweigert nicht-leere
  Listen; `docs/privacy.md` benennt das Restrisiko, die Netzwerk-Isolation aus
  #27 bleibt unverändert.

Die letzten Server-Gates (`cargo fmt --all -- --check`,
`cargo clippy --all-targets -- -D warnings`, `cargo test --all-targets` mit
65 Unit-, 5 App-M2-, 8 CLI-, 14 Feature-, 6 HTTP-, 8 Isolation-,
2 Injection-, 9 Provider-Format- und 16 Paritätstests (133 gesamt),
`git diff --check`, `ratchet check --no-ratchet`) sind grün; TUI `pnpm test`
23/23, Tunnel-Adapter 5/5, Desktop-Rune 13/13, wasm32-Check und
Playwright-E2E 8/8 (inkl. Applet-Bridge und Dokument-Diffs) ebenfalls.
Welle 9 (#29) im Arbeitsbaum: 164 Rust-Tests grün (`cargo test --locked
--all-targets`), `cargo fmt --all -- --check`, `cargo clippy --locked
--all-targets -- -D warnings`, `git diff --check` und Ratchet `COHERENT 3/3`
(längste Datei 1409 ≤ 1427, Baseline 1427 unverändert). Browser-Suiten bleiben
auf diesem Host nicht ausführbar und laufen in der CI.

## Welle 10 — Session-Sharing (#30)

`sharing` ist ein neuer, standardmäßig deaktivierter Konfigurationsabschnitt
(`enabled`, `allowPublic`, `allowedUsers`). Nur existierende, namentlich
erlaubte Benutzer dürfen als Ziel einer Freigabe auftreten;
`Config::can_share_with` ist das einzige Tor. `session_shares` speichert die
Grants mit FK-Cascade, `sessions.shared_public` wird per `ALTER TABLE` migriert.
Lese-Routen (Liste, Suche, `parentID`, Detail mit Nachrichten, Kinder) nutzen
die erweiterte sichtbare Menge und entschlüsseln mit `sessions.username`; alle
Schreib-, Interrupt- und Freigabe-Endpunkte bleiben owner-only. Die Web-UI hat
ein standardmäßig verborgenes Freigabe-Panel mit Statusmeldungen; Empfänger
sehen ein Read-only-Badge und keinen Composer. Audit-Einträge enthalten nur
Actor, Session-ID und Ziel, nie Inhalte. Bei deaktivierter Konfiguration
liefern alle Freigabe-Endpunkte `403`, und gespeicherte Grants sind auf derselben
Datenbank wirkungslos. Im Arbeitsbaum gemessen: 172 Rust-Tests, Playwright 13/13
(inkl. Freigabe-Spec), Screenshots 6/6, `fmt`/`clippy`/`diff --check` grün,
Ratchet `COHERENT 3/3` (längste Datei 1423 ≤ 1427). Details und Restrisiko:
`docs/architecture.md`, `docs/decisions.md` (Entscheidung 28), `docs/privacy.md`,
`docs/gates.md`.

## Release-Image

`Dockerfile` kopiert `ui-blocks` in den Build-Kontext (Pfadabhängigkeit der
Root-Crate). Der `release`-Workflow baut und smoket das Image; lokal geprüft:
`docker build` grün, Container `/api/health` ok, `id -u` und Workspace-UID
beide `20000`.

## UI-Verify (Welle 3, visuell)

Die screenshot-basierte UI-Prüfung läuft bewusst außerhalb der CI:
`cd e2e && E2E_PORT=8912 HANS_BIN=../target/debug/hans pnpm run test:screenshots`
(6/6 `@screenshot`-Tests, Desktop 1440×900 und Mobil 390×844). Befunde, Fixes
und Re-Captures sind in `docs/evidence/ui-review.md` dokumentiert; Bilder und
Coverage-JSONs liegen unter `docs/evidence/ui-review/`. Zwei `medium`-Funde
wurden in `assets/ui.html` behoben: der Off-Canvas-Drawer blieb nach `+ New`
offen und der Composer-Platzhalter war bei 390px abgeschnitten. Die Rune-Ansicht
wurde über `docs/evidence/rune-ui-snapshot.png` / `rune-ui-tree.json` geprüft
(alle sieben Block-Kinds sichtbar); ein Browser-Pixel-Capture ist unter
Lavapipe nicht reproduzierbar und bleibt als Gate in `docs/gates.md`.

## Welle 6 — App-Widgets Meilenstein 2 und mobile App-Basis

`#22` ist geschlossen: `app_bundle` liefert nur Admin-geprüfte https-Bundles
(Version + sha256), `document` speichert revisionierte Snapshots als `ui`-
Nachrichten; Diff und Accept/Reject laufen über die bestehende Nachrichten-
route. Schema `SCHEMA_VERSION = 3`, 12 Tool-Schemata. Clientseitig rendern
Fallback-UI, gemeinsamer Rune-View und OpenTUI die neuen Blöcke; die echte
iframe-Sandbox bleibt im HTML-Fallback, Rune/TUI zeigen Link-Karten.
Ein neues, quelloffenes App-Scaffold unter `clients/mobile/` hostet das Rune-
Web-Bundle in `WKWebView` (iOS) und `WebView` (Android) mit Laufzeit-
Credentials und profilgleichen, passwortfreien Serverprofilen. Statische
Checks `clients/mobile/scripts/check.sh` sind grün; SDK-/Signing-/Geräte-
Builds bleiben auf diesem Host offen (`docs/mobile-design.md`).

Browser-Pixel-Capture: mit SwiftShader gelingt `page.screenshot()`,
Rune meldet aber `WebGPU adapter unavailable … (fallback)` und zeichnet auf
CPU. Der Headless-Desktop-Snapshot bleibt daher die visuelle Referenz für den
echten Renderpfad; der SwiftShader-Capture ist zusätzliche, nicht gleich-
wertige Evidenz.
