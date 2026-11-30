# Status v0.4.0 — Agenten, Subagenten und Clients

Stand: 2026-11-30, Branch `main`, Welle 1 nach Review-Fixes, noch nicht gepusht. Dieses Dokument beschreibt nur, was im Arbeitsbaum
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
| [#10](https://github.com/all-the-rest/hans/issues/10) | Web-Client als Rune-Web-Port (Code-Sharing) | **implementiert**, wasm32-Check + gemeinsamer Runtime-Test grün; Browser-Smoke offen |
| [#11](https://github.com/all-the-rest/hans/issues/11) | TUI an `anomalyco/opentui` ausrichten | **implementiert**, 9/9 Tests, Pin 0.9.10 bestätigt |
| [#12](https://github.com/all-the-rest/hans/issues/12) | Browser-/WebGPU-Smoke des Rune-Web-Clients | offen (hier: kein CLI, kein WebGPU-Harness) |
| [#13](https://github.com/all-the-rest/hans/issues/13) | Unit-/E2E-Tests in CI und Ratchet-Gates | **implementiert**, Playwright 3/3, Ratchet 3/3 |
| [#14](https://github.com/all-the-rest/hans/issues/14) | OpenTunnel-SDK für Remote-Zugriff | offen (Welle 2) |
| [#15](https://github.com/all-the-rest/hans/issues/15) | Mobile- und Mehrserver-Design für alle Clients | offen (Welle 2) |
| [#16](https://github.com/all-the-rest/hans/issues/16) | Privatsphäre der User-Daten nachweisen | offen (Welle 2) |

## Umgesetzt in #2 — Agenten

- `src/agents.rs` definiert die Registry `general`, `build`, `plan` mit
  Beschreibung, Zusatz-Prompt, Tool-Allowlist und `canSpawn`.
  - `general`/`build`: alle Tools (`shell`, `read_file`, `write_file`,
    `edit_file`, `list_files`, `code`).
  - `plan`: nur `read_file` und `list_files`; ein Modell, das trotzdem
    `write_file` aufruft, erhält ein Fehlerergebnis.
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

**Offenes Gate:** Der `wasm-bindgen`-CLI ist auf diesem Host nicht installiert
(`$ command -v wasm-bindgen; echo EXIT=$?` → `EXIT=1`), daher wurde kein
vollständiges wasm-Bundle erzeugt. Der Browser-Smoke mit
WebGPU (Chrome/Edge oder Playwright) gegen `hans serve` ist hier nicht
testbar; an seine Stelle treten der grüne wasm32-Check, der gemeinsame
Runtime-Test und der Headless-Snapshot/-Tree des gemeinsamen Views. Das
Bundleskript und die Voraussetzungen stehen in `clients/web-rune/README.md`.
CORS: `src/http.rs` ergänzt `Access-Control-Allow-Origin` nur für exakt in
`web.corsOrigins` gelistete Origins und beantwortet `OPTIONS` vor der Auth.
Ohne Eintrag werden keine CORS-Header gesendet; Wildcards sind in der
Konfigurationsvalidierung verboten. Test: `cors_is_opt_in_and_exact`
(`tests/features.rs`) prüft erlaubte, abgelehnte und Preflight-Anfragen.

## E2E und Ratchet (#13)

- E2E (pnpm, `@playwright/test` 1.63, `fullyParallel`, benannter Lock): 3/3
  grün gegen `hans serve` mit fake provider; CI-Job `e2e` mit 2 Workern.
- `ratchet check --no-ratchet`: 3/3 grün (`no-ignored-e2e-tests` 0 ≤ 0,
  `source-file-max-lines` 1427 ≤ 1427, `unverified-commits` 0 ≤ 5). Regeln und
  offene Flächen: `docs/gates.md`.

## Offen

- #12: vollständiges wasm-Bundle und Browser-/WebGPU-Smoke (auf diesem Host
  nicht testbar).
- #14–#16: Remote-Tunnel, Mobil-/Mehrserver-Design, Privacy-Audit (Welle 2).

Die letzten Server-Gates (`cargo fmt --all -- --check`,
`cargo clippy --all-targets -- -D warnings`, `cargo test --all-targets` mit
62 Unit-, 14 Feature-, 6 HTTP- und 8 Isolationstests, `git diff --check`,
`ratchet check --no-ratchet`) waren grün; TUI `pnpm test` 9/9, Desktop-Client
3/3, wasm32-Check und Playwright-E2E 3/3 ebenfalls.
