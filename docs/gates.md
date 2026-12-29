# Gates und Ratchets

Stand: 2026-12-01. Die mechanischen Gates laufen in `.github/workflows/ci.yml`
(Jobs `test`, `tui`, `tunnel`, `rune-clients`, `e2e`, `ratchet`). Dieses Dokument benennt
die Defektklassen, die der Standard-Stack nicht sieht, und die offenen Flächen.

## Zwei Tiers

| Tier | Befehl | Was es beantwortet |
|---|---|---|
| fast | `cargo test --all-targets`, `clients/tui: pnpm test`, `clients/tunnel: pnpm test`, `clients/desktop-rune: cargo test`, `clients/web-rune: cargo check --target wasm32-unknown-unknown`, `ratchet check --no-ratchet` | „Kann ich weiterarbeiten?“ – Sekunden bis wenige Minuten, kein Browser nötig. |
| slow | `e2e: pnpm exec playwright test` mit echtem `hans serve` und Chromium | „Kann das in die Release?“ – echter HTTP-/SSE-/DOM-Pfad, Browser-Infrastruktur nötig. |
| visual | `e2e: pnpm run test:screenshots` (separate Config, `@screenshot`) | „Sieht das gut aus?“ – Pixel-Sektionen plus Coverage-JSON für Desktop und 390px, bewusst **nicht** in CI. |

`scripts/check.sh` führt den Fast-Tier in dieser Reihenfolge aus und begrenzt
danach im `EXIT`-Trap **nur bei vollständig grünem Lauf** die vier
Cargo-Target-Roots (`target`, `clients/desktop-rune/target`,
`clients/web-rune/target`, `ui-blocks/target`) per `scripts/target-gc.py`,
ohne den ursprünglichen Exit-Status zu maskieren; in CI läuft kein GC
(er würde vor dem Post-Save des Rust-Caches die restaurierten Artefakte
besen). Regeln, Fail-Closed-Prüfungen und Regressionstests:
`docs/target-gc.md`.

Beide Tiers sind lokal reproduzierbar. Der Browser-Smoke des Rune-Web-Bundles
mit WebGPU läuft zusätzlich mit Chromium/Lavapipe; seine Evidenz liegt in
`docs/evidence/rune-webgpu-smoke.json`. Echte Geräte fehlen (siehe Gate-Liste).

## Privilegierte Linux-Isolationsprüfung (#182)

Ein erfolgreicher Fast-Tier bestätigt die Kernel- und API-Tests des normalen
Benutzers, aber nicht zwingend die nur als Root ausgeführten UID-, Browser-
und MCP-Prüfungen. Diese gesonderte Prüfung gehört auf einen frischen,
isolierten Linux-Test-Runner mit Landlock, **ohne Produktionsdaten, Secrets,
Deployment-Rechte oder persistente Zugangsdaten**. Kein Shared-/Self-hosted-
Runner und kein `pull_request_target` mit ungeprüftem Fremdcode.

Zuerst unprivilegiert kompilieren, dann nur die ausgewählten Testbinaries auf
diesem Runner ausführen. Beispiel für Bash mit `jq` und `sudo` (im
Repo-Root):

```bash
set -euo pipefail
manifest=$(mktemp)
result=$(mktemp)
trap 'rm -f -- "$manifest" "$result"' EXIT
cargo test --locked --test isolation --test mcp_sandbox --no-run \
  --message-format=json >"$manifest"
test_binary() {
  jq -er --arg name "$1" '
    select(.reason == "compiler-artifact" and .profile.test
       and .target.name == $name and .executable != null) | .executable
  ' "$manifest"
}
isolation=$(test_binary isolation)
mcp=$(test_binary mcp_sandbox)
test -x "$isolation"
test -x "$mcp"
test -x "$PWD/target/debug/hans"
run_case() {
  local binary=$1 case_name=$2
  sudo -n env -i PATH=/usr/local/bin:/usr/bin:/bin \
    HANS_REQUIRE_ROOT_ISOLATION=1 HANS_SANDBOX_HELPER="$PWD/target/debug/hans" \
    "$binary" --exact "$case_name" | tee "$result"
  grep -Fxq 'running 1 test' "$result"
  grep -Fxq "test $case_name ... ok" "$result"
}
for case_name in probe_verifies_landlock_and_seccomp \
  uid_isolation_applies_when_root \
  shared_folder_is_readable_and_writable_via_shell \
  shared_folder_is_explicitly_accessible_to_two_distinct_owners \
  world_writable_shared_folder_is_refused_when_root \
  sibling_of_shared_folder_is_denied \
  symlink_escape_from_shared_is_denied \
  shared_folder_does_not_expose_private_workspaces \
  concurrent_sandbox_ensure_first_start_is_serialized_per_user \
  browser_profile::browser_profile_isolation \
  browser_profile::browser_profile_isolation_default_pipe; do
  run_case "$isolation" "$case_name"
done
run_case "$mcp" uid_isolation_for_sandboxed_mcp_when_root
run_case "$mcp" sandboxed_pool_manual_stop_and_idle_reap_target_one_entry
```

Die privilegierten Testfälle müssen in diesem Modus fehlschlagen, wenn die
Root-Voraussetzung nicht erfüllt ist. Die UID-Prüfung verlangt zwei echte
unterschiedliche Unix-UIDs, positive eigene Lese-/Schreibkontrollen und
negative Kontrollen in beiden Richtungen. Die übrigen Fälle prüfen Landlock/Seccomp, ausdrücklich freigegebene gemeinsame
Ordner (mit positiven Kontrollen beider UIDs, verweigerten fremden Schreibzugriffen und world-writable-Verweigerung),
Erstbereitstellung, Browser-Profil mit Socket- und standardmäßigem Pipe-Transport und sandboxed MCP samt Prozessneustart.
Die normale Suite bleibt für lokale unprivilegierte Entwicklung unverändert.
Kein Test berührt echte Benutzer-Workspaces. Der separate Workflow
`.github/workflows/privileged-isolation.yml` führt diese dreizehn Fälle auf einem
frischen GitHub-hosted Linux Runner aus. Er benutzt einen read-only Token,
keine Checkout-Credentials, keine Secrets, keine Release- oder Deployment-
Rechte und schränkt die erhöhte Ausführung auf die ausgewählten synthetischen
Testbinaries mit bereinigter Umgebung ein. Fork-PRs erhalten weiterhin normale
CI; der privilegierte Job ist dort ausdrücklich nicht zulässig und ein Skip
liefert keinen Isolationsnachweis. Ein manueller Lauf auf einem vertrauenswürdigen
Repository-Branch ist möglich. Der Workflow protokolliert jeden tatsächlich
ausgeführten Fall, führt die restlichen Fälle auch nach einem Fehler aus und
meldet fehlende Voraussetzungen oder Fälle als Fehler. Die abschließende
Bilanz muss alle dreizehn Fälle als tatsächlich bestanden ausweisen.

## Ratchet-Regeln (`ratchet.config.jsonc` / `ratchet.baseline.json`)

| Regel | Klasse / Incident | Einheit | Richtung | Baseline |
|---|---|---|---|---|
| `source-file-max-lines` | Eine Quelldatei wächst über lesbare Größe. Der v0.4.0-Lauf hat `src/mcp.rs` auf 826 und `clients/desktop-rune/src/lib.rs` auf 645 Zeilen gebracht; Ziel sind maximal 400. | Zeilen der längsten `.rs`/`.js`-Datei (Tests inklusive, Lockfiles ausgenommen) | ceiling, nur sinkend | 1427 (längste Bestandsdatei `src/sandbox.rs`) |
| `unverified-commits` | Ein Commit ohne `Verify:`-Footer kommt in den Release-Bereich. | Commits ohne `Verify:` seit 2026-11-29 | ceiling | 5 |
| `no-ignored-e2e-tests` | Ein übersprungener Browser-Test lässt die CI grün werden, ohne die UI zu prüfen. | `.skip`/`.fixme` in `e2e/` | ceiling | 0 |

`source-file-max-lines` ist bewusst kein hartes 400er-Limit ab heute: die
Bestandsschuld wird nicht im selben Commit versteckt. Die Baseline darf nur
sinken; wer eine Datei unterteilt, lässt `ratchet check` die neue, kleinere
Zahl schreiben. Ein `ratchet baseline raise` ist für diese Regel nicht erlaubt.
Der 400er-Zielwert und die Paydown-Liste hängen an Issue #13.

Bedienung:

```sh
ratchet count                       # Ist-Zahl pro Regel, ohne Vergleich
ratchet check --no-ratchet          # CI: vergleichen, nichts schreiben
ratchet check                       # lokal: bei grünem Lauf Baseline nachziehen
ratchet baseline update             # Paydown in erlaubter Richtung übernehmen
ratchet baseline raise --rule … --value … --reason …  # nur für fixed-Regeln mit Begründung
```

Die Baseline-Datei ist committet; eine Änderung ist immer ein reviewbarer Diff.

## Playwright-Parallelität

`e2e/playwright.config.js` setzt `fullyParallel: true`, `retries: 0` und
`workers = max(1, nproc/2)` (auf diesem 4-Kern-Host: 2). Der einzige Test, der
den globalen Fake-Provider-Skript-Queue verbraucht, hält den benannten Lock
`fake-provider-script`; die übrigen Tests erzeugen eigene Sessions und laufen
parallel. Kein `--workers=1`, kein `mode: 'serial'`.

Geschlossen: Browser-/WebGPU-Smoke des Rune-Web-Bundles (#12) mit reproduzierbarem
Skript `e2e/rune-webgpu-smoke.mjs`; Evidenz `docs/evidence/rune-webgpu-smoke.json`.
Offen bleibt nur der Smoke auf echten Geräten (#15).

UI-Verify (visuell, nicht funktional): `e2e/playwright.screenshots.config.js` +
`e2e/tests/screenshots/ui-review.config.js` erzeugen 6 Ansichten (Home gefüllt,
leeres Transkript, Applet-Karte × Desktop/Mobil) mit Sections und Coverage-JSON.
Befunde, Fixes und Re-Captures stehen in `docs/evidence/ui-review.md`; die
Bilder liegen unter `docs/evidence/ui-review/`. Zwei `medium`-Funde aus der
390px-Ansicht (offener Drawer nach `+ New`, abgeschnittener Composer-Platzhalter)
wurden in `assets/ui.html` behoben und erneut visuell geprüft. Die Rune-Ansicht
wird über `docs/evidence/rune-ui-snapshot.png` und `rune-ui-tree.json` geprüft
(alle sieben Block-Kinds sichtbar). Ein Pixel-Capture des *Browser*-Rune-Clients
hängt auf diesem Host unter Lavapipe (Playwright und CDP) und bleibt als Gate
vermerkt; der DOM-/WebGPU-Smoke ist grün.

Release-Image: weil `ui-blocks` eine Pfadabhängigkeit der Root-Crate ist, muss
`Dockerfile` dieses Verzeichnis in den Build-Kontext kopieren; ohne die Zeile
scheitert `cargo build --release --locked` im `release`-Workflow. Lokal geprüft
mit `docker build -t hans:wave5-check .` und einem Container-Smoke
(`/api/health`, Fake-Provider `id -u` → `20000`, Workspace-UID `20000`).

Welle 6 ergänzt: `app_bundle`/`document` (12 Tool-Schemata, `plan` weiterhin
4 Read-Tools), Schema v3 mit `document`-Block, Admin-Allowliste für
https-Bundles mit Version/sha256, Diff und Accept/Reject als normale
Nachrichten; 126 Rust-Tests, ui-blocks 10/10, Rune 13/13, TUI 23/23,
Playwright 8/8, Screenshot-Set 6/6. Das App-Scaffold in `clients/mobile/`
besteht aus iOS `WKWebView`/SwiftUI und Android `WebView`/Kotlin; statische
Checks sind grün, SDK-/Signing-Builds nicht.

Welle 7 (#23–#26) ergänzt 16 Rust-Integrationstests (`tests/fake_interactions.rs`,
`tests/isolation_http.rs`: Tool-/Shortcut-Sequenzen, `ui`- und `task`-Blöcke,
Abbruch; owner-scoped Lese-/Schreibpfade, Workspace-Grenzen, Revisionen,
Ratenlimits und Cancel-Isolation) und vier Playwright-Tests für den
wechselnden Senden/Stopp-Button und gespeichertes Block-Replay inklusive der
geschlossenen `task`-Tool-Karte und getrennter unkeyter Blöcke. Die beiden
unabhängigen Reviewrunden fanden eine Regression (hängende Tool-Karte) und
einen Key-Konflikt zwischen verschiedenen `ui`-Nachrichten; beides ist im
selben Commit behoben und mit Regressionstests belegt. Gemessen im
Arbeitsbaum vor dem Commit: 149 Rust-Tests (`cargo test --all-targets`),
Playwright 12/12, Screenshot-Set 6/6, `cargo fmt`/
`clippy --all-targets -D warnings` und `git diff --check` grün, Ratchet
`COHERENT 3/3` (Baseline 1427 unverändert, kein Sprung nach oben).

Welle 8 (#27) ergänzt den fail-closed Schalter `sandbox.allowNetwork`
(Default false): bei aktivem Flag erlaubt Seccomp zusätzlich AF_INET/AF_INET6
und Landlock (ABI ≥ 4) CONNECT_TCP, während BIND_TCP weiter blockiert bleibt;
`shell` kann damit per `curl` herunterladen, unter denselben Timeout-/Output-
Limits. `/api/me` meldet den Zustand, System-Prompt und UI-Hinweise sind
config-abhängig. Neue Tests: Opt-in/Strict-Validierung, Socket-Familien,
lokaler HTTP-Download mit Accept-Zähler und denied-syscall-Coverage in beiden
Netzwerkmodi; zusätzlich wurde ein BPF-Sprungfehler im `socket`-Fehlpfad
korrigiert (false-Branch landet wieder auf `LD nr`). Gemessen im Arbeitsbaum
vor dem Commit: 153 Rust-Tests, Playwright 12/12, Screenshot-Set 6/6,
`cargo fmt`/`clippy --locked --all-targets -D warnings` und `git diff --check`
grün, Ratchet `COHERENT 3/3` (längste Datei exakt 1427 ≤ 1427, Baseline nicht
erhöht).

Welle 9 (#29) ergänzt fail-closed geteilte Ordner: `sandbox.sharedFolders` ist
ein striktes JSON-Array absoluter, kanonischer Verzeichnisse; `validate_shared_folder`
läuft beim Start **und** im Helper nach dem UID-Drop vor der rw-Landlock-Regel.
Jeder konfigurierte Ordner ist für ALLE Sandbox-Benutzer lesbar und schreibbar;
`local` verweigert nicht-leere Listen, `/proc` und die Netzwerk-Isolation aus #27
bleiben unverändert. Neue Tests: fünf Konfigurationsnegativ-/Positivfälle,
Shared-Lesen/Schreiben per `shell`, Geschwister- und Symlink-Escape verweigert,
fremder Workspace weiterhin privat, Helper lehnt `dataDir`/Symlink/fehlende
Pfade und unbekannte Flags ab, Datei-Tools ohne impliziten Shared-Zugriff.
`src/sandbox.rs` wurde zur Ratchet-Entlastung um 18 Zeilen unter die Baseline
gebracht (Unit-Tests nach `src/sandbox_tests.rs`, `read_file` delegiert an
`read_file_detailed`, Read-/Write-/List-Fehlerpfade zusammengeführt). Gemessen
im Arbeitsbaum: 164 Rust-Tests (`cargo test --locked --all-targets`, alle grün),
`cargo fmt --all -- --check`, `cargo clippy --locked --all-targets -- -D warnings`
und `git diff --check` grün, Ratchet `COHERENT 3/3` (längste Datei 1409 ≤ 1427,
Baseline 1427 unverändert). Playwright/Screenshots und echte Geräte bleiben wie
in Welle 8 außerhalb dieses Hosts.

Welle 10 (#30) ergänzt fail-closed Session-Freigaben: `sharing` ist standardmäßig
aus, `allowPublic` braucht `enabled` und `allowedUsers` nur bestehende Benutzer.
Lese-Routen verwenden die sichtbare Menge (Owner/Grant/Public inkl. Kind-Sessions)
und entschlüsseln mit dem Owner-Namen; Schreib- und Freigabe-Endpunkte bleiben
owner-only. Auf diesem Host gemessen: 172 Rust-Tests (`cargo test --locked
--all-targets`, 0 Fehler), `cargo fmt --all -- --check`,
`cargo clippy --locked --all-targets -- -D warnings` und `git diff --check`
grün, Ratchet `COHERENT 3/3` (längste Datei 1423 ≤ 1427, Baseline 1427
unverändert), Playwright 13/13 inklusive `tests/sharing.spec.js` und
Screenshot-Set 6/6. Die Freigabe-Spec nutzt einen eigenen Server, damit die
Grants die fixture-basierten Isolationstests auf dem geteilten Server nicht
beeinflussen.

Welle 11 (#43) ergänzt fail-closed Hintergrund-Automations: ohne
`automations.enabled` gibt es keinen Scheduler-Thread, API `403` und kein
Slash-Kommando. Der Scheduler reserviert Jobs per CAS mit Claim-Token statt Leader-Lease; ein
`code`-Lauf erzeugt keine Session und keinen Provider-Call und darf nur die
sieben Sandbox-Globals sehen. Zustellungen landen idempotent als
`role:"user"` mit `metadata.automation` in der Owner-Session. Auf diesem Host
gemessen (Arbeitsbaum vor Commit): **240 Tests** in
`cargo test --locked --all-targets` (0 Fehler), `cargo fmt --all -- --check`,
`cargo clippy --locked --all-targets -- -D warnings` und `git diff --check`
grün, Ratchet `COHERENT 3/3` (längste Datei **1419 ≤ 1427**, Baseline
unverändert). Die 35 neuen Tests liegen in `src/automation_tests.rs`,
`tests/automations_runtime.rs` und `tests/automations_http.rs`; die
Testauslagen von `db.rs` wurden dabei in `src/db_tests.rs` ausgelagert, damit
die Ratchet-Grenze gilt. Ein Client/Browser-Smoke für das neue Slash-Kommando
ist nicht nötig: alle Clients routen `/` bereits zum Command-Endpunkt; die
E2E-/Screenshot-Suite wurde für diese Welle nicht verändert; zur Bestätigung
der unveränderten Client-Grenze dennoch lokal gemessen: Playwright 14/14
(`pnpm exec playwright test`) und Screenshots 6/6
(`pnpm run test:screenshots`).

## Offene Flächen (mit Owner und Ticket)

| Fläche | Grund | Ticket | Owner |
|---|---|---|---|
| 400-Zeilen-Paydown in `src/sandbox.rs`, `src/config.rs`, `src/http.rs`, `src/db.rs`, `src/mcp.rs`, Rune-Lib | Bestandsschuld, Baseline sinkt nur | #13 | Hans Maintainers |
| OpenTunnel-SDK-Smoke mit echtem Token | Tunnel-Credentials sind nicht im Repository; 5/5 Mock-Tests ohne Token | #14 | Hans Maintainers |
| iOS/Android-Build, Signierung und Gerätetests | App-Scaffold unter `clients/mobile/` und 390px-Test vorhanden; keine SDKs, Identitäten oder Geräte auf diesem Host | #15 | Hans Maintainers |
| Privacy-Audit-Abschluss | `docs/privacy.md` mit Test→Eigenschaft-Tabelle und Prompt-Injection-Negativtests umgesetzt; Live-Smokes mit echten Credentials offen | #16 | Hans Maintainers |
| Prompt-Injection-Simulation | Fake-Modell darf nicht ausbrechen; Katalog `tests/fixtures/injections.json` offen für neue Fälle | #17 | Hans Maintainers |
| Provider-Formate OpenAI/Anthropic/Jev | 9 Protokoll-Tests grün; Doku `docs/provider-formats.md` | #18 | Hans Maintainers |
| OpenCode-Toolparität | `glob`/`grep`/`replaceAll`/`workdir`/`timeout`/Rename umgesetzt; dedizierte Netz-/Bild-/Worktree-/Browser-Tools bewusst ausgeschlossen (`sandbox.allowNetwork` erlaubt nur `shell`-Downloads) | #19 | Hans Maintainers |
| Native `question`-Widgets | Rune + TUI, 7 Block-Kinds paritätisch; TUI-Retirement nicht freigegeben | #20 | Hans Maintainers |
| App-Widgets Meilenstein 2 | Bundle-Allowliste, Revisionen/Diff und Clients umgesetzt; Geräte-/WebView-Smoke offen | #22 | Hans Maintainers |
| Sandbox-Netzwerk mit `allowNetwork` | Downloads via `curl`, Tests und Doku umgesetzt; Owner-Entscheid 2026-12-17: Code-Default jetzt `true` (bewusste Abweichung vom früheren Fail-Closed-Default, explizites `false` möglich). Restrisiko bleibt: keine Zieladress-/URL-Prüfung, Loopback/RFC1918/Metadata erreichbar, keine per-User-Netns oder Allowlist — auf nicht vertrauenswürdigen Hosts explizit abschalten. User-eigene MCP-Server (#103) nutzen einen separaten SSRF-gehärteten HTTPS-Pfad, den dieses Flag nicht gateed | #27, #103 | Hans Maintainers |
| Pixel-Capture des echten WebGPU-Pfads | Unter Lavapipe hängt jeder Screenshot (Playwright/CDP/CLI); SwiftShader capturet, aber nur im CPU-Fallback. Headless-Desktop-Snapshot und DOM-/WebGPU-Smoke grün | #15 | Hans Maintainers |
