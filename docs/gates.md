# Gates und Ratchets

Stand: 2026-11-30. Die mechanischen Gates laufen in `.github/workflows/ci.yml`
(Jobs `test`, `tui`, `rune-clients`, `e2e`, `ratchet`). Dieses Dokument benennt
die Defektklassen, die der Standard-Stack nicht sieht, und die offenen Flächen.

## Zwei Tiers

| Tier | Befehl | Was es beantwortet |
|---|---|---|
| fast | `cargo test --all-targets`, `clients/tui: pnpm test`, `clients/desktop-rune: cargo test`, `clients/web-rune: cargo check --target wasm32-unknown-unknown`, `ratchet check --no-ratchet` | „Kann ich weiterarbeiten?“ – Sekunden bis wenige Minuten, kein Browser nötig. |
| slow | `e2e: pnpm exec playwright test` mit echtem `hans serve` und Chromium | „Kann das in die Release?“ – echter HTTP-/SSE-/DOM-Pfad, Browser-Infrastruktur nötig. |

Beide Tiers sind lokal reproduzierbar. Der Browser-Smoke des Rune-Web-Bundles mit
WebGPU ist langsamer und hier nicht ausführbar (siehe Gate-Liste).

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

## Offene Flächen (mit Owner und Ticket)

| Fläche | Grund | Ticket | Owner |
|---|---|---|---|
| Browser-/WebGPU-Smoke des Rune-Web-Bundles | Kein `wasm-bindgen`-CLI und kein WebGPU-Harness auf diesem Host; Ersatzevidenz: wasm32-Check, geteilter Runtime-Test, Headless-Snapshot/-Tree | #12 | Hans Maintainers |
| 400-Zeilen-Paydown in `src/sandbox.rs`, `src/config.rs`, `src/http.rs`, `src/db.rs`, `src/mcp.rs`, Rune-Lib | Bestandsschuld, Baseline sinkt nur | #13 | Hans Maintainers |
| OpenTunnel-SDK-Smoke mit echtem Token | Tunnel-Credentials sind nicht im Repository; Mock-Tests ohne Token | #14 | Hans Maintainers |
| Mobile/iOS/Android-Release und App-Store-Signierung | Rune-Web-PHASE vorhanden, Store-Builds nicht Teil dieses Laufs | #15 | Hans Maintainers |
| Privacy-Audit-Abschluss | Negativtests geplant, Dokumentation `docs/privacy.md` folgt in Welle 2 | #16 | Hans Maintainers |
