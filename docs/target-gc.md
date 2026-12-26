# Cargo-Target-Größenbegrenzung (target-gc)

`scripts/target-gc.py` begrenzt die vier unabhängigen Cargo-Ausgabeverzeichnisse
dieses Checkouts mit einem abhängigkeitsfreien Python-Standardlibrary-Skript.
Es läuft **nach den kanonischen Client-Checks**, nicht als täglicher Sweep.

## Policy und Integration

- Vier intendierte Target-Roots, jeweils separat begrenzt:
  `target/`, `clients/desktop-rune/target/`, `clients/web-rune/target/`,
  `ui-blocks/target/`. Fehlende oder ungültige Roots werden übersprungen.
- Schwellwert je Root: `TARGET_GC_MAX_GB`, Default **5 GiB**; Altersschutz
  `--min-age-days`, Default **1 Tag**. Beide Werte müssen endlich und ≥ 0 sein.
  `--dry-run` ändert nichts.
- `--target-dir` oder `$CARGO_TARGET_DIR` überschreibt die vier Defaults durch
  **genau ein** validiertes Root; es findet kein Sweep über die Defaults statt.
- `scripts/check.sh` führt die kanonischen Fast-Tier-Checks in der Reihenfolge
  aus `AGENTS.md` aus und ruft im `EXIT`-Trap `python3 scripts/target-gc.py || true`
  auf. Der ursprüngliche Exit-Status der Checks bleibt erhalten.
- `.github/workflows/ci.yml` ruft das Skript als letzten Schritt (`if: always()`,
  `|| true`) in den Jobs `test` und `rune-clients` auf — nach den jeweiligen
  kanonischen Rust-/Client-Checks, ohne deren Status zu maskieren.
- Es gibt keinen `schedule`-Trigger und keinen täglichen Hintergrundlauf.

```sh
python3 scripts/target-gc.py --dry-run
python3 scripts/target-gc.py --max-gb 5 --min-age-days 1
python3 scripts/test_target_gc.py
```

## Fail-Closed-Validierung des Targets

Ein Root wird nur akzeptiert, wenn es ein echtes Verzeichnis **innerhalb dieses
Checkouts** ist (kein Symlink/Junction, keine symlink-Komponente im Pfad), nicht
das Checkout-Root oder ein Vorfahr davon ist, Cargos `CACHEDIR.TAG`-Signatur
(`8a477f597d28d172789f06886806bc55`) trägt und ein echtes `debug/`- oder
`release/`-Verzeichnis enthält. `.git`, `Cargo.toml`, `CACHEDIR.TAG`,
`.rustc_info.json` und `.target-gc.lock` werden nie gelöscht; `.target-gc.lock`
darf kein Symlink sein. Symlinks im Target werden nicht verfolgt.

Die Default-Roots liegen fest im eigenen Checkout; ein `CARGO_TARGET_DIR`, das
auf ein anderes Workspace (z. B. einen Geschwister-Worktree) zeigt, wird
verweigert. Andere Workspaces werden nie durchsucht.

## Aktive Builds (inkl. relativer Pfade)

Vor jeder Löschung wird die Plattform-Prozessliste gelesen (`ps -axo pid=,args=`
unter Unix, `tasklist /FO CSV /NH` unter Windows). Ist **irgendwo** ein
`cargo`-, `rustc`-, `cargo-nextest`-, `rustdoc`- oder `rustup`-Prozess aktiv —
einschließlich relativer Aufrufe wie `(cd clients/desktop-rune && cargo test
--locked)` oder eines aktiven Geschwister-Workspaces — oder ist die
Prozessliste nicht verfügbar/fehlgeschlagen, wird nichts gelöscht. Der Kommando-
Parser berücksichtigt Wrapper (`env`, `nice`, `sudo`, `xcrun`, `time`, …) und
Pfadnamen mit Leerzeichen und failt bei mehrdeutigen Präfixen geschlossen.

## Inode-/Hardlink-korrekte Abrechnung

Speicher wird pro `(Device, Inode)` statt pro Pfad gezählt: ein Inode zählt im
Target-Total einmal und kann höchstens einmal als freigegeben verbucht werden.
Ein Inode ist nur löschbar, wenn `st_nlink` genau der Anzahl seiner Links
innerhalb **dieses** Target-Roots entspricht (keine externen Hardlinks).
Externe Links werden übersprungen und separat gemeldet.

Vor dem Unlink wird der Inode über einen gehaltenen File-Descriptor
(`O_NOFOLLOW | O_NONBLOCK`; unter Windows `CreateFileW` mit `FILE_SHARE_DELETE`
und `FILE_FLAG_OPEN_REPARSE_POINT`) sowie per `lstat` auf dem Verzeichniseintrag
auf Inode, mtime und `st_nlink` revalidiert; unter POSIX sind Traversal und
Unlink an Verzeichnis-FDs ab dem validierten Root verankert (`dir_fd`).
Freigegebene Bytes werden erst verbucht, wenn `fstat(fd).st_nlink` nach dem
Unlink den erwarteten Wert erreicht. Leere Verzeichnisse werden nicht
geprunt (path-basiertes `rmdir` wäre unter Parent-Swaps unsicher); `debug/`
und `release/` bleiben für spätere Läufe erhalten.

`.target-gc.lock` wird mit `O_EXCL` erzeugt und **nie** automatisch
zurückgeholt; ein verbliebener Lock nach einem Absturz erfordert manuelle
Prüfung und Entfernung. Beim Release wird die Lock-Inode per `fstat` verglichen,
sodass ein ersetzter Lock nicht gelöscht wird.

## Ehrliche Grenzen

Es handelt sich um eine **weiche Schwelle nach dem Build**, nicht um ein hartes
Limit während eines Builds: ein einzelner Cargo-Lauf kann den Schwellwert
vorübergehend überschreiten; der nächste GC-Lauf holt ihn zurück. Dateien mit
recent mtime, externen Hardlinks oder bei aktivem Build/Lock bleiben bis zu
einem späteren Lauf unangetastet. Die Regressionstests liegen in
`scripts/test_target_gc.py` (stdlib `unittest`, außerhalb von `e2e/`).
