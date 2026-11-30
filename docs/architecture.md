# Architektur

Stand: **v0.2.0 (Rust)**. Hans ist ein eigenständiger Agent. Ein Prozess bedient alle Benutzer, speichert alles in **einer** SQLite-Datenbank und startet **pro Befehl** einen Sandbox-Prozess — keinen Container und keinen Server pro Benutzer.

Die Entscheidungen und verworfenen Alternativen stehen in [decisions.md](decisions.md), die Voranalyse in [analysis.md](analysis.md).

## 1. Komponenten

| Komponente | Aufgabe |
|---|---|
| `src/main.rs` | CLI: `init`, `serve`, `hash`, `doctor`, `sandbox probe`, `version`; interner Helper `sandbox-exec`. |
| `src/http.rs` | HTTP-/SSE-Server, Basic-Auth, Cookie, Ownership-Prüfungen, Web-UI. |
| `src/agent.rs` | Agent-Schleife: Nachricht speichern, Provider aufrufen, Tool-Calls ausführen, Ergebnis speichern, bis zur Antwort oder `maxSteps`. |
| `src/provider.rs` | OpenAI-kompatibler Client, deterministischer `fake`-Provider, `none` ohne Modell. |
| `src/sandbox.rs` | Workspace-Verwaltung, Landlock-/Seccomp-Setup, UID-Trennung, Prozessgruppen, Timeouts; gleichzeitig der Helper. |
| `src/tools.rs` | `shell`, `read_file`, `write_file`, `edit_file`, `list_files`, `code`. |
| `src/codemode.rs` | psychoscript-VM, Host-Funktionen, Limits, Fehlerformatierung. |
| `src/db.rs` | Schema, ausschließlich benutzergebundene Abfragen, persistente UID-Vergabe. |
| `vendor/psychoscript` | Konfinierte JavaScript-VM (MIT, gepinnt); keine Ambient-Authority. |
| `Dockerfile` | Rust-Multi-Stage-Build; ein Multi-User-Image ohne Node. |

Der Server ist die vertrauenswürdige Komponente. Alles, was ein Agent ausführt, gilt als nicht vertrauenswürdig und läuft ausschließlich durch den Sandbox-Helper.

## 2. Identität und Zugriff

- Benutzer stehen in `hans.json` mit `username`, `passwordHash` (scrypt, Format wie v0.1.0) und `role` (`user`/`admin`).
- HTTP Basic Auth ist der Standard. Nach erfolgreicher Anmeldung setzt der Server ein signiertes, `HttpOnly`-Cookie (`SameSite=Lax`, HMAC-SHA256 mit `config.secret`, Ablaufzeit). Das Cookie enthält nur den Benutzernamen, keinen Rollen- oder Rechte-Cache.
- Jede Session-Route prüft vor dem Lesen/Schreiben `session.username == request.username`. Bei fremden IDs antwortet der Server **404**, nicht 403.
- Alle Listenabfragen filtern in SQL nach `username`; es gibt keinen Codepfad, der Sessions ohne Benutzerprädikat liest.
- `secret`, Passwort-Hashes und die Datenbank liegen außerhalb aller Sandbox-Pfade und sind für Kommandos nicht lesbar.

## 3. Datenmodell

Eine SQLite-Datei (`rusqlite`, gebündeltes SQLite):

```sql
sessions(id TEXT PRIMARY KEY, username TEXT NOT NULL, title TEXT, created_at, updated_at)
messages(id INTEGER PRIMARY KEY, session_id TEXT NOT NULL, role TEXT, content TEXT,
         tool_calls TEXT, tool_call_id TEXT, name TEXT, created_at)
sandbox_uids(username TEXT PRIMARY KEY, uid INTEGER NOT NULL UNIQUE, created_at)
```

- `sessions.username` ist die Mandantengrenze. Indizes auf `(username, updated_at)` und `(session_id, id)` halten Listen und Verläufe auch bei vielen Benutzern schnell.
- `sandbox_uids` vergibt einmalig eine stabile UID ab `sandbox.uidBase` (Default 20000). Die `UNIQUE`-Bedingung verhindert, dass zwei Benutzer dieselbe UID erhalten.
- Die DB-Datei wird mit `0600` angelegt; WAL und SHM erben diesen Modus. Ein **neu angelegtes** State-Verzeichnis erhält `0711` (durchquerbar, nicht listbar), damit dedizierte Sandbox-UIDs ihre Workspaces erreichen. Ein bestehendes Verzeichnis wird nicht umgebaut; der Operator kontrolliert die darüberliegenden Pfade.
- Verschlüsselung at rest ist weiterhin nicht implementiert; der Schutz ist die Dateiberechtigung plus die Sandbox.

## 4. Sandbox

### 4.1 Workspace

Pro Benutzer:

```
<dataDir>/<username>/workspace   persistent, Arbeitsverzeichnis
<dataDir>/<username>/tmp         TMPDIR, privat (nicht automatisch geleert)
```

Beide Verzeichnisse werden mit Modus `0700` angelegt. Läuft der Server als root, wird der gesamte Benutzerbaum der dedizierten UID übergeben (rekursiv, Kinder zuerst, ohne Symlinks zu folgen) und der Helper bekommt `--uid/--gid`. Das repariert auch Bestände aus einem früheren Lauf. Ohne root bleiben die Dateien beim Dienstkonto; die Trennung erzwingt dann allein Landlock. Symlinks anstelle von `workspace`/`tmp` werden per `O_NOFOLLOW` verweigert.

Datei-Tools (`read_file`, `write_file`, `edit_file`, `list_files`) laufen bewusst **nicht** über die Rust-Dateisystem-API des Servers, sondern über `sh` im Helper. Dadurch gelten für sie dieselben Kernel-Regeln wie für `shell` und Dateien erhalten die richtige UID.

### 4.2 Der Helper ist dasselbe Binary

`hans sandbox-exec …` ist ein interner Unterbefehl derselben Executable. Der Server startet ihn als frischen Prozess (eigene Prozessgruppe), der Helper wendet die Regeln an und `execvp`t das Kommando. Dadurch läuft **kein** Sandbox-Setup nach `fork` im multithreaded Server; es gibt keine Allokationen zwischen `fork` und `exec` und keinen separaten C-Helper mehr.

Ablauf pro Kommando:

1. Optionen lesen (`--workspace`, `--tmp`, optional `--uid/--gid`, `--probe`).
2. Ressourcenlimits setzen: Core 0, NOFILE 1024, FSIZE 256 MiB, CPU 300 s, Adressraum 2 GiB; bei dedizierter UID zusätzlich `RLIMIT_NPROC 512`.
3. Bei `--uid`: `setgroups(0)`, `setgid`, `setuid` — ab hier läuft das Kommando unprivilegiert.
4. `chdir(workspace)`, `TMPDIR`/`HOME` setzen.
5. **Landlock**: Regelsatz mit Schreibrechten nur für Workspace und tmp; Lesezugriff auf Systempfade (`/usr`, `/bin`, `/sbin`, `/lib*`, `/opt`, Loader-/NSS-/TLS-Konfiguration, Terminfo, ausgewählte `/etc`-Dateien) und Geräte (`/dev/null`, `zero`, `random`, `urandom`, `tty`). Netzwerk-Rechte werden ab ABI 4 zusätzlich handled. `/proc` wird **nie** freigegeben: dessen weltlesbare `cmdline`/`status` würden Kommandozeilen zwischen Mandanten leaken. Danach `PR_SET_NO_NEW_PRIVS` + `landlock_restrict_self`.
6. **Seccomp**: erlaubt von allen Socket-Familien nur `AF_UNIX`; `AF_INET`, `AF_INET6`, `AF_PACKET`, `AF_NETLINK`, `AF_VSOCK`, `AF_BLUETOOTH` und jede unbekannte Familie erhalten `EPERM`. Zusätzlich blockiert u. a. `mount`, `umount2`, `pivot_root`, `chroot`, `unshare`, `setns`, `ptrace`, `process_vm_*`, `bpf`, `perf_event_open`, `kexec_*`, `reboot`, `swapon/off`, `init_module`, `open_by_handle_at`, `keyctl`, `userfaultfd`, `io_uring_*`, `syslog`, `acct`, Zeit-/Hostnamen-Änderungen.
7. `PR_SET_DUMPABLE=0`, `PR_SET_PDEATHSIG=SIGKILL`, dann `execvp` des Kommandos.

Landlock wird über `fork`/`exec` vererbt und kann nicht entfernt werden; Kindprozesse eines Kommandos bleiben in derselben Domäne. Der Server beendet bei Timeout oder Client-Disconnect die ganze Prozessgruppe mit `SIGKILL`.

### 4.3 Modi

| Modus | Verhalten |
|---|---|
| `auto` (CLI-Default) | Landlock probieren; bei Erfolg `landlock`, sonst `local` mit deutlicher Warnung. |
| `landlock` | Start abbrechen, wenn Landlock oder der Probe fehlschlägt. **Default im Docker-Image.** |
| `local` | Nur getrennte Verzeichnisse, keine Kernel-Isolation; verweigert den Start als root. Entwicklung/Notfall, **keine Sicherheitsgrenze**. |

`hans doctor` und `hans sandbox probe` zeigen ABI und aktiven Modus. Der Probe startet den Helper wirklich und führt `sh` darin aus; er prüft damit nicht nur den Syscall, sondern den ganzen Pfad. Server-Log und `/api/me` nennen den aktiven Sandbox-Typ.

### 4.4 Grenzen

- Ohne UID-Trennung teilen sich alle Kommandos eine UID. Landlock verhindert fremde Dateizugriffe, aber ein Kommando kann den Server per `kill` beenden (serviceweiter DoS). Das Docker-Image läuft deshalb standardmäßig mit UID-Trennung.
- `/proc` ist auch mit UID-Trennung nicht freigegeben; sonst wären `cmdline`/`status` fremder Kommandos lesbar.
- Es gibt kein Memory-Cgroup pro Benutzer. `RLIMIT_AS` (2 GiB) begrenzt einzelne Prozesse; `--memory` und `--pids-limit` auf Container-Ebene sind der Backstop.
- Seccomp erlaubt nur `AF_UNIX`-Sockets (lokale IPC). Alle Netzwerk- und sonstigen Socket-Familien sind blockiert; Modellaufrufe macht ausschließlich der Serverprozess.
- Landlock muss im Kernel aktiv sein (ABI ≥ 1; getestet mit ABI 6). In Umgebungen ohne Landlock bleibt nur der ausdrücklich unsichere `local`-Modus.
- Hans nutzt selbst keine Namespaces; `unshare`/`setns` sind blockiert. `clone`/`clone3` mit Namespace-Flags sind nicht separat gefiltert, heben Landlock und Seccomp aber nicht auf.

## 5. Code Mode

- Das Tool `code` führt ein JavaScript-Programm in einer **psychoscript**-VM aus. Die VM hat keinen Dateisystem-, Netzwerk-, Prozess- oder Timer-Zugriff; sie läuft im Serverprozess, besitzt aber keine Ambient-Authority. Der einzige Ausgang sind die Host-Funktionen.
- Host-Funktionen: `shell`, `read_file`, `write_file`, `edit_file`, `list_files`. Jeder Aufruf geht durch `tools.rs` und damit durch denselben Kernel-Sandbox-Pfad wie ein normaler Tool-Call — inklusive UID, Landlock, Seccomp und Timeout.
- Fehler der Host-Funktionen sind im Programm als `ToolError` fangbar; ein unbehandelter Fehler beendet den Lauf mit Diagnostic und Quellposition.
- Limits: 64 KiB Programm, `codeTimeoutMs` (Default 30 s) CPU-Budget, 5 s zwischen Host-Übergaben (`slice_ms`), 128 MiB Heap, `codeMaxOutputBytes` (Default 256 KiB) Ergebnis/Logs.
- `console.log` wird als `logs` zurückgegeben. Das Ergebnis wird als JSON gerendert; die Chat-Tool-Ausgabe enthält `result`/`code failed` und die Logs.

## 6. Agent und Tools

- Der Agent speichert jede Benutzer-, Assistent- und Tool-Nachricht in der gemeinsamen DB. `maxSteps` begrenzt Tool-Schleifen, `historyMessages` den Kontext.
- Tool-Calls werden sequenziell ausgeführt; ein Fehler wird als Tool-Ergebnis (`Error: …`) gespeichert und beendet die Schleife nicht.
- Pro Session existiert eine atomare Reservierung: parallele Nachrichten auf derselben Session liefern `409`, bevor der SSE-Stream beginnt.
- Ein Client-Disconnect bricht den Lauf ab: Der Monitor-Thread erkennt das geschlossene Socket, das laufende Kommando wird samt Prozessgruppe beendet und die Session-Reservierung freigegeben.
- Das System-Prompt sagt dem Modell, dass es in einem privaten Arbeitsverzeichnis arbeitet, relative Pfade verwenden soll und keinen Netzwerkzugriff hat; es weist auf Code Mode zum Bündeln von Tool-Aufrufen hin.
- Tool-Ausgaben werden auf `maxOutputBytes` gekürzt; Kommandos werden nach `commandTimeoutMs` samt Prozessgruppe beendet.

## 7. HTTP und Streaming

- `POST /api/sessions/:id/messages` antwortet mit `text/event-stream`. Ereignisse: `user`, `step`, `assistant`, `tool_call`, `tool_result`, `done`, `error`.
- Der Server ist ein schlanker HTTP/1.1-Server auf `std::net::TcpListener` (Thread pro Verbindung, maximal 512 gleichzeitig). Requests sind auf 32 KiB Header und 1 MiB Body begrenzt; chunked Request-Bodies werden mit `411` abgelehnt.
- Sicherheits-Header: `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, CSP ohne externe Quellen.
- Die Web-UI ist eine einzelne HTML-Seite ohne Build-Schritt und ohne externe Assets; sie wird per `include_str!` in das Binary eingebettet.

## 8. Betrieb und Vertrieb

- **Docker:** ein Image, ein Volume `/data`, Standardport 8787. Erster Start legt mit `HANS_ADMIN_PASSWORD` die Admin-Konfiguration an; ohne Passwort startet der Container nicht. Das Image setzt `sandbox.runtime=landlock` und startet bei fehlender Kernel-Unterstützung nicht.
- **Standalone:** ein einziges `hans`-Binary im Tarball; es ist gleichzeitig der Sandbox-Helper. Kein Node, kein C-Helper, keine separaten Dateien. Build auf Debian bookworm (glibc 2.36).
- **Rootless/UID:** Der Supervisor läuft im Container als root, damit der Helper jedes Kommando auf eine eigene UID setzen kann. Kommandos selbst laufen unprivilegiert. Rootless Docker bzw. User-Namespace-Remapping hält Container-Root vom Host fern. Mit `--user 1000` entfällt die UID-Trennung; Landlock und Seccomp bleiben aktiv.
- **TLS:** Endet an einem Reverse Proxy; das Cookie wird bei `X-Forwarded-Proto: https` mit `Secure` gesetzt.
- **Auto-Update:** noch nicht implementiert. Künftige Updates zeigen ausschließlich auf Hans-Releases.
- **Kompatibilität:** v0.1.0-Konfigurationen, Hashes, Cookies und DBs werden akzeptiert; `sandbox.helper` wird ignoriert.

## 9. Testmatrix (v0.2.0)

Automatisiert in `src/**` (Unit-Tests) und `tests/`:

| Test | Erwartung | Datei |
|---|---|---|
| scrypt-Hash, Cookie-Signatur, Basic-Parsing | korrekt/abweisend | `src/auth.rs` |
| Konfigurationsdefaults und ungültige Werte | validiert | `src/config.rs` |
| Fremde Session lesen/schreiben/löschen | `404`, kein Inhalt | `src/db.rs`, `tests/http_api.rs` |
| SQLite-Abfragen und UID-Vergabe | benutzergebunden, stabil, eindeutig | `src/db.rs` |
| Pfad-Escape (`..`, absolut) | verweigert | `src/sandbox.rs` |
| Eigener Workspace lesen/schreiben | erlaubt | `tests/http_api.rs` |
| Fremder Workspace, relativ und absolut | `EACCES`/kein Inhalt | `tests/isolation.rs` |
| Symlink in fremden Workspace | `EACCES` | `tests/isolation.rs` |
| `/etc/hostname`, `/proc`, Schreiben nach `/tmp` | `EACCES` | `tests/isolation.rs` |
| Netzwerk-Socket (`AF_INET`) | blockiert, `AF_UNIX` erlaubt | `tests/isolation.rs` |
| Timeout und Cancel | Prozessgruppe beendet, Code 124/130 | `tests/isolation.rs` |
| Zwei Benutzer über HTTP | getrennte Listen, getrennte Workspaces | `tests/http_api.rs` |
| Code Mode | Ergebnis, Host-Funktionen, Busy-Loop-Stop | `src/codemode.rs`, `tests/http_api.rs` |
| UID-Trennung | Prozess und Dateien unter UID 20000 (nur root) | `tests/isolation.rs` |

Zusätzlich manuell validiert: Docker-Image (Default-Root-Supervisor mit UID-Trennung und `--user 1000`), Helper-Probe im Container, Landlock außerhalb des Workspace (`EACCES`), Code Mode über die HTTP-API.

## 10. Offene Punkte

- Per-User-Verschlüsselung der Session-Inhalte und Key-Rotation.
- SSO-Adapter (OIDC/Keycloak/Authentik) auf dieselbe `username`-Identität.
- Auto-Update-Kanal und signierte Releases.
- Memory-/CPU-Cgroup pro Benutzer statt nur pro Prozess.
- UID-Bindung härten: `sandbox_uids` ist die einzige Quelle der UID. Wird die DB ohne `<dataDir>` wiederhergestellt oder ein Benutzername neu vergeben, kann eine neue UID auf einen bestehenden `0700`-Workspace treffen. DB und Sandbox-Verzeichnis gemeinsam sichern und UIDs nicht recyceln.
- Echtes Rate-Limiting und Audit-Log für Auth- und Tool-Aufrufe.
