# Architektur

Hans ist ein eigenständiger Agent. Ein Prozess bedient alle Benutzer, speichert alles in **einer** SQLite-Datenbank und startet **pro Befehl** einen Sandbox-Prozess — keinen Container und keinen Server pro Benutzer.

Die getroffenen Entscheidungen und verworfenen Alternativen stehen in [decisions.md](decisions.md), die Voranalyse in [analysis.md](analysis.md).

## 1. Komponenten

| Komponente | Aufgabe |
|---|---|
| `bin/hans.js` | CLI: `init`, `serve`, `hash`, `doctor`, `sandbox probe`, `version`. Auch als Single-Executable-Binary verfügbar. |
| `src/server.js` | HTTP- und SSE-Server, Basic-Auth, Cookie, Ownership-Prüfungen, Web-UI. |
| `src/agent.js` | Agent-Schleife: Nachricht speichern, Provider aufrufen, Tool-Calls ausführen, Ergebnis speichern, bis zur Antwort oder `maxSteps`. |
| `src/provider.js` | OpenAI-kompatibler Client, deterministischer `fake`-Provider für Tests, `none` ohne Modell. |
| `src/sandbox.js` | Workspace-Verwaltung, `LandlockSandbox`, `LocalSandbox`, Auswahl über `auto`/`landlock`/`local`. |
| `src/tools.js` | `shell`, `read_file`, `write_file`, `edit_file`, `list_files`. |
| `src/db.js` | Schema, ausschließlich benutzergebundene Abfragen, persistente UID-Vergabe. |
| `sandbox/exec.c` | `hans-sandbox`: Landlock-Regeln, Seccomp-Filter, optionale UID-Trennung, Ressourcenlimits. |
| `Dockerfile` | Ein Multi-User-Image; baut den Helper statisch und kopiert ihn ins Laufzeit-Image. |

Der Server ist die vertrauenswürdige Komponente. Alles, was ein Agent ausführt, gilt als nicht vertrauenswürdig und läuft ausschließlich durch den Helper.

## 2. Identität und Zugriff

- Benutzer stehen in `hans.json` mit `username`, `passwordHash` (scrypt) und `role` (`user`/`admin`).
- HTTP Basic Auth ist der Standard. Nach erfolgreicher Anmeldung setzt der Server ein signiertes, `HttpOnly`-Cookie (`SameSite=Lax`, HMAC mit `config.secret`, Ablaufzeit). Das Cookie enthält nur den Benutzernamen, keinen Rollen- oder Rechte-Cache.
- Jede Session-Route prüft vor dem Lesen/Schreiben `session.username == request.username`. Bei fremden IDs antwortet der Server **404**, nicht 403.
- Alle Listenabfragen filtern in SQL nach `username`; es gibt keinen Codepfad, der Sessions ohne Benutzerprädikat liest.
- `secret`, Passwort-Hashes und die Datenbank liegen außerhalb aller Sandbox-Pfade und sind für Kommandos nicht lesbar.

## 3. Datenmodell

Eine SQLite-Datei (`node:sqlite`, `DatabaseSync`):

```sql
sessions(id TEXT PRIMARY KEY, username TEXT NOT NULL, title TEXT, created_at, updated_at)
messages(id INTEGER PRIMARY KEY, session_id TEXT NOT NULL, role TEXT, content TEXT,
         tool_calls TEXT, tool_call_id TEXT, name TEXT, created_at)
sandbox_uids(username TEXT PRIMARY KEY, uid INTEGER NOT NULL UNIQUE, created_at)
```

- `sessions.username` ist die Mandantengrenze. Indizes auf `(username, updated_at)` und `(session_id, id)` halten Listen und Verläufe auch bei vielen Benutzern schnell.
- `sandbox_uids` vergibt einmalig eine stabile UID ab `sandbox.uidBase` (Default 20000). Die `UNIQUE`-Bedingung verhindert, dass zwei Benutzer dieselbe UID erhalten.
- Die DB-Datei gehört dem Dienstkonto und wird mit `0600` angelegt. Benutzerprozesse können sie nicht öffnen, weil ihr Pfad nicht in den Landlock-Regeln liegt.
- Verschlüsselung at rest ist für v0.1.0 nicht implementiert; der Schutz ist die Dateiberechtigung plus die Sandbox.

## 4. Sandbox

### 4.1 Workspace

Pro Benutzer:

```
<dataDir>/<username>/workspace   persistent, Arbeitsverzeichnis
<dataDir>/<username>/tmp         TMPDIR, privat (nicht automatisch geleert)
```

Beide Verzeichnisse werden mit Modus `0700` angelegt. Läuft der Server als root, wird der gesamte Benutzerbaum der dedizierten UID übergeben (rekursiv, ohne Symlinks zu folgen) und der Helper bekommt `--uid/--gid`. Das repariert auch Bestände aus einem früheren Non-root-Lauf. Ohne root bleiben die Dateien beim Dienstkonto; die Trennung erzwingt dann allein Landlock, und ein Moduswechsel von root zu non-root wird mit einer klaren Fehlermeldung abgelehnt, statt still falsche Ownership zu verwenden. Symlinks anstelle von `workspace`/`tmp` werden per `O_NOFOLLOW` verweigert.

Datei-Tools (`read_file`, `write_file`, `edit_file`, `list_files`) laufen bewusst **nicht** über die Node-Dateisystem-API, sondern über `sh` im Helper. Dadurch gelten für sie dieselben Kernel-Regeln wie für `shell` und Dateien erhalten die richtige UID.

### 4.2 `hans-sandbox`

Der Helper ist ein statisch gelinktes C-Programm (x86_64/aarch64). Ablauf pro Kommando:

1. Optionen lesen (`--workspace`, `--tmp`, optional `--uid/--gid`, `--probe`).
2. Ressourcenlimits setzen: Core 0, NOFILE 1024, FSIZE 256 MiB, CPU 300 s, Adressraum 2 GiB; bei dedizierter UID zusätzlich `RLIMIT_NPROC 512`.
3. Bei `--uid`: `setgroups(0)`, `setgid`, `setuid` — ab hier läuft das Kommando unprivilegiert.
4. `chdir(workspace)`, `TMPDIR`/`HOME` setzen.
5. **Landlock**: Regelsatz mit Schreibrechten nur für Workspace und tmp; Lesezugriff auf Systempfade (`/usr`, `/bin`, `/sbin`, `/lib*`, `/opt`, Loader-/NSS-/TLS-Konfiguration, Terminfo, ausgewählte `/etc`-Dateien) und Geräte (`/dev/null`, `zero`, `random`, `urandom`, `tty`). `/proc` wird **nie** freigegeben: dessen weltlesbare `cmdline`/`status` würden Kommandozeilen zwischen Mandanten leaken. Danach `PR_SET_NO_NEW_PRIVS` + `landlock_restrict_self`.
6. **Seccomp**: erlaubt von allen Socket-Familien nur `AF_UNIX`; `AF_INET`, `AF_INET6`, `AF_PACKET`, `AF_NETLINK`, `AF_VSOCK`, `AF_BLUETOOTH` und jede unbekannte Familie erhalten `EPERM`. Zusätzlich blockiert u. a. `mount`, `umount2`, `pivot_root`, `chroot`, `unshare`, `setns`, `ptrace`, `process_vm_*`, `bpf`, `perf_event_open`, `kexec_*`, `reboot`, `swapon/off`, `init_module`, `open_by_handle_at`, `keyctl`, `userfaultfd`, `io_uring_*`, `syslog`, `acct`, Zeit-/Hostnamen-Änderungen.
7. `PR_SET_DUMPABLE=0`, `PR_SET_PDEATHSIG=SIGKILL`, dann `execvp` des Kommandos.

Landlock wird über `fork`/`exec` vererbt und kann nicht entfernt werden; Kindprozesse eines Kommandos bleiben in derselben Domäne.

### 4.3 Modi

| Modus | Verhalten |
|---|---|
| `auto` (CLI-Default) | Helper probieren; bei Erfolg Landlock, sonst `local` mit deutlicher Warnung. |
| `landlock` | Start abbrechen, wenn der Helper fehlt oder der Probe fehlschlägt. **Default im Docker-Image.** |
| `local` | Nur getrennte Verzeichnisse, keine Kernel-Isolation. Entwicklung/Notfall, **keine Sicherheitsgrenze**. |

`hans doctor` und `hans sandbox probe` zeigen ABI, Helper-Pfad und aktiven Modus. Der Server-Log und `/api/me` nennen den aktiven Sandbox-Typ.

### 4.4 Grenzen

- Ohne UID-Trennung teilen sich alle Kommandos eine UID. Landlock verhindert fremde Dateizugriffe, aber ein Kommando kann den Server per `kill` beenden (serviceweiter DoS). Das Docker-Image läuft deshalb standardmäßig mit UID-Trennung.
- `/proc` ist auch mit UID-Trennung nicht freigegeben; sonst wären `cmdline`/`status` fremder Kommandos lesbar.
- Es gibt kein Memory-Cgroup pro Benutzer. `RLIMIT_AS` (2 GiB) begrenzt einzelne Prozesse; `--memory` und `--pids-limit` auf Container-Ebene sind der Backstop.
- Seccomp erlaubt nur `AF_UNIX`-Sockets (lokale IPC). Alle Netzwerk- und sonstigen Socket-Familien sind blockiert; Modellaufrufe macht ausschließlich der Serverprozess.
- Landlock muss im Kernel aktiv sein (ABI ≥ 1; getestet mit ABI 6). In Umgebungen ohne Landlock bleibt nur der ausdrücklich unsichere `local`-Modus.
- Hans nutzt selbst keine Namespaces; `unshare`/`setns` sind blockiert. `clone`/`clone3` mit Namespace-Flags sind nicht separat gefiltert, heben Landlock und Seccomp aber nicht auf.

## 5. Agent und Tools

- Der Agent speichert jede Benutzer-, Assistent- und Tool-Nachricht in der gemeinsamen DB. `maxSteps` begrenzt Tool-Schleifen, `historyMessages` den Kontext.
- Tool-Calls werden sequenziell ausgeführt; ein Fehler wird als Tool-Ergebnis (`Error: …`) gespeichert und beendet die Schleife nicht.
- Pro Session existiert eine atomare Reservierung: parallele Nachrichten auf derselben Session liefern `409`, bevor der SSE-Stream beginnt.
- Ein Client-Disconnect bricht den Lauf ab: das laufende Kommando wird samt Prozessgruppe beendet und die Session-Reservierung freigegeben.
- Das System-Prompt sagt dem Modell, dass es in einem privaten Arbeitsverzeichnis arbeitet, relative Pfade verwenden soll und keinen Netzwerkzugriff hat.
- Tool-Ausgaben werden auf `maxOutputBytes` gekürzt; Kommandos werden nach `commandTimeoutMs` samt Prozessgruppe beendet.

## 6. HTTP und Streaming

- `POST /api/sessions/:id/messages` antwortet mit `text/event-stream`. Ereignisse: `user`, `step`, `assistant`, `tool_call`, `tool_result`, `done`, `error`.
- Ein abgebrochener Client-Request bricht den Agent-Lauf über `AbortController` ab.
- Sicherheits-Header: `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, CSP ohne externe Quellen.
- Die Web-UI ist eine einzelne, servergerenderte HTML-Seite ohne Build-Schritt und ohne externe Assets.

## 7. Betrieb und Vertrieb

- **Docker:** ein Image, ein Volume `/data`, Standardport 8787. Erster Start legt mit `HANS_ADMIN_PASSWORD` die Admin-Konfiguration an; ohne Passwort startet der Container nicht. Das Image setzt `sandbox.runtime=landlock` und startet bei fehlendem Helper nicht.
- **Standalone:** `hans` (Node-SEA-Binary) plus `hans-sandbox` im Tarball. Kein Node auf dem Zielsystem nötig, aber eine kompatible glibc. Der CLI-Default `auto` fällt ohne Helper auf `local` zurück; für Produktion `landlock` setzen.
- **Rootless/UID:** Der Supervisor läuft im Container als root, damit der Helper jedes Kommando auf eine eigene UID setzen kann. Kommandos selbst laufen unprivilegiert. Rootless Docker bzw. User-Namespace-Remapping hält Container-Root vom Host fern. Mit `--user 1000` entfällt die UID-Trennung; Landlock bleibt aktiv.
- **TLS:** Endet an einem Reverse Proxy; das Cookie wird bei `X-Forwarded-Proto: https` mit `Secure` gesetzt.
- **Auto-Update:** noch nicht implementiert. Künftige Updates zeigen ausschließlich auf Hans-Releases.

## 8. Testmatrix (v0.1.0)

Automatisiert in `test/`:

| Test | Erwartung | Datei |
|---|---|---|
| Passwort-Hash, Cookie-Signatur, Basic-Parsing | korrekt/abweisend | `core.test.mjs` |
| Konfigurationsdefaults und ungültige Werte | validiert | `core.test.mjs` |
| Fremde Session lesen/löschen | `404`, kein Inhalt | `core.test.mjs`, `http.test.mjs` |
| SQLite-Abfragen und UID-Vergabe | benutzergebunden, stabil, eindeutig | `core.test.mjs` |
| Pfad-Escape (`..`, absolut) | verweigert | `core.test.mjs`, `sandbox.test.mjs` |
| Eigener Workspace lesen/schreiben | erlaubt | `sandbox.test.mjs`, `http.test.mjs` |
| Fremder Workspace, relativ und absolut | `EACCES`/kein Inhalt | `sandbox.test.mjs`, `http.test.mjs` |
| Symlink in fremden Workspace | `EACCES` | `sandbox.test.mjs` |
| `/etc/hostname`, Schreiben nach `/tmp` | `EACCES` | `sandbox.test.mjs` |
| Netzwerk-Socket | blockiert | `sandbox.test.mjs` |
| Timeout | Kommando wird beendet, Code 124 | `sandbox.test.mjs` |
| Zwei Benutzer über HTTP | getrennte Listen, getrennte Workspaces | `http.test.mjs` |

Zusätzlich manuell validiert: Docker-Image (Default-Root-Supervisor mit UID-Trennung und `--user 1000`), Helper-Probe im Container (`landlock_abi=6`), Landlock außerhalb des Workspace (`EACCES`).

## 9. Offene Punkte

- Per-User-Verschlüsselung der Session-Inhalte und Key-Rotation.
- SSO-Adapter (OIDC/Keycloak/Authentik) auf dieselbe `username`-Identität.
- Auto-Update-Kanal und signierte Releases.
- Memory-/CPU-Cgroup pro Benutzer statt nur pro Prozess.
- UID-Bindung härten: `sandbox_uids` ist die einzige Quelle der UID. Wird die DB ohne `<dataDir>` wiederhergestellt oder ein Benutzername neu vergeben, kann eine neue UID auf einen bestehenden `0700`-Workspace treffen. DB und Sandbox-Verzeichnis gemeinsam sichern und UIDs nicht recyceln.
- Echtes Rate-Limiting und Audit-Log für Auth- und Tool-Aufrufe.
