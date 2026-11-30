# Zielarchitektur: Hans (Fork von OpenCode V2)

Grundsatz: **Der Benutzer ist eine Dimension der Daten**, nicht eine Instanz des Servers. Alle Zugriffe laufen über einen authentifizierten Request-Kontext und werden gegen die Datenbank erzwungen. Die OpenCode Web UI soll ohne eigenen Frontend-Fork weiterverwendet werden; sie sieht nur, was die API ihr für den angemeldeten Benutzer zurückgibt. Ob der geänderte Login-Flow kleine UI-Anpassungen braucht, ist eine zu prüfende Annahme (Testmatrix in Abschnitt 6).

Die getroffenen Entscheidungen stehen in [decisions.md](decisions.md).

## 0. Bedrohungsmodell / Vertrauensgrenze

- **Regelfall:** Benutzer greifen ausschließlich über den authentifizierten HTTP-Dienst zu; sie haben weder Host- noch DB-Konto. Die SQLite-Datei gehört nur dem Dienstkonto.
- **Zusätzliche Härtung:** Falls Benutzer doch Host-/Container-Zugriff oder gemountete Volumes haben, dürfen sie weder DB-Datei noch Konfiguration mit Secrets sehen (kein DB-Mount in User-Container, `chmod 0600` als lokale Barriere).
- **Härtestes Ziel:** Selbst bei einem Kopieren der DB-Datei bleiben fremde Session-Inhalte unlesbar (per-User-Verschlüsselung, Abschnitt 3).

## 1. Identität und Login

- Der Fork erweitert die **bestehende Basic-Auth** in `ServerAuth.Config` (`packages/server/src/auth.ts`) von einem gemeinsamen Passwort auf eine **Liste von Usern in der Konfiguration** (pro User: Username, Passwort-Hash, Rolle und ein eigener zufälliger Schlüssel — verbindlich). Kein zusätzlicher Dienst, keine externe Datenbank für Identitäten.
- Die Konfiguration unterstützt weiterhin `{env:...}`-Referenzen, damit Secrets nicht im Repo liegen. Passwörter werden gespeichert wie bisher, mindestens aber mit einer KDF gehashed (nicht schlechter als die aktuelle Basic-Auth).
- **SSO nur als Adapter:** Eine kleine Schnittstelle (`AuthAdapter`) erlaubt OIDC/Keycloak/Authentik als *optionale* Erweiterung. Der Standardbetrieb bleibt Basic-Auth; ein Adapter übersetzt ein verifiziertes Token in dieselbe `userID`. Token-Signatur/Audience/Ablauf werden im Adapter geprüft; `user` aus Headers allein wird nie vertraut.
- Der Pairing-/Cookie-Flow bleibt, aber der Pairing-Code wird **an einen Benutzer gebunden** und das Cookie enthält eine signierte User-ID (HMAC mit Server-Schlüssel, Ablauf, Rotation).
- Die Web UI soll den geänderten `/auth`-Flow des Servers nutzen und damit **keinen eigenen Login-Code** brauchen. Das ist eine Annahme, kein Ist-Zustand: Der Basic-/Pairing-Flow muss in der Web-UI explizit getestet werden (Abschnitt 6).

## 2. Request-Kontext und Ownership

- Die Auth-Middleware (`packages/server/src/middleware/authorization.ts`) legt pro Request einen `UserContext` in den Effect-Kontext (minimal: `userID`, Rollen).
- Alle Session-Routen (`packages/server/src/handlers/session.ts`, API-Gruppe `session`) erhalten vor der Ausführung eine Ownership-Prüfung: `session.user_id == request.userID`. Bei Fremdzugriff **404** (nicht 403), damit die Existenz fremder Sessions nicht verraten wird.
- `GET /api/session` filtert nach `user_id`; `session.list`, `ctx.session.*` und Plugin-RPC laufen ebenfalls im User-Kontext. Plugins erhalten keinen Zugriff auf den ungefilterten DB-Client.
- Ausnahmen der aktuellen Middleware (Pairing, PTY-/MCP-Tickets, Machine-Link, Browser-Tunnel) werden einzeln auf Benutzerbindung geprüft; `$auth_token` und Session-Cookie bleiben, sind aber an den User gebunden.

## 3. Bestehende SQLite-DB mit erzwungener Trennung

### Schema

- Die bestehende SQLite-DB wird erweitert: neue Spalte `user_id` in `session` und allen abhängigen Tabellen (Messages, Parts, Blobs, Inbox, Instruction-Entries, Stats, …). Bestehende Sessions wandern einmalig in einen Default-User (Abschnitt 7).
- Indizes auf `(user_id, id)` / `(user_id, created_at)`, damit List-Abfragen auch bei 100+ Usern effizient bleiben.

### Durchsetzung

1. **Zentraler tenant-scoped Client (Pflicht):** Ein Wrapper um `Database.Service`/`SqlClient` (`packages/core/src/database/database.ts`, `layerFromClient`) stellt nur tabellen-/viewartige Zugriffe mit festem `user_id`-Prädikat bereit. Rohes SQL ist ausschließlich der Migration/Administration vorbehalten; jeder andere Codepfad bekommt nur den gebundenen Client. SQLite hat **kein RLS** — dieser zentrale Client ist daher die tragende Schicht, nicht optional.
2. **Verschlüsselung (Pflicht):** Session-Inhalte werden pro User verschlüsselt. Der DEK wird aus einem eigenen, zufälligen User-Key aus der Konfiguration abgeleitet (HKDF), nicht direkt aus dem Login-Passwort. Damit ist ein DB-Dump ohne die Konfigurationssecrets wertlos. Key-Rotation erfordert eine einmalige Re-Verschlüsselung der eigenen Zeilen.

Die Anwendungsschicht verhindert fremde Lesevorgänge im Normalpfad; die Verschlüsselung schützt zusätzlich vor einem DB-Dump oder versehentlichem Retrieve außerhalb des Clients. Da SQLite keine datenbankseitige RLS bietet, ist die Testmatrix (Abschnitt 6) hier besonders wichtig: Jeder neue Query-Pfad muss gegen Cross-User-Zugriff geprüft werden.

### Schutz vor direktem DB-Lesen

- Die DB-Datei gehört ausschließlich dem Dienstkonto (upstream setzt bereits `chmod 0600`; kein DB-Zugang für Benutzerkonten, kein Mount in User-Container).
- Secrets liegen in der Dienstkonfiguration bzw. werden über `{env:...}` injiziert; Config-Datei `0600`, keine Secrets in Sessions, Logs oder Backups.

## 4. Temporäre Pfade und Tool-Sandbox

- `TMPDIR` des Serverprozesses zeigt auf einen service-eigenen Pfad, nicht in Benutzerverzeichnisse. Pro Session wird ein Verzeichnis `<tmp>/<userID>/<sessionID>/` mit Modus `0700` angelegt und nach Sessionende entfernt.
- Tool-Berechtigungen (`permissions`, `ctx.permission.assert`) werden so gesetzt, dass `read`/`write`/`edit`/`patch` außerhalb erlaubter Wurzeln verweigert werden; `shell` läuft in einer Sandbox (z. B. Bubblewrap/Landlock/Namespace) mit nur dem Session-Temp-Verzeichnis und dem freigegebenen Projekt.
- `ctx.worktree`, Snapshots, Blobs und Uploads werden auf denselben User-/Session-Pfad begrenzt. Kein Pfad darf aus einer User-Session in eine andere oder in das Datenverzeichnis des Dienstes zeigen (symlink-/`..`-Prüfung inklusive).

## 5. Kompatibilität, Update-Strategie und Vertrieb

- Upstream `anomalyco/opencode` (`dev`) als `upstream`-Remote; eigene Arbeit auf `main` im Fork als kleines Patch-Set **im Core**: Auth-Middleware, tenant-bewusster DB-Client und Session-Handler. Konfigurierbare Plugin-Hooks reichen dafür nicht aus (siehe `analysis.md`).
- Keine Änderung an der öffentlichen API-Form: gleiche Endpunkte und Schemas, nur zusätzliche Filterung. Web UI und Client bleiben nutzbar, sofern der geänderte Login-Flow in der UI funktioniert (siehe Abschnitt 6).
- **Auto-Update:** Der Upstream-Updater darf **nicht** auf `anomalyco/opencode` zeigen — das würde die Fork-Patches überschreiben. Der Update-Kanal wird auf Hans-Releases umgestellt (`update: notify|auto` bleibt die Konfigurationsoberfläche).
- **Vertrieb:** Minimum sind Docker-Image und eigenständiges Binary (wie upstream). Weitere Kanäle (Installationsskript, npm, Desktop-App) folgen dem Upstream-Vorbild, sobald die Isolations-Gates stehen.
- Monatlicher Rebase auf `upstream/dev`, sofort bei sicherheitsrelevanten Upstream-Fixes; nach jedem Rebase ist die Isolations-Testmatrix Pflicht.
- MIT-Lizenz und Notices von Upstream beibehalten.

## 6. Testmatrix (Pflicht-Gates)

| Test | Erwartung |
|---|---|
| User A listet Sessions | Nur eigene |
| User A liest Session-ID von B (GET, context, message, export, diff, log, prompt) | 404, kein Inhalt, kein Timing-/Existenz-Hinweis |
| User A nutzt `sessionID` von B via Plugin-RPC / Command / Worktree | Verweigert |
| User B nutzt einen Query ohne `user_id`-Bindung | Verweigert (kein Roh-SQL-Zugriff) |
| Kopie der DB-Datei ohne Konfigurationssecrets | Keine lesbaren Session-Inhalte |
| Zwei User mit identischem Login-Passwort | Getrennte zufällige User-Keys und DEKs, keine gegenseitige Entschlüsselung |
| Agent schreibt außerhalb `<tmp>/<user>/<session>/` | Verweigert (Permission + Sandbox) |
| Agent folgt Symlink aus Session-Temp in Dienstpfad | Verweigert |
| Basic-Auth-/Pairing-Login in der Web UI | Anmeldung als A funktioniert ohne Frontend-Fork; Session-Cookie ist an A gebunden |
| Optionaler OIDC-Adapter | Verifiziertes Token wird auf dieselbe `userID` abgebildet; ungültiges Token wird abgewiesen |
| Web UI als A | Zeigt ausschließlich A |
| 100 parallele User-Sessions | Korrekte Trennung, akzeptable Latenz |

## 7. Implementierungsreihenfolge

1. SQLite-Schema um `user_id` erweitern + tenant-scoped `SqlClient` mit Isolations-Tests und Verschlüsselung.
2. Basic-Auth-Multi-User inkl. Web-Login, Ownership-404 und AuthAdapter-Schnittstelle.
3. Temp-/Sandbox-Patches.
4. Isolations-Testmatrix als CI-Gate; Migration bestehender Sessions in einen Default-User.
5. Release-Bau (Docker + Binary) und Update-Kanal auf Hans umstellen.
