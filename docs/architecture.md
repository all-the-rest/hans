# Zielarchitektur: Hans (Fork von OpenCode V2)

Grundsatz: **Der Benutzer ist eine Dimension der Daten**, nicht eine Instanz des Servers. Alle Zugriffe laufen über einen authentifizierten Request-Kontext und werden gegen die Datenbank erzwungen. Die OpenCode Web UI soll ohne eigenen Frontend-Fork weiterverwendet werden; sie sieht nur, was die API ihr für den angemeldeten Benutzer zurückgibt. Ob der geänderte Login-Flow kleine UI-Anpassungen braucht, ist eine zu prüfende Annahme (Testmatrix in Abschnitt 6).

## 0. Bedrohungsmodell / Vertrauensgrenze

- **Regelfall:** Benutzer greifen ausschließlich über den authentifizierten HTTP-Dienst zu; sie haben weder Host- noch DB-Konto. DB-Zugangsdaten besitzt nur der Dienst.
- **Zusätzliche Härtung:** Falls Benutzer doch Host-/Container-Zugriff oder gemountete Volumes haben, dürfen sie weder DB-Datei noch Zugangsdaten sehen (kein DB-Mount in User-Container, kein Benutzerzugriff auf das Dienstkonto, `chmod 0600` als zusätzliche lokale Barriere).
- **Härtestes Ziel:** Selbst bei einem DB-Dump fremder Sessions bleiben die Inhalte unlesbar (per-User-Verschlüsselung, Abschnitt 3).

## 1. Identität und Login

- Der Fork ersetzt `ServerAuth.Config` (`packages/server/src/auth.ts`) durch eine benutzerbezogene Konfiguration: pro User Credential/SSO-Identität, nicht ein gemeinsames Passwort.
- Die bestehende Pairing-/Cookie-Flow wird beibehalten, aber der Pairing-Code wird **an einen Benutzer gebunden** und das Cookie enthält eine signierte User-ID (HMAC mit Server-Schlüssel, Ablauf, Rotation).
- Für 100+ User ist ein IdP (OIDC/SAML, z. B. Authentik/Keycloak) empfohlen. Der Server verifiziert das Token selbst (Signatur, Audience, Ablauf) oder akzeptiert es nur über ein mTLS-gesichertes Gateway; `user` aus Headers allein wäre spoofbar.
- Die Web UI soll den geänderten `/auth`-Flow des Servers nutzen und damit **keinen eigenen Login-Code** brauchen. Das ist eine Annahme, kein Ist-Zustand: Der OIDC-/Pairing-Flow muss in der Web-UI explizit getestet werden (Abschnitt 6).

## 2. Request-Kontext und Ownership

- Die Auth-Middleware (`packages/server/src/middleware/authorization.ts`) legt pro Request einen `UserContext` in den Effect-Kontext (minimal: `userID`, Rollen, erlaubte Session-IDs).
- Alle Session-Routen (`packages/server/src/handlers/session.ts`, API-Gruppe `session`) erhalten vor der Ausführung eine Ownership-Prüfung: `session.userID == request.userID`. Bei Fremdzugriff **404** (nicht 403), damit die Existenz fremder Sessions nicht verraten wird.
- `GET /api/session` filtert nach `userID`; `session.list`, `ctx.session.*` und Plugin-RPC laufen ebenfalls im User-Kontext. Plugins erhalten keine Möglichkeit, diesen Kontext zu umgehen (kein direkter Zugriff auf den ungefilterten DB-Client).
- Ausnahmen der aktuellen Middleware (Pairing, PTY-/MCP-Tickets, Machine-Link, Browser-Tunnel) werden einzeln auf Benutzerbindung geprüft; `$auth_token` und Session-Cookie bleiben, sind aber an den User gebunden.

## 3. Gemeinsame Datenbank mit erzwungener Trennung

### Schema

- Neue Spalte `user_id` in `session` und allen abhängigen Tabellen (Messages, Parts, Blobs, Inbox, Instruction-Entries, Stats, …). Ein Login-Migrationsschritt übernimmt bestehende lokale Sessions in einen Default-User.
- Indizes auf `(user_id, id)` / `(user_id, created_at)`, damit List-Abfragen auch bei 100+ Usern effizient bleiben.

### Durchsetzung (beide Ebenen verbindlich)

1. **Anwendungsschicht:** Ein tenant-bewusster `Database.Service`/`SqlClient`-Wrapper (`packages/core/src/database/database.ts`, `layerFromClient`) injiziert `user_id` in jede relevante Query. Kein Codepfad darf den rohen Client bekommen.
2. **Datenbankschicht:** Bevorzugt PostgreSQL mit Row-Level Security: `SET LOCAL app.user_id = '<id>'` pro Request/Transaktion und Policies `USING (user_id = current_setting('app.user_id'))`. Ein vergessener Filter in der Anwendung führt dann automatisch zu *keinen* Zeilen statt zu fremden Daten.

Die Anwendungsschicht verhindert fremde Lesevorgänge im Normalpfad, RLS verhindert fremde Zeilen bei **jeder** SQL-Ausführung über die Datenbankverbindung, und die Verschlüsselung schützt zusätzlich vor einem DB-Dump. Eine einzelne Ebene erfüllt die Kommission nicht.

> Hinweis: Upstream nutzt einen SQLite-spezifischen Drizzle-Adapter. Für PostgreSQL ist entweder ein Effect-SQL-Postgres-Client mit angepasstem Query-Layer nötig oder eine SQLite-Kompatibilitäts-Engine mit RLS-Äquivalent. Das ist der größte Implementierungsblock und muss zuerst prototypisch geprüft werden (siehe `open-questions.md`).

### Schutz vor direktem DB-Lesen

- Die DB-Datei/Verbindung gehört ausschließlich dem Dienstkonto (upstream setzt bereits `chmod 0600`; zusätzlich kein DB-Zugang für Benutzerkonten, kein Mount in User-Container).
- Verbindlich: **per-User-Verschlüsselung** der Session-Inhalte (DEK pro User, durch KEK/KMS geschützt). Ein DB-Dump ist dann ohne den User-Key nicht lesbar. Das adressiert explizit „gar nicht gelesen werden dürfen"; die konkrete Schlüsselverwaltung ist noch offen (`open-questions.md`).

## 4. Temporäre Pfade und Tool-Sandbox

- `TMPDIR` des Serverprozesses zeigt auf einen service-eigenen Pfad, nicht in Benutzerverzeichnisse. Pro Session wird ein Verzeichnis `<tmp>/<userID>/<sessionID>/` mit Modus `0700` angelegt und nach Sessionende entfernt.
- Tool-Berechtigungen (`permissions`, `ctx.permission.assert`) werden so gesetzt, dass `read`/`write`/`edit`/`patch` außerhalb erlaubter Wurzeln verweigert werden; `shell` läuft in einer Sandbox (z. B. Bubblewrap/Landlock/Namespace) mit nur dem Session-Temp-Verzeichnis und dem freigegebenen Projekt.
- `ctx.worktree`, Snapshots, Blobs und Uploads werden auf denselben User-/Session-Pfad begrenzt. Kein Pfad darf aus einer User-Session in eine andere oder in das Datenverzeichnis des Dienstes zeigen (symlink-/`..`-Prüfung inklusive).

## 5. Kompatibilität und Update-Strategie

- Upstream `anomalyco/opencode` (`dev`) als `upstream`-Remote; eigene Arbeit auf `main` im Fork als kleines Patch-Set **im Core**: Auth-Middleware, tenant-bewusster DB-Client und Session-Handler. Konfigurierbare Plugin-Hooks reichen dafür nicht aus (siehe `analysis.md`).
- Keine Änderung an der öffentlichen API-Form: gleiche Endpunkte und Schemas, nur zusätzliche Filterung. Web UI und Client bleiben nutzbar, sofern der geänderte Login-Flow in der UI funktioniert (siehe Abschnitt 6).
- Regelmäßiges Rebase auf Upstream; jede Änderung mit Isolationsregressionstests gegen den Fork absichern.
- MIT-Lizenz und Notices von Upstream beibehalten.

## 6. Testmatrix (Pflicht-Gates)

| Test | Erwartung |
|---|---|
| User A listet Sessions | Nur eigene |
| User A liest Session-ID von B (GET, context, message, export, diff, log, prompt) | 404, kein Inhalt, kein Timing-/Existenz-Hinweis |
| User A nutzt `sessionID` von B via Plugin-RPC / Command / Worktree | Verweigert |
| User B versucht, User-A-Zeilen per SQL/DB-Client zu lesen | 0 Zeilen (RLS) |
| Agent schreibt außerhalb `<tmp>/<user>/<session>/` | Verweigert (Permission + Sandbox) |
| Agent folgt Symlink aus Session-Temp in Dienstpfad | Verweigert |
| OIDC-/Pairing-Login in der Web UI | Anmeldung als A funktioniert ohne Frontend-Fork; Session-Cookie ist an A gebunden |
| Web UI als A | Zeigt ausschließlich A |
| 100 parallele User-Sessions | Korrekte Trennung, akzeptable Latenz |

## 7. Implementierungsreihenfolge

1. SQLite-Prototyp des tenant-bewussten `SqlClient` mit Schema-Migration und Isolations-Tests; danach Portierung auf PostgreSQL mit RLS (der größte Implementierungsblock).
2. Auth-/Middleware-Patches inkl. Web-Login und Ownership-404.
3. Temp-/Sandbox-Patches.
4. Isolations-Testmatrix als CI-Gate.
5. Migration bestehender lokaler Sessions in einen Default-User.
