# Analyse: Plugin, Fork oder eigener Agent?

Stand: OpenCode v2.4.3 (lokal installiert), Upstream `anomalyco/opencode`, Branch `dev`, MIT-Lizenz.

## Anforderungen

1. Mehrere Benutzer auf **einem** Dienst, Zielgröße 100+.
2. **Eine gemeinsame** Session-Datenbank — ausdrücklich *keine* DB pro Benutzer.
3. Benutzer dürfen fremde Sessions **weder lesen noch aus der DB auslesen können**; der DB-Zugriff (Datei oder Verbindung) ist für Benutzer nicht möglich.
4. Nur sessionsspezifische, damit benutzerspezifische temporäre Pfade sind beschreibbar.
5. OpenCode Web soll weiterverwendet werden, zeigt aber nur die Sessions des angemeldeten Benutzers.

## Befunde aus OpenCode

### Authentifizierung (Server)

- `packages/server/src/auth.ts`: genau **ein** Passwort, Benutzername fest auf `"opencode"` gesetzt. Session-Tokens werden mit einem aus diesem Passwort abgeleiteten HMAC signiert, 30 Tage gültig; Cookie-Name enthält den Port.
- `packages/server/src/middleware/authorization.ts`: globale Basic-Auth-Middleware vor allen Routen, mit wenigen bewussten Ausnahmen (Pairing-Link, PTY-/MCP-Tickets, Machine-Link, Browser-Tunnel). Es gibt **keine Benutzeridentität pro Request** und **keine Ownership-Prüfung pro Session**.
- Die API adressiert Sessions direkt über `sessionID` (`GET /api/session/:sessionID`, `/context`, `/message`, `/prompt`, …) und listet sie ohne Benutzerfilter (`GET /api/session`). Die Web-UI nutzt genau diese Endpunkte — sie zeigt folglich alles, was der Server hergibt.

### Datenhaltung

- `packages/core/src/database/database.ts`: SQLite über einen Effect-`SqlClient` mit einem eigenen Drizzle-SQLite-Adapter (`packages/core/src/database/drizzle/`). Die Datei wird mit `chmod 0600` auf den Prozessbesitzer beschränkt (plus `-wal`/`-shm`). `OPENCODE_DB` überschreibt den Dateipfad, `XDG_*` rootet Daten/Cache/Config/State, `TMPDIR` das Temp-Verzeichnis.
- Es gibt eine `layerFromClient`-Variante für injizierte `SqlClient`s (Durable Objects). Das ist ein sinnvoller Ankerpunkt für einen gemeinsamen, tenant-bewussten DB-Client — aber **ohne** jegliche Mandanten-Spalte oder -Durchsetzung im Core.
- Alle Session-/Message-/Part-Tabellen sind bisher nicht nach Benutzer getrennt; ein `user_id` existiert nicht.

### Plugin-API

- Server-Plugins laufen **innerhalb** des Servers, also nach dessen Authentifizierung. Die Hooks (`prompt`, `context`, `compaction`, `model.request`, `http.request`, `retry`, …) betreffen Prompt-/Modell-/Tool-Abläufe; `http.request` ist ein **ausgehender** Provider-Request, keine eingehende API-Auth.
- `ctx.session.get/list/context/prompt/...` ist nicht auf einen Benutzer begrenzt; `ctx.location` beschreibt nur Verzeichnis/Projekt.
- Es gibt keinen Hook oder Middleware-Punkt, um die REST-Antworten von `GET /api/session` zu filtern oder die DB-Abfragen des Cores zu erzwingen.

## Optionen

| Option | Auth pro User | Fremde Sessions unmöglich | Gemeinsame DB | Web-UI | Bewertung |
|---|---|---|---|---|---|
| **Nur Plugin** | Nein | Nein | Ja | Ja | **Scheidet aus.** Kein Auth-Hook, keine User-Identität, keine DB-/HTTP-Schicht. |
| **Gateway + N Server-Instanzen** (je User eigene `XDG_DATA_HOME`, `OPENCODE_DB`, `TMPDIR`, Passwort) | Ja | Ja (Prozessgrenze) | **Nein** | Ja | Technisch sauber, aber vom Nutzer ausdrücklich abgelehnt (keine DB pro User). |
| **Komplett eigener Agent** | Ja | Ja | Ja | Nein | Maximale Kontrolle, aber Verlust der OpenCode-Kompatibilität und hoher Neubauaufwand. |
| **Fork von OpenCode** | Ja (Patch Auth) | Ja (Patch DB + Routes) | Ja | **Ja** | **Gewählt.** Erhält API-/Web-Kompatibilität und erlaubt echte Mandantentrennung im Kern. |

## Warum Fork statt Plugin — kurz

Die Trennung muss an der Stelle erzwungen werden, an der Daten gelesen werden: im authentifizierten Request-Kontext und im DB-Client. Beides liegt im Core, nicht im Plugin-System. Ein Plugin kann höchstens *zusätzliche* Guardrails setzen (z. B. Tool-Berechtigungen), aber niemals die notwendige Bedingung „dieser Request gehört zu Benutzer X" herstellen.

## Nebenbefunde

- Upstream ist MIT-lizenziert; ein Fork mit eigenen Patches ist rechtlich unproblematisch, Lizenz-/Notice-Pflichten beibehalten.
- Upstream entwickelt schnell (`dev` ist Default-Branch). Der Fork sollte daher ein **minimales Patch-Set** auf einem Tracking-Branch sein, keine langfristig divergierende Codebasis.
- `chmod 0600` schützt die DB-Datei bereits vor anderen lokalen Usern. Das Bedrohungsmodell in [architecture.md](architecture.md) geht im Regelfall davon aus, dass Benutzer nur über den Dienst zugreifen, härtet aber zusätzlich gegen Host-/Volume-Zugriff ab. Die Trennung wird durch den zentralen tenant-scoped Client **und** die verbindliche Verschlüsselung erzwungen; SQLite bietet kein RLS, das ist die bewusst gewählte Entscheidung ([decisions.md](decisions.md)).
