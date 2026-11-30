# Hans

Multi-user-fähiger, OpenCode-V2-kompatibler Agent mit **gemeinsamer Session-Datenbank** und **strikter Trennung der Benutzer**.

> Status: Design und Entscheidungen abgeschlossen. Implementierung noch nicht begonnen.
> Kommission: GitHub-Issue #1.
> Repo: https://github.com/all-the-rest/hans (öffentlich)

## Ziel

- Mehrere Benutzer (Ziel: 100+) nutzen denselben OpenCode-Dienst und dieselbe Session-Datenbank.
- Ein Benutzer sieht **ausschließlich seine eigenen Sessions** — auch nicht über die Web-Oberfläche.
- Der **DB-Zugriff** (Datei oder Verbindung) ist für Benutzer **gar nicht möglich**; Daten fließen ausschließlich über den authentifizierten Dienst.
- Temporäre Pfade sind sessions- und benutzerspezifisch; ein Agent darf nicht in fremde oder dienstinterne Pfade schreiben.
- Die bestehende **OpenCode Web UI** soll weiterverwendet werden.

## Entscheidung

**Fork von OpenCode** (Upstream `anomalyco/opencode`, Branch `dev`, MIT-Lizenz, lokale Version v2.4.3).

Ein reines Plugin ist für diese Anforderungen nicht möglich: Es läuft innerhalb des gemeinsamen Servers, hat keinen Hook für eingehende HTTP-Authentifizierung, keine Benutzeridentität und keinen Zugriff auf die DB-Abfragen im Core. Eine Instanz pro Benutzer wurde verworfen, weil ausdrücklich *keine* Datenbank pro Benutzer gewünscht ist.

Details: [docs/analysis.md](docs/analysis.md), Zielentwurf: [docs/architecture.md](docs/architecture.md), getroffene Entscheidungen: [docs/decisions.md](docs/decisions.md).

## Nächste Schritte

1. SQLite-Schema um `user_id` erweitern, tenant-scoped Client und Verschlüsselung bauen.
2. Basic-Auth auf mehrere User erweitern, `AuthAdapter` für optionales SSO, Ownership-404.
3. Temp-/Sandbox-Patches und Isolations-Testmatrix als CI-Gate.
4. Release-Bau (Docker + Binary) und Update-Kanal auf Hans-Releases umstellen.
