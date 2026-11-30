# Hans

Multi-user-fähiger, OpenCode-V2-kompatibler Agent mit **gemeinsamer Session-Datenbank** und **strikter Trennung der Benutzer**.

> Status: Designphase. Analyse abgeschlossen, Implementierung noch nicht begonnen.
> Kommission: GitHub-Issue #1.
> Repo: https://github.com/all-the-rest/hans (privat)

## Ziel

- Mehrere Benutzer (Ziel: 100+) nutzen denselben OpenCode-Dienst und dieselbe Session-Datenbank.
- Ein Benutzer sieht **ausschließlich seine eigenen Sessions** — auch nicht über die Web-Oberfläche.
- Der **DB-Zugriff** (Datei oder Verbindung) ist für Benutzer **gar nicht möglich**; Daten fließen ausschließlich über den authentifizierten Dienst.
- Temporäre Pfade sind sessions- und benutzerspezifisch; ein Agent darf nicht in fremde oder dienstinterne Pfade schreiben.
- Die bestehende **OpenCode Web UI** soll weiterverwendet werden.

## Entscheidung

**Fork von OpenCode** (Upstream `anomalyco/opencode`, Branch `dev`, MIT-Lizenz, lokale Version v2.4.3).

Ein reines Plugin ist für diese Anforderungen nicht möglich: Es läuft innerhalb des gemeinsamen Servers, hat keinen Hook für eingehende HTTP-Authentifizierung, keine Benutzeridentität und keinen Zugriff auf die DB-Abfragen im Core. Eine Instanz pro Benutzer wurde verworfen, weil ausdrücklich *keine* Datenbank pro Benutzer gewünscht ist.

Details: [docs/analysis.md](docs/analysis.md), Zielentwurf: [docs/architecture.md](docs/architecture.md), offene Entscheidungen: [docs/open-questions.md](docs/open-questions.md).

## Nächste Schritte

1. Offene Entscheidungen in [docs/open-questions.md](docs/open-questions.md) klären (Identity Provider, DB-Engine/RLS, Schlüsselverwaltung, Migration, Rebase-Policy, Betrieb).
2. Upstream als Tracking-Remote hinzufügen und eine schlanke Patch-Branche aufbauen.
3. Zuerst die Isolations-Tests schreiben (Zwei-User-Cross-Access muss scheitern), dann die Patches.
