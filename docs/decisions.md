# Entscheidungen

Stand: alle sechs offenen Punkte aus Issue #1 sind beantwortet. Die Defaults gelten ab jetzt als Designvorgaben; Änderungen brauchen einen neuen Issue.

| # | Punkt | Entscheidung | Konsequenz |
|---|---|---|---|
| 1 | Identität | **Multi-User-Basic-Auth in der Konfiguration**, kein zusätzlicher Dienst. SSO (OIDC/Keycloak/Authentik) nur als **Adapter**. | `ServerAuth.Config` wird um eine User-Liste erweitert; `AuthAdapter` übersetzt verifizierte Tokens auf dieselbe `userID`. Standardbetrieb bleibt Basic-Auth. |
| 2 | Datenbank | **Bestehende SQLite-DB erweitern** (`user_id`), kein PostgreSQL, kein RLS. | Der tenant-scoped `SqlClient` ist die tragende Trennebene; rohes SQL nur für Migration/Admin. Kein Portierungsblock, dafür strengere Tests. |
| 3 | Schlüssel | **Wie die aktuelle Basic-Auth oder sicherer**: User-Keys in der Dienstkonfiguration (`{env:...}`), DEK per HKDF daraus, kein externes KMS. | Kein zusätzlicher Service. Secrets `0600`, nie in Logs/Sessions. Key-Rotation = Re-Verschlüsselung der eigenen Zeilen. |
| 4 | Migration | **Einmalig in einen Default-User**, transaktional und idempotent. | Bestehende lokale Sessions bleiben erhalten; nur lokale Administration erreicht den Default-User. |
| 5 | Rebase | **Monatlich auf `upstream/dev`, sofort bei Security-Fixes.** | Nach jedem Rebase läuft die Isolations-Testmatrix als Pflicht-Gate; Patch-Set bleibt klein. |
| 6 | Betrieb | **Alle Vertriebswege wie OpenCode; Minimum: Docker + Binary.** | Zwei Release-Artefakte von Anfang an, Installationsskript/npm/Desktop folgen. Auto-Update zeigt auf **Hans-Releases**, nicht auf Upstream (sonst würden die Patches überschrieben). |

## Begründungen im Einzelnen

### 1. Basic-Auth statt IdP als Pflicht

Für 100+ User soll die Identitätsverwaltung lean bleiben und keine zusätzliche Infrastruktur brauchen. Die vorhandene Basic-Auth wird lediglich von einem gemeinsamen Passwort auf mehrere konfigurierte User erweitert. SSO bleibt möglich: ein `AuthAdapter` bildet ein verifiziertes OIDC-/Keycloak-Token auf die vorhandene User-ID ab. Damit gibt es keinen zweiten Auth-Weg im Kern, sondern nur einen Austausch der Credential-Quelle.

### 2. SQLite statt PostgreSQL

Upstream nutzt SQLite mit einem eigenen Effect-Drizzle-Adapter. Die DB wird in place um `user_id` erweitert; das vermeidet eine Portierung des Query-Layers. Der Verzicht auf RLS wird durch einen zentralen, an den User gebundenen Client plus Verschlüsselung und eine umfangreiche Isolations-Testmatrix kompensiert. Bewusst akzeptierter Nachteil: Ein versehentlicher Zugriff über einen ungebundenen Client wäre ohne RLS wirksam — deshalb ist Roh-SQL im Produktivcode verboten.

### 3. Keys in der Konfiguration

Es wird kein KMS und kein zusätzlicher Dienst eingeführt. Pro User liegt ein zufälliger Key in der Konfiguration (`{env:...}`-Referenz erlaubt); daraus wird mit HKDF ein DEK abgeleitet. Das ist mindestens so sicher wie die heutige Basic-Auth (Passwort in Config/Env), aber getrennt vom Login-Passwort und ohne Klartext-Sessioninhalte in der DB.

### 4–6. Migration, Rebase, Vertrieb

Die Migration in einen Default-User verhindert Datenverlust beim Upgrade. Der monatliche Rebase hält die Divergenz zu Upstream klein; Security-Fixes werden sofort übernommen. Docker-Image und Binary sind das Minimum, weil Upstream beide Wege bietet; der Auto-Update-Kanal muss zwingend auf Hans-Releases zeigen, damit ein Update die Fork-Patches nicht entfernt.
