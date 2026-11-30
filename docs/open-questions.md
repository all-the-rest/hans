# Offene Entscheidungen

Stand: Designphase. Die folgenden Fragen sind so formuliert, dass jede mit einer konkreten Wahl beantwortet werden kann. Der jeweilige Default gilt, solange der Betrieb kein Gegenargument liefert. Grundlage ist die Kommission in GitHub-Issue #1.

## 1. Identity Provider: OIDC oder lokale User?

**Frage:** Woher kommt die Benutzeridentität — von einem zentralen IdP per OIDC oder aus lokal im Dienst verwalteten Usern?

**Begründung:** Bei 100+ Usern ist zentrale Identitätsverwaltung (Passwort-Richtlinien, Deaktivierung, Gruppen) erforderlich. Der Fork braucht eine verlässliche `userID` im Request-Kontext; ein gemeinsames Passwort wie upstream reicht dafür nicht. Lokale User wären einfacher, aber der Verwaltungsaufwand skaliert schlecht.

**Empfohlener Default:** OIDC mit **Authentik** (Alternative: Keycloak). Der Server verifiziert den Token selbst (Signatur, Audience, Ablauf). Lokale User bleiben nur für Entwicklung und Tests.

## 2. DB-Engine und RLS: PostgreSQL oder SQLite?

**Frage:** Welche Engine trägt die gemeinsame Session-Datenbank, und wird die Trennung zusätzlich auf Datenbankebene per Row-Level Security erzwungen?

**Begründung:** Upstream nutzt SQLite mit einem eigenen Drizzle-SQLite-Adapter; SQLite kennt kein RLS, und der Adapter ist SQLite-spezifisch. PostgreSQL bietet natives RLS als zweite Verteidigungsebene, erfordert aber eine Portierung des Effect-SQL-/Drizzle-Layers — das ist der größte Implementierungsblock.

**Empfohlener Default:** Ziel ist **PostgreSQL + RLS** (`app.user_id` pro Transaktion, Policies `user_id = current_setting('app.user_id')`). Zuerst wird mit dem vorhandenen SQLite-Adapter ein Prototyp des tenant-bewussten `SqlClient` gebaut, um Schema-Migration und Isolations-Tests zu validieren; die Anwendungsschicht bleibt auch nach der Portierung aktiv.

## 3. Schlüsselverwaltung / KMS für per-User-Verschlüsselung

**Frage:** Wo werden die Key Encryption Keys der verbindlichen per-User-Verschlüsselung gespeichert, und wer darf sie auflösen?

**Begründung:** Die Verschlüsselung schützt auch gegen einen DB-Dump. Liegt der Master-Key beim Dienst selbst, ist dieser Schutz deutlich schwächer; ein externes KMS trennt die Schlüssel von den Daten.

**Empfohlener Default:** Externes KMS (z. B. Vault oder ein Cloud-KMS) mit einem KEK pro User. Das Dienstkonto erhält nur Encrypt/Decrypt-Rechte im authentifizierten User-Kontext; lokale Entwicklungskeys ausschließlich außerhalb des Produktivbetriebs.

## 4. Migration bestehender lokaler Sessions

**Frage:** Wie werden vorhandene lokale Sessions ohne `user_id` übernommen, und wem gehören sie danach?

**Begründung:** Bestehende Installationen haben Sessions im alten Schema. Ohne Migration wären diese Daten nicht adressierbar oder würden verloren gehen; der Default-User darf aber keine fremden Inhalte offenbaren.

**Empfohlener Default:** Einmalige, transaktionale und idempotente Migration in einen dedizierten Default-User beim ersten Start. Nur die lokale Administration kann diesen User erreichen; die Migration ist vor der Freigabe für die 100+ User abgeschlossen.

## 5. Rebase-/Update-Policy

**Frage:** In welchem Rhythmus und mit welchem Verfahren wird der Fork mit `upstream/dev` synchronisiert, und wie werden Konflikte im Patch-Set behandelt?

**Begründung:** Upstream entwickelt schnell. Ein minimales Patch-Set auf einem Tracking-Branch begrenzt die Divergenz, aber jeder Rebase kann Auth-, DB- und Core-Patches berühren und muss daher die Isolationsgarantien erneut belegen.

**Empfohlener Default:** Regelmäßiger Rebase (z. B. monatlich) auf `upstream/dev`, sofort bei sicherheitsrelevanten Upstream-Fixes. Nach jedem Rebase ist die Isolations-Testmatrix aus `architecture.md` ein Pflicht-Gate; das Patch-Set bleibt klein und wird bei Konflikten zugunsten der Upstream-Struktur angepasst.

## 6. Betrieb: systemd oder Docker, DB-Zugriff nur Dienstkonto

**Frage:** Wie wird der Dienst betrieben, und wie wird sichergestellt, dass ausschließlich das Dienstkonto auf die Datenbank zugreift?

**Begründung:** Die Trennung im Code ist wirkungslos, wenn Benutzer oder andere Container die DB-Datei direkt lesen können. `chmod 0600` allein schützt nur vor anderen lokalen Usern, nicht vor einem zu weit gefassten Mount oder Volume.

**Empfohlener Default:** Docker-Deployment mit eigenem Dienst-User; das DB-Volume wird nur in den Dienst gemountet, kein DB-Zugang für Benutzerkonten und keine Benutzer-Mounts in den DB-Pfad. Als Alternative eine systemd-Unit mit `User=`, `NoNewPrivileges=` und `ProtectSystem=strict`.
