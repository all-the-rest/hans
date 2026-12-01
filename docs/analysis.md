# Analyse: Plugin, Fork, Wrapper oder eigener Agent?

**Historische Voranalyse zur v0.1.0-Runde.** Die Sprach- und Helper-Aussagen (Node.js, separater C-Helper) beschreiben den damaligen Stand; v0.2.0 ist die Rust-Neufassung, siehe [architecture.md](architecture.md). Inhaltlich bleibt das Dokument unverändert, weil es die Abwägung dokumentiert, die zur eigenständigen Agenten-Architektur geführt hat: Die erste Runde entschied sich für einen OpenCode-Fork; nach Bewertung von Wartbarkeit und Sandbox-Anforderungen wurde diese Entscheidung zugunsten eines eigenständigen Agenten verworfen ([decisions.md](decisions.md)).

## Anforderungen

1. Mehrere Benutzer auf **einem** Dienst, Zielgröße 100+.
2. **Eine gemeinsame** Session-Datenbank — ausdrücklich *keine* DB pro Benutzer.
3. Benutzer dürfen fremde Sessions und Dateien **nicht** lesen; DB-Zugriff ist für Benutzer nicht möglich.
4. Jedes Kommando läuft in einer Sandbox; keine Container-pro-Benutzer-Lösung.
5. Verteilbar als Docker-Image und eigenständiges Artefakt; Repo öffentlich.

## Befunde zu OpenCode (v2.4.3)

- **Auth:** ein gemeinsames Passwort, Benutzername fest `"opencode"`; keine Benutzeridentität pro Request, keine Ownership-Prüfung pro Session.
- **API:** Sessions werden direkt über `sessionID` adressiert und ungefiltert gelistet. Die Web-UI zeigt alles, was der Server liefert.
- **DB:** SQLite über einen Effect-`SqlClient`; keine `user_id`-Spalte, keine Mandantentrennung im Core. `chmod 0600` schützt die Datei, nicht die Zeilen.
- **Plugins:** laufen innerhalb des Servers nach dessen Auth. Die Hooks betreffen Prompt-/Modell-/Tool-Abläufe, nicht eingehende HTTP-Authentifizierung oder DB-Abfragen. Ein Plugin kann die notwendige Bedingung „dieser Request gehört zu Benutzer X" nicht herstellen.
- **Prozessmodell:** ein Serverprozess mit Sessions im Speicher; eine Isolation pro Kommando ist nicht vorgesehen.

## Optionen

| Option | Auth pro User | Fremde Sessions unmöglich | Gemeinsame DB | Sandbox pro Kommando | Bewertung |
|---|---|---|---|---|---|
| **Nur Plugin** | Nein | Nein | Ja | Nein | Scheidet aus: kein Auth-/DB-Hook. |
| **Gateway + Instanz pro Benutzer** | Ja | Ja (Prozessgrenze) | **Nein** | Ja | Vom Auftraggeber ausdrücklich abgelehnt. |
| **Fork von OpenCode** | Ja (Patch) | Ja (Patch) | Ja | Nur mit eigenem Umbau | Sehr großes, dauerhaftes Patch-Set; Sandbox-Modell passt nicht. |
| **Eigener Agent** | Ja | Ja | Ja | Ja | **Gewählt.** Kleiner, kontrollierbar, keine Upstream-Rebases. |

## Warum der eigene Agent gewonnen hat

Die Trennung muss an der Stelle erzwungen werden, an der Daten gelesen und Kommandos ausgeführt werden. Beim Fork läge beides im Upstream-Code und müsste bei jedem Rebase erneut gepatcht werden. Beim eigenen Agenten sind Auth, Ownership, DB-Zugriff und Sandbox von Anfang an Teil des Designs.

Der Preis ist die OpenCode-Kompatibilität: Hans hat eine eigene, kleine HTTP-API und Web-UI. Für Issue #1 ist das akzeptabel, weil Mehrbenutzerbetrieb und Isolation die treibenden Anforderungen sind.

## Sandbox-Untersuchung auf dem Zielhost

| Verfahren | Ergebnis |
|---|---|
| `unshare` (User-/Mount-Namespace) | `EPERM`; nicht verfügbar. |
| `bubblewrap`, `podman`, `runc`, `crun`, `systemd-run`, `firejail` | nicht installiert. |
| **Landlock** | **ABI 6**, funktioniert auf dem Host und in rootless Docker; Regeln werden über `fork`/`exec` vererbt. |
| **Seccomp** | verfügbar; blockiert standardmäßig Netzwerk-Socket-Familien und gefährliche Syscalls zuverlässig. Mit `sandbox.allowNetwork` werden `AF_INET`/`AF_INET6` freigegeben. |
| Docker pro Benutzer | funktioniert technisch, skaliert aber nicht auf 100+ und wurde verworfen. |

Damit ist Landlock + Seccomp + optionale per-User-UID die tragende Sandbox. Der Helper ist ein statisches C-Programm ohne Laufzeitabhängigkeiten.

## Validierte Grenzen

Manuell und in Tests geprüft:

- eigener Workspace les-/schreibbar,
- fremder Workspace über relativen Pfad, absoluten Pfad und Symlink → `EACCES`,
- `/etc/hostname` und Schreiben nach `/tmp` → `EACCES`,
- `/etc/passwd` read-only erlaubt,
- IPv4/IPv6-Sockets → blockiert (mit `sandbox.allowNetwork` erlaubt; Loopback-Download über `curl` geprüft),
- Timeout beendet die Prozessgruppe,
- zwei Benutzer über HTTP sehen nur ihre eigenen Sessions und Workspaces.

## Nebenbefunde

- Ein einzelner Node-Prozess mit `node:sqlite` reicht für die Zielgröße; keine externe DB nötig.
- Die Sandbox braucht keine Namespaces. Dadurch funktioniert sie auch in rootless Docker und auf Hosts ohne `CAP_SYS_ADMIN`.
- Das Docker-Image trennt standardmäßig per UID: der Supervisor läuft als root, jedes Kommando als eigene unprivilegierte UID. Ohne root (`--user 1000`) fehlt die UID-Trennung; Landlock bleibt die Grenze. Das ist dokumentiert und der bewusste Trade-off des Non-root-Betriebs.
- Die Datenbank ist in v0.1.0 nicht verschlüsselt; Dateirechte und Sandbox sind die Schutzschicht. Per-User-Verschlüsselung ist der nächste Ausbau.
