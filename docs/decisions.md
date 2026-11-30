# Entscheidungen

Stand: v0.1.0. Die frühere Fork-Entscheidung aus der ersten Runde ist **überholt**; sie bleibt unten als verworfene Alternative dokumentiert. Änderungen an diesen Grundsätzen brauchen einen neuen Issue.

## Übersicht

| # | Punkt | Entscheidung | Konsequenz |
|---|---|---|---|
| 1 | Produktform | **Eigenständiger Agent**, kein OpenCode-Fork, kein Wrapper. | Volle Kontrolle über Auth, DB und Sandbox; keine Upstream-Rebases, aber auch keine OpenCode-API-Kompatibilität. |
| 2 | Sprache | **Node.js/JavaScript (ESM), null Runtime-Dependencies** für v0.1.0. | Schnell lieferbar, `node:sqlite` und `node:http` reichen. Ein Rust-Port bleibt eine spätere Option. |
| 3 | Datenhaltung | **Ein Server, eine SQLite-DB**, `username` als Mandantendimension. | Keine DB und kein Prozess pro Benutzer; jede Query ist benutzergebunden. |
| 4 | Identität | **Basic Auth aus der Konfiguration** (scrypt), signiertes Cookie. SSO nur als Adapter. | Kein zusätzlicher IdP im Pflichtbetrieb; OIDC/Keycloak später austauschbar. |
| 5 | Sandbox | **Landlock + seccomp + optionale per-User-UID**, ein Prozess pro Kommando. | Keine Container pro Benutzer; Kernel erzwingt die Grenze, nicht nur Anwendungslogik. |
| 6 | Fallback | `auto`/`landlock`/`local`; `local` ist **keine** Sicherheitsgrenze. | Auf Hosts ohne Landlock startet Hans nur mit ausdrücklicher Warnung; `landlock` erzwingt Fail-Closed. |
| 7 | UID-Vergabe | **Persistente UID pro Benutzer** in `sandbox_uids`, Basis 20000. | Stabile Datei-Ownership über Neustarts; `UNIQUE` verhindert Kollisionen. |
| 8 | Datei-Tools | **Durch die Sandbox**, nicht durch Node-`fs`. | `read/write/edit/list` unterliegen denselben Landlock-Regeln wie `shell`. |
| 9 | Vertrieb | **Docker-Image + Single-Executable-Tarball** (`hans` + `hans-sandbox`). | Zwei Artefakte wie gefordert; Auto-Update folgt später und zeigt auf Hans-Releases. |
| 10 | Verschlüsselung at rest | **Nicht in v0.1.0**; Dateirechte + Sandbox. | Bewusst offen; per-User-DEK/HKDF ist der nächste Sicherheitsausbau. |
| 11 | Container-Root | Image-Supervisor läuft als root, damit jede Kommandos eine eigene UID bekommt; `--user 1000` schaltet UID-Trennung ab. | Kommandos laufen nie als root; Landlock bleibt in beiden Fällen aktiv. Rootless Docker/User-Namespace-Remapping hält Container-Root vom Host fern. |

## Begründungen

### 1. Eigener Agent statt Fork

Ein Fork hätte OpenCode-API und Web-UI erhalten, aber die Mandantentrennung müsste in Auth-Middleware, DB-Client und jede Session-Route gepatcht werden. Das ist ein dauerhaftes Patch-Set gegen einen schnell bewegten Upstream — und die Sandbox-Anforderung (ein Prozess pro Kommando, kein Container pro Benutzer) passt nicht zu OpenCodes Prozessmodell. Ein Wrapper wiederum hätte pro Benutzer einen Upstream-Prozess und damit faktisch eine Instanz pro Benutzer bedeutet.

Der eigene Agent ist kleiner als der Fork-Patch: Auth, Ownership, SQLite-Schema, Agent-Schleife, fünf Tools, UI. Dafür entfällt die Kompatibilität zu OpenCode-Clients. Das ist für Issue #1 akzeptabel, weil die Anforderungen an Mehrbenutzerbetrieb und Isolation im Vordergrund stehen.

### 2. Node.js für v0.1.0

`node:sqlite`, `node:http`, `node:crypto` und `fetch` decken alles ab; es gibt keine Runtime-Abhängigkeiten. Das hält Installation und Docker-Image klein und die Angriffsfläche überschaubar. Rust wäre für den Helper und den Server langfristig attraktiv, würde den Release aber deutlich verzögern. Der C-Helper ist bereits nativ und der sicherheitskritische Teil; der Node-Teil ist Orchestrierung.

### 3. Eine DB, viele Benutzer

Die Anforderung war ausdrücklich *keine* Datenbank pro Benutzer. SQLite hat kein Row-Level-Security; deshalb ist der Datenzugriff im Code zentralisiert: `Store` bietet nur Methoden, die `username` entgegennehmen und in SQL binden. Es gibt keinen Produktionspfad mit ungefilterten Session-Abfragen. Die Testmatrix prüft Cross-User-Zugriffe auf DB- und HTTP-Ebene.

### 4. Basic Auth, SSO optional

Für 100+ Benutzer ohne zusätzliche Infrastruktur ist eine Konfigurationsliste die leanste Lösung. scrypt-Hashes und ein HMAC-signiertes Cookie sind ausreichend für den Start. Ein `AuthAdapter` für OIDC ist bewusst noch nicht implementiert, aber die Identität ist bereits auf `username` normalisiert, sodass ein Adapter nur die Credential-Quelle austauscht.

### 5. Landlock statt Container pro Benutzer

Container pro Benutzer skalieren bei 100+ Usern schlecht (Image-Pulls, Speicher, Startzeit, Volume-Verwaltung) und wurden vom Auftraggeber verworfen. Namespaces (`unshare`, bubblewrap) sind auf dem Zielhost nicht verfügbar. Landlock ist vorhanden (ABI 6), wird über `fork`/`exec` vererbt und lässt sich vom Kommando nicht entfernen. Seccomp ergänzt den Netzwerk- und Syscall-Filter, eine dedizierte UID trennt zusätzlich Signale und Datei-Ownership. `/proc` wird gar nicht freigegeben, weil `cmdline`/`status` sonst mandantenübergreifend lesbar wären. Damit bleibt es bei **einem** Server und **einem** Container.

### 6. `local` ist kein Sicherheitsmodus

Auf Kernen ohne Landlock soll Hans trotzdem starten können, aber niemand soll glauben, getrennte Verzeichnisse seien eine Sicherheitsgrenze. Deshalb: `auto` warnt laut, `landlock` bricht ab, `local` muss explizit gewählt werden. Log, `/api/me` und UI zeigen den aktiven Modus.

### 7. Persistente UIDs

Eine bei jedem Start neu vergebene UID würde die Ownership bestehender Workspaces brechen. Die UID wird deshalb in der DB vergeben und bleibt stabil. Die Basis 20000 liegt außerhalb üblicher System- und Dienst-UIDs.

### 8. Datei-Tools durch die Sandbox

Würde `read_file` direkt mit `fs.readFile` arbeiten, könnte es Pfade lesen, die Landlock für Kommandos blockiert — eine Inkonsistenz und ein Umgehungsweg. Alle Dateioperationen laufen daher als `sh`-Kommandos im Helper. Das kostet etwas Latenz, macht die Grenze aber einheitlich.

### 9. Zwei Release-Artefakte

Gefordert waren mindestens Docker und ein eigenständiges Binary. Das Docker-Image enthält den Helper bereits. Der Tarball enthält das mit Node-SEA gebaute `hans`-Binary und `hans-sandbox`; damit braucht der Zielhost kein Node. Auto-Update ist noch offen und muss auf `all-the-rest/hans` zeigen, nie auf einen Upstream.

### 10. Keine Verschlüsselung at rest in v0.1.0

Die DB liegt mit `0600` beim Dienstkonto und ist aus der Sandbox nicht erreichbar. Verschlüsselung pro Benutzer (DEK per HKDF aus einem Config-Key) ist der nächste Schritt, aber kein Release-Blocker für die Isolationsanforderung. Das ist eine bewusst akzeptierte Einschränkung, keine stille Annahme.

### 11. Root-Supervisor mit UID-Trennung als Docker-Default

Der Image-Supervisor läuft als root, damit der Helper jedes Kommando auf eine eigene, unprivilegierte UID setzen kann; die Kommandos selbst laufen nie als root. Mit `--user 1000` entfällt die UID-Trennung: Landlock isoliert weiterhin die Dateien, aber alle Kommandos teilen eine UID und können den Server signalisieren. Rootless Docker bzw. User-Namespace-Remapping ist der empfohlene Weg, Container-Root vom Host fernzuhalten.

## Verworfene Alternativen

| Alternative | Warum verworfen |
|---|---|
| **OpenCode-Fork patchen** | Dauerhaftes Patch-Set gegen schnellen Upstream; Sandbox-/Prozessmodell passt nicht; kein Container pro Benutzer gewünscht. |
| **Plugin für OpenCode** | Kein Hook für eingehende Auth, keine Benutzeridentität, kein Zugriff auf die DB-Abfragen des Cores. |
| **Gateway + eine OpenCode-Instanz pro Benutzer** | Erzwingt eine DB/Instanz pro Benutzer — ausdrücklich abgelehnt. |
| **Container pro Benutzer** | Skaliert nicht auf 100+; widerspricht der Anforderung. |
| **Namespaces/bubblewrap** | Auf dem Zielhost nicht verfügbar (`unshare` → EPERM, kein `bwrap`). |
| **Nur Applikationslogik, keine Kernel-Sandbox** | Keine echte Grenze; ein Agent-Kommando könnte alles lesen, was der Dienst lesen kann. |
| **PostgreSQL/RLS** | Zusätzliche Infrastruktur; SQLite reicht für die Zielgröße, die Trennung wird im Code zentral erzwungen. |
