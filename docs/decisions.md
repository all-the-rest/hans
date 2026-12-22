# Entscheidungen

Stand: v0.11.1. Die frühere Fork-Entscheidung aus der ersten Runde ist **überholt**; sie bleibt unten als verworfene Alternative dokumentiert. v0.1.0 war die Node.js-Auslieferung; v0.2.0 ist die Rust-Neufassung. Änderungen an diesen Grundsätzen brauchen einen neuen Issue.

## Übersicht

| # | Punkt | Entscheidung | Konsequenz |
|---|---|---|---|
| 1 | Produktform | **Eigenständiger Agent**, kein OpenCode-Fork, kein Wrapper. | Volle Kontrolle über Auth, DB und Sandbox; keine Upstream-Rebases, aber auch keine OpenCode-API-Kompatibilität. |
| 2 | Sprache | **Rust** für v0.2.0; die Node.js-Fassung von v0.1.0 ist aus dem Baum entfernt und im Tag `v0.1.0` archiviert. | Ein Binary, kein Node auf dem Zielsystem, Sandbox und Server in derselben vertrauenswürdigen Laufzeit. |
| 3 | Datenhaltung | **Ein Server, eine SQLite-DB**, `username` als Mandantendimension. | Keine DB und kein Prozess pro Benutzer; jede Query ist benutzergebunden. |
| 4 | Identität | **Basic Auth aus der Konfiguration** (scrypt), signiertes Cookie. SSO nur als Adapter. | Kein zusätzlicher IdP im Pflichtbetrieb; OIDC/Keycloak später austauschbar. |
| 5 | Sandbox | **Landlock + seccomp + optionale per-User-UID**, ein Prozess pro Kommando. | Keine Container pro Benutzer; Kernel erzwingt die Grenze, nicht nur Anwendungslogik. |
| 6 | Fallback | `auto`/`landlock`/`local`; `local` ist **keine** Sicherheitsgrenze. | Auf Hosts ohne Landlock startet Hans nur mit ausdrücklicher Warnung; `landlock` erzwingt Fail-Closed. |
| 7 | UID-Vergabe | **Persistente UID pro Benutzer** in `sandbox_uids`, Basis 20000. | Stabile Datei-Ownership über Neustarts; `UNIQUE` verhindert Kollisionen. |
| 8 | Datei-Tools | **Durch die Sandbox**, nicht durch die Dateisystem-API des Servers. | `read/write/edit/list` unterliegen denselben Landlock-Regeln wie `shell`. |
| 9 | Vertrieb | **Docker-Image + Single-Executable-Tarball** (`hans` allein; dasselbe Binary ist der Sandbox-Helper). | Ein Artefakt pro Form; Auto-Update folgt später und zeigt auf Hans-Releases. |
| 10 | Verschlüsselung at rest (v0.2.0) | **Nicht in v0.2.0**; Dateirechte + Sandbox. | Historisch; mit v0.3.0 durch Entscheidung 14 ersetzt. |
| 11 | Container-Root | Image-Supervisor läuft als root, damit jede Kommandos eine eigene UID bekommt; `--user 1000` schaltet UID-Trennung ab. | Kommandos laufen nie als root; Landlock bleibt in beiden Fällen aktiv. Rootless Docker/User-Namespace-Remapping hält Container-Root vom Host fern. |
| 12 | Code Mode | **psychoscript-VM im Serverprozess**, Host-Funktionen sind Sandbox-Tools plus sessiongebundene Hooks. | Keine Ambient-Authority im Programm; jeder Aufruf bleibt kernel-isoliert oder läuft über die owner-scoped Agentenmethoden. Batch-Arbeit ohne Modell-Roundtrips. |
| 13 | VM-Abhängigkeit | **psychoscript vendored und gepinnt** (`vendor/psychoscript`, MIT). | Reproduzierbare Builds ohne Git-Abhängigkeit; Lizenz und Commit sind dokumentiert. |
| 14 | Verschlüsselung at rest | **ChaCha20-Poly1305 mit per-User-HKDF-Schlüsseln**, Offline-Rotation per CLI. | Klartext liegt nicht in der DB; kopierte Zeilen scheitern an der AAD-Bindung. |
| 15 | Abuse-Schutz | **Token-Buckets + Audit-Log in SQLite**, Limits pro Adresse bzw. Benutzer. | Einfach, prozesslokal, ohne externe Infrastruktur; Audit ohne Nachrichteninhalte. |
| 16 | SSO | **Trusted-Proxy-Header** statt eingebautem OIDC-Client. | Authentik/Keycloak/oauth2-proxy bleiben austauschbar; kein IdP-Code und keine Client-Secrets in Hans. |
| 17 | Update-Kanal | **GitHub-Release-Feed + SHA-256 + optionale Ed25519-Signatur**, atomarer Binary-Tausch. | Updates zeigen ausschließlich auf Hans-Releases; Signatur ist ohne CI-Secret optional. |
| 18 | Ressourcenlimits | **Optionale cgroup-v2-Limits pro Sandbox-UID**, sonst RLIMITs. | Kein Zwang zu delegierten cgroups; fehlende Delegation schlägt fehl, statt Limits vorzutäuschen. |
| 19 | Workspace-Bindung | **Username → UID + Workspace-Inode**, Rebind nur explizit. | Ein DB-Restore oder Benutzername-Reuse kann keine fremden Dateien übernehmen. |
| 25 | OpenCode-Parität (#19) | **Gleiche Tool-Namen und Argumente, gleiche Sandbox- und Ownership-Grenze.** | 10 Schemata, `plan` mit 4 lesenden Tools; keine dedizierten Netz- oder Browser-Flächen. Carve-out #103 (Owner 2026-12-17): user-eigene **Web**-MCP-Server sind owner-implizit und automatisch aktiv, strikt getrennt von Operator-Servern; Code Mode bleibt unverändert. |
| 26 | Outbound-Netzwerk (#27) | **`sandbox.allowNetwork` als Opt-in, Default `false` (historisch); Owner-Entscheid 2026-12-17 setzt den Code-Default auf `true`.** | Shell-Tools können bei Bedarf Downloads ausführen; explizites `false` blockiert die Socket-Familie weiterhin. Die Änderung ist eine bewusste Abweichung vom ursprünglichen Fail-Closed-Default, kein versehentliches Öffnen. |
| 27 | Geteilte Ordner (#29) | **Explizite `sandbox.sharedFolders` mit rw-Landlock-Regel für alle Benutzer**, zentral validiert. | Kein per-User- und kein Inhaltsrecht: jeder konfigurierte Ordner ist für ALLE Sandbox-Benutzer lesbar und schreibbar. `local` verweigert nicht-leere Listen; Netzwerk-Isolation bleibt #27. |
| 28 | Session-Sharing (#30) | **Opt-in-Leserechte pro Session**, Owner-only-Verwaltung, mit `Config::can_share_with` als einzigem Tor. | Kein anonymer und kein Schreibzugriff; public heißt nur „alle authentifizierten konfigurierten User“. Deaktivierte Freigaben bleiben in der DB, sind aber wirkungslos; vollständiges Transkript ohne Redaktion oder Ablauf. |
| 33 | Mehrere SSO-Header-Namen (#33) | **Liste `sso.headers` erlaubt; das alte `sso.header` bleibt als ein Element gültig, beides zusammen ist ein Konfigurationsfehler.** | Genau ein konfigurierter Name darf genau einmal im Request vorkommen; Doppel oder zwei Aliase führen zu `401` vor jedem Basic-/Cookie-Fallback, auch mit `allowBasicAuth`. Kein anonymer Zugriff, kein IdP im Server. |
| 34 | Rollenberechtigungen für MCP (#39) | **Rollen mit Berechtigungslisten; `mcp.servers[].permission` gilt zusätzlich zur Agent-Allowlist für stdio und HTTP-URL.** | Fail-closed ohne Konfigurationswert: keine Berechtigung → kein Schema und kein `tools/call` (Operator-Server). Carve-out #103: user-eigene Web-Server haben keine `permission`-Spalte, sind owner-implizit automatisch aktiv und brauchen keine Tool-Genehmigung; `plan` sieht sie nicht. Subagenten erben die Rechte des Session-Owners; die Konfigurationsdatei bleibt `0600` und ist weder in geteilten Ordnern noch in User-Workspaces noch in einer API-Antwort sichtbar. |
| 45 | OpenCode-Update-Check + Utility-Funktionen (#68, 2026-12-15) | **Kein Update seit `v2.5.1` (2026-12-09); keine Migration. Persistierte Funktionen (#44) decken globale und automation-gebundene Utilities ab.** | `releases/latest` liefert weiterhin `v2.5.1`; neuere Tags sind fremde Komponenten/Previews (`process-daemon-v0.6.1`, `cli-rs-v0.1.0-preview.6`). Grenzen (Tiefe 0, 7 Sandbox-Globals, ≤64 KiB, `plan` ohne `code`, nur mit `functions.enabled`) sind dokumentierte Entscheidungen — Begründung unten. |
| 46 | Persistenter KV-Speicher (#67) | **`storage.enabled` eigenes Flag (Default aus); Automation-/Global-Namespaces, AEAD-AAD Owner+Namespace.** | Keine TTL/public KV-API; HTTP nur global cleanup; `hans keys rotate` erfasst `kv_store`. |
| 93 | MCP-Konfigurationsvorschläge (#93 Phase 1) | **Der Agent schlägt typisierte MCP-Änderungen nur vor; der Owner (bzw. Admin für die Operator-Config) bestätigt explizit per API; angewendet wird ausschließlich über die bestehenden validierten Schreibpfade.** Vorschläge sind in-memory, 10 Minuten gültig, an `(Owner, Session, SHA-256)` gebunden, mit uniformem `404` für fremde IDs und ohne Credential-Feld. | Kein direkter Datei-Write durch den Agenten: `mcp_config_propose` ist für `general`/`build` verfügbar, nie für `plan`. Credentials laufen weiter nur über das write-only Formular (#103). Audit und Events tragen nur Proposal-ID, Feldnamen und Outcome. Kein DB-Schema und kein Pairing-Code in Phase 1; die Bestätigung ist die HTTP-API (Web-UI/CLI folgen ohne Browser-Dateien).
| 97 | Config-Hot-Reload (#97 Phase 1) | **`mcp` und `toolGates` sind hot (seit #104 zusätzlich `models`: Katalog/Prompt-Guidance, Registry-Rebuild in place; seit #131 zusätzlich `users`: Publikation in das geteilte `UserDirectory`); alles andere ist restart-only und wird fail-closed abgelehnt. Kein Watcher/SIGHUP, kein Live-Reload von Rollen.** | Ein ungültiger oder restart-only-Reload lässt den letzten gültigen Snapshot stehen; Antwort/Audit/Event enthalten nur Generation, Top-Level-Keys und Outcome. MCP-Änderungen werden reconciled (unveränderte Server behalten Verbindung/Toggle, geänderte starten deaktiviert, entfernte verlieren Angebot und Call-Gate); der Agent löst Prompt/Tools pro Step neu auf. #12/#23/#19 (MCP außerhalb Code Mode) bleiben unangetastet; Manifest/Deltas sind Phase 2. Carve-out #103: persistierte user-eigene Server werden beim Start und durch `App::reconcile_user_servers()` nach API-Schreiben in die Owner-registry übernommen. Der `mcp.reconcile`-Schritt eines Config-Reloads wendet nur `mcp.*`-Einstellungen an; `App::reload_config` liest die User-Zeilen **vor** `mcp.reconcile` aus der DB (ein unlesbarer Row bricht den Reload ab, bevor Runtime mutiert wird) und wendet sie **nach** dem Operator-Reconcile an. Tools werden beim nächsten Step neu aufgelöst; `mcp.userServers.enabled` ist Teil des hot-Blocks, der globale Kill-Switch stoppt Verbindungen sofort. |
| 104 | Per-Model-Prompt-Guidance (#104) | **Familien-Guidance (GPT/Claude/Kimi) wird pro Step aus der effektiven Modell-ID (Upstream-ID vor Katalog-Alias, case-insensitive Substring, längster Treffer) additiv unter den gemeinsamen Safety-Prompt gehängt; `models[i].promptGuidance` ersetzt sie pro Eintrag. Kein `# Your Model`-Identitätsblock.** | Unbekanntes Modell/`None` erhält byte-identisch den bisherigen Prompt; Safety-/Sandbox-/Subagent-Sätze bleiben in jeder Variante unverändert und Guidance kann weder Tools noch Rechte/Sandbox erweitern. Prompt-Guidance ist serverseitig und erscheint nicht in `/api/models`, `/api/me` oder Provider-Status. Änderungen an `models` sind hot; eine geänderte `promptGuidance` greift für das laufende Turn-Modell am nächsten Step, ein Modellwechsel am nächsten Turn. |
| 106 | MCP-Subset und Prompt-Wahl (#106) | **Session-PATCH darf `mcpServers` nur verengen; Automationen wählen pro Lauf ein MCP-Subset (Default: keins) und `systemPrompt` (`default`/`agent`). Ein Lauf löst beides einmal auf und pinnt es. Das effektive Subset ist `Pin ∩ Session-Subset` (Cap-Semantik).** | Kein Rücksetzen auf „kein Subset" (das wäre eine Erweiterung); unbekannte/stale/fremde Namen scheitern owner-scoped mit `400`, fremde Sessions bleiben `404` (bzw. `403`, wenn lesbar aber nicht eigen). `systemPrompt: "default"` lässt nur den Agent-spezifischen Prompt weg, nie den gemeinsamen Hans-/Safety-Prompt. Der Pin ist metadata-only in der Inbox-Zeile; der konsumierende Turn fixiert die MCP-Tool-Definitionen beim ersten erfolgreichen gepinnten Step (ein fehlgeschlagener oder verschwundener Session-Read verschiebt die Fixierung). Eine vor #106 gespeicherte Automation (deren Action keine Optionen trägt) nutzt ab dem nächsten Lauf die neuen Defaults (`[]`/`default`); nur bereits gequeuete Inbox-Zeilen ohne Pin behalten das Per-Step-Verhalten. |
| 125 | Modellspezifische System-Prompt-Layer (#125) | **Ein additives Schema: Hans-Basis (Safety-Regeln) → Agent-Addendum → Modell-Layer → Sandbox-/Netzwerk-/Delegations-Fakten → Owner-Custom → Session-Prompt → Goal. Der Modell-Layer ist reine Textdaten, ausgewählt per Provider-Kind + Upstream-Modell-ID/Alias (case-insensitiver Substring, längster Treffer, Provider-spezifisch vor generisch) mit `models[i].promptGuidance` als Operator-Override. Unbekanntes Modell = bisheriger Prompt. Decision-Modelle bleiben der isolierte Minimal-Pfad ohne Agenten-Schema.** | Die Basis ist unersetzbar: ein Layer kann nur ergänzen, nie Safety-Text ersetzen oder Tools/Rechte/Sandbox erweitern. Die Auswahl ist datengetrieben und pro Step aus der Live-Registry; ein Hot-Reload wirkt am nächsten Step desselben Turns, nie auf den laufenden Request. `systemPrompt:"default"` lässt weiterhin nur das Agent-Addendum weg; `plan` bleibt read-only. `decide` ruft nie die Agenten-Assembly auf, unabhängig von der Modell-ID. |
| 131 | Explizite User-Provisionierung (#131, 2026-12-19) | **Admin-API als delegierte Verwaltung: `externalId` ist optionaler, eindeutiger Idempotenz-Schlüssel; Delete kaskadiert immer; Disable widerruft jede Authentifizierung sofort, behält aber Daten; implizite SSO-Anlage ist per `sso.autoCreateUsers` standardmäßig aus (bestehendes fail-closed Verhalten).** | Das `0600`-Config-File bleibt der durable User-Store, ein geteiltes `UserDirectory` macht Änderungen live und behält die Dateireihenfolge („erster Admin“ ist nicht lexikografisch); `external_id`/`disabled` sind User-Felder, kein paralleler Store. Ein Retry mit bekannter `externalId` liefert `200` statt eines Duplikats. `wire`-Antworten enthalten nie Hashes, Audit nur Actor/Aktion/Ziel. Der letzte aktive Admin ist gegen Disable/Demote/Delete geschützt; unbekannte Ziele sind `404`, Nicht-Admins `403`. **Namens-Wiederverwendung erbt nie still:** Create, Rename-Ziel und neu per `users`-Reload hinzugefügte Namen werden gegen Restdaten geprüft (`409` bzw. Reload-Abbruch), weil der DEK `HKDF(master, username)` ist; der Session-Cookie ist an einen Passwort-Hash-Fingerprint gebunden. **Rename** ist nur ohne Daten (inkl. Konversationen) und ohne `allowedUsers`-Referenz erlaubt; nichts wird migriert, keine Konversation gelöscht, und der In-Memory-Owner-State beider Namen (Events, Jobs, Attachments, MCP-Vorschläge, Rate-Limits) wird verworfen (ebenso für Namen, die ein `users`-Reload entfernt). **Disable/Passwortwechsel** widerrufen nur die Authentifizierung (Fingerprint + `active_user`) und löschen keine Konversationen; Disable pausiert Automations und stoppt User-MCP-Server. **Delete** validiert zuerst das Post-Delete-Dokument (alle `allowedUsers` bereinigt; ein dadurch leer werdender Provider-/Modell-Allowlist-Eintrag, der dann *alle* erlauben würde, ist `409`), übergibt operator-globale MCP-Policy per Re-Seal an den Nachfolger, entfernt den Account, wipe't dann (Sandbox-UIDs werden per Tombstone nie wiederverwendet), purgt Owner-In-Memory-State und prüft Restdaten erneut (Best Effort: ein später committender Writer öffnet das Fenster wieder, weil der DEK namensgebunden ist); laufende Turns/Tools werden nicht unterbrochen. Die Mutation wird direkt nach dem Commit auditiert, das Wipe-Ergebnis separat. Live-Allowlists: `sharing` ist restart-only, aber jede Nutzung ist durch `active_user` gegated; Modell-Allowlists werden in-process neu aufgebaut. |
| 142 | Plugin-API für Session-Mechanismen (#142) | **Zwei Stufen: (1) das Rust-Host-Fundament (`Plugins`, `SessionPlugin`, `CommandSpec`, `PluginSession`, State, HTTP) und (2) die Runtime als psychoscript-Programme mit Manifest-Header (eingebettet oder unter `<db dir>/plugins`), ausgeführt über genau dieses Fundament mit Capability-Gates; pro Session ein eigener, owner-gebundener und verschlüsselter State-Row; RPC als owner-scoped `GET /api/sessions/:id/plugins/{name}`.** | Kein Laden von nativem Code (kein `dlopen`, kein WASM), keine neue Abhängigkeit (psychoscript ist bereits im Projekt). Das Goal bleibt in Stufe 1 Core-Mechanismus; Stufe 2 portiert es auf die API, ohne Verhaltensänderung. |
| 151 | Engine-Platzierung für Remote-/Dritt-Clients (#151) | **Server-seitig bleibt die einzige Engine: ein sandboxed Chromium pro User auf dem Hans-Server. Externe Clients (OpenCode, Skripte, Dritt-Tools) konsumieren Frames, Whitelist-Aktionen und Control über den dokumentierten Wire-Vertrag; gerät-seitige Browser (OpenCode-Modell) werden nicht unterstützt.** | Multi-User-Isolation, Credentials und Profile bleiben server-/owner-gebunden; keine Browser-Credentials auf fremden Geräten und kein CDP-Tunnel durch den Server. Preis: RAM/CPU pro User, Operator pinnt das Browser-Binary (#152), und Clients brauchen eine Render-Pane (#148) plus Live-Transport (#149). |
| 157 | CDP-Transport des lokalen Browsers (#157, 2026-12-22) | **Default ist Chromium's `--remote-debugging-pipe`: NUL-delimitierte CDP-Nachrichten über die stdin/stdout-Pipe des Helpers (fds 3/4 nach `dup2`). Der bisherige Unix-Socket-/WebSocket-Pfad bleibt als `browser.sandbox.transport: "socket"` für Kompatibilität, Operator-Wrapper und Tests.** | Ein stock Chromium/headless-shell läuft ohne Wrapper; Hans baut alle Chromium-Argumente selbst (`default_browser_args`), der Operator pinnt nur die Binary. Ein Duplex-Kanal pro Owner wird geteilt (`Arc<CdpClient>` plus gemeinsame Event-Puffer), der Socket-Pfad behält einen Client pro Session-Kontext. |

## Begründungen

### 12. Rust und Code Mode in v0.2.0

Die v0.1.0-Fassung bewies das Modell, aber der Sicherheitskern war ein separates C-Programm und der Server brauchte Node. v0.2.0 fasst beides in einem Rust-Binary zusammen: Der Helper ist derselbe Prozess (Unterbefehl `sandbox-exec`), die Landlock-/Seccomp-Regeln sind direkt portiert, und der Server hat keine Runtime-Abhängigkeit. Das ist die Voraussetzung für ein einzelnes Tarball-Artefakt und für eine Sandbox, die mit dem Server zusammen versioniert wird.

Code Mode ist die zweite Anforderung: Das Modell soll mehrere Tool-Aufrufe in einem Schritt bündeln können, ohne dass ein JavaScript-Interpreter Ambient-Authority bekommt. psychoscript ist genau dafür gebaut (konfinierte VM, Host-Funktionen, CPU-/Heap-Limits). Die VM läuft im Serverprozess, aber jeder Host-Aufruf geht durch denselben `tools.rs`-Pfad und damit durch UID, Landlock, Seccomp und Timeout. Die Abhängigkeit wird vendored, damit Releases reproduzierbar bleiben und der Build nicht von einem bewegten Upstream-Branch abhängt.

Der Agentenlauf bietet zwölf Globals: sieben Sandbox-Aufrufe (`shell`, `read_file`, `write_file`, `edit_file`, `list_files`, `glob`, `grep`) und fünf sessiongebundene (`rename_session`, `ui`, `document`, `app_bundle`, `task`). Die fünf Hooks werden in `agent.rs` aus den vorhandenen owner-scoped Methoden gebaut, weil der VM-Host-Callback `'static` sein muss; `Agent` ist dafür ein handle-artiger Kloner seiner gemeinsamen `Arc`-Felder, sodass Locks, Cancel-Flags und Rate-Limits dieselben bleiben.

Ausschlüsse: `code` ist kein Global, weil die VM nicht rekursieren darf; `webfetch`, `websearch` und `generate_image` bleiben aus, weil die VM kein Netz direkt erreicht und Hans keine Bildgenerierung hat — mit `sandbox.allowNetwork` kann allenfalls `shell` HTTP-Werkzeuge aufrufen; benutzerkonfigurierbare MCP-Tools bleiben aus, weil MCP eine Admin-Vertrauensgrenze ist; Worktrees und `session.move` bleiben aus, weil die Workspace-Bindung an UID und Inode hängt; ein Browser-Namespace bleibt aus, weil der Server keine Browser-Automatisierung betreibt; Attachments und References bleiben aus, weil Nachrichten nur Text und getippte UI-Blöcke tragen. Carve-out #103 (Owner 2026-12-17): user-eigene Web-MCP-Server sind owner-implizit automatisch aktiv und benötigen keine Genehmigung; sie sind keine Code-Mode-Globals und ändern die Admin-Grenze für Operator-Server nicht. Historische Release-Notizen bleiben als zeitgenössischer Stand stehen.

### 14. Warum Verschlüsselung mit per-User-Schlüsseln

Eine einzige Master-Key-Verschlüsselung würde bei jeder Datenbankkopie alle Benutzer gleichzeitig kompromittieren. HKDF pro Benutzername begrenzt den Schaden auf einen Account und macht die AAD-Bindung möglich: Eine Zeile, die per SQL in einen anderen Account kopiert wird, lässt sich mit dessen Schlüssel nicht entschlüsseln. Rotation läuft offline über die CLI, weil sie DB, Config und Backup konsistent halten muss; ein Key-ID-Schema im laufenden Betrieb ist bewusst noch nicht Teil des Modells.

### 15. Warum SSO als Proxy-Adapter

Ein eigener OIDC-Client bräuchte Discovery, Token-Exchange, JWKS-Rotation und sichere Client-Secrets — viel Code für Funktionalität, die Authentik, Keycloak und oauth2-proxy bereits liefern. Der Adapter vertraut einem Header nur von konfigurierten Proxy-IPs und deaktiviert Basic-Auth standardmäßig; damit bleibt die Identitätsgrenze beim erprobten IdP, und Hans prüft nur noch die Gegenstelle.

Der Login-Bucket zählt Basic-Versuche (auch erfolgreiche, weil Basic-Clients die Anmeldedaten bei jeder Anfrage mitschicken) sowie fehlende/ungültige Anmeldedaten und abgewiesene SSO-Identitäten. Erfolgreiche SSO-Anfragen werden bewusst nicht gezählt: sie tragen kein ratbares Geheimnis, und hinter einem gemeinsamen Proxy würde der Bucket sonst den Normalbetrieb aller Benutzer drosseln.

### 33. Warum mehrere Header-Namen fail-closed

Unterschiedliche Proxies und Upgrades verwenden unterschiedliche Namen (`X-Forwarded-User`, `Remote-User`, …). `sso.headers` erlaubt deshalb eine nicht leere Liste gültiger, case-insensitiv eindeutiger Namen in beliebiger Reihenfolge. Das alte `sso.header` wird unverändert als Liste mit einem Element akzeptiert; werden `header` und `headers` gleichzeitig angegeben, bricht die Konfiguration mit einem klaren Fehler ab statt still einen Vorrang zu wählen. Namen werden auch bei `mode: "off"` validiert.

Die Matching-Regel bleibt eng: genau ein konfigurierter Name darf genau einmal im Request stehen. Ein zweiter Name, dieselbe Schreibweise mit anderer Groß-/Kleinschreibung oder ein angehängtes Duplikat ist mehrdeutig und wird mit `401` abgewiesen — vor jeder Basic- oder Cookie-Prüfung und auch dann, wenn `allowBasicAuth: true` gesetzt ist. Damit kann ein Client, der einen Hash-Vergleich oder einen Fallback erzwingen will, die Entscheidung nicht beeinflussen. Nicht konfigurierte Namen werden ignoriert; ohne gültige Identität gibt es keinen anonymen Zugriff. Hans bleibt ohne eingebauten IdP und ohne eigene OIDC-Validierung.

### 19. Warum die Workspace-Bindung

`ensure` hat bisher jedes Verzeichnis auf die aktuelle Sandbox-UID umgechownt. Nach einem Restore ohne `<dataDir>` oder bei neu vergebener UID hätte das einem neuen Benutzer die Dateien eines alten geschenkt. Die Bindung an UID und Inode macht daraus einen lauten Fehler; `hans sandbox rebind` ist der bewusste Override nach manueller Prüfung.

### 13. Kein separater C-Helper mehr

Ein eigener Helper-Prozess war in v0.1.0 nötig, weil Node nach `fork` keine sicheren Sandbox-Setups erlaubt. In Rust ist der Helper ein frisch `exec`ter Unterbefehl desselben Binaries: keine Allokation zwischen `fork` und `exec`, keine zweite Binärdatei im Tarball, keine Versionsdrift zwischen Server und Sandbox. Die Regeln bleiben identisch (Landlock, Seccomp, UID, RLimits, Prozessgruppe).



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

Container pro Benutzer skalieren bei 100+ Usern schlecht (Image-Pulls, Speicher, Startzeit, Volume-Verwaltung) und wurden vom Auftraggeber verworfen. Namespaces (`unshare`, bubblewrap) sind auf dem Zielhost nicht verfügbar. Landlock ist vorhanden (ABI 6), wird über `fork`/`exec` vererbt und lässt sich vom Kommando nicht entfernen. Seccomp ergänzt den Syscall-Filter und blockiert standardmäßig Netzwerk-Socket-Familien; `sandbox.allowNetwork` öffnet gezielt `AF_INET`/`AF_INET6`. Eine dedizierte UID trennt zusätzlich Signale und Datei-Ownership. `/proc` wird gar nicht freigegeben, weil `cmdline`/`status` sonst mandantenübergreifend lesbar wären. Damit bleibt es bei **einem** Server und **einem** Container.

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

### 20. Warum benannte Agenten statt eines Prompts

Ein einzelner System-Prompt kann nicht gleichzeitig vorsichtig planen und entschlossen implementieren. Die Registry (`general`, `build`, `plan`) trennt Prompt **und** Tool-Allowlist; die Session speichert nur die ID. Damit ist die Policy code-seitig prüfbar (auch bei halluzinierten Tool-Namen), und bestehende Sessions bleiben ohne Migration als `general` lesbar. Eine frei editierbare Prompt-Datenbank pro Benutzer wäre mächtiger, aber auch ein Rechteleck und deutlich schwerer zu testen.

### 21. Warum Subagenten normale Sessions sind

Ein Subagent bekommt eine eigene Session mit `parent_id`, nicht nur einen flüchtigen Kontext. Dadurch kann der Benutzer den Verlauf lesen, direkt mit dem Subagenten sprechen und ihn wie jede andere Session löschen; das Audit-Log und die Verschlüsselung gelten unverändert. Der Preis ist eine Zeile mehr in der Session-Liste. Die Alternative — ein unsichtbarer Nebenläufer — hätte für Debugging und Vertrauen keinen Zugriff bedeutet.

### 22. Warum getrennte Clients statt Node im Server

Die Web-UI bleibt eine eingebettete HTML-Datei ohne Build-Schritt. TUI (OpenTUI/Node) und Desktop-GUI (Rune) sind eigenständige Clients unter `clients/`, mit eigenem Workspace bzw. eigener `package.json`. So bleibt das Server-Image ein Rust-Binary ohne Node, und ein Client-Ausfall kann den Server nicht beeinflussen. Die gemeinsame Schnittstelle ist die HTTP-/SSE-API.

### 23. Warum MCP-Server außerhalb der Sandbox laufen

Ein MCP-Server ist kein Benutzercode, sondern ein vom Betreiber installierter Helfer (Dateien, Ticketsystem, Datenbank). Ihn in die per-User-Sandbox zu zwingen, würde seinen Zweck zerstören und die Angriffsfläche im Sandbox-Helper vergrößern. Deshalb startet Hans ihn beim Serverstart — als stdio-Prozess mit den Rechten des Dienstkontos oder als HTTP-Server über `url`, in beiden Fällen außerhalb der per-User-Sandbox — und schützt ihn durch zwei Regeln: nur explizit in `mcp.agents` freigegebene Agenten sehen seine Tools, und jeder Aufruf landet im Audit-Log. `plan` bekommt standardmäßig keine MCP-Tools. Wer einem Benutzer MCP-Zugriff gibt, gibt ihm damit bewusst mehr Rechte als `shell` im Workspace.

### 24. Warum die TUI-Tasten direkt und nicht über `@opentui/keymap` laufen

Die OpenTUI-Taste-Leiste (`ctrl+n`, `ctrl+a`, `ctrl+r`, `tab`) ist fest und kurz; vier Handler in `src/tui.js` sind nachvollziehbarer als eine zusätzliche Routing-Schicht mit eigener State-Machine. `@opentui/keymap` wird erst sinnvoll, wenn der Client viele kontextabhängige Bindungen oder Command-Paletten bekommt. Die Version ist mit dem veröffentlichten `@opentui/core` (0.9.10) gepinnt; `anomalyco/opentui` auf `main` ist der Referenz-Pfad, aber keine Release-Abhängigkeit.

### 25. OpenCode-Toolparität ohne neue Angriffsfläche

Issue #19 verlangt dieselben Werkzeugnamen und Argumente wie OpenCode, aber nicht dessen Rechte. `glob` und `grep` laufen als `find`/`grep -r -I` im selben UID-/Landlock-Prozess wie `shell`; `..`, absolute Pfade und Symlinks nach draußen werden vor dem Kommando abgewiesen, Muster werden einfach quotet und Treffer sowie Ausgaben sind hart begrenzt. `edit_file` erhält `replaceAll` nur mit einer Obergrenze von 1 MiB, `shell` erhält `workdir`/`timeout` nur als geprüfte Pfad- bzw. Zahlenargumente. `rename_session` geht durch die bestehende owner-scoped Store-Methode mit dem authentifizierten Benutzer als Actor; Suche und Interrupt filtern vor jeder DB- bzw. Cancel-Operation auf denselben Benutzer. `plan` behält genau 4 lesende Tools — ein halluzinierter Schreib-, Rename- oder Shell-Call wird in der Agent-Schleife abgewiesen, nicht nur im angebotenen Schema. Die MCP-Vertrauensgrenze aus Entscheidung 23 bleibt unberührt.

Bewusst ausgeschlossen: `webfetch`, `websearch` und `generate_image` gibt es nicht. Die VM hat keinen direkten Netzwerkzugriff; mit `sandbox.allowNetwork` kann nur `shell` HTTP-Werkzeuge aufrufen, einen dedizierten Fetch-Tool und Bildgenerierung gibt es nicht. Benutzerkonfigurierbare MCP-Server bleiben ausgeschlossen; MCP bleibt eine Admin-Entscheidung außerhalb der per-User-Sandbox. Worktrees und `session.move` bleiben ausgeschlossen, weil die Workspace-Bindung an UID und Inode eine Session an genau ein Verzeichnis koppelt. Ein Browser-Namespace bleibt ausgeschlossen, weil der Server keine Browser-Automatisierung betreibt. Attachments und References bleiben ausgeschlossen, weil Nachrichten nur Text und getippte UI-Blöcke tragen. Carve-out #103 (Owner 2026-12-17): user-eigene Web-MCP-Server sind owner-implizit automatisch aktiv; sie bleiben von Code Mode ausgeschlossen und betreffen nur die per-User-Web-Ebene, nicht die Operator-Vertrauensgrenze. Historische Release-Notizen bleiben unverändert.

### 26. Outbound-Netzwerk als Opt-in

Issue #27 verlangt Downloads aus Agenten-/Sandbox-Tools. Statt einen neuen VM-Global oder Server-Fetch-Tool einzuführen, öffnet `sandbox.allowNetwork` die bestehenden `shell`-Pfade: Der Helper bekommt `--allow-network`, Landlock behandelt ab ABI 4 nur noch `BIND_TCP`, und der Seccomp-Filter erlaubt zusätzlich `AF_INET`/`AF_INET6`. Der Default war ursprünglich `false`, damit bestehende Installationen nicht stillschweigend mehr Rechte bekommen; der Owner hat 2026-12-17 bewusst entschieden, den Code-Default auf `true` zu setzen (explizites `false` bleibt wirksam). Für #103 gilt zusätzlich: user-eigene MCP-Server nutzen einen separaten SSRF-gehärteten HTTPS-Pfad, der von `sandbox.allowNetwork` unabhängig ist und einen eigenen globalen Schalter `mcp.userServers.enabled` (Default `true`) hat.

Restrisiko: Der Seccomp-Filter sieht nur die Socket-Familie, nicht Zieladresse oder URL. Loopback, RFC1918-, Link-Local- und Metadata-Endpunkte sind erreichbar, und Uploads können Daten nach außen tragen. Es gibt keine per-User-Network-Namespaces, keine Allowlist, keinen Proxy und keine TLS-Inspektion; im `local`-Modus greift gar kein Seccomp-Filter. Die Option ist deshalb nur für vertrauenswürdige Hosts und Netze gedacht (Details in `docs/architecture.md`).

### 27. Geteilte Ordner als bewusst geteilte Fläche

Issue #29 verlangt einen gemeinsamen Arbeitsbereich, ohne die bestehende Mandantengrenze aufzuweichen. Statt eines rekursiven Freigabemechanismus oder einer User-zu-Ordner-Zuordnung gibt es nur eine vom Betreiber gesetzte Liste `sandbox.sharedFolders`: Jeder Eintrag bekommt zusätzlich zum Workspace eine rw-Landlock-Regel. **Jeder konfigurierte Ordner ist für ALLE Sandbox-Benutzer lesbar UND schreibbar**; es gibt keine per-User-Zuordnung und keine Inhaltsrichtlinie. Damit ist explizit, dass ein Benutzer dort die Dateien eines anderen lesen, überschreiben oder löschen kann — die Ordner sind kein privater Workspace. Sie dürfen deshalb nicht auf Secrets, die DB, `hans.json`, `dataDir`, private Workspaces oder Daten eines anderen Mandanten zeigen.

Fail-closed statt stiller Erweiterung: `sandbox.sharedFolders` muss ein Array von Strings sein; `src/config.rs` verlangt absolute, existierende, kanonische Verzeichnisse, lehnt Symlinks, `..`, Globs/Variablen, System-Roots und World-Writable ab und prüft Überlappungen mit `db`, Config, `dataDir` und anderen Shared-Pfaden. Dieselbe `validate_shared_folder` läuft im Helper nach dem UID-Drop erneut, bevor `add_path(..., required=true)` die Regel setzt. Bei UID-Trennung brauchen mehrere UIDs operator-verwaltete POSIX-ACLs; Hans erzeugt und chownt Shared-Pfade nie. Der `local`-Modus verweigert nicht-leere Listen, weil er keine Kernel-Grenze hat und eine Freigabe dort falsch suggerieren würde. Datei-Tools bleiben workspace-relativ; nur `shell` erreicht die geteilten Ordner. An der Netzwerk-Entscheidung 27 ändert sich nichts.

### 28. Session-Sharing als lesendes Opt-in

Issue #30 verlangt, dass ein Benutzer ein einzelnes Gespräch freigeben kann, ohne die Owner-Grenze für Schreiben, Löschen, Unterbrechen oder Re-Sharing aufzugeben. `sharing` ist deshalb standardmäßig aus; `enabled` öffnet namentliche Grants, `allowPublic` zusätzlich alle authentifizierten konfigurierten Benutzer (nie anonyme Aufrufer). `allowedUsers` darf nur bestehende Benutzernamen enthalten; `Config::can_share_with` prüft Aktivierung, Ziel, Selbstfreigabe und Allowlist an einer Stelle. DB und HTTP halten daran fest: `session_shares` hat einen FK `ON DELETE CASCADE`, Leseabfragen verwenden die erweiterte sichtbare Menge, alle Mutationen bleiben owner-only und antworten lesenden Fremden mit `404`; `403` gibt es nur für ein deaktiviertes Feature-Gate oder ein ungültiges Freigabeziel (Details in Entscheidung 113).

Entschlüsselt wird mit `sessions.username`, nicht mit dem Namen des Betrachters: die Ciphertexte sind per AEAD an den Owner gebunden; ein falscher Schlüssel würde sonst jeden Grant unlesbar machen. Freigaben sind bewusst **nicht** mit einem Widerruf per Ablaufdatum oder einer Teildokument-Freigabe kombiniert: ein Empfänger sieht das gesamte Transkript inklusive Subagenten und kann es kopieren. Es gibt keine Redaktion. Konfigurationswechsel brauchen einen Neustart; deaktivierte Rows bleiben erhalten, wirken aber nicht — beim erneuten Aktivieren werden sie wieder wirksam, weshalb vorher geprüft werden muss, welche Grants gespeichert sind. Audit-Einträge enthalten nur Actor, Session-ID und Ziel.

### 34. Warum Rollenberechtigungen für MCP

Die Agent-Allowlist beantwortet nur „darf dieses Modell diesen Helper nutzen“, nicht „darf dieser Benutzer ihn nutzen“. Ein MCP-Server läuft außerhalb der per-User-Sandbox und kann deutlich mehr als `shell` im Workspace (Entscheidung 23); deshalb muss die Grenze an der authentifizierten Identität hängen und darf nicht vom Modell beeinflusst werden. `config.roles` ergänzt die hart codierten Rollen um benannte Rollen mit Berechtigungslisten; `user` bleibt leer, `admin` behält `"*"`, und Built-ins sind nicht überschreibbar. `mcp.servers[].permission` ist optional: ohne Wert gilt unverändert die alte Allowlist, mit Wert wird die Berechtigung der Session-Owner-Rolle beim Anbieten der Tool-Schemata **und** vor jedem `tools/call` geprüft. Ein fehlender oder falscher Wert führt zum Ausblenden bzw. zum Fehler — es gibt stillschweigende Erweiterung. Subagenten teilen den Username und damit dieselben Rechte; ein halluzinierter Tool-Name oder ein `task`-Aufruf kann die Grenze nicht umgehen.

Fail-closed gilt auch für die Konfiguration selbst: sie enthält Passwort-Hashes, `secret`, Verschlüsselungskey und MCP-`env`-Werte. `load_config` lehnt Dateien mit Gruppen- oder Other-Bits ab (`chmod 600`), `validate_config` verweigert Pfade in `sandbox.sharedFolders` oder in `dataDir/<user>/workspace`, und kein HTTP-Endpoint liefert `config.mcp` oder die Datei zurück. `/api/me` nennt nur die Berechtigungen des Aufrufers; `hans doctor` bleibt lokal und zeigt weiterhin keine MCP-Werte.

### 35. Slash-Befehle als eigener Endpoint, Goal nur server-verifiziert

Ein führendes `/` ist eine andere Absicht als Chat-Text. Deshalb trennt Hans die
Wege wie OpenCode: jeder Client erkennt ein getrimmtes `/` und ruft
`POST /api/sessions/:id/command` mit `{command, arguments}` auf; der
Nachrichten-Endpoint bleibt unverändert und behandelt `/goal …` als Text. Ein
veralteter Client kann damit höchstens mit dem Modell reden, nie den Goal-State
ändern. `//text` ist der Client-Escape für einen wörtlichen Schrägstrich. Die
Registry in `src/commands.rs` ist eine Liste von `CommandSpec`; ein weiterer
Kern-Befehl ist ein Eintrag, kein neuer Routing-Pfad. Plugin-Befehle sind
ebenfalls `CommandSpec`s (ohne `run`) und werden über die Plugin-Identität
dispatcht (`Plugins::run_command`).

Das Goal ist ein Session-Objekt mit `active`, `paused`, `verified`. `verified`
schreibt ausschließlich der Server, nachdem der vom Benutzer gesetzte
Verifikationsbefehl mit Exit 0 endet; ein Fehlschlag setzt `paused`. Nach jedem
erfolgreich beendeten Turn wird ein aktives Goal mit Verifikationsbefehl
automatisch geprüft — entweder grün oder pausiert. Der arbeitende Agent hat
kein Goal-Tool und keine HTTP-Credentials; Netz nur über
`sandbox.allowNetwork` (Code-Default `true` seit dem Owner-Entscheid
2026-12-17); ein explizites `false` setzen Landlock/Seccomp durch, soweit der
Runtime diese bereitstellt (der `local`-Runtime hat keinen Seccomp-Filter);
er kann den Status nicht selbst setzen. Die Prüfung läuft als Session-Owner in derselben
Sandbox wie `shell` (gleiche UID und Timeout, Ausgabe auf 4 KiB begrenzt). Gespeichert wird der
Zustand verschlüsselt und owner-gebunden in `session_plugin_state`; Pause/Resume/Clear
sind owner-only und werden als `plugin.goal.*` auditiert. Seit #144 ist die
Goal-Mechanik das eingebettete, standardmäßig aktive Plugin `plugins/goal.ps`
(Altzeilen aus `session_goals` werden einmalig migriert); die Garantien dieses
Entscheids gelten unverändert: kein Goal-Tool, `verified` nur nach Exit 0 des
Owner-Befehls, Owner-Sandbox, Audit und keine Prompt-Inhalte in Events/Logs.

### 43. Warum Automations als SQLite-/VM-Schleife statt Agent pro Tick

Der naheliegende Aufbau — pro Tick einen Agenten mit Modell aufrufen — würde
Hintergrundarbeit mit Tokenverbrauch und einer zweiten, unkontrollierten
Entscheidungsinstanz bezahlen. Hans nutzt deshalb dieselbe Trennung wie der
Code Mode: Der „Orchestrator“ ist eine SQLite-Schleife mit atomarer
Reservierung und Claim-Token, die Actions ausführt; ein Modell wird nur auf ausdrücklichen
`send`-Wunsch des Programms über den bestehenden `task`-Pfad gestartet. Ein
`code`-Lauf erzeugt keine Session, macht keinen Provider-Call und läuft mit den
sieben Sandbox-Globals unter UID, Seccomp/Landlock und dem bestehenden
Tool-Bucket. Automation-Tools, `code` und Session-Hooks sind in dieser VM
bewusst nicht vorhanden; ein statischer Scan lehnt ihre Namen bereits bei der
Erzeugung ab.

Der Scheduler ist ein Thread in `hans serve`, der nur bei
`automations.enabled = true` startet; der `Condvar`-Doorbell gehört zur
`AutomationRuntime`-Instanz, damit ein Wake aus HTTP oder Slash-Kommando genau
diesen Thread erreicht. Höchstens 30 s Schlaf halten Latenz und Leerlauf klein.
Statt eines Leader-Lease genügt ein pro Lauf zufälliger Claim-Token: die
CAS-Bedingung `id + status + run_count + next_due_at AND claim IS NULL`
installiert ihn atomar, und erst der Token erlaubt das `settle`. Der Claim ist
damit bis zum `settle` stabil: ein zweiter Prozess, der denselben Slot liest,
findet `claim IS NOT NULL` und führt ihn nicht erneut aus. Die Lease deckt die
maximale Laufzeit inklusive Eskalation ab — `provider.timeoutMs * maxSteps *
(maxSubagentDepth + 1)`, maximum mit den Code-/Shell-Budgets, plus 60 s Marge,
saturierend gerechnet und hart gekappt auf 24 h —, sodass ein noch laufender
Turn seinen Claim nicht verliert. Erst nach Ablauf der Lease (z. B.
Prozessabsturz) wird der Slot freigegeben und einmal nachgeholt. Verpasste
Slots werden übersprungen, ein Fehler setzt nur `retry_at` auf fünf Minuten und
lässt `next_due_at` stehen, ein verschwundener
User oder eine gelöschte Session pausiert den Job mit Ein-Stunden-Retry.
`runNow` verändert den Zeitplan nicht.

Zustellung läuft über `session_inbox` mit deterministischer ID
`msg_aut_<id>_<run>` und wird am Turn-Anfang sowie an Step-Grenzen in das
Transkript der Ziel-Session übernommen (Default: erzeugende Session;
`notify.destination: new-thread` legt pro Lauf eine frische Owner-Session als
Ziel an). Dort landet sie als
`role: "user"` mit `metadata.automation` — nicht als Assistant- oder
System-Injektion. `event`-Trigger bleiben aus, weil Hans' MCP-Schicht keine
Push-Events kennt; UTC- und Fixed-Offset-Zeiten bleiben als Fallback erhalten,
IANA-Zeitzonen (z. B. `Europe/Berlin`) werden seit #81 über `chrono-tz`
DST-aware auf lokale Wanduhr-Slots abgebildet (Lücken übersprungen,
mehrdeutige Fall-Back-Zeiten deterministisch). Die
Einmal-Autorisierung bei der Erzeugung nutzt vorhandene Agent-/Rollen-Gates
und speichert keine „always“-Regel; zur Laufzeit gibt es keinen interaktiven
Ask-Pfad, sondern fail-closed Deny.

### 44. In-Process-Event-Bus und zweistufige Provider-Konfiguration

Der globale Event-Stream (`GET /api/events`) nutzt einen einzigen
in-Process-`EventBus` mit einem Mutex: Sequenzvergabe, Ring-Eintrag,
Replay-Snapshot und Subscriber-Registrierung liegen unter demselben Lock,
damit zwischen Replay und Live-Zustellung kein Event verloren geht. Ringe
sind pro Owner (2048 Einträge), Subscriptions werden per `Drop` abgemeldet
und pro Owner auf 8 begrenzt; Payloads über 8 KiB werden durch einen
Platzhalter ersetzt, weil das Vertragsformat nur IDs/Rollen/Status trägt.
Der Bus ist bewusst nicht persistent: nach einem Neustart sind Ring und
Sequenzen weg. `?since=` liefert `resync_required` bei einer Ring-Lücke
(`since+1` unter dem ältesten behaltenen Seq) oder wenn `since` größer als die
zuletzt vergebene Sequenz ist (Heuristik für einen Neustart). Ein veraltetes
`since` nicht oberhalb der neuen `next_seq` (innerhalb des behaltenen Rings)
ist von einem gültigen Cursor nicht zu unterscheiden und setzt den Stream still
in der neuen Generation fort; Details und die Dedupe-Regel pro Generation
stehen in `docs/events.md`. Eine Epoche im Envelope-Id (`evt_<epoch>_<seq>`)
wurde verworfen: `Last-Event-ID` transportiert die numerische Sequenz und ein
Epochen-Präfix würde durch alle Clients rippeln, deshalb bleibt `evt_<seq>`
der Vertrag und der Dedupe-Reset pro Verbindungsgeneration die dokumentierte
Regel.

Provider-/Modellkonfiguration hat zwei exklusive Formen: das alte
`provider`-Objekt (mit `HANS_*`-Env-Overrides) oder `providers`/`models`
(inklusive `providers.decision`). Beide gleichzeitig oder ein reines
`providers.decision` ohne Katalogmodell sind ein Fehler. Der Parser lebt in
`provider_config.rs` als Blattmodul; `ModelRegistry` ist die einzige Quelle
für Provider-Instanzen (inklusive Default-Provider des Agenten und
Decision-Provider), `allowedUsers` wird in Katalog und Auflösung fail-closed
durchgesetzt.

### 45. OpenCode-Update-Check (2026-12-15, #68) und Utility-Funktionen bestätigt

**Update-Check.** Am 2026-12-15 wurde gegen die #44-Baseline
`v2.5.1` (2026-12-09) geprüft, ausgeführt mit:

```sh
gh release list -R sst/opencode --limit 5
gh api repos/sst/opencode/releases/latest --jq '{tag_name,published_at,name,html_url}'
gh api repos/anomalyco/opencode/releases/latest --jq '{tag_name,published_at,name,html_url}'
gh api "repos/anomalyco/opencode/compare/v2.5.1...dev" --jq '{status,ahead_by,total_commits}'
```

Ergebnisse: Beide Slugs liefern `{"tag_name":"v2.5.1",
"published_at":"2026-12-09T20:39:51Z"}` — `sst/opencode` leitet auf
`anomalyco/opencode` um (Default-Branch `dev`), und `releases/latest`
ist weiterhin **v2.5.1**. Es gibt **kein neueres stabiles
OpenCode-Release**; eine Migration ist nicht nötig und ein
Versions-Bump findet nicht statt. Die einzigen neueren Tags sind
fremde Komponenten bzw. Previews, keine Hans-relevanten stabilen
Releases: `process-daemon-v0.6.1` (2026-12-11, `@opencode/pty`,
„opencode-pty 0.6.1 (protocol 9) from packages/process-daemon“) und
`cli-rs-v0.1.0-preview.6` (2026-12-11, Pre-Release der neuen
Rust-TUI `opencode-native`). Keines davon ändert Plugin-SDK-/
`ctx.storage`-Semantik, Code-Mode-Lifecycle oder die Sandbox-Globals,
die Hans spiegelt; die Release-Notes zu v2.5.1 selbst nennen für Code
Mode nur Bugfixes an Interrupt-/Schema-Behandlung. Der
`compare/v2.5.1...dev`-Abgleich (5721 Commits, `diverged`) beschreibt
den unreleased Dev-Branch, kein Release — Hans adoptiert Dev-Stand
grundsätzlich nicht still (Entscheidung 13: psychoscript ist vendored
und gepinnt, Commit `86d813d…`, vendored 2026-11-30). Sollte ein
künftiges stabiles Release Plugin-SDK/`ctx.storage`/Code Mode
ändern, ist das ein benanntes Folge-Issue (Migration), keine stille
Anpassung. **Status: geprüft, kein Update, keine Migration.**

**Utility-Funktionen.** Die persistierten Funktionen aus #44
(`user_functions`, AEAD-versiegelt und owner-/projekt-scoped,
`functions.enabled=false` Default, `invoke_function` aus Chat-`code`
und Automations-`code`, `save_function`, HTTP `/api/functions`)
decken den Bedarf „Utility-Funktionen global oder als Teil einer
Automation speichern und aufrufen“ ab:

- *Global:* pro Benutzer (optionaler `project`-Scope, Default `""`)
  gespeicherte Funktion, z. B. ein Datums-/Format-Helfer
  (`format-date`), von überall mit wechselnden `args` aufgerufen.
- *Automation-gebunden:* dieselbe Funktion, aus dem `code`-Action
  genau dieser Automation aufgerufen. Die Bindung ist der Aufrufkontext,
  kein eigener Funktionstyp. Die gespeicherte Funktion sieht **nur**
  ihre eigene Source und den `args`-Wert des Aufrufers — Automation-
  `state`/`now`/`runs`/`args` kommen nur explizit über
  `invoke_function({args})` hinein.

Als **dokumentierte Grenzen** (Entscheidungen, keine stillen Annahmen)
gelten: Verschachtelungstiefe **0** (keine `invoke_function`/
`save_function`/`code`-Globals in gespeicherten Funktionen, keine
Rekursion), nur die sieben Sandbox-Globals (`shell`, `read_file`,
`write_file`, `edit_file`, `list_files`, `glob`, `grep`) — keine
Code-/Session-Hooks/Automation-State-Globals außer via `args`,
Source ≤ 64 KiB, `plan` ohne `code`-Tool, Aufruf nur in erlaubtem
`code`/Automation-Kontext **und** mit `functions.enabled=true`;
Username, Tool-Rate-Limit und Sandbox des Aufrufers gelten, Audit
ohne Source-Text. Beispiele und vollständige Liste:
[`docs/guide/code-mode.md`](guide/code-mode.md) und README-Abschnitt
„Persisted functions“.

### 46. Persistenter KV-Speicher als eigenes, standardmäßig aus Feature (Issue #67)

Psychoscript erhält eine `localStorage`-artige KV-API (`storage_*` /
`storage_global_*`) auf einer eigenen, versiegelten Tabelle
(`kv_store`), statt den Automation-`state` (Run-Vertrag `{state, now,
runs, args}`) zu erweitern — `state` bleibt der Vertrag zwischen Läufen,
KV ist additiver persistent Status daneben. Zwei Namespaces: die
Automation-ID (aus dem Lauf-Kontext, nie als Parameter) und reserviert
`global` (explizite Globals, Owner aus Session/Automation). Im Chat ohne
Automation-Kontext schlagen die Automation-Globals fail-closed fehl;
kein stiller Fallback auf `global`. `plan` (kein `code`-Tool) und
gespeicherte Funktionen (Tiefe 0) bekommen nichts.

Das Feature-Flag ist eigenständig (`storage.enabled`, Default aus)
statt am Automations-Flag zu hängen: KV-Speicher ist eigenständig
sensitive Persistenz (Werte überleben Läufe, sind aber nie teilbar) und
soll auch ohne Automations oder unabhängig von ihnen ein-/ausschaltbar
sein — wie `functions.enabled` neben `automations.enabled`. Defaults
wie bei Functions (64-KiB-Wertgrenze als kompaktes JSON), dazu 200 Keys
pro Namespace und 1 MiB Gesamtbytes pro User, alle transaktional im
Store erzwungen (harte Fehler, kein Truncate), Key-Charset fix
`[A-Za-z0-9._-]{1,128}`. Kein TTL/Expiry in diesem Slice (Folge-Issue
bei Bedarf), keine öffentliche KV-API; HTTP dient nur dem Aufräumen des
globalen Namespaces. AEAD-AAD `hans1:<username>:<namespace>` bindet
Werte an Owner *und* Namespace; `hans keys rotate` erfasst die Spalte.

### 106. MCP-Subset pro Session und pro Automation-Lauf

Die Session-Auswahl war bisher nur bei Erstellung setzbar. Ein PATCH ist
nützlich, aber jede spätere Änderung ist eine Erweiterungsgefahr: dürfte
man `mcpServers` wieder auf `null` setzen oder Namen hinzufügen, könnte ein
Client die ursprüngliche, vom Owner bewusst verengte Auswahl aufweiten.
Deshalb ist der PATCH strikt verengend (leeres Array = keine MCP-Server
ist erlaubt), jeder Name wird owner-scoped gegen Live-Registry und
Rollenrechte geprüft, und fremde Sessions bleiben einheitlich `404`.
Das Event trägt nur Session-ID, Feldname und Server-Namen.

Automationen laufen ohne interaktiven Nutzer. Zwei Defaults sind dort
bewusst restriktiv bzw. stabil: `mcpServers` ist standardmäßig leer (ein
Lauf bekommt nicht automatisch alles, was der Owner dürfte), und
`systemPrompt` ist standardmäßig `default`, also der gemeinsame
Hans-/Safety-Prompt ohne den Agent-spezifischen Zusatz — nie ein leerer
Prompt. Beides wird bei `prepare` validiert und auf der Action
persistiert.

Der eigentliche Pin liegt auf der gelieferten Inbox-Nachricht: der Lauf
löst Subset und Prompt-Modus einmal gegen die Live-Registry auf
(zurückgezogene Server fallen heraus, nichts wird erweitert) und der
konsumierende Turn fixiert seine MCP-Tool-Definitionen beim ersten
erfolgreichen gepinnten Step (ein fehlgeschlagener oder verschwundener
Session-Read verschiebt die Fixierung). Ein Config-Reload kann sie damit nicht austauschen und der
Prompt wechselt nicht; Subagenten-Kinder erben nur die Metadaten des Pins,
nie die aufgelösten Definitionen. `systemPrompt` ist auf den gelieferten Turn
beschränkt: Kinder erben das MCP-Subset, aber nie den Prompt-Modus - auch
`default` entfernt nie den Prompt des Kind-Agenten. `plan` bleibt read-only und
sieht auch mit Pin keine MCP-Tools.

Das effektive Subset ist eine Schnittmenge, keine Vereinigung: der Pin
verengt das gespeicherte Session-Subset und das Session-Subset verengt den
Pin - keine Seite erweitert die andere. Fehlt eine Seite, gilt die andere;
ein gespeichertes `[]` bleibt `[]`, auch mit nicht-leerem Pin. Dieselbe Regel gilt für Kinder und
Subagenten (`parent ∩ pin`, nie `pin.or(parent)`), Forks erben das
gespeicherte Session-Subset. Der Wert wird pro Step einmal aufgelöst und
sowohl für das Tool-Angebot als auch für die Dispatch-Gates (Browser und
MCP) verwendet. Nach dem ersten erfolgreichen gepinnten Step ist das Angebot
fixiert, während Dispatch weiter verengen kann: ein verengender Session-PATCH
greift also weiterhin. Das eingefrorene Angebot ist keine
Verfügbarkeits-Allowlist - ein bei der Katalog-Erkennung nicht erreichbarer
Server kann sich bis zum Dispatch erholen und dann aufgerufen werden, obwohl
seine Tools im eingefrorenen Angebot fehlen (umgekehrt kann ein angebotener
Server beim Dispatch down sein). Harte Obergrenze für das Dispatch bleibt das
effektive Subset (Session ∩ Pin).

Pin-Lebenszyklus: Ein Turn übernimmt den ersten Pin, den er aus der
Inbox drainiert - beim Run-Start oder an einer Step-Grenze; ein mitten im
Lauf gelieferter Pin gilt ab dem nächsten Step. Spätere Lieferungen
ersetzen ihn nie, und die terminalen Drains (Erfolg oder Max-Steps)
liefern nur noch Nachrichten, ohne einen Pin zu übernehmen, weil kein
Step mehr folgt. Die Zeile ist damit eingelöst: ein solcher Pin ist für
spätere Läufe verloren, nicht aufgeschoben. Ein `decide`-Branch erbt die
Top-Level-Optionen; eigene `mcpServers`/`systemPrompt` am Branch werden mit
festem `400` abgelehnt.

Migration (Owner-Entscheid: Default none): Eine vor #106 gespeicherte
Automation hat keine Optionen gespeichert und nutzt beim nächsten Lauf die
neuen Defaults - kein MCP-Tool und der Standard-Prompt statt des
Agent-Prompts. Nur eine bereits vor dem Upgrade gequeuete Inbox-Zeile
trägt keinen Pin und behält das alte Per-Step-Verhalten; ein Backfill gibt
es nicht.


### 93. Warum der Agent MCP-Änderungen nur vorschlägt

Der Agent kann eine MCP-Konfiguration nicht selbst schreiben: die
Operator-Config ist `0600` und enthält Credentials, die User-Zeilen sind
versiegelt, und ein Modell, das eine Datei oder ein Credential direkt
setzen dürfte, wäre eine Rechteausweitung über Prompt-Injection. Das Tool
`mcp_config_propose` erzeugt deshalb nur einen typisierten Vorschlag:
serverseitig validiert gegen den hypothetischen Stand (Operator: volles
`validate_config`; User: dieselben Store-/Egress-Prüfungen wie #103), ohne
Credential-Feld, mit Zufalls-ID, SHA-256-Inhalts-Hash und zehn Minuten
Lebensdauer. Der Hash bindet den bestätigten Inhalt an `(Owner, Session)`
und macht unbemerkte Änderungen erkennbar: die Bestätigung muss ihn
wiederholen (`409` bei Mismatch), ist idempotent und nach Ablauf `410`.
Fremde IDs sind uniform `404`, `deny` ist ein No-op.

Die Anwendung läuft ausschließlich über die bestehenden Schreibrouten
(`mcp_admin`-Kern mit atomarem `0600`-Write bzw. `user_mcp_store` plus
Owner-Reconcile), nie über einen neuen Schreibweg. In-Memory statt DB ist
für Phase 1 bewusst: Vorschläge sind kurzlebig, an eine lebende Session
gebunden und nach einem Neustart wertlos; ein DB-Schema würde nur
Aufräum- und Migrationslast ohne Sicherheitsgewinn erzeugen. Die
Bestätigung ist in Phase 1 die HTTP-API - Web-UI und CLI können ohne
Serveränderung folgen. `plan` bleibt read-only und bekommt das Tool nie.
Es gibt keinen Pairing-Code; ein Geräte-Pairing bekäme, falls nötig, einen
eigenen Kanal in der Geräte-UI, nie das Chat-Transkript.

### 108. Per-Session-System-Prompt statt gespeicherter Agent-Profile

Owner-Entscheid 2026-12-18 (minimale Variante): Eine Session trägt genau ein
optionales, vom Owner gesetztes System-Prompt-Feld; es gibt keine
gespeicherten Agent-Profile, keine Per-User-Profilregistry und keine UI.
Das Feld wird bei `POST /api/sessions` oder per `PATCH /api/sessions/:id`
gesetzt (strikt String, max. 16 KiB UTF-8-Bytes), mit dem Owner-Key at rest
versiegelt und in der Schlüsselrotation neu verschlüsselt. Bei Create
bedeuten absent/`null`/`""` "kein Prompt"; bei PATCH bedeutet absent "unverändert",
`null` ist ein fester `400` (strikter Typ wie `pinned`/`archived`/`mcpServers`)
und der leere String löscht den gespeicherten Prompt.

Injektion: pro Step wird die Session-Zeile frisch gelesen (ein PATCH wirkt ab
dem nächsten Step) und der Prompt nach den Custom Instructions des Owners und
vor dem Goal angehängt, klar gelabelt als Owner-Anweisung, die Sandbox-Regeln,
Tool-Policy oder das Basis-Prompt nie überschreibt. Er gilt in jedem
Prompt-Modus, auch Automation `systemPrompt:"default"`, weil er die
Owner-Schicht und nicht der agentspezifische Teil ist. Er gewährt nie Tools:
`plan` darf ihn setzen und sehen, bleibt aber read-only. Subagenten erben ihn
nicht - jede Session-Zeile trägt ihr eigenes Feld, Kind-Sessions werden ohne
Prompt erzeugt. Forks kopieren ihn (neu versiegelt). `session.updated` nennt
nur den Feldnamen, Audit-Zeilen nur die Session-ID; Prompt-Inhalt erscheint
weder im Event noch im Audit. Ein unveränderter Wert ist ein 200-No-op ohne
Event und Audit.

Verworfen wurde die volle Companion-Variante (persistierte Agent-Profile mit
Name, Modell, Prompt und Toolset): Sie hätte eine Profilregistry, Auswahl-
und Rechtepfade sowie UI gebraucht, während ein per-Session-Feld dieselbe
Persona pro Companion abbildet, sobald der Client pro Companion eine Session
anlegt.

Die #113-Reviews haben die Details nachgezogen (2026-12-19): Kontrollzeichen
werden über `char::is_control()` abgelehnt, also C0, DEL **und** C1, außer
`\n`/`\r`/`\t`; der Cap zählt UTF-8-Bytes, nicht Zeichen. Die Validierung
gilt an jedem Pfad, der neuen Text annimmt (HTTP Create/PATCH und die
Store-Setter). Fork-Re-Seal und Schlüsselrotation verschlüsseln nur einen
bereits gespeicherten Wert neu und validieren bewusst nicht erneut: Eine
Altzeile bzw. importierter Inhalt mit Kontrollzeichen würde sonst die Rotation
blockieren. `""` ist bei Create derselbe „kein Prompt" wie absent/`null`.
Create und PATCH sind pro Benutzer auf 30/min begrenzt (`429` mit
`Retry-After`); abgelehnte Requests erzeugen höchstens eine Audit-Zeile pro
Benutzer, Aktion und Minute, damit der Limiter nicht selbst die Audit-Tabelle
wachsen lässt. Ein `Patch` loggt seinen Prompt nie: `Debug` ist manuell und
redigiert.

### 109. Warum der CDP-Client die Peer-UID statt des Socket-Pfads prüft

Das Profilverzeichnis gehört der Sandbox-UID und ist für sie schreibbar; der
Browser darf dort Symlinks anlegen. Der Pfad `<profile>/cdp.sock` ist deshalb
keine Vertrauensgrenze: Ein kompromittierter Browser könnte ihn auf den
CDP-Socket eines anderen Benutzers oder auf einen beliebigen, für root
erreichbaren `AF_UNIX`-Socket zeigen lassen, und der Root-Server würde dem
folgen (Confused Deputy, Cross-User-Browser-Steuerung; mit den persistenten
Cookies aus #105 zusätzlich Inhaltszugriff). Nach `connect` und vor dem ersten
WebSocket-Byte liest der Client deshalb `SO_PEERCRED` und weist jede Peer-UID
ab, die nicht der erwarteten UID aus dem Profil-Snapshot (Sandbox-UID des
Benutzers) entspricht. Die Fehlermeldung ist fest und enthält weder Pfad noch
beobachtete Credentials; der Manager mappt sie ohnehin auf
`BROWSER_START_ERROR`.

Die PID wird bewusst nicht zusätzlich geprüft: Der gespeicherte `pid` ist der
gespawnte Helferprozess, nicht zwingend der CDP-Server (Kinder,
Prozessgruppe), und PIDs sind wiederverwendbar. UID-Gleichheit ist die
eigentliche Grenze - Prozesse derselben UID sind dieselbe Vertrauensdomäne,
und die Sandbox-UID ist pro Benutzer dediziert. `ResolvedProfile::
expected_peer_uid` ist deshalb ein Pflichtfeld (`u32`), das
`SandboxProfileSource` immer aus der Sandbox-UID des Profils bildet;
`peer_uid_allowed` nimmt ebenfalls nur noch eine Pflicht-`u32`, und die
historische `None`-Skip-Form lebt allein in einem `#[cfg(test)]`-Wrapper des
Property-Tests - kein Produktionspfad kann die Prüfung überspringen. Vor
`connect` prüft der Client zusätzlich per `lstat`, dass der Pfad ein echter
Socket der erwarteten UID ist (kein Symlink): Das verhindert das Kontaktieren
eines gepflanzten fremden Sockets, ist aber Defense-in-Depth, weil der Pfad
zwischen Prüfung und `connect` getauscht werden kann - ein so ersetzter fremder
Socket wird zwar noch kontaktiert, aber `SO_PEERCRED` bleibt nach dem
Verbindungsaufbau verbindlich und weist ihn vor dem ersten WebSocket-Byte ab.
Ein `lstat`-Fehler nennt den OS-Grund (`ENOENT`/`EACCES`), aber nie den Pfad;
nur ein vorhandener, falsch typisierter oder fremd besessener Socket erhält den
festen `rejected`-Text. Der `connect` läuft non-blocking mit `poll(POLLOUT)`
unter demselben Timeout wie der Handshake: Ein Socket mit vollem Backlog kann
den Thread, der den Per-Owner-Drive-Lock hält, so nicht mehr unbegrenzt vor
der Credential-Prüfung aufhalten. Da ein voller Backlog `POLLOUT` auch ohne
Peer melden kann, bestätigt `getpeername` den abgeschlossenen
Verbindungsaufbau, bevor `SO_PEERCRED` läuft; danach wird der Socket wieder
auf blockierend gestellt, damit die Read/Write-Timeouts des Handshakes
wirksam bleiben. Der Timeout gilt dabei pro Phase (Connect, Handshake,
einzelne Anfrage), nicht als eine gemeinsame Deadline. Ein transient voller
Backlog endet in einem wiederholbaren Timeout (`Failed`, Retry nach dem TTL)
statt in einem permanenten `Unsupported`: Bei `ENOTCONN`/`EINTR` wird
`connect` erneut ausgelöst, sodass ein geleerter Backlog den Aufbau noch
innerhalb des Timeouts abschließen kann; bleibt er voll, läuft die Zeit ab.
Ein Pfad mit eingebettetem NUL-Byte wird zusätzlich direkt in
`connect_with_timeout` abgelehnt (Defense-in-Depth zusätzlich zur
`lstat`-Prüfung).

Die Kernel-Grenze über echte UIDs hinweg ist weiterhin nicht auf
unprivilegierten Hosts verifiziert: `tests/isolation.rs::browser_profile_isolation`
prüft nur die Profildatei-Isolation und
`uid_isolation_applies_when_root` nur die Shell-Sandbox; keine der beiden übt
`SO_PEERCRED` aus. `src/browser/cdp/` enthält deshalb Tests ohne `#[ignore]`:
einen root-gated Cross-UID-Ablehnungstest (auf die Sandbox-UID umgehängter
Root-Listener, bestandene `lstat`-Prüfung, kein einziges Byte) und einen
prozessübergreifenden Akzeptanztest, der als Root einen zweiten Prozess unter
der Sandbox-UID startet (unprivilegiert unter der aktuellen UID) und den
Handshake beantwortet. Auf unprivilegierten Hosts läuft der Akzeptanztest in
der Same-UID-Form, der Ablehnungstest kehrt sofort zurück (Skip); die
Cross-UID-Verifikation bleibt einem expliziten Root-Lauf vorbehalten
(`sudo cargo test --lib browser::cdp`, z. B. im Root-Container) - kein
CI-Job führt die Rust-Suite als Root aus.

### 113. Session-System-Prompt ist für Grantee/Public sichtbar

Owner-Entscheid (2026-12-18, in #113 bestätigt): Der per-Session-
System-Prompt ist gewöhnliche Session-Payload wie Agent, Modell oder Goal.
Lesbare Grantee- und Public-Empfänger einer Session sehen ihn deshalb in
Detail- und Listenantworten; nur `metadata.runPins` (Automation-
Laufoptionen) wird für Nicht-Owner entfernt. Schreiben, Löschen und
Re-Sharing bleiben owner-only: die Share-Mutationen prüfen den Owner über
`get_session`, lesbare Nicht-Owner erhalten deshalb `404`, nicht `403`.
`403` gibt es für die Feature-Gates vor dem Lookup und für abgelehnte
Ziele: ist `sharing.enabled` aus, antwortet auch eine fremde oder
unbekannte ID mit `403` statt `404`; `PATCH .../shares/public` antwortet
`403`, wenn `allowPublic` aus ist (auch bei aktiviertem Sharing), und
`can_share_with` lehnt unbekannte, eigene oder nicht in `allowedUsers`
gelistete Ziele mit `403` ab. Die
Alternative - den Prompt wie ein Secret zu behandeln - hätte ihn
ausgerechnet vor den Empfängern versteckt, die das gesamte Transkript lesen
dürfen, und eine zweite Feldklassifikation in jede Session-Antwort
eingeführt. Der Prompt-Inhalt erscheint weiterhin nie in Events oder
Audit-Zeilen.

### 125. Modellspezifische Prompt-Layer als Daten im einen Schema

Owner-Entscheid 2026-12-19 (aus #117): Modelle brauchen unterschiedliche Prompt-Texte, aber die Hans-Safety-/Sandbox-Basis darf nie zur Disposition eines Modells stehen. Die Assembly bleibt deshalb **ein** Pfad (`src/agent_context.rs` → `src/agent_prompt.rs`): Basis → Agent-Addendum → Modell-Layer → Sandbox-/Netzwerk-/Delegations-Fakten → Owner-Custom → Session-Prompt → Goal. Der Modell-Layer belegt bewusst den bisherigen #104-Guidance-Slot statt einer neuen Stufe: so gibt es nur eine Modell-Text-Stufe mit eindeutiger Reihenfolge, und unbekannte Modelle bleiben byte-identisch. Er ist reiner Text aus einer Datentabelle (`src/prompt_variants.rs`), kein zweiter Assembly-Pfad und keine Rechtequelle. Der Automation-Modus `systemPrompt:"default"` (#106) lässt weiterhin nur das Agent-Addendum weg; der Modell-Layer bleibt wie der Session-Prompt (#108) erhalten, weil er nicht agent-spezifisch ist. `plan` behält seine 4 lesenden Tools: Tool-Katalog und Berechtigungen werden unabhängig vom Prompt-Text aufgelöst.

**Matching-Regel (exakt).** Kandidaten sind zuerst die Upstream-Modell-ID (`provider.model` des Katalogeintrags), dann der Katalog-Alias, jeweils übersprungen wenn leer. Ein Layer trifft, wenn sein optionales Provider-Kriterium fehlt oder dem Provider-Kind (`openai`, `anthropic`, `system-one`, …) case-insensitiv entspricht **und** sein Familien-Pattern ein case-insensitiver Substring des Kandidaten ist. Der längste Treffer gewinnt; bei Gleichstand gewinnt die Provider-spezifische Zeile, danach die Tabellenreihenfolge. Ein `models[i].promptGuidance`, das nach Trim nicht leer ist, überschreibt die Auswahl vollständig (Operator-Override, höchste Priorität); reine Whitespace zählt wie leer. Unbekanntes Modell oder leerer Kandidat ⇒ leerer Layer ⇒ der Prompt ist byte-identisch zu vor #125. Exakte Regeln werden als volle Modell-ID im Pattern plus Provider ausgedrückt und gewinnen durch dieselbe Längenregel; das Provider-Kind ist bewusst stabiler als der frei wählbare Provider-Name. Case-Faltung ist bewusst ASCII-only (`to_ascii_lowercase`/`eq_ignore_ascii_case`): Modell-IDs und Provider-Kinds sind ASCII, Nicht-ASCII-Zeichen werden exakt verglichen. Die Tabellen-Patterns sind kleingeschrieben (Invariante an `LayerSpec`, per Test gelockt), weil nur der Kandidat lowercased wird. Der Layer wird pro Step aus der Live-Registry gelesen: ein Hot-Reload von `models` wirkt am nächsten Step desselben Turns, während der bereits gesendete Request unverändert bleibt.

**Decision-Modelle.** `decide` ist kein Agenten-Turn: `execute_decide` baut den isolierten Minimal-Pfad (Operator-`decisionPrompt` als System-Nachricht, eine begrenzte User-Input-Nachricht, keine Tools, keine Historie, keine Session-/Owner-Schicht). Die Trennung liegt damit am Aufrufpfad, nicht an der Modell-ID: derselbe Modellname kann im Chat einen Modell-Layer erhalten und in einer Entscheidung keinen. Die Garantie liegt am Aufrufpfad, nicht in einer Signatur: `decision_messages` bekommt nur den Operator-Task-Prompt und den begrenzten Input, und `execute_decide` nutzt die Agenten-Assembly nicht - ein Layer kann dort nicht hineingeraten.

**Abgleich mit OpenCode V2** (Analyse vom 2026-12-19 gegen einen temporären Klon): OpenCode ersetzt den ersten System-Teil durch geordnete Modell-Regeln und hängt Tool-/MCP-/Skill-/AGENTS-/Session-/Agent-Teile separat an; Hans übernimmt das additive Teilen-Modell, aber **nicht** die Ersetzung der Basis. OpenCode matcht provider-unabhängig auf die lowercased Katalog-ID und nutzt `(providerID, model.id)` nur für Metadaten; Hans behält bewusst Upstream-ID vor Alias und ergänzt das Provider-Kind als optionales Kriterium. Die Live-Update-Semantik ist ebenfalls dieselbe Grenze (nächster Step/Retry, kein Umschreiben des laufenden Requests), aber ohne OpenCodes durable Instruction-Deltas, `<system-update>`-Blöcke oder Config-Watcher: Hans hat bereits den Per-Step-Rebuild aus #97. Agent-`system`-Ersetzung und modellabhängige Decision-Templates werden nicht übernommen; Decision bleibt der typisierte Minimal-Pfad.

### 142. Plugin-API für Session-Mechanismen: Host-Fundament und psychoscript-Runtime

Owner-Entscheid: Session-Mechanismen (zuerst das Goal) sollen über eine öffentliche Plugin-API erweiterbar werden, ohne Laden von nativem Code, WASM oder eine neue Abhängigkeit. Die Entscheidung hat zwei Stufen:

- **Stufe 1 (Host-Fundament):** die Rust-Seite als Host-API (`SessionPlugin`, `Plugins`, `CommandSpec`, `PluginSession`), das Manifest- und Capability-Modell, der owner-gebundene per-Session-State, die RPC-Fläche und das Session-View-Feld.
- **Stufe 2 (Runtime):** Plugins sind psychoscript-Programme mit einem `// hans-plugin: {...}`-Manifest-Header, geladen aus eingebetteten Quellen (`plugins/*.ps`) oder dem Operator-Verzeichnis `<db dir>/plugins` und in der konfinierten VM ausgeführt. Es wird nur Quelltext geladen, kein nativer Code.

Ein Manifest deklariert Name, Version, `apiVersion`, Beschreibung, Capabilities, Entries und Default-Aktivierung. Die API ist bewusst generisch: `CommandSpec` für Slash-Befehle, ein per-Session-State, ein Prompt-Abschnitt, ein After-Turn-Hook, eine RPC-Fläche und ein Session-View-Feld.

Jede Fähigkeit gated ihren Hook: ohne `Commands` gibt es keinen Befehl, ohne `SessionState` keinen State-Zugriff, ohne `TurnHook` keinen After-Turn-Aufruf, ohne `Rpc` kein HTTP, ohne `SandboxExec` keine Sandbox, ohne `Audit` keine Audit-Zeile und ohne `Emit` keine Notiz/Events. Nicht deklarierte Host-Funktionen sind in der Plugin-Ausführung schlicht abwesend, nicht verweigernd. Das ist ein API-Vertrag, keine Sandbox zwischen den Plugins; die Owner-Isolation kommt aus der State-Owner-Bindung und den owner-only Command-/RPC-Pfaden.

Der State liegt in `session_plugin_state` mit `(session_id, plugin)` als Schlüssel, verschlüsselt mit dem Besitzer-Schlüssel und an Besitzer, Session und Plugin-Namen als AAD-Namensraum gebunden; ein korrupter Row ist ein harter Fehler, nie „leer“. 64 KiB Grenze vor dem Verschlüsseln, monotone `updated_at`-Stempel (auch über `clear` hinweg per Tombstone) und ein CAS-Save verhindern, dass ein spätes Prüfergebnis einen neueren Owner-Schreibvorgang überschreibt. Die Zeile hängt per `ON DELETE CASCADE` an der Session, wird beim User-Wipe über die `owner`-Spalte gelöscht und von `hans keys rotate` neu versiegelt.

`plugins` ist ein strikter Config-Block (`{name: {enabled?}}`): unbekannter Name, unbekannter Key oder falscher Typ ist ein Startfehler, sonst gilt `enabled_by_default` des Manifests. Die Registry wird beim Start gebaut; eine Änderung ist restart-only (Reload validiert und meldet `restart-required`). RPC mappt auf `GET /api/sessions/:id/plugins/{name}` mit `get` als Methode; fremde/unbekannte Session, unbekanntes/deaktiviertes Plugin und fehlende `Rpc`-Capability sind einheitlich `404`, ein Plugin-Fehler ist ein fixer `500`. Das Goal wurde in #144 auf diese API portiert (`plugins/goal.ps`, standardmäßig aktiv): Command, Prompt-Abschnitt, After-Turn-Hook, RPC und Session-View laufen jetzt über die Plugin-Fläche; `/goal`, das `goal`-SSE-Frame und das `goal`-Feld in `GET /api/sessions/:id` bleiben als Vertrag erhalten.

### 151. Browser bleibt serverseitig; externe Clients konsumieren ihn

Owner-Vorgabe 2026-12-21: Der Chromium-basierte Browser soll auch in externen Third-Party-Clients, ausdrücklich inklusive OpenCode, angezeigt werden können. OpenCode löst das entgegengesetzt: Dort lebt Chromium/CEF in der Desktop-App des Nutzers und der Server tunnelt nur die Steuerung (binäres WebSocket, multiplexte TCP-Streams, attachment-gebundenes Ticket). Hans übernimmt dieses Modell bewusst **nicht**.

Gründe:

- **Isolation ist das Produkt.** Die Landlock-/seccomp-/UID-Grenze und das per-User-Profil existieren nur für den serverseitigen Browser. Ein gerät-seitiger Browser würde die Credentials (Cookies, Logins) auf beliebige Geräte verlagern und die Kernel-Grenze durch die Vertrauenswürdigkeit des Clients ersetzen.
- **Multi-User statt Single-User-Desktop.** Ein Hans-Server bedient viele Owner; genau ein sandboxed Chromium pro User mit owner-gebundenem Profil ist die dokumentierte Grenze (#105). Ein CDP-Tunnel zum Client wäre eine zweite, ungesandboxte Engine pro Gerät.
- **Keine zweite Engine.** Ein Hybrid (server-seitig headless plus lokale Pane) würde zwei Browser-Kontexte, zwei Profil-Orte und zwei Egress-Pfade schaffen. Die sichtbare Pane zeigt die Seite, auf der der Agent tatsächlich arbeitet – nicht eine parallele lokale Ansicht.
- **Dritt-Clients brauchen nur den Vertrag.** OpenCode oder ein Skript kann Frames als JPEG abrufen, Whitelist-Aktionen senden und den Control-Lease wechseln, ohne Hans-Code zu importieren (#154). Das hält die Credentials beim Server und den Client dumm.

Die Umsetzung zerfällt darin in: Live-Transport (#149), mehrere Viewer-Attachments pro Owner/Session/Surface (#150), Client-Pane (#148), externer Vertrag (#154), Browser-Provisionierung (#152) und Sign-in-Handoff (#153). Ein gerät-seitiges Browser-Backend ist ausdrücklich nicht Teil dieser Entscheidung; wer es will, braucht einen neuen Issue mit vollständigem Threat Model.

### 157. Pipe statt Socket als Default: stock Chromium ohne Wrapper

Der Socket-Transport verlangt, dass die gepinnte Binary auf `$HANS_BROWSER_SOCKET` einen CDP-WebSocket-Server anbietet. Stock Chromium tut das nicht: Es braucht dafür einen Operator-Wrapper. Chromium unterstützt aber seit Langem `--remote-debugging-pipe`: CDP-Kommandos als NUL-delimitierte JSON-Nachrichten auf fd 3, Antworten und Events auf fd 4. Der Helper dup2t dafür unmittelbar vor dem `exec` stdin→3 und stdout→4; der Server pipet stdin/stdout des Helpers (stderr bleibt verworfen) und braucht keine `pre_exec`-FD-Tricks in einem multithreaded Prozess.

Die Chromium-Argumente kommen ausschließlich aus `default_browser_args` in Hans, nie aus Tool-Eingaben oder Operator-Argumenten: `--remote-debugging-pipe`, `--user-data-dir=<profile>`, `--headless=new`, `--no-sandbox` (Hans' Landlock/seccomp/UID-Sandbox ersetzt Chromiums eigene; sie ist eine Domäne über den ganzen Browserbaum, keine per-Renderer-Sandbox, deshalb erreicht ein Renderer-Kompromiss den Browser-Prozess und das Owner-Profil), `--disable-dev-shm-usage`, `--disable-gpu`, `--no-first-run`, `--no-default-browser-check`, `--no-zygote`, `--in-process-gpu` und `--use-gl=swiftshader`. Zygote und GPU-Prozess werden in den bereits konfinierten Browserbaum gefaltet, weil der Zygote `/proc` probiert (absichtlich nicht exponiert); Software-GL ist nötig, damit der konfinierte Baum überhaupt komponieren und Screenshots liefern kann. `RLIMIT_AS` ist ein endlicher 1-TiB-Backstop statt unbegrenzt oder 2 GiB: Chromium reserviert riesige virtuelle Adressräume, 2 GiB und 64 GiB töteten den Browser empirisch, 1 TiB lief. Das echte Speicherlimit bleibt cgroup `memory.max`; ohne `sandbox.cgroupRoot` wird `browser.sandbox.maxMemory` nicht als RSS-Deckel durchgesetzt, sondern nur der VA-Backstop.

Ein Duplex-Pipe-Kanal gehört dem Owner, nicht einer Session: Der Manager cached pro Owner einen `Arc<CdpClient>` mit gemeinsamen Event-Puffern und räumt ihn bei Idle-Reap, User-Removal und Shutdown auf. Der Socket-Pfad bleibt unverändert ein Client pro Session-Kontext. Chrome beantwortet `Target.attachToTarget` teils nur mit dem `Target.attachedToTarget`-Event statt mit einem Reply; der Client akzeptiert beide Wege. Die Landlock-Regel für das Binary-Verzeichnis wird nur gewährt, wenn der Sandbox-UID/GID-Classe nach dem Drop dort nicht schreiben kann (Chromium lädt `icudtl.dat`, `*.pak` und Locales neben der Binary; ein root-eigenes sticky Verzeichnis wie `/tmp` ist nur als Traversierungs-Ancestor ausgenommen, nicht als das rekursiv lesbar gegebene Binary-Verzeichnis selbst); Fehlertexte nennen keinen Pfad. Die Config-Validierung prüft das ganze Verzeichnis, nicht nur die Datei: `/` wird abgelehnt und ebenso jedes Verzeichnis, das `dataDir`, `socketDir`, `sharedFolders`, einen User-Workspace, die DB oder die Config-Datei enthält.

## Verworfene Alternativen

| Alternative | Warum verworfen |
|---|---|
| **OpenCode-Fork patchen** | Dauerhaftes Patch-Set gegen schnellen Upstream; Sandbox-/Prozessmodell passt nicht; kein Container pro Benutzer gewünscht. |
| **Plugin für OpenCode** | Kein Hook für eingehende Auth, keine Benutzeridentität, kein Zugriff auf die DB-Abfragen des Cores. |
| **Gateway + eine OpenCode-Instanz pro Benutzer** | Erzwingt eine DB/Instanz pro Benutzer — ausdrücklich abgelehnt. |
| **Container pro Benutzer** | Skaliert nicht auf 100+; widerspricht der Anforderung. |
| **Namespaces/bubblewrap** | Auf dem Zielhost nicht verfügbar (`unshare` → EPERM, kein `bwrap`). |
| **Separater C-Helper (v0.1.0)** | Zweite Binärdatei, Versionsdrift und C-Pflege; der Rust-Unterbefehl leistet dasselbe ohne `fork`-Allokationen. |
| **Code Mode mit Node/`vm`** | Kein Ambient-Access, aber Node müsste im Server laufen; psychoscript ist konfinierter und hat harte CPU-/Heap-Limits. |
| **Nur Applikationslogik, keine Kernel-Sandbox** | Keine echte Grenze; ein Agent-Kommando könnte alles lesen, was der Dienst lesen kann. |
| **PostgreSQL/RLS** | Zusätzliche Infrastruktur; SQLite reicht für die Zielgröße, die Trennung wird im Code zentral erzwungen. |
