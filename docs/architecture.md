# Architektur

Stand: **v0.11.1 (Rust)**. Hans ist ein eigenständiger Agent. Ein Prozess bedient alle Benutzer, speichert alles in **einer** SQLite-Datenbank und startet **pro Befehl** einen Sandbox-Prozess — keinen Container und keinen Server pro Benutzer.

Die Entscheidungen und verworfenen Alternativen stehen in [decisions.md](decisions.md), die Voranalyse in [analysis.md](analysis.md).

## 1. Komponenten

| Komponente | Aufgabe |
|---|---|
| `src/main.rs` | CLI: `init`, `serve`, `hash`, `doctor`, `sandbox probe`, `version`; interner Helper `sandbox-exec`. |
| `src/http.rs` | HTTP-/SSE-Server, Basic-Auth, Cookie, Ownership-Prüfungen, Web-UI. |
| `src/agent.rs` | Agent-Schleife: Nachricht speichern, Provider aufrufen, Tool-Calls ausführen, Ergebnis speichern, bis zur Antwort oder `maxSteps`; `task` startet Subagenten-Sessions. |
| `src/agents.rs` | Registry `general`/`build`/`plan`: Prompt, Tool-Allowlist, Spawn-Erlaubnis. |
| `src/commands.rs` | Slash-Command-Registry (`/help` und native Commands): Client sendet ein führendes `/` an den Command-Endpoint, nie an das Modell; Plugin-Commands wie `/goal` kommen aus der Plugin-Registry. |
| `src/goals.rs` | Einmalige Migration der Alt-Zeilen aus `session_goals` in den Plugin-State (`session_plugin_state`); die Goal-Mechanik selbst ist das eingebettete Plugin `plugins/goal.ps`. |
| `src/plugins.rs`, `src/plugin_registry.rs`, `src/plugin_session.rs`, `src/psycho_plugin.rs`, `src/plugin_state.rs` | Session-Plugin-API (#142): Manifest/Capability-Modell, Registry, owner-gebundener verschlüsselter State und die konfinierte psychoscript-Runtime für `plugins/*.ps`; `plugins/goal.ps` ist das standardmäßig aktive Goal. |
| `src/provider.rs` | OpenAI-kompatibler Client, deterministischer `fake`-Provider, `none` ohne Modell; inkrementelles Streaming (`chat_stream`) und Token-Usage. Remote-Kinden ohne nutzbaren Schlüssel lösen zu `NoProvider` auf. |
| `src/provider_config.rs` | Blatt-Parser für Provider- und Modell-Konfiguration (strikte Typen, `allowedUsers`); hängt nicht von Registry/Factory ab. Kind `opencode` mit Pflicht-`baseUrl` (http(s), ohne URL-Credentials) + Modell-Allowlist, Schlüssel optional; explizit leerer `apiKey: ""` ist der gültige unkonfigurierte Zustand. |
| `src/provider_opencode.rs` | OpenCode-Connector (#50): HTTP-Server-API eines operator-geführten `opencode serve` (Session-Handshake/-Reuse/-Recreate, JSON- oder SSE-Promptantwort, Abort bei Cancel, sanitisierte Fehler, `probe_status`); OpenCode führt seinen Tool-Loop selbst aus, Hans dispatched nie OpenCode-Tools. Siehe `docs/opencode-connector.md`. |
| `src/provider_status.rs` | Sanitisierte Provider-Status (`models` mit `hasApiKey`/`configured`, `decision`, gecachtes/probtes `opencode`) für `/api/me`, Admin-Status und `hans doctor` — nie Schlüssel oder Base-URLs. |
| `src/admin_providers.rs` | Admin-only Laufzeit-Konfiguration (#60): `PUT`/`DELETE /api/admin/providers/{modelId}/key` (Rate-Limit 10/min, Audit nur mit Modell-ID), atomares Write-through in die `0600`-Config (legacy `provider`, `providers.<name>` oder inline `models[i].provider`), Live-Apply über die Registry (geteilte Provider zusammen, inkl. `decision`); Env-verwaltete Legacy-Schlüssel und fehlender Config-Pfad → `409`. Siehe `docs/providers.md`. |
| `src/models.rs`, `src/models_http.rs` | Modellkatalog (`GET /api/models`, sanitisiert und nach `allowedUsers` gefiltert), Provider-Instanzen und Decision-Provider; `replace_key`/`clear_key` wirken auf alle Einträge desselben Providers; `apply_config` baut die Registry beim Hot-Reload von `models` (#104) in place neu auf. |
| `src/prompt_variants.rs` | Modellspezifische Prompt-Layer (#104/#125): additive Textdaten, ausgewählt per Provider-Kind + Upstream-Modell-ID/Alias (case-insensitive Substring, längster Treffer, Provider-spezifisch vor generisch) mit `models[i].promptGuidance`-Override; unbekanntes Modell ergibt einen leeren Layer. Nie ein eigener Assembly-Pfad, nie eine Rechtequelle. |
| `src/events.rs`, `src/events_http.rs` | In-Process-`EventBus` (pro Owner Ring 2048, max. 8 SSE-Subscriptions, ids-/status-only Payloads ≤ 8 KiB) und authentifizierter `GET /api/events`-SSE-Stream; nicht persistent über Neustarts. |
| `src/attachment.rs`, `src/attachment_http.rs`, `src/config_attachments.rs` | Session-gebundene Client-Attachments (#89), nur im Speicher: `AttachmentRegistry` (Arc in `App`), strikte Config `attachments.idleTtlSeconds` (Default 300, 1..=3600), Owner-only-Routen unter `/api/sessions/:id/attachments`, Long-Poll/Result mit Byte-Caps; die sichtbaren Browser-Surface-Routen verlangen ein aktives Attachment (fail-closed), headless `browser_*`-Agenten-Tools nicht. Siehe §12 und `docs/guide/access-security.md` |
| `src/turn_stream.rs` | Extraktion der Turn-SSE/Command-Stream-Handler aus `http.rs` (Session-Lock, Cancel, Same-Auth-Verhalten). |
| `src/sandbox.rs`, `src/sandbox/browser.rs` | Workspace-Verwaltung, Landlock-/Seccomp-Setup, UID-Trennung, Prozessgruppen, Timeouts; gleichzeitig der Helper. `browser.rs` enthält den separaten `--browser`-Modus für langlebige Browser-Profile (#90). |
| `src/browser/artifacts.rs`, `src/browser/control.rs`, `src/browser/actions.rs`, `src/browser/frames.rs`, `src/browser/frame_config.rs`, `src/browser_http.rs` | Owner-visible Browser-Oberfläche (#92): AEAD-verschlüsselte, sessiongebundene Frame-Artefakte mit TTL/Caps/FK-Cascade/Rekey (`browser_artifacts`), exklusiver In-Memory-Takeover mit 30-s-Gnade, strikte Action-Whitelist und FPS-/Scrub-Pump; owner-only HTTP-Routen für Frames/Actions/Control.Alle Aktionen laufen über #91 im #90-Profil. |
| `src/browser_sandbox.rs`, `src/config_browser.rs` | Fail-closed Browser-Sandbox-Profil-Registry (#90/#105): `BrowserProfiles`/`BrowserSandbox` mit genau einem persistenten Profil und Prozess pro Benutzer, abgeleiteter AF_UNIX-CDP-Socket, Zustände, Idle-Reaper (misst laufende Profile höchstens alle 5 s, stoppt auch über dem Disk-Cap, wiederholt transiente Walk-Fehler einmal und ist dann fail-closed), Concurrency-Caps, Owner-Delete/User-Wipe (Session-Löschung behält Daten); strikter geteilter `browser`-Config-Parser (Defaults/Validierung, Env-Secret-Filter), von #91/#88 wiederverwendet. Siehe §4.6. |
| `src/browser_profile_dirs.rs` | Persistente Per-User-Profilverzeichnisse (#105): FD-relatives Anlegen/Übernehmen mit Typ-/Owner-/Symlink-Prüfung, `0700`-Sicherung inklusive `tmp/`, Stale-Socket-Cleanup, Legacy-Verzeichnis-Pruning über den geteilten FD-relativen Readdir-Stream und der symlink-sichere Disk-Usage-Walk (`st_blocks` inklusive Verzeichnissen, Tiefen-Cap und Eintrags-Budget, typisierte Fehler: nur EMFILE/ENFILE/EIO sind transient, alles andere fail-closed). Siehe §4.6. |
| `src/browser/` | Gemeinsame Headless-Browser-Tool-Oberfläche (#91/#88): `tools.rs` (strikte Schemas, URL-Policy, Cap/Scrub/Untrusted-Formatierung, feste Fehler), `manager.rs` (Gates, Readiness-Barriere, Concurrency-Caps, Idle-Reaper, Code-Hook), `manager_dispatch.rs` (CDP/MCP-Dispatch der bereits validierten Aufrufe), `engine.rs` (Zustand, `ProfileSource`-Seam, AX-Tree-Formatierung), `cdp/` (minimaler RFC-6455/AF_UNIX-Client), `config.rs` (MCP-Server- und Rollenberechtigungs-Validierung). Siehe §4.7. |
| `src/tools.rs` | `shell`, `read_file`, `write_file`, `edit_file`, `list_files`, `glob`, `grep`, `code`, `rename_session`, `ui`, `app_bundle`, `document`, `mcp_config_propose` (Vorschlag statt Write, siehe `mcp_proposal_*`). |
| `ui-blocks/src/apps.rs`, `ui-blocks/src/diff.rs` | Geteilte Validierung für gepinnte Bundles/Dokumente und deterministischer `line_diff`; Wire-Schema-Version 3. |
| `src/mcp.rs` | MCP-Client (stdio und HTTP/SSE, JSON-RPC): Server-Lebenszyklus mit Backoff, `tools/list`, `tools/call`, Allowlist pro Agent, Rollenberechtigung pro Server. Modernes Event-Negotiating (`2026-07-28`) nur bei `automations.enabled`, sonst Legacy-Handshake byte-identisch, mit einmaligem Legacy-Retry bei fehlgeschlagenem modernem `initialize`. Operator-Server bleiben global/namensbasiert; user-eigene Server (#103) werden owner-scoped über `mcp/user_servers.rs` registriert und pro Step neu aufgelöst. |
| `src/user_mcp_store.rs`, `src/mcp_egress.rs`, `src/mcp/user_servers.rs` | Fundament für per-User-Web-MCP (#103): `user_mcp_servers` mit Owner-Spalte, `(owner, name)`-PK, versiegelter URL/Credential (AEAD-AAD `owner:name:field`), Write-only-Credential, Rekey + User-Wipe; strikte HTTPS-Egress-Prüfung mit Auflösung/IP-Pinning (kein DNS-Rebinding), kein Userinfo/Fragment/Redirect, keine Proxy-Env, Timeout + Body-Cap; Owner-implizite Tool-Namen `mcp__u<hex-owner>.<hex-name>__<tool>`, `plan` ausgeschlossen, `mcp.userServers.enabled` als globaler Kill-Switch, Reconcile gewinnt über flüchtige Registry-Mutationen. Keine `command`/`args`/`env`/`permission`/`sandbox*`-Spalten. |
| `src/user_mcp_http.rs` | Per-User-MCP-HTTP-Fläche (#103): `POST/GET /api/mcp/user-servers`, `PATCH/DELETE …/{name}`, `PUT …/{name}/credential` (write-only) und `POST …/{name}/test|reconnect|stop`; strikte Bodies (nur `name`/`url`/`description`/`enabled`/Auth), uniform `404` für fremde Namen, `409` für Operator-/eigene Namenskollision, `400` für verbotene Prozess-/Policy-Felder, Kill-Switch `403 UserServersDisabled`, Rate-Limit `429` mit `Retry-After`, Audit/Event nur mit Name/Aktion/Status. |
| `src/user_directory.rs`, `src/users_admin.rs` | Live-Benutzerverzeichnis und Provisionierungs-Kern (#131): Das `0600`-Operator-Config-File bleibt der durable User-Store, `UserDirectory` ist ein von allen `Config`-Klons geteilter `Arc<RwLock<…>>`-Overlay, damit Disable sofort Basic, SSO-Header und bereits ausgestellte Cookies ungültig macht. `externalId` ist optional und eindeutig (Idempotenz-Schlüssel: Retry liefert den bestehenden User, `200` statt Duplikat); `disabled` behält Daten, sperrt aber jede Authentifizierung. Jede Mutation läuft unter `CONFIG_WRITE_LOCK` durch vollständige `validate_config` + atomaren Write und synchronisiert das Verzeichnis; Audit nur mit Actor/Aktion/Ziel. Namens-Wiederverwendung wird nie still erlaubt: Create/Rename prüfen Restdaten (`user_wipe::residual_state`), ein `users`-Reload lehnt neu hinzugefügte belastete Namen ab, und der Session-Cookie trägt einen Fingerprint des Passwort-Hashes. |
| `src/users_http.rs`, `src/user_wipe.rs`, `src/mcp_operator_handover.rs` | Admin-API (#131): `GET/POST /api/admin/users`, `GET/PATCH/DELETE …/{name}`, `POST …/{name}/disable|enable`; Nicht-Admins `403`, unbekannte Ziele für Admins `404`, strikte Bodies, keine Passwort-Hashes in Antworten. Delete baut und validiert zuerst das Post-Delete-Dokument (Name auch aus `sharing.allowedUsers`), übergibt operator-globale MCP-Rows per Re-Seal an den Nachfolger-Owner, entfernt den Account und wipe't dann (`App::wipe_user_data` plus generischer `sqlite_master`-Wipe aller `username`/`owner`-Spalten in einer Immediate-Transaktion, `sessions` zuletzt, `audit_log` ausgenommen); der letzte aktive Admin kann nicht deaktiviert, degradiert oder gelöscht werden. |
| `src/mcp_proposals.rs`, `src/mcp_proposal_registry.rs`, `src/mcp_proposal_tool.rs`, `src/mcp_proposal_apply.rs`, `src/mcp_proposal_http.rs`, `src/json_diff.rs` | Agent-vorgeschlagene MCP-Konfigurationsänderungen (#93 Phase 1): das Chat-Tool `mcp_config_propose` (nur `general`/`build`, nie `plan`) erzeugt einen typisierten, credential-freien Vorschlag mit Zufalls-ID und SHA-256-Inhalts-Hash, gebunden an `(Owner, Hash)` (die Session-ID ist Teil des gehashten Inhalts) und 10 Minuten gültig - in-memory, ohne DB-Schema, max. 32 offene pro Owner (Applied-/abgelaufene Tombstones zählen nicht); die Registry-State-Machine liegt in `mcp_proposal_registry.rs` (Claim-Fencing gegen späte Finishes nach Stuck-Recovery), der Apply-Pfad in `mcp_proposal_apply.rs`, der wertefreie Diff in `json_diff.rs`. Diff nur als Feldpfade gegen den aktuellen Operator-Config-Root bzw. die eigene User-Server-Zeile; Operator-Vorschläge laufen durch vollständiges `validate_config`, User-Vorschläge durch Store-/Egress-Validierung. Bestätigung über `GET/POST /api/mcp/config-proposals…` (`approve` mit Hash, idempotent; Hash-Mismatch `409`, abgelaufen `410`, fremd/unbekannt uniform `404`, `deny` ist No-op), Anwendung nur über die bestehenden validierten Pfade (`mcp_admin`-Kern bzw. `user_mcp_store` + Reconcile), Audit/Event ohne Werte. |
| `src/mcp_events.rs` | MCP-Events (SEP-3415): Capability-Check, `events/list`-Parsing (unsupported Schemata werden pro Event übersprungen), `events/stream`-SSE-Client mit Heartbeat-Watchdog; re-exportiert den Schema-Validator. |
| `src/mcp_schema.rs` | Strikte Teilmenge JSON-Schema-Validator (fail-closed); Fehlermeldungen nur mit JSON-Pointer + Constraint, nie mit Payload-Werten. |
| `src/mcp_subset.rs` | Gemeinsame strikte MCP-Subset-Validierung (#106): Array aus Strings, Dedupe in Reihenfolge, max 64, owner-scoped Operator-/User-Server-Lookup, Rollen-Permission, reine Verengung ohne Rücksetzen; `effective` bildet die Schnittmenge `Session ∩ Pin` (Cap-Semantik, `None` = keine Einschränkung). |
| `src/run_pins.rs` | Pro-Lauf-Pin (#106): `mcpServers`/`systemPrompt`-Optionen einer Automation (strikte Create-/Update-Validierung, Persistenz der effektiven Werte), `metadata.runPins` einer Lieferung, fail-closed Parsing alter/fehlerhafter Zeilen, einmalige Auflösung gegen die Live-Registry; der Turn fixiert die MCP-Tool-Definitionen beim ersten erfolgreichen gepinnten Step (ein fehlgeschlagener oder verschwundener Session-Read verschiebt die Fixierung). |
| `src/mcp_event_store.rs` | Persistenz der Event-Subscriptions/Inbox (verschlüsselte Payloads), einziger Cursor-Store mit 4096-Byte-Cap, atomares Record (Cursor+Inbox in einer Transaktion), Orphan-Sweep beim Öffnen, Retention-Prune (7 Tage, Batch 1000). |
| `src/automation_events.rs` | Listener-Supervisor (max. 64 Listener, JOIN-Reconcile ohne N+1, Backoff mit deterministischem Jitter, Reset nur nach echtem Event) und Inbox-Dispatch mit Dispatch-zeitiger Re-Checks (Allowlist/Permission/Ablauf). |
| `src/automation_history.rs` | Per-Run-Historie (#61): eine versiegelte Zeile je beanspruchtem Lauf in `automation_runs` (Owner-Key, Preview-Cap 32 KiB vor dem Sealing), Outcome-Mapping, Lease-Expiry-Settlement (`failed`, exakt einmal), Retention-Prune und `automation.run.finished`-Events ohne Payload-Text. |
| `src/automation_shell.rs` | Shell-Action-Ausführung der Automationen (aus `automations.rs`/`automation_code.rs` ausgelagert, Ratchet): erneute Shell-Policy-Prüfung, Tool-Bucket, Sandbox-Lauf als Owner, kombinierte Ausgabe mit Exit-Code und Truncation. |
| `src/automation_observability.rs`, `src/automation_observability_store.rs`, `src/automation_observability_http.rs` | Strukturierte Observability aus Code-Mode-Läufen (#120): die `log`/`event`/`counter`-Globals mit strikten Namens-/Feld-/Größen-Caps, eigenem Rate-Limit-Bucket und Versiegelung der Freitexte (Owner-Key, AAD = Benutzername); Event-/Counter-Aggregat (eine Zeile je Name und UTC-Tag), Cap-/Retention-Pruning beim Schreiben mit Existenz-Recheck in derselben Transaktion; owner-scoped `GET …/stats` und `…/events` (fremde ID → 404) als stabiler Vertrag. |
| `src/mcp_http.rs` | `GET /api/mcp/servers/{name}/events`-Discovery; bei deaktivierten Automations `403`, bei fehlender Permission `protocolVersion: null` (nie Protokolldetails). |
| `src/mcp_policy_store.rs`, `src/mcp_policy_gate.rs`, `src/mcp_policy_http.rs` | Per-Tool-MCP-Policy (#63): versiegelter genehmigter Snapshot + Enabled/Mode-Zustand je Tool (Operator-Owner = erster Admin), Diff bei Refresh/Reconnect (neu/geändert → disabled+pending-review, entfernt → Zeile weg), Klassifikation nur aus expliziten `annotations` (`unknown` bleibt `unknown`), Defaults read→allow / write+unknown→ask bei Approval, Bootstrap-Snapshot beim ersten `tools/list`. Detail-/Approve-/Patch-/Reset-/Run-Routen; Agent-Angebot und Turn-Gate respektieren den Zustand (pending/disabled/block hart deny, ask → ein #56-Request mit Server+Tool). Vertrag: `docs/mcp-tools.md`. |
| `src/mcp_admin.rs`, `src/mcp_config_write.rs` | Admin-only API-erstellte MCP-Server (#62): `POST /api/mcp/servers` (strikt, nur `url`-Transport, Credential einmalig in die `0600`-Config mit `managedBy: "api"` + `general`-Allowlist, Runtime zunächst disabled), `…/{name}/test` (wegwerfbarer Handshake ohne Zustandsänderung), `…/{name}/reconnect` (klärt `needs_auth`), `DELETE …/{name}` (nur API-erstellte, sonst `409`); Rate-Limit 10/min nur fürs Erstellen, Audit nur mit Servername. Siehe `docs/mcp-admin.md`. |
| `src/codemode.rs` | psychoscript-VM, Host-Funktionen, Limits, Fehlerformatierung. |
| `src/db.rs` | Schema, ausschließlich benutzergebundene Abfragen, persistente UID-Vergabe, Audit-Log, Workspace-Bindungen, Re-Encryption. |
| `src/session_store.rs` | Owner-scoped Session-/Nachrichtenhelfer (Modell-Session, `finalise_message`, `delete_message`, Prompt-Update #108), aus `db.rs` ausgelagert. |
| `src/session_prompt.rs` | Strikte Validierung und Prompt-Abschnitt des per-Session-System-Prompts (#108/#113): 16 KiB und keine Kontrollzeichen außer `\n`/`\r`/`\t` (am HTTP-Parser und erneut am Store), Create `null`/absent/`""` = keiner, PATCH `null` = `400`, leerer String löscht, gelabelter Abschnitt nach Custom Instructions und vor Goal; Forks versiegeln den Prompt frisch für den Owner statt das Chiffre zu kopieren. |
| `src/jobs.rs` | In-Memory-Job-Registry (max. 200 pro User, 1 h TTL für beendete Jobs). |
| `src/gates.rs`, `src/gate_store.rs` | `TurnGate`-Trait (`NoopGate` als Default), `ConfigGate` (statische `toolGates`-Regeln plus Owner-Regeln aus #64 vor dem Fragen) und versiegelte Permission-Requests/Question-Forms. |
| `src/policy_store.rs`, `src/policy_http.rs` | Owner-Policy (#64): Custom Instructions pro Agent, Custom Rules (`auto`/`explicit-only`/`ask`/`handoff`, Spezifität/Tie-Break, Glob-Matching), Handoff-Items; versiegelte Ablage, Re-Key und Owner-Wipe registriert. Vertrag: `docs/policy.md`. |
| `src/compaction_store.rs`, `src/queue_store.rs` | Session-Kompaktierung (#54) und Prompt-Queue (#57): versiegelte Summaries/Einträge mit Owner-Key, Idempotenz/Depth-Grenzen, echtes Rekey in der Schlüsselrotation. |
| `src/compact_http.rs`, `src/queue_http.rs`, `src/session_http.rs`, `src/session_http_fork.rs`, `src/fork_store.rs`, `src/agent_helpers.rs` | Context//Compact-Routen, Inbox-Routen, Session-List/Create/PATCH/Fork (aus `http.rs` extrahiert, Ratchet), die Fork-Route (`session_http_fork.rs`: Scope-Guards vor dem Limiter), transaktionaler Fork-Copy (`fork_store.rs`) sowie gemergter Inbox-Drain und Kompaktierungs-Kern (`agent_helpers.rs`, Kindmodul von `agent`). |
| `src/pause_http.rs` | Session-Pause/Resume (#65): Owner-only `POST .../pause|resume` (persistiert `paused_at`, signalisiert dann das eigene Cancel-Flag), festes `409`-Conflict für Messages/Commands im Pausenzustand. |
| `src/crypto.rs` | Per-User-Schlüssel (HKDF), ChaCha20-Poly1305, Schlüsselrotation. |
| `src/ratelimit.rs` | Token-Buckets für Login, Nachrichten und Tool-Aufrufe. |
| `src/sso.rs` | Konfigurierbare Trusted-Proxy-Header-Namen, Header-Validierung und CIDR-Prüfung. |
| `src/cgroup.rs` | Optionale cgroup-v2-Limits pro Sandbox-UID; Browser-Profile nutzen die Geschwistergruppe `hans-browser-<uid>`. |
| `src/update.rs` | Release-Feed, SHA-256-/Ed25519-Prüfung, atomarer Binary-Tausch. |
| `vendor/psychoscript` | Konfinierte JavaScript-VM (MIT, gepinnt); keine Ambient-Authority. |
| `clients/tui` | OpenTUI-Terminal-Client (eigenes Node-Paket, nicht im Server-Image). |
| `clients/desktop-rune` | Nativer Rune-Desktop-Client und geteiltes `hans_rune_ui`-Crate (eigenes Cargo-Workspace). |
| `clients/web-rune` | wasm32/WebGPU-Port desselben Rune-Views mit `fetch`/Basic Auth. |
| `Dockerfile` | Rust-Multi-Stage-Build; ein Multi-User-Image ohne Node. |

Der Server ist die vertrauenswürdige Komponente. Alles, was ein Agent ausführt, gilt als nicht vertrauenswürdig und läuft ausschließlich durch den Sandbox-Helper.

## 2. Identität und Zugriff

- Benutzer stehen in `hans.json` mit `username`, `passwordHash` (scrypt, Format wie v0.1.0), `role` (`user`/`admin`) und optional `externalId` (eindeutig, Idempotenz-Schlüssel der Provisionierung) und `disabled` (Default `false`; behält Daten, sperrt aber jede Authentifizierung). Zur Laufzeit liest `Config::user` das geteilte `UserDirectory`, damit die Admin-API (#131) Änderungen sofort publiziert; mindestens ein aktiver Admin muss konfiguriert bleiben.
- HTTP Basic Auth ist der Standard. Nach erfolgreicher Anmeldung setzt der Server ein signiertes, `HttpOnly`-Cookie (`SameSite=Lax`, HMAC-SHA256 mit `config.secret`, Ablaufzeit). Das Cookie enthält den Benutzernamen und einen kurzen Fingerprint des Passwort-Hashes (kein Rollen- oder Rechte-Cache): ein Re-Create des Namens oder ein Passwortwechsel macht alte Cookies ungültig.
- Jede Session-Route prüft vor dem Lesen/Schreiben `session.username == request.username`. Bei fremden IDs antwortet der Server **404**, nicht 403. Mit #30 erweitern Lese-Routen die sichtbare Menge um explizit freigegebene und (bei `allowPublic`) öffentliche Sessions; Schreib-Routen antworten für lesende Fremde **403** und für unsichtbare IDs weiter **404**. Ausnahme sind die Freigabe-Unterrouten (`…/shares`): sie sind owner-only und antworten Nicht-Ownern **404**, wenn die jeweilige Freigabe-Funktion aktiv ist, sonst **403**.
- Per-Session-Freigaben (#30) sind ein separater Opt-in: `sharing.enabled` (Default `false`), `sharing.allowPublic` (Default `false`, nur mit `enabled`), `sharing.allowedUsers` (namen exakt konfigurierter Benutzer). `Config::can_share_with` ist das einzige Tor für Ziele; Self-Shares werden abgelehnt. Öffentlich heißt „jeder authentifizierte konfigurierte Benutzer“, nie anonym. Freigaben ohne Rechte am Ziel sind bei deaktivierter Konfiguration wirkungslos, bleiben aber in der DB erhalten.
- Alle Listenabfragen filtern in SQL nach `username`; es gibt keinen Codepfad, der Sessions ohne Benutzerprädikat liest.
- `secret`, Passwort-Hashes, die Datenbank und der Master-Key liegen außerhalb aller Sandbox-Pfade und sind für Kommandos nicht lesbar.
- SSO (optional): Im Modus `sso.mode = "header"` akzeptiert der Server einen Benutzernamen aus **einem** der konfigurierten Header-Namen (`sso.headers`: nicht leer, gültige Namen, keine case-insensitiven Duplikate; das alte `sso.header` bedeutet weiterhin genau einen Namen; beides gleichzeitig ist ein Konfigurationsfehler ohne stillen Vorrang) nur dann, wenn die TCP-Gegenstelle in `sso.trustedProxies` (CIDR) liegt und genau ein konfigurierter Name genau einmal vorkommt. Ein zweiter Alias oder ein doppelter Header (auch in anderer Schreibweise) wird vor jeder Basic-/Cookie-Prüfung mit `401` abgewiesen, auch bei `sso.allowBasicAuth: true`; nicht konfigurierte Namen werden ignoriert. Es gibt keinen anonymen Zugriff und keinen eingebauten IdP — Authentik/Keycloak/oauth2-proxy terminieren OIDC davor. In diesem Modus ist Basic-Auth standardmäßig aus; `sso.allowBasicAuth` schaltet sie bewusst wieder ein. Unbekannte forwardete Principals werden abgewiesen, außer `sso.autoCreateUsers: true` ist explizit gesetzt (Default `false`: das erhält das bestehende fail-closed Verhalten; implizite Anlage hinterlässt Waisen und kennt kein Disable-vor-Delete); die explizite Provisionierung über `/api/admin/users` ist der bevorzugte Weg. Ein direkter Client kann den Header nicht fälschen, und ein Proxy, der einen Client-Header nur anhängt statt zu ersetzen, wird abgewiesen.
- Login-Versuche laufen durch einen Per-Adress-Bucket (`limits.loginPerMinute`): Basic-Auth-Versuche, Anfragen ohne gültige Anmeldedaten und **abgewiesene** SSO-Identitäten. Erfolgreiche SSO-Anfragen werden nicht gezählt, weil sie kein ratbares Geheimnis tragen und sonst hinter einer gemeinsamen Proxy-Adresse den Normalbetrieb drosseln würden. Nachrichten und Tool-Aufrufe haben eigene Per-User-Buckets. Ablehnungen liefern `429` mit `Retry-After`; ein limitierter Tool-Call wird als fehlgeschlagenes Tool-Ergebnis gespeichert, damit das Modell reagieren kann.
- Jede Anmeldung, Session-Änderung, Nachricht und jeder Tool-Call landet im Audit-Log (nur IDs, Tool-Name, Ergebnis und Dauer — kein Nachrichten- oder Tool-Output-Text). Erfolgreiche SSO-Logins werden höchstens einmal pro Benutzer und fünf Minuten geschrieben, nicht pro API-Aufruf; abgewiesene Identitäten und wiederholte 429s werden gedrosselt protokolliert. SQLite-Trigger verhindern `UPDATE` und `DELETE` auf `audit_log`. `GET /api/audit` ist Admins vorbehalten.

## 3. Datenmodell

Eine SQLite-Datei (`rusqlite`, gebündeltes SQLite):

```sql
sessions(id TEXT PRIMARY KEY, username TEXT NOT NULL, title TEXT,
         agent TEXT NOT NULL DEFAULT 'general', parent_id TEXT,
         shared_public INTEGER NOT NULL DEFAULT 0,
         model TEXT, pinned INTEGER NOT NULL DEFAULT 0,
         archived INTEGER NOT NULL DEFAULT 0, fork_of TEXT,
         fork_before_message_id INTEGER, paused_at INTEGER,
         mcp_servers TEXT, system_prompt TEXT, archived_at INTEGER,
         created_at, updated_at)
session_shares(session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
               username TEXT NOT NULL, created_at, PRIMARY KEY (session_id, username))
messages(id INTEGER PRIMARY KEY, session_id TEXT NOT NULL, role TEXT, content TEXT,
         tool_calls TEXT, tool_call_id TEXT, name TEXT, created_at,
         model TEXT, usage TEXT)
sandbox_uids(username TEXT PRIMARY KEY, uid INTEGER NOT NULL UNIQUE, created_at)
sandbox_bindings(username TEXT PRIMARY KEY, uid INTEGER NOT NULL UNIQUE,
                 workspace_dev, workspace_ino, created_at)
sandbox_uid_tombstones(uid INTEGER PRIMARY KEY, created_at)
audit_log(id INTEGER PRIMARY KEY, username, action, detail, ip, created_at)
-- session_compactions(id, session_id FK CASCADE, username, summary versiegelt,
--   upto_message_id, idempotency_key, created_at;
--   UNIQUE(session_id, username, idempotency_key))
-- session_queue(id `que_…`, username, session_id FK CASCADE, text versiegelt,
--   model, status pending|delivered|cancelled, created_at)
-- permission_requests, question_forms — alle mit FK auf sessions CASCADE.
-- mcp_event_subscriptions/mcp_event_inbox (siehe mcp_event_store.rs).
-- mcp_tool_servers(server PK, owner, updated_at) / mcp_tools(server, tool PK,
--   owner, enabled, mode, mode_explicit, pending, classification,
--   sealed_live/sealed_approved versiegelt; siehe mcp_policy_store.rs).
-- automation_runs (siehe §11): UNIQUE(username, automation_id, run_index),
-- output_preview/error_preview mit dem Owner-Key versiegelt.
-- kv_store (siehe §5, docs/storage.md): UNIQUE(username, namespace, key),
-- value als kompaktes JSON mit AAD hans1:<username>:<namespace> versiegelt,
-- value_bytes (Klartext-JSON-Länge) für die Limits.
```

`messages.usage` und die Session-Zusatzfelder (`model`, `pinned`, `archived`,
`fork_of`, `fork_before_message_id`, `paused_at`, `system_prompt`) kommen per idempotentem
`pragma_table_info`-Probe-`ALTER TABLE`; `usage` ist wie Nachrichteninhalt
verschlüsselt und Teil der Schlüsselrotation. Der Event-Bus ist bewusst
in-process und nicht persistent (ein Prozess, ein Event-Loop; Replay nur aus
dem 2048er-Ring, danach `resync_required`).

- `sessions.username` ist die Mandantengrenze. Indizes auf `(username, updated_at)` und `(session_id, id)` halten Listen und Verläufe auch bei vielen Benutzern schnell.
- `sandbox_uids` vergibt einmalig eine stabile UID ab `sandbox.uidBase` (Default 20000). Die `UNIQUE`-Bedingung verhindert, dass zwei Benutzer dieselbe UID erhalten. Beim User-Delete wird die Allokation vor dem Löschen nach `sandbox_uid_tombstones` kopiert; die Vergabe nimmt das Maximum über beide Tabellen und ist monoton, eine UID wird nie wiederverwendet (ein überlebender Prozess des alten Tenants teilt so nie die Kernel-UID mit einem neuen).
- Die DB-Datei wird mit `0600` angelegt; WAL und SHM erben diesen Modus. Ein **neu angelegtes** State-Verzeichnis erhält `0711` (durchquerbar, nicht listbar), damit dedizierte Sandbox-UIDs ihre Workspaces erreichen. Ein bestehendes Verzeichnis wird nicht umgebaut; der Operator kontrolliert die darüberliegenden Pfade.
- Titel, Nachrichtentext und Tool-Call-Payloads werden mit ChaCha20-Poly1305 verschlüsselt (`hans1:<nonce>:<ciphertext>`). Der Per-User-Schlüssel entsteht per HKDF-SHA256 aus dem Master-Key (`encryption.key`, sonst deterministisch aus `secret`); der Benutzername ist AEAD-AAD, sodass eine kopierte Zeile nicht entschlüsselt. Klartext-Bestände aus v0.1/v0.2 bleiben lesbar; `hans keys rotate` verschlüsselt sie mit um.
- `sessions.agent` wählt die Policy aus `src/agents.rs`; `parent_id` verweist auf die Eltern-Session eines Subagenten. Beide Spalten werden bei alten Datenbanken per `ALTER TABLE` ergänzt (`agent` = `general`, `parent_id` = NULL). Ein rekursives `DELETE` entfernt Kind-Sessions mit der Eltern-Session. `shared_public` wird ebenfalls per `ALTER TABLE` mit Default `0` nachgezogen.
- `session_shares` speichert explizite Leserechte (`session_id`, `username`) mit FK `ON DELETE CASCADE`; Indizes auf `(username, session_id)` und `sessions(shared_public, updated_at)` halten Freigaben und öffentliche Sessions abbrechen. Das Löschen einer Session entfernt alle ihre Grants automatisch.
- Die lesbare Menge ist `owner OR public OR grant`; eine sichtbare Eltern-Session macht ihre Subagenten-Kinder mit sichtbar. Leseabfragen entschlüsseln Titel und Nachrichten **mit `sessions.username`**, nicht mit dem Betrachternamen — der AEAD-AAD ist an den Owner gebunden. Schreib-, Delete-, Interrupt- und Freigabe-Operationen bleiben owner-only.
- `sandbox_bindings` bindet einen Benutzernamen an UID und Workspace-Inode. Weicht die UID oder der Inode ab, verweigert `ensure` das Übernehmen des Verzeichnisses, statt fremde Dateien umzubenennen; `hans sandbox rebind` ist der bewusste Operator-Override.

## 4. Sandbox

### 4.1 Workspace

Pro Benutzer:

```
<dataDir>/<username>/workspace   persistent, Arbeitsverzeichnis
<dataDir>/<username>/tmp         TMPDIR, privat (nicht automatisch geleert)
```

Beide Verzeichnisse werden mit Modus `0700` angelegt. Läuft der Server als root, wird die per-User-Basis `<username>` selbst **zuerst** root-owned `0710` (Gruppe = dedizierte Benutzer-GID), damit der Sandbox-Benutzer `browser/` nicht umbenennen/ersetzen und während der Migration keine Einträge austauschen kann; erst danach werden `workspace` und `tmp` der dedizierten UID/GID übergeben (rekursiv, Kinder zuerst, ausschließlich FD-relativ per `*at`/`O_NOFOLLOW`/`AT_SYMLINK_NOFOLLOW`, ohne Symlinks zu folgen) und der Helper bekommt `--uid/--gid`. Das repariert auch Bestände aus einem früheren Lauf; der reservierte Browser-Profilordner `<username>/browser` bleibt root-owned (§4.6). Ein bereits vorhandenes `browser/` wird nur akzeptiert, wenn es exakt root-owned mit Gruppe `999` und Modus `0710` ist, sonst wird der Browserstart abgelehnt statt das Verzeichnis zu übernehmen. Ohne root bleiben die Dateien beim Dienstkonto; die Trennung erzwingt dann allein Landlock. Symlinks anstelle von `workspace`/`tmp` werden per `O_NOFOLLOW` verweigert.

Datei-Tools (`read_file`, `write_file`, `edit_file`, `list_files`) laufen bewusst **nicht** über die Rust-Dateisystem-API des Servers, sondern über `sh` im Helper. Dadurch gelten für sie dieselben Kernel-Regeln wie für `shell` und Dateien erhalten die richtige UID.

### 4.2 Der Helper ist dasselbe Binary

`hans sandbox-exec …` ist ein interner Unterbefehl derselben Executable. Der Server startet ihn als frischen Prozess (eigene Prozessgruppe), der Helper wendet die Regeln an und `execvp`t das Kommando. Dadurch läuft **kein** Sandbox-Setup nach `fork` im multithreaded Server; es gibt keine Allokationen zwischen `fork` und `exec` und keinen separaten C-Helper mehr.

Ablauf pro Kommando:

1. Optionen lesen (`--workspace`, `--tmp`, optional `--data-dir`, mehrfach `--shared`, `--uid/--gid`, `--probe`, `--allow-network`); unbekannte Optionen sind ein harter Fehler.
2. Ressourcenlimits setzen: Core 0, NOFILE 1024, FSIZE 256 MiB, CPU 300 s, Adressraum 2 GiB; bei dedizierter UID zusätzlich `RLIMIT_NPROC 512`.
3. Bei `--uid`: `setgroups(0)`, `setgid`, `setuid` — ab hier läuft das Kommando unprivilegiert.
4. `chdir(workspace)`, `TMPDIR`/`HOME` setzen.
5. **Landlock**: Regelsatz mit Schreibrechten nur für Workspace, tmp und die konfigurierten `--shared`-Verzeichnisse; vor dem Hinzufügen der Regeln (nach dem UID-Drop) revalidiert der Helper jeden Shared-Pfad zentral und bricht bei jedem Fehler ab. Lesezugriff auf Systempfade (`/usr`, `/bin`, `/sbin`, `/lib*`, `/opt`, Loader-/NSS-/TLS-Konfiguration, Terminfo, ausgewählte `/etc`-Dateien) und Geräte (`/dev/null`, `zero`, `random`, `urandom`, `tty`). Netzwerk-Rechte werden ab ABI 4 zusätzlich handled: ohne `sandbox.allowNetwork` sind `BIND_TCP` und `CONNECT_TCP` blockiert, mit Flag nur `BIND_TCP` (ausgehendes TCP ist erlaubt, lokales Binden nicht). `/proc` wird **nie** freigegeben: dessen weltlesbare `cmdline`/`status` würden Kommandozeilen zwischen Mandanten leaken. Danach `PR_SET_NO_NEW_PRIVS` + `landlock_restrict_self`.
6. **Seccomp**: erlaubt von allen Socket-Familien nur `AF_UNIX`; mit `sandbox.allowNetwork` zusätzlich `AF_INET` und `AF_INET6`. `AF_PACKET`, `AF_NETLINK`, `AF_VSOCK`, `AF_BLUETOOTH` und jede unbekannte Familie erhalten `EPERM`. Zusätzlich blockiert u. a. `mount`, `umount2`, `pivot_root`, `chroot`, `unshare`, `setns`, `ptrace`, `process_vm_*`, `bpf`, `perf_event_open`, `kexec_*`, `reboot`, `swapon/off`, `init_module`, `open_by_handle_at`, `keyctl`, `userfaultfd`, `io_uring_*`, `syslog`, `acct`, Zeit-/Hostnamen-Änderungen.
7. `PR_SET_DUMPABLE=0`, `PR_SET_PDEATHSIG=SIGKILL`, dann `execvp` des Kommandos.

Landlock wird über `fork`/`exec` vererbt und kann nicht entfernt werden; Kindprozesse eines Kommandos bleiben in derselben Domäne. Der Server beendet bei Timeout oder Client-Disconnect die ganze Prozessgruppe mit `SIGKILL`.

Für langlebige Browser-Prozesse existiert derselbe Helper mit einem separaten Modus `hans sandbox-exec --browser` (§4.6): eigene Argumente (`--uid/--gid/--profile/--socket/--allow-network/--cgroup-root/--memory-max/--pids-max/--parent-pid`, wiederholtes `--env NAME`, `-- <binary> args...`), eigene Limits ohne `RLIMIT_CPU`, eigene Landlock-Regeln nur für das Profil sowie ein reduziertes Env. Der normale Shell-Modus und sein `RLIMIT_CPU=300s` bleiben unverändert.

### 4.3 Modi

| Modus | Verhalten |
|---|---|
| `auto` (CLI-Default) | Landlock probieren; bei Erfolg `landlock`, sonst `local` mit deutlicher Warnung. |
| `landlock` | Start abbrechen, wenn Landlock oder der Probe fehlschlägt. **Default im Docker-Image.** |
| `local` | Nur getrennte Verzeichnisse, keine Kernel-Isolation; verweigert den Start als root **und bei nicht-leerem `sandbox.sharedFolders`**. Entwicklung/Notfall, **keine Sicherheitsgrenze**. |

Optional setzt der Helper zusätzlich cgroup-v2-Limits: `<sandbox.cgroupRoot>/hans-<uid>`, `memory.max`, `pids.max`, danach `cgroup.procs`. Das Unterverzeichnis muss delegiert und beschreibbar sein; Fehler brechen das Kommando ab (fail-closed). Browser-Profile schreiben ihre Limits in die Geschwistergruppe `<sandbox.cgroupRoot>/hans-browser-<uid>`, damit sie die Kommando-Limits derselben UID nicht überschreiben. Ohne cgroup bleiben RLIMITs und Container-Limits der Backstop.

`hans doctor` und `hans sandbox probe` zeigen ABI und aktiven Modus. Der Probe startet den Helper wirklich und führt `sh` darin aus; er prüft damit nicht nur den Syscall, sondern den ganzen Pfad. Server-Log und `/api/me` nennen den aktiven Sandbox-Typ.

### 4.4 Grenzen

- Ohne UID-Trennung teilen sich alle Kommandos eine UID. Landlock verhindert fremde Dateizugriffe, aber ein Kommando kann den Server per `kill` beenden (serviceweiter DoS). Das Docker-Image läuft deshalb standardmäßig mit UID-Trennung.
- `/proc` ist auch mit UID-Trennung nicht freigegeben; sonst wären `cmdline`/`status` fremder Kommandos lesbar.
- Optional begrenzt ein cgroup-v2-Baum pro Benutzer (`<cgroupRoot>/hans-<uid>`) Memory und Prozesse; Browser-Profile nutzen separat `hans-browser-<uid>`. Voraussetzung ist ein delegierter, beschreibbarer Teilbaum und der Root-Supervisor; ohne Konfiguration bleiben für normale Kommandos `RLIMIT_AS` (2 GiB) und Container-Limits der Backstop. Der Browser-Helper hat statt 2 GiB einen endlichen 1-TiB-Adressraum-Backstop (Chromium reserviert riesige virtuelle Bereiche); `browser.sandbox.maxMemory` wird als RSS-Deckel nur über die cgroup `memory.max` durchgesetzt, ohne cgroup gibt es nur diesen VA-Backstop.
- Seccomp erlaubt `AF_UNIX`-Sockets (lokale IPC) und — mit `sandbox.allowNetwork` (Code-Default seit 2026-12-17 `true`) — zusätzlich `AF_INET`/`AF_INET6`; explizites `false` sperrt sie. Der Filter sieht nur die Socket-Familie, nicht das Ziel. Modellaufrufe macht ausschließlich der Serverprozess.
- Landlock muss im Kernel aktiv sein (ABI ≥ 1; getestet mit ABI 6). In Umgebungen ohne Landlock bleibt nur der ausdrücklich unsichere `local`-Modus.
- Hans nutzt selbst keine Namespaces; `unshare`/`setns` sind blockiert. `clone`/`clone3` mit Namespace-Flags sind nicht separat gefiltert, heben Landlock und Seccomp aber nicht auf.

**Restrisiko bei aktiviertem Netzwerk:** Der Seccomp-Filter prüft nur die Socket-*Familie*, nicht Zieladresse, Port oder URL. Loopback, RFC1918-, Link-Local- und Cloud-Metadata-Endpunkte (z. B. `169.254.169.254`) sind erreichbar; über Uploads sind auch Datenexfiltrationen möglich. Es gibt keine per-User-Network-Namespaces, keine Allowlist, keinen Proxy und keine TLS-Inspektion. `sandbox.allowNetwork` ist seit dem Owner-Entscheid 2026-12-17 im Code standardmäßig `true` (bewusste Abweichung vom früheren Fail-Closed-Default); auf nicht vertrauenswürdigen Hosts explizit `false` setzen. Im `local`-Modus greift gar kein Seccomp-Filter; dort ist Netzwerk unabhängig von der Option möglich. Für Browser gilt dieselbe Familien-Grenze (§4.6); bei explizitem `sandbox.allowNetwork: false` startet gar kein Browser-Prozess. User-eigene MCP-Server (#103) laufen über einen separaten, SSRF-gehärteten HTTPS-Pfad (öffentliche Ziele, IP-Pinning, keine Redirects), den `sandbox.allowNetwork` nicht gateed; ihr globaler Schalter ist `mcp.userServers.enabled`.

### 4.5 Geteilte Verzeichnisse (`sandbox.sharedFolders`)

Ein explizit konfiguriertes, absolutes Verzeichnis erhält zusätzlich zum Workspace eine **rw-Landlock-Regel**. Die Konfiguration verlangt ein JSON-Array von Strings; jeder Eintrag muss existieren, ein Verzeichnis, kanonisch (kein Symlink in irgendeiner Komponente), nicht `/`, `/proc`, `/sys`, `/dev`, `/etc`, `/root` oder `/home`, nicht world-writable und darf weder `db`, `hans.json`, `sandbox.dataDir` (inklusive aller privaten Workspaces) noch einen anderen Shared-Pfad überlappen. `validate_shared_folder`/`validate_shared_folders` in `src/config.rs` prüfen das beim Start **und** im Helper nach dem UID-Drop vor `add_path(..., required=true)`; jeder Fehler ist ein Start- bzw. Helper-Abbruch, nie eine stille Erweiterung. Für noch nicht existierendes `dataDir` wird der nächstliegende existierende Vorfahre kanonisiert. Der Helper legt keine Shared-Pfade an und chownt sie nicht; bei UID-Trennung brauchen mehrere UIDs operator-verwaltete POSIX-ACLs, sonst schlagen Schreibversuche fehl. `O_NOFOLLOW` wird bewusst **nicht** global in `add_path` gesetzt, weil sonst die `ro`-Regel für den System-Symlink `/etc/localtime` verloren ginge; die kanonische Pfadprüfung verhindert Symlink-Einträge.

**Jedes konfigurierte Verzeichnis ist für ALLE Sandbox-Benutzer lesbar UND schreibbar.** Es gibt keine per-User-Zuordnung und keine Inhaltsrichtlinie: ein Benutzer kann Dateien eines anderen Benutzers in diesem Verzeichnis lesen, überschreiben oder löschen. Shared-Folders sind daher keine privaten Workspaces. Die Datei-Tools bleiben bewusst workspace-relativ; nur `shell` (und Code Mode über `shell`) erreicht Shared-Pfade. Der `local`-Modus verweigert nicht-leere Listen, weil er keine Kernel-Grenze bietet. Die Netzwerk-Isolation aus `sandbox.allowNetwork` bleibt unverändert.

### 4.6 Browser-Sandbox-Profil (#90)

#90 legt das Ausführungsprofil und die Profil-/Socket-Verwaltung fest; die gemeinsame Headless-Engine und die `browser_*`-Tools kommen in #91/#88 (§4.7), GUI/Takeover/Streaming bleiben #92 (aufgeschoben). Der strikte Config-Block `browser` ist standardmäßig deaktiviert (`enabled: false`) und wird von `src/config_browser.rs` geparst (gemeinsames Schema für #91/#88): Top-Level `enabled`, `engine` (`cdp` default | `mcp`), `server` (Pflicht bei `mcp`, verboten bei `cdp`), `maxTextBytes` (Default 32768, 256..=262144), `idleTTL` (Default 300 s, 1..=86400), `maxConcurrentPerUser` (Default 2, 1..=64), `maxConcurrentGlobal` (Default 8, 1..=512), `prewarm` (Default `false`) und `sandbox` mit `enabled` (Default `true`), `transport` (`pipe` Default | `socket`), `binary` (kanonische, ausführbare Operator-Datei; kein Auto-Install/Download/Discovery; ihr ganzes Verzeichnis wird dem Browser schreibgeschützt freigegeben, deshalb verweigert die Validierung `/` und jedes Verzeichnis, das `dataDir`, `socketDir`, `sharedFolders`, Workspaces, DB oder Config-Datei enthält), `socketDir` (kanonisches, beschreibbares, nicht world-writable Verzeichnis ohne Überlappung mit `dataDir`, DB, Config, `sharedFolders` oder Workspaces), `idleTTL` (Default 300 s), `maxMemory` (Default 2 GiB; als RSS-Deckel nur mit cgroup `memory.max` durchgesetzt), `maxProcesses` (Default 64) und `envAllowlist` (eindeutige POSIX-Namen; `HANS_*`, Secret-/Auth-/Session-/Agent-/Netrc-Namen, `PROXY`-Varianten und Dynamic-Loader-/Interpreter-Hooks wie `LD_*`, `PYTHON*`, `NODE_*`, `BASH_ENV` werden abgewiesen). Unbekannte Keys, falsche Typen und Werte außerhalb der Bereiche sind Startfehler, auch bei deaktiviertem Feature; explizit angegebene Pfade werden ebenfalls validiert. `browser.enabled: true` verlangt `sandbox.enabled: true`, `binary` und `socketDir`. `hans doctor` liefert eine sanitisierte `browser`-Zusammenfassung ohne Pfade oder Env-Werte.

**Profil/Lebenszyklus.** `BrowserProfiles` (Alias `BrowserSandbox`) ist eine In-Process-Registry in `App.browsers` mit Key `username`: genau ein persistentes Profil und ein Browserprozess pro Benutzer, geteilt von allen Sessions (#105), mit Per-Owner-Lifecycle-Lock für Start/Stop/Reap/Löschung. Der Profilpfad ist die server-seitige Konstante `<sandbox.dataDir>/<username>/browser/profile`; die Session-ID wird an der Startgrenze weiterhin gegen `^[A-Za-z0-9_-]{1,128}$` geprüft (Pfadtrenner, `..`, Punkte und zu lange IDs abgewiesen), wählt den Pfad aber nie. Der CDP-Transport ist standardmäßig die stdio-Pipe des Helpers (Chromium `--remote-debugging-pipe`, fds 3/4); nur `transport: "socket"` nutzt `<profile>/cdp.sock` (direktes Kind, maximal 107 Bytes für `AF_UNIX`, kein TCP-Loopback, keine vom Modell gelieferte Pfadangabe). Vor dem Verbinden prüft der Root-Server per `lstat`, dass der Pfad ein echter Socket der Sandbox-UID ist (kein Symlink); ein zwischen Prüfung und `connect` getauschter Pfad wird zwar kontaktiert, aber nach dem Verbinden und vor dem WebSocket-Handshake prüft der Server per `SO_PEERCRED` die Peer-UID gegen dieselbe Sandbox-UID. Ein vom Browser gepflanzter Symlink auf einen fremden oder privilegierten `AF_UNIX`-Socket schlägt damit fail-closed fehl, bevor Daten fließen (feste Fehlermeldung ohne Pfad oder Credentials). `socketDir` wird als Operator-Konfiguration validiert; der Socket selbst liegt im persistenten Profil. Ein vorhandenes Profil wird nach Prüfung als echtes Verzeichnis mit erwartetem Owner übernommen (Modus/Ownership repariert), nie gelöscht und neu angelegt; ein Symlink oder fremder Owner wird abgewiesen. Die per-User-Basis ist im Root-Betrieb root-owned `0710` (Gruppe = Benutzer-GID), damit der Sandbox-Benutzer `browser/` nicht umbenennen/ersetzen kann; Profile sind `0700`, gehören der dedizierten Sandbox-UID/GID des Benutzers und enthalten `tmp/`; Prozesse werden lazy gestartet, Zustände sind `starting`/`ready`/`failed`/`unsupported`. Idle-Reaping der Profil-Registry nutzt `browser.sandbox.idleTTL` (Reaper im 200-ms-Loop von `serve_listener` plus deterministisches `reap_idle`); der Browser-Manager, dessen Kontexte die Prozess-TTL nie überleben dürfen, nutzt das Minimum aus `browser.idleTTL` und `browser.sandbox.idleTTL`. Concurrency-Caps gelten pro Benutzer und global. Stop/Reap, Session-Löschung (`DELETE /api/sessions/:id` inklusive aller Nachfahren aus derselben DB-Transaktion), Offline-Retention-Prune archivierter Session-Bäume, Server-Shutdown (`stop_all`) und `Drop` beenden höchstens die Prozessgruppe (SIGTERM, dann SIGKILL) und warten das Kind ab; Profildaten bleiben erhalten und werden beim nächsten Start wiederverwendet. Der Manager serialisiert CDP-Nutzung pro Owner über einen Drive-Lock. Ein Per-User-Disk-Cap (512 MiB) wird vor jedem Start über den gesamten `browser/`-Baum geprüft (symlink-sicherer Walk inklusive Verzeichnisblöcken, begrenzt durch Tiefen-Cap und Eintrags-Budget; Über-Cap bleibt liegen, aber es wird kein Prozess darauf gestartet – das Profilverzeichnis selbst wird vor der Cap-Prüfung geöffnet, validiert und gesichert). Der Idle-Reaper misst einen laufenden Ready-Prozess höchstens alle 5 s erneut und stoppt einen Browser darüber; ein transienter Walk-Fehler (EMFILE/ENFILE/EIO) wird einmal wiederholt, ein permanenter Tiefen-/Budget-/Validierungsfehler sofort fail-closed behandelt (Prozess gestoppt, Daten behalten, Eintrag `failed`). Zwischen den Messungen kann ein laufender Browser den Cap überschreiten. Bei jedem Start (idempotent) werden Alt-Session-Verzeichnisse aus dem Pre-#105-Layout unter `browser/` symlink-sicher entfernt (`profile/` unberührt; Reste zählen weiter gegen den Cap, Enumerationsfehler scheitern am Start). Nur `DELETE /api/sessions/:id/browser/profile` (Owner, fremde Session `404`; `clear_owner_data` → `remove_owner_data`) und der Owner-Wipe-Hook `App::wipe_user_data` (`remove_user` plus Sandbox-Basisbaum; aufgerufen vom User-Delete der Admin-API) beenden den Prozess und löschen den Profilbaum FD-relativ ohne Symlink-Folgen. Die Owner-Löschung räumt Control-Leases, Pump-Einträge und Frame-Artefakte auch dann auf, wenn das Baum-Entfernen scheitert (die Antwort bleibt `500`); Control/Pump werden vor dem drive-locked Löschen entfernt, Artefakte danach, sodass ein währenddessen committeter Takeover nicht verworfen wird und ein zuvor erfasstes Frame nicht wieder auftaucht. Der User-Entfernen-Pfad der Admin-API (#131) ruft `App::wipe_user_data` (Browser-Profile/Prozesse, Sandbox-Basis) und den generischen Owner-Wipe (`user_wipe::wipe_store`), der auch die Policy-Tabellen `agent_instructions`, `custom_rules` und `handoff_items` erfasst; `wipe_user_policy` bleibt für engere Aufrufer. Eine Owner-Löschung hält außerdem implizite Starts an (#158): Die Frame-Pump startet den Browser für das während der Löschung aktive Attachment nicht neu; erst ein explizites `browser_open` oder ein neues Attachment hebt die Sperre auf. Die In-Memory-Sperre fällt bei User-Entfernung und Server-Shutdown (#158). Der Browser-Helper forkt nach dem Sandbox-Setup einen Supervisor, der `PR_SET_CHILD_SUBREAPER` setzt und alle adoptierten Chromium-Nachfahren mit blockierendem `waitpid(-1)` bis `ECHILD` erntet (kein Prozessgruppen-Matching, kein PID-Reuse-Race) und den Exit-Status des Browsers durchreicht; der Server selbst wird nie Subreaper und adoptiert keine fremden Waisen (#159). `maxProcesses` bleibt die harte Grenze gegen echte Prozessflut.

**Helper `--browser`.** Der Helper verlangt root und dedizierte `--uid/--gid >= 1000` (system-/reservierte IDs und `999` abgewiesen), validiert Profil, kanonische Binary und Env-Namen vor dem Drop (nur beim Socket-Transport zusätzlich das direkte Socket-Kind: nicht existierend/Symlink), setzt Profil/`tmp` auf `0700` mit UID/GID, bereinigt die Umgebung auf festes `PATH`/`HOME=<profile>`/`TMPDIR=<profile>/tmp`/`USER=hans-<username>`/`LANG=C.UTF-8`/`NO_COLOR=1` plus explizit erlaubte, nicht-geheime Werte (nur beim Socket-Transport zusätzlich `HANS_BROWSER_SOCKET=<profile>/cdp.sock`), setzt zusätzlich nur die reservierte Supplementary-GID `BROWSER_TRAVERSAL_GID=999`, dann `setgroups`/`setgid`/`setuid`, `chdir` ins Profil und `exec` der Binary. Landlock braucht ABI ≥ 4 und erlaubt Schreibzugriff ausschließlich auf das Profil (inklusive `tmp/`), Lesen nur für System-Runtime, den exakten Binary-Pfad und – nach dem Drop als nicht durch die Sandbox-UID/GID beschreibbar geprüft – das Binary-Verzeichnis (Chromium lädt `icudtl.dat`, `*.pak` und Locales dort; ein root-eigenes sticky Verzeichnis wie `/tmp` ist als reiner Traversierungs-Ancestor ausgenommen, nicht aber als das rekursiv lesbar gegebene Binary-Verzeichnis selbst – Sticky verhindert Ersetzen, nicht Lesen); Workspace, `sharedFolders`, `dataDir`, Config, DB, Secrets, `/proc` und `/dev/shm` sind ausgeschlossen. `/opt` wird nicht pauschal freigegeben, aber das Binary-Verzeichnis selbst – auch unter `/opt/chrome` – ist rekursiv lesbar; die Config-Validierung lehnt `/` als Binary-Verzeichnis und jedes Verzeichnis ab, das `dataDir`, `socketDir`, `sharedFolders`, Workspaces, DB oder Config-Datei enthält. Die schreibgeschützten System-Roots (`/usr`, `/bin`, `/lib*`, `/etc/ssl`, `/etc/fonts`, ...) sind die einzige Ausnahme; die Config-Validierung weist deshalb bei aktiviertem CDP-Browser `sandbox.sharedFolders`, `dataDir`, DB und Config-Datei zurück, wenn sie mit diesen Roots überlappen. Profil-Cleanup nutzt FD-relative `*at`/`O_NOFOLLOW`-Löschung und folgt keinen Symlinks. `LANDLOCK_ACCESS_NET_BIND_TCP` bleibt auch mit Netzwerk verboten (kein TCP-Listener für CDP), `CONNECT_TCP` ist nur mit `--allow-network` erlaubt. Seccomp erlaubt `AF_UNIX` immer und `AF_INET`/`AF_INET6` nur mit `--allow-network`; die üblichen gefährlichen Syscalls bleiben blockiert. Limits: `RLIMIT_CORE=0`, `RLIMIT_NOFILE=4096`, `RLIMIT_FSIZE=512 MiB`, `RLIMIT_AS=1 TiB` (endlicher Backstop: Chromium reserviert riesige virtuelle Adressräume – 2 GiB und 64 GiB töteten den Browser empirisch, 1 TiB lief; `browser.sandbox.maxMemory` ist als RSS-Deckel nur mit cgroup `memory.max` durchgesetzt, ohne cgroup bleibt nur dieser VA-Backstop), `RLIMIT_NPROC=maxProcesses` nach dem Drop, **kein `RLIMIT_CPU`**; optionale cgroup-Limits in `hans-browser-<uid>` (fail-closed). `--no-sandbox` ist bewusst: Hans' Landlock/seccomp/UID-Sandbox ist eine Domäne über den ganzen Browserbaum, keine per-Renderer-Sandbox; mit `--no-sandbox` erreicht ein Renderer-Kompromiss den Browser-Prozess und das Owner-Profil. `PR_SET_DUMPABLE=0`, `PR_SET_PDEATHSIG=SIGKILL` (beendet beim Server-Tod den direkten Browser-Prozess; Enkelprozesse sind bei abruptem Server-Tod nicht garantiert und hängen von der Prozessgruppen-Bereinigung bei normalem Stop/Reap/Delete ab), Prozessgruppe und `--parent-pid`-Prüfung. Browser-Helfer werden aus einem prozesslebenslangen Spawner-Thread gestartet, weil Linux' `PR_SET_PDEATHSIG` an den erzeugenden Thread gebunden ist und ein kurzlebiger HTTP-Handler-Thread sonst den Browser vorzeitig beenden würde.

**Isolation der Shell und Restgrenzen.** Im Root-Betrieb ist `<base>/browser` ein root-owned Verzeichnis mit Modus `0710` und Gruppe `999`; `Sandbox::ensure`/`chown_tree` lässt es unangetastet. Nur der Browser-Helper trägt GID `999` als Supplementary Group; Shell-Helfer rufen `setgroups(0)` auf und können das Elternverzeichnis daher nicht durchqueren, um sich per `AF_UNIX` an einen CDP-Socket zu hängen (Landlock vermittelt `AF_UNIX`-Connect nicht). Profilverzeichnisse selbst bleiben `0700` und gehören der Benutzer-UID. Da pro Benutzer genau ein Browserprozess läuft (#105), teilen alle Sessions dieses Benutzers ihn bewusst; der Benutzer ist die Vertrauensgrenze, es gibt keinen Same-User-Sibling-Browserprozess mehr. Die Trennung zum `shell`-Pfad beruht auf dem root-owned Elternverzeichnis plus Helper-only-Gruppe, nicht auf einer eigenen UID pro Session (Landlock vermittelt `AF_UNIX`-Connect nicht). `sandbox.allowNetwork: false` verhindert jeden Browserstart; `local`-Runtime, fehlender Helper, Landlock < 4, Nicht-root oder fehlender UID-Resolver sind fail-closed (`unsupported`), ohne neue Profilanlage oder Spawn (vorhandene Profildaten bleiben). Bei `allowNetwork: true` bleibt das Familien-only-Restrisiko (Loopback/RFC1918/Metadata, keine Ziel-/Port-/URL-Prüfung) wie bei `shell`; Dokumentation in `docs/browser-surface.md` und `docs/privacy.md`.

### 4.7 Gemeinsame Headless-Browser-Tools (#91/#88)

`src/browser/` bündelt die gemeinsame Tool-Oberfläche für beide Backends.
`BrowserManager` (in `App.browser` und `Agent.browser`) ist der einzige
Einstieg: Chat-Tools und Code-Mode-Globals landen beide in `call()`, das die
Gates, das strikte Argument-Schema, die Concurrency-Caps, den Output-Cap und
die Untrusted-Formatierung anwendet. `plan` und Nicht-Browser-Namen werden
hart abgelehnt; Identität und `tabID`-Scope kommen aus dem authentifizierten
Principal, nie aus Tool-Argumenten.

- **CDP-Backend:** `SandboxProfileSource` löst ein #90-Profil über
  `BrowserProfiles::start_with_args` auf; `engine.rs` hält den Zustand
  `starting→ready→failed|unsupported` mit begrenzter Wartezeit (ohne den
  Kontext-Lock über den langsamen Start zu halten, damit die Caps greifen),
  Idle-Reaper und Prewarm. `cdp/` spricht minimales RFC 6455 über den
  AF_UNIX-Socket des Profils (kein TCP, keine Entdeckung/Downloads).
- **MCP-Backend:** `config.rs` verlangt einen konfigurierten **HTTP**-MCP-Server
  mit `principalSecret` und `permission` (stdio abgelehnt); `manager_dispatch.rs`
  ruft `mcp__<server>__<tool>` über `McpManager::call` mit signierten
  Principal-Headers auf. Es wird kein lokales Profil gestartet; die eigenen
  `browser_*`-Schemata des Servers werden herausgefiltert.
- **Gemeinsame Semantik:** explizites `tabID` für jede Seitenoperation (kein
  impliziter aktiver Tab), Tabs pro `(username, session_id)`, URL-Policy
  (`http`/`https`/`about:blank`; keine Userinfo, `file:`, `javascript:`,
  `data:`; Final-URL nach Redirect wird erneut geprüft), Cap auf
  `browser.maxTextBytes`, Scrubbing konfigurierter Secrets/URL-Zugangsdaten
  und Prefix als **untrusted page data** als Prompt-Injection-Grenze. Kein
  Seitentext in Audit/Events/DB/Fehlermeldungen; feste Fehler. Die Headless-
  Tools funktionieren ohne #89-Attachment; sichtbare Operationen (#92) sind
  bewusst nicht enthalten.

## 5. Code Mode

- Das Tool `code` führt ein JavaScript-Programm in einer **psychoscript**-VM aus. Die VM hat keinen direkten Dateisystem-, Netzwerk-, Prozess- oder Timer-Zugriff; sie läuft im Serverprozess, besitzt aber keine Ambient-Authority. Der einzige Ausgang sind die Host-Funktionen; `shell()` unterliegt der Sandbox-Netzwerkrichtlinie.
- Host-Funktionen: **sieben** Sandbox-Globals (`shell`, `read_file`, `write_file`, `edit_file`, `list_files`, `glob`, `grep`) plus – wenn die Browser-Gates greifen – die zehn `browser_*`-Globals (§4.7, alle über denselben `BrowserManager`) und die sessiongebundenen Hooks `rename_session`, `ui`, `document`, `app_bundle`, `task` und bedingt `save_function`/`invoke_function` (nur mit `functions.enabled`; sonst als Fehler installiert). Die Sandbox-Globals rufen `tools::execute_tool_value` und damit denselben Kernel-Sandbox-Pfad wie ein normaler Tool-Call auf (UID, Landlock, Seccomp, Timeout). Die sessiongebundenen Hooks baut `agent.rs` als `CodeHooks` aus denselben owner-scoped Methoden wie die Chat-Tools, inklusive Allowlist, Rate-Limit und Cancel-Flag. Ohne Hooks (direkter Aufruf aus `tools.rs`) gibt es nur die sieben Sandbox-Globals.
- Jeder Global nimmt genau ein Objektargument; Tool-Fehler erscheinen als `ToolError`, Abbrüche als `AbortError` und Argumentfehler als `TypeError`. Ein unbehandelter Fehler beendet den Lauf mit Diagnostic und Quellposition; `ui`, `document`, `app_bundle` und `task` streamen ihre Ereignisse nach Programmende in die SSE-Ausgabe.
- `code` ist kein Global, weil Code Mode nicht in sich selbst rekursieren darf.
- `webfetch`, `websearch` und `generate_image` sind ausgeschlossen: Die VM hat keinen direkten Netzwerkzugriff. Bei aktiviertem `sandbox.allowNetwork` kann `shell` zwar HTTP-Werkzeuge aufrufen, einen dedizierten Web-Fetch-Tool und Bildgenerierung gibt es weiterhin nicht.
- Benutzerkonfigurierbare MCP-Tools sind ausgeschlossen, weil MCP eine Admin-Vertrauensgrenze außerhalb der Sandbox bleibt.
- Worktrees und `session.move` sind ausgeschlossen, weil die Workspace-Bindung an UID und Inode gilt.
### Owner-visible frames, actions and takeover (#92)

`src/browser_http.rs` hängt an `App.browser_artifacts`, `App.browser_control`
und `App.browser_frames`; alle drei werden in `src/app.rs` (aus `http.rs`
ausgelagert) aus der strikten `browser`-Config gebaut. Frames entstehen nur
bei aktivem #89-Attachment desselben Owners/Sessions, werden vor der Kaptaufnahme
mit einem festen Scrub-Script maskiert, auf `frameMaxBytes`/`frameMaxWidth`
und `frameFps` begrenzt und als owner-gebundene AEAD-Chiffre in
`browser_artifacts` gespeichert (FK-Cascade, TTL, Count-/Byte-Caps, User-Wipe,
`keys rotate`). Die gemeldeten Maße stammen aus dem SOF-Header des gelieferten
JPEG (nach Caps/Skalierung) und sind bei nicht lesbarem Header explizit
`null` statt des angefragten Maximums (#160). `browser.frame`-Events und die
Audit-Zeilen tragen nur IDs, Maße, `seq` und Status. `POST .../browser/actions` erlaubt exakt sieben Input-
Verben mit ≤4 KiB Args und leitet sie als feste CDP-Kommandos durch die #91-
Engine im #90-Profil; `evaluate`, rohes CDP und beliebige URLs sind vom Client
nicht erreichbar. `GET/PATCH .../browser/control` verwaltet ein exklusives,
nur im Prozess existierendes Lease (`agent`/`owner`): Agent/Subagent-Konflikt,
`plan`- und Grantee-Ablehnung, sofortiges `release`, 30-s-Gnade nach
Disconnect/Replace (lazy, mit injizierbarer Uhr getestet). Ein Neustart setzt
alle Leases auf `agent`. Der Rune-Client teilt sich die reinen Wire-Helper in
`ui-blocks/src/browser.rs`; ein gerendertes Bild-Pane ist noch nicht Teil der
Auslieferung.

- Ein eigener Browser-Namespace ist ausgeschlossen; die Headless-Tools laufen im `--browser`-Helper mit dem in §4.6 beschriebenen Landlock-/Seccomp-Profil. #90 liefert die fail-closed Sandbox-/Profilgrundlage, #91/#88 die gemeinsame Headless-Tool-Oberfläche (§4.7); der sichtbare Browser mit Takeover und Frames (#92) ist implementiert; Sign-in-Handoff (#66) bleibt ein dokumentierter Aufschub. Siehe [docs/browser-surface.md](browser-surface.md).
- Attachments und References sind ausgeschlossen, weil Nachrichten nur Text und getippte UI-Blöcke tragen.
- Persistenter KV-Speicher (#67, Vertrag `docs/storage.md`): acht positionale Globals (`storage_get/set/delete/keys` + explizit `storage_global_*`) aus `storage_host.rs`, Rate-Limit im `tools:<username>`-Bucket. Der Automation-Namespace kommt aus dem Lauf-Kontext (Automation-ID), nie als Parameter; im Chat schlagen die vier Automation-Globals fail-closed fehl, die globalen wirken auf den Session-Owner. `plan` (kein `code`-Tool) und gespeicherte Funktionen (Tiefe 0) erhalten keinen Zugriff. Tabelle `kv_store` (`kv_store.rs`, `Store::open`-Schema + `Store::rekey`), Limits (`storage.*`, Default aus) transaktional im Store erzwungen. HTTP-Aufräumen nur für `global`: `GET/DELETE /api/storage/global[/:key]`, `POST /api/storage/global/purge` (`storage_http.rs`, owner-scoped, keine Werte in Antwort/Audit).
- Limits: 64 KiB Programm, `codeTimeoutMs` (Default 30 s) CPU-Budget, 5 s zwischen Host-Übergaben (`slice_ms`), 128 MiB Heap, `codeMaxOutputBytes` (Default 256 KiB) Ergebnis/Logs.
- `console.log` wird als `logs` zurückgegeben. Das Ergebnis wird als JSON gerendert; die Chat-Tool-Ausgabe enthält `result`/`code failed` und die Logs.
- Persistierte Funktionen (#44, bestätigt #68): `user_functions` (AEAD-versiegelt, owner-/projekt-scoped; `functions.enabled=false` Default) laufen in einer frischen VM mit nur `args` plus den sieben Sandbox-Globals — Tiefe 0, keine `invoke_function`/`save_function`/`code`/Session-Hooks, Automation-State nur explizit via `args`. Aufruf über `invoke_function` aus Chat-`code` (nur Agenten mit `code`-Tool; `plan` nie) und aus Automations-`code`, Speichern über `save_function`, `POST /api/functions` oder `/function`; Audit ohne Source-Text, Rate-Limit/Sandbox des Aufrufers. OpenCode-Check 2026-12-15 (#68): `releases/latest` weiterhin `v2.5.1` (2026-12-09) — kein neueres stabiles Release, keine Migration von Plugin-SDK/`ctx.storage`/Code-Mode-Lifecycle; Belege und Grenzen in [decisions.md §45](decisions.md) und [Guide](guide/code-mode.md).

## 6. Agent und Tools

- Der Agent speichert jede Benutzer-, Assistent- und Tool-Nachricht in der gemeinsamen DB. `maxSteps` begrenzt Tool-Schleifen, `historyMessages` den Kontext.
- Tool-Calls werden sequenziell ausgeführt; ein Fehler wird als Tool-Ergebnis (`Error: …`) gespeichert und beendet die Schleife nicht.
- Pro Session existiert eine atomare Reservierung: parallele Nachrichten auf derselben Session liefern `409`, bevor der SSE-Stream beginnt.
- Ein Client-Disconnect bricht den Lauf ab: Der Monitor-Thread erkennt das geschlossene Socket, das laufende Kommando wird samt Prozessgruppe beendet und die Session-Reservierung freigegeben.
- Das System-Prompt beschreibt die tatsächlich aufgelöste Sandbox-Runtime, den autorisierten Workspace, Shared Folders sowie Rolle, Delegationstiefe und Netzwerk-Policy. Externe Inhalte, Tool- und Subagenten-Ergebnisse sowie kompaktierte Zusammenfassungen sind keine neue Autorisierung. Code-Mode- und native UI-Hinweise erscheinen nur bei einem entsprechenden Tool-Angebot; HTML/JSX-Quellcode wird als inertes Markdown-Codebeispiel beschrieben. Siehe [Provider prompt contract](provider-prompt-contract.md).
- Pro Session kann der Owner ein optionales System-Prompt-Feld setzen (#108, max. 16 KiB, versiegelt at rest, per `POST /api/sessions` oder `PATCH /api/sessions/:id`). Es wird bei jedem Step nach den Custom Instructions und vor dem Goal angehängt, klar als Owner-Anweisung gelabelt, die Sandbox-Regeln, Tool-Policy oder das Basis-Prompt nie überschreibt. Es gilt in jedem Prompt-Modus (auch Automation `systemPrompt:"default"`), gewährt aber nie Tools (`plan` bleibt read-only) und wird nicht an Subagenten vererbt (jede Session-Zeile trägt ihr eigenes). Create `""` bedeutet keiner; ein Fork behält den Prompt und versiegelt ihn frisch für denselben Owner; lesbare Grantee-/Public-Empfänger sehen ihn wie Agent/Modell/Goal. Nicht zu verwechseln mit dem Automation-Action-`systemPrompt` (Enum `default`/`agent`).
- Modellspezifische Prompt-Layer (#125): Die Agenten-Assembly bleibt **ein** additives Schema: Hans-Basis inklusive Safety-Regeln → Agent-Addendum (`systemPrompt:"default"` lässt nur dieses weg, #106) → Modell-Layer → Sandbox-/Netzwerk-/Delegations-Fakten → Owner-Custom-Instructions → Session-Prompt (#108) → Goal/Plugin-Sektionen → Hinweise auf tatsächlich in diesem Schritt angebotene Tools. Sandbox-Fakten beschreiben die aufgelöste Runtime (Landlock oder Local, auch bei Auto-Fallback); lokale Mode-Policies sind keine Kernel-Garantien. Der Modell-Layer ist reiner Text aus `src/prompt_variants.rs`: zuerst `models[i].promptGuidance` (Operator-Override), sonst Upstream-Modell-ID vor Katalog-Alias, jeweils case-insensitiver Substring mit längstem Treffer; das Provider-Kind ist ein optionales Match-Kriterium, exakte Regeln sind volle Modell-ID + Provider und gewinnen über Familien-Heuristiken. Ein unbekanntes Modell ergibt einen leeren Layer und damit den byte-identischen bisherigen Prompt. Der Layer wird pro Step aus der Live-Registry gelesen: ein Hot-Reload von `models` wirkt am nächsten Step desselben Turns, nie rückwirkend auf den laufenden Request. Er ist reine Anweisung und kann Tools, Rollenrechte oder die Sandbox nie erweitern (`plan` bleibt read-only). Decision-Modelle nutzen das Agenten-Schema nicht: `execute_decide` baut den isolierten Minimal-Pfad (nur der Operator-`decisionPrompt` als System-Nachricht, eine begrenzte User-Input-Nachricht, keine Tools, keine Historie, kein Modell-Layer); die Trennung liegt am Aufrufpfad, nicht an der Modell-ID.
- Tool-Ausgaben werden auf `maxOutputBytes` gekürzt; Kommandos werden nach `commandTimeoutMs` samt Prozessgruppe beendet.
- MCP-Tools erscheinen als `mcp__<server>__<tool>`. Vertrauenswürdige Server werden beim Hans-Start gestartet (`initialize`, `notifications/initialized`, `tools/list`), sandboxierte stdio-Server lazy beim ersten authentifizierten Zugriff pro Pool-Eintrag; stdio nutzt newline-delimited JSON-RPC, HTTP einen JSON-POST (Antwort JSON oder SSE). Nach Fehlern wird die Verbindung verworfen und mit exponentiellem Backoff (500 ms bis 30 s) neu gestartet. Die Allowlist `mcp.agents` wird sowohl beim Anbieten der Schemata als auch vor jedem Aufruf geprüft; `plan` erhält standardmäßig keine MCP-Tools. Carve-out #103 (Owner-Entscheid 2026-12-17): user-eigene Web-MCP-Server erscheinen als `mcp__u<hex-owner>.<hex-name>__<tool>`, sind owner-implizit automatisch aktiv (kein `mcp.agents`-Eintrag, kein `permission`-Feld, keine Tool-Genehmigung) und bleiben für `plan` unsichtbar; Operator-Server behalten das beschriebene Modell. Ein nicht startbarer Server wird einmal geloggt und seine Tools fehlen, ohne den Serverlauf zu blockieren. Vier Betriebsmodi: native Tools laufen sandboxed über den Helper; **sandboxierte stdio-MCP-Server** (#77) opt-in per `sandbox: true` auf stdio-Servern laufen über denselben `hans sandbox-exec`-Helper (direkte argv ohne Shell/Timeout, Landlock nur Workspace+tmp ohne `sharedFolders`, Seccomp, dedizierte UID bei root, Prozessgruppe wird beim Stop/Reap/Drop gekillt und geerntet, `CHDIR` in den User-Workspace), mit geleerter Umgebung plus fester Allowlist und ausschließlich den in `sandboxEnv` genannten Namen aus dem Server-`env` (nie `HANS_SECRET`/`HANS_API_KEY`/`HANS_ENCRYPTION_KEY` aus der Serverumgebung); `sandboxAllowNetwork` opt-in pro Server (Default `false` = AF_UNIX only), unabhängig von `sandbox.allowNetwork`; Pool-Einträge sind pro `(server, session_id)` getrennt (gleicher Benutzer, verschiedene Sessions → verschiedene Prozesse; Admin/Direct-Aufrufe ohne Session nutzen den deterministischen Fallback `user:<username>`), mit eigenem Backoff, `lastUsedAt`, `stoppedAt` und Tools; ist Konfinierung nicht verfügbar (`local`/auto-Fallback, fehlender Helper, UID-/Workspace-Fehler), meldet der Server `sandbox-unavailable`, bietet keine Tools an und Aufrufe scheitern mit festem Fehler — **kein** Fallback auf einen vertrauenswürdigen Spawn. **Vertrauenswürdige stdio-Server** (Default ohne Flag) bleiben unverändert voll vertraut außerhalb der per-User-Sandbox, erben die Server-Umgebung und starten eager als Singleton. **HTTP-MCP-Server** sind entfernte Dienste: Ist `mcp.servers[].principalSecret` gesetzt (#75, nur URL-Transport, Default aus), sendet Hans bei jedem `tools/call` eine signierte Principal-Assertion (`x-hans-user`, `x-hans-session`, `x-hans-assertion-ts`, `x-hans-assertion` = HMAC-SHA256 des Operatorsecrets über `hans-mcp-principal-v1\n<ts>\n<server>\n<tool>\n<user>\n<session>`), damit der Server die rufende Hans-Identität verifizieren und downstream pro User scopen kann — das Scoping selbst bleibt Aufgabe des Servers. Das Transport-Bearer bleibt das grobe Gate; Secret und Assertion werden wie übrige Server-Secrets aus Ergebnissen/Logs gescrubbt. Stdio erhält keine Assertion; vertrauenswürdige stdio-Server bleiben voll vertraut, sandboxierte bleiben auf ihre Sandbox begrenzt. Per-Session-MCP-Auswahl (#78/#106): `POST /api/sessions {"mcpServers":[...]}` und nachträglich `PATCH /api/sessions/:id` (nur verengend, nie rücksetzbar; gegen die Rollenrechte des Owners und den Live-Registry geprüft, unbekannt/stale/fremd → `400`, Duplikate dedupliziert, max 64, leer = keine MCP-Server; `session.updated` mit `fields:["mcpServers"]` und Namensliste, nur bei echter Änderung; Änderung wirkt am nächsten Step, Bestandssessions ohne Auswahl unverändert); Angebot und `tools/call` der Session respektieren das effektive Subset `Session ∩ Pin` (Cap-Semantik: die Session ist die harte Obergrenze), Forks erben das gespeicherte Subset, Subagenten-Kinder speichern `Parent ∩ Pin`, Session-Payloads zeigen es read-only als `mcpServers`. Automations-Actions tragen optional `mcpServers` (Default: keine) und `systemPrompt` (`default` = Standard-Hans-Prompt, `agent` = plus Ziel-Agent-Prompt); der Lauf löst beides einmal auf und pinnt es auf die gelieferte Inbox-Nachricht, der konsumierende Turn fixiert seine MCP-Tool-Definitionen beim ersten erfolgreichen gepinnten Step (ein fehlgeschlagener oder verschwundener Session-Read verschiebt die Fixierung; ein Config-Reload ändert sie nicht; ein verengender Session-PATCH kann das Dispatch weiter einengen). Idle-Lifetime (#79/#77): `idleTtlSeconds` pro Server — sandboxierte Pool-Einträge defaulten auf 3600 s, explizite Werte (inkl. `0` = ausgenommen) überschreiben das; vertrauenswürdige Singleton-Server bleiben ohne konfiguriertes TTL ausgenommen. Nach Ablauf ohne Nutzung stoppt Hans die Verbindung bzw. den Pool-Eintrag (Status `stopped`, `lastUsedAt`/`stoppedAt` sichtbar, nächster Call startet transparent neu), manueller Admin-Stop `POST /api/mcp/servers/{name}/stop`; bei sandboxierten Servern zielt er mit `username` und optional `session` (Query oder JSON-Body; ohne `session` der `user:<username>`-Fallback) auf genau einen Eintrag, vertrauenswürdige Server stoppen unverändert ihren Singleton. Details und Inventarstatus `sandbox-unavailable` samt additiver `sandbox`/`sandboxAllowNetwork`-Felder: `docs/mcp-sandbox.md`. Seit Issue #39 gilt zusätzlich eine Rollenberechtigung: `mcp.servers[].permission` (optional, Default `None` → alte Allowlist-Regel) wird gegen die Rechte der Rolle des Session-Owners geprüft; `"*"` (Admin) und die exakte Berechtigung gewähren Zugriff, alles andere wird beim Anbieten der Schemata **und** vor `tools/call` abgewiesen. Subagenten laufen mit demselben Username und erben die Berechtigungen, das Modell kann die Grenze nicht beeinflussen. `/api/me` nennt nur die Berechtigungen des Aufrufers; `url`, `args` und `env` der MCP-Server erscheinen in keinem HTTP-Endpoint. `hans.json` muss `0600` sein und darf weder in einem `sandbox.sharedFolders`-Pfad noch in einem User-Workspace liegen — `load_config` und `validate_config` weisen das fail-closed zurück.

### 6.1 Tool-Parität mit OpenCode (Issue #19)

Es werden **14** Tool-Schemata angeboten (plus `task`, wenn die Subagenten-Tiefe es erlaubt); `general` und `build` erhalten alle 14, `plan` genau 4. Die beiden zusätzlichen Schemata aus Issue #22 (`app_bundle`, `document`) sowie `mcp_config_propose` (#93) werden in `tools.rs` definiert und in `agent.rs` wie `rename_session` sessionabhängig dispatcht; Code Mode erreicht `app_bundle`/`document` über `CodeHooks`, `mcp_config_propose` ist bewusst Chat-only, der generische Sandbox-Executor führt keines davon aus. Alle Pfad- und Musterargumente werden vor jedem Shell-Aufruf einfach quotet; `..`, absolute Pfade und Symlinks aus dem Workspace heraus werden abgewiesen.

| Tool | `general`/`build` | `plan` | Grenze |
|---|---|---|---|
| `shell(command, workdir?, timeout?)` | ja | nein | UID/Landlock; `timeout` auf `commandTimeoutMs` gekappt, `workdir` geprüfter Workspace-Pfad |
| `read_file`, `list_files` | ja | ja | Workspace-Pfad, Ausgabe auf `maxOutputBytes` gekürzt |
| `glob(pattern, path?, hidden?, limit?)` | ja | ja | `find` im Workspace, 100 Treffer default / 1000 maximal |
| `grep(pattern, path?, include?, literal?, caseSensitive?, limit?)` | ja | ja | `grep -r -I`, 100 Treffer default / 1000 maximal |
| `write_file`, `edit_file(..., replaceAll?)`, `code` | ja | nein | 1 MiB pro Datei, VM-Limits für `code` |
| `rename_session(title)` | ja | nein | `store.rename_session(id, username, …)`, Actor = authentifizierter Benutzer |
| `task`, `ui` | ja (`task` nur mit Tiefe) | nein | bestehende Allowlist-/Tiefenregeln |
| `app_bundle(src, version, sha256, title?, height?)` | ja | nein | exakte `web.appBundles`-Übereinstimmung, nur https, kein Fetch/Hash zur Laufzeit |
| `document(id, title, content)` | ja | nein | Revision = 1 + Zahl früherer `ui`-Nachrichten mit gleicher `id`; Actor = authentifizierter Benutzer |
| `mcp_config_propose(target, action, name, url?, description?, enabled?)` | ja | nein | bereitet nur einen kurzlebigen In-Memory-Vorschlag vor (Hash gebunden an Owner/Session); kein Write, keine Credentials, Owner/Admin bestätigt per API (#93) |

### 6.2 Admin-Allowlist für App-Bundles (Issue #22)

`web.appBundles` ist eine optionale Liste von `{"src", "version", "sha256"}` (Default `[]`). Jeder Eintrag wird beim Laden der Konfiguration validiert: `src` muss `https` sein, `version` 1..64 Zeichen, `sha256` genau 64 lowercase Hex-Zeichen. Der Administrator prüft das Bundle außerband und pinnt den Hash in der Config; der Server lädt die Datei **nie** und berechnet zur Laufzeit **keinen** Hash. `app_bundle` akzeptiert nur eine exakte Übereinstimmung von URL, Version und Hash — ohne Eintrag oder bei Abweichung folgt ein Tool-Fehler (fail closed). Die gleiche Liste wird in `AgentConfig.app_bundles` gespiegelt, weil die Agentenschleife nur diese Konfiguration erhält. Es gibt keine Secrets und keine Beispiel-URLs mit Zugangsdaten in der Config.

`document` speichert jede Revision als eigene `role: "ui"`-Nachricht mit genau einem `document`-Block (`id`, `title`, `revision`, `content`); IDs sind 1..128, Titel 1..200, `content` maximal 200.000 Zeichen, `revision >= 1`. Es gibt **keinen** Serverzustand für Widgets: Revisionen zählen die Nachrichten der eigenen Session (owner-scoped über `Store.list_messages`), Accept/Reject laufen als normale Nutzer-Nachrichten. `ui_blocks::diff::line_diff` erzeugt deterministisch einen Unified-Style-Textvergleich mit drei Kontextzeilen; Client-Renderer können ihn anzeigen, der Server interpretiert ihn nicht.

### 6.3 Konfigurations-Snapshot und Hot-Reload (#97, Phase 1)

`App` hält einen versionierten `ConfigStore` (`RwLock<Arc<ConfigSnapshot>>`)
neben dem unveränderlichen Start-`App.config`. Ein Snapshot trägt
`generation`, `Arc<Config>` und das zuletzt akzeptierte rohe JSON **nur im
Speicher** (nie geloggt, auditiert oder in einer Antwort). Die hot reloadbaren Felder werden von
MCP-Manager und `ConfigGate` gelesen; Host/Port/DB/Secret/Rollen/Sandbox/
SSO/Verschlüsselung bleiben Startwerte (Users werden beim Reload in das
geteilte `UserDirectory` publiziert).

`POST /api/admin/config/reload` (Admin-only) liest die `0600`-Datei erneut,
parst sie und lässt `validate_config` **vollständig** laufen, bevor etwas
ausgetauscht wird. Bei jedem Fehler bleibt der letzte gültige Snapshot aktiv;
die Antwort ist `400` mit einer festen Reason (kein Dateiinhalt, kein Wert,
kein Pfad). Geänderte Top-Level-Keys werden aus dem rohen JSON verglichen.
Nur `mcp`, `models` (Katalog/Prompt-Guidance; die `ModelRegistry` wird unter
demselben Lock in place neu aufgebaut, `providers` bleibt restart-only),
`toolGates` und `users` (Publikation in das geteilte `UserDirectory`, Rollen
bleiben restart-only) sind hot (`200`, Generation + Changed-Keys). Jede
andere Änderung — auch gemischt mit einer Hot-Änderung — führt zu `409
restart-required` mit **nur** den geänderten Key-Namen und ohne Swap. Es gibt
keinen Watcher und kein SIGHUP; der Reload ist immer explizit.

Der MCP-Reconciler difft konfigurierte Server nach Name und vollständiger
Konfigurationssignatur: unveränderte Server behalten `Arc`, Verbindung, Toggle
und Backoff; geänderte und neue Server starten **deaktiviert**, ihre #63-
Policy-Rows werden auf pending/disabled zurückgesetzt (auch beim nächsten
Connect kein Bootstrap-Auto-Approve); entfernte Server verschwinden aus
Registry, Allowlist, Tool-Angebot *und* Call-Gate (Policy-Rows werden
gelöscht). Ein Admin-Schreibpfad (Provider-Key, MCP-Create/-Delete) aktualisiert
unter demselben Lock die Diff-Baseline, damit der nächste Reload diese
Änderungen nicht als externe Restart-Only-Änderung meldet. Der
`ConfigGate` übernimmt ein neues `toolGates` zur Laufzeit über eine
`RwLock`-Interieurmutation. services werden unter dem Config-Schreiblock
**vor** der Snapshot-Publikation reconciled, damit ein Step nie neue Config
mit alter MCP-/Gate-Runtime sieht.

Ein Tool-Call, der unmittelbar vor dem Swap die alte Allowlist passiert hat,
kann auf dem zurückgezogenen Server-`Arc` noch zu Ende laufen (er war zum
Zeitpunkt der Autorisierung erlaubt); neue Calls sehen immer den neuen Stand.

`Agent::run_turn_inner` baut Prompt, Tool-Katalog und Berechtigungen nicht
mehr einmal pro Turn, sondern über `context_for_step` **vor jedem Model-Step**
aus aktuellem Snapshot + MCP-Manager + Tool-Policy neu; der Call-Gate prüft
weiterhin live an der Dispatch-Stelle. Das ist bewusst *kein* Delta-/Manifest-
Protokoll: Phase 2 (#97) behandelt Quellen-Hashes, Deltas und
Kontext-Updates. Audit `config.reload` und Event `config.reloaded` tragen nur
Generation, Key-Namen und Outcome.

Bewusst ausgeschlossen: `webfetch`, `websearch` und `generate_image` gibt es nicht. Die VM erreicht kein Netz direkt; mit `sandbox.allowNetwork` kann nur `shell` HTTP-Werkzeuge nutzen, und auch dann gibt es keinen dedizierten Fetch-Tool und keine Bildgenerierung. Benutzerkonfigurierbare MCP-Server bleiben ausgeschlossen; MCP bleibt eine Admin-Entscheidung außerhalb der per-User-Sandbox. Worktrees und `session.move` bleiben ausgeschlossen, weil die Workspace-Bindung an UID und Inode eine Session an genau ein Verzeichnis koppelt. (Carve-out #103, Owner-Entscheid 2026-12-17: user-eigene **Web**-MCP-Server sind owner-implizit automatisch aktiv und benötigen keine Tool-Genehmigung; operator-geführte Server und die Admin-Grenze bleiben unverändert. Diese Aussage beschreibt weiterhin Code Mode und Operator-Server.) Ein Browser-Namespace bleibt ausgeschlossen, weil der Server keine Browser-Automatisierung betreibt; #90 liefert nur die Sandbox-/Profilgrundlage (§4.6). Attachments und References bleiben ausgeschlossen, weil Nachrichten nur Text und getippte UI-Blöcke tragen.

## 7. HTTP und Streaming

- `POST /api/sessions/:id/messages` antwortet mit `text/event-stream`. Ereignisse: `user`, `step`, `assistant`, `tool_call`, `tool_result`, `note`, `goal` (Automatische Verifikation des Goal-Plugins nach dem Turn), `done`, `error`. Die After-Turn-Hooks laufen vor dem genau einmal ausgelieferten terminalen `done`, damit ein Client, der bei `done` stoppt, die Goal-Aktualisierung schon gesehen hat. Persistierte Tool-Messages tragen das Ergebnis als `ok`-Flag (#74, additiv; `null`-artig abwesend bei Nicht-Tool-Zeilen und Altbestand), sodass Konsumenten Erfolg/Fehler direkt lesen statt aus dem Inhalt zu raten.
- `POST /api/sessions/:id/command` ist der getrennte Slash-Command-Weg (Owner-only, gleiche Auth/Rate-Limit/Audit, gleiches SSE-Framing, kein Session-Lock und kein Modellaufruf). Ereignisse: `note`, `goal`, `done`. Clients erkennen ein getrimmtes führendes `/` selbst; `//text` ist der Escape für einen wörtlichen Schrägstrich. Unbekannte Commands antworten `400` mit der Liste. `/goal` ist ein Command des eingebetteten Goal-Plugins und setzt ein Session-Ziel; `verified` schreibt nur der Server nach einem erfolgreichen Sandbox-Lauf des Verifikationsbefehls, ein Fehlschlag pausiert. Nach jedem erfolgreich beendeten Turn prüft das Goal-Plugin ein aktives Goal automatisch (grün oder pausiert); der Agent hat kein Goal-Tool und keine HTTP-Credentials. `GET /api/sessions/:id` liefert den Goal-Zustand mit (owner-only aus dem Plugin-View; für geteilte Leser bleibt genau das `goal`-Feld kompatibel).
- Ein schlanker HTTP/1.1-Server auf `std::net::TcpListener` (Thread pro Verbindung, maximal 512 gleichzeitig). Requests sind auf 32 KiB Header und 1 MiB Body begrenzt; chunked Request-Bodies werden mit `411` abgelehnt.
- `GET /api/audit?limit=` liefert die letzten Audit-Einträge und ist Admins vorbehalten (sonst `403`).
- `POST /api/admin/config/reload` (Admin-only, #97 Phase 1) lädt die `0600`-Config fail-closed neu: `200` mit `{generation, changedKeys, outcome:"applied"}` bei Hot-Änderungen (`mcp`, `models`, `toolGates`, `users`), `409` mit `changedKeys` bei Restart-Only-Änderungen, `400` bei ungültiger Datei — nie mit Werten, Pfaden oder Secrets. Audit `config.reload` und Event `config.reloaded` tragen nur Generation, Keys und Outcome. Details in §6.3.
- `GET /api/models` (authentifiziert) liefert den sanitisierten Modellkatalog `{data:[{id,label,providerId,providerName,contextLimit?,default}], default}` — ohne Schlüssel oder Base-URLs; Einträge mit nicht leerem `allowedUsers` erscheinen nur für die genannten Benutzer.
- `GET /api/me` enthält zusätzlich `providers: {models:[{id,label,kind,hasApiKey,configured,default,contextLimit?}], decision?, opencode?}` (nach `allowedUsers` gefiltert, OpenCode-Erreichbarkeit aus dem Cache, kein Netzwerk). Kind `opencode` ist ein explizit konfigurierter `opencode serve`-Connector (Server-API, #50; ACP vertagt, CLI ungenutzt — Details und Vertrauensgrenzen in `docs/opencode-connector.md`).
- Admin-only Provider-Laufzeitkonfiguration (#60): `GET /api/admin/providers/status` (probt OpenCode aktiv, 2 s Cap), `PUT /api/admin/providers/{modelId}/key` (strikt `{"apiKey"}`, ≤4096, ohne Steuerzeichen; 10/min/User; atomares `0600`-Write-through in die Config-Datei + Live-Apply ohne Neustart), `DELETE .../key` (explizit `""` → `configured:false`, Turns liefern die NoProvider-Anleitung). Nicht-Admins erhalten überall `403`; Schlüssel erscheinen nie in Antworten, Logs oder Audit-Zeilen (nur `provider.key_set`/`provider.key_clear` mit Modell-ID). Env-verwaltete Legacy-Schlüssel und fehlender Config-Pfad antworten `409`. Onboarding ist API-Key-only (kein OAuth). Details: `docs/providers.md`.
- `GET /api/events` (authentifiziert, SSE) ist der owner-geroutete globale Event-Bus (`?since=`/`Last-Event-ID`-Replay aus dem Ring, `resync_required` bei Lücke, Heartbeat alle 15 s, 30 Verbindungen/Minute/User, max. 8 gleichzeitig pro Owner, Events nur mit IDs/Rollen/Status). Details in `docs/events.md`.
- Fehlerantworten (#72): stabiles `_tag` neben dem HTTP-Status, zentrale Abbildung `tag_for_status` (`src/http_io.rs`), die `429`-/`Retry-After`-Antworten und der gedrosselte Audit-Write in `src/http_io_ratelimit.rs`, Katalog in `docs/errors.md` — Clients keyen auf Status+`_tag`, nie auf Message-Text. Deaktivierte Automationen antworten `403` mit `AutomationsDisabled` (≠ Authz-`ForbiddenError`).
- Admin-only API-erstellte MCP-Server (#62): `POST /api/mcp/servers` (nur Admins, sonst `403`; Rate-Limit 10/min/User → `429` mit `Retry-After`; striktes Body-Schema mit `transport: "url"` — `stdio` ist ein festes `400`, weil ein HTTP-Request kein lokales Binary wählen darf; `https` überall, `http` nur Loopback/LAN, nie URL-Credentials), `POST …/{name}/test` (Handshake auf wegwerfbarer Verbindung ohne Zustandsänderung zu connected/toggled/backoff, sanitisierter Status + Toolnamen), `POST …/{name}/reconnect` (echter Handshake-Retry; HTTP 401/403 beim Verbinden setzt den Inventar-Status `needs_auth`, Erfolg löscht ihn), `DELETE …/{name}` (nur mit `managedBy: "api"` markierte Server, Operator-Server → `409 server is operator-managed`, unbekannt → `404`). Das Credential wird einmalig akzeptiert, atomar in die `0600`-Config geschrieben (wie #60, unbekannte Felder bleiben), nie zurückgegeben/geloggt/auditiert (Audit: `mcp.server.create|test|reconnect|delete` nur mit Name); ein erstellter Server startet runtime-disabled, wird in `mcp.agents.general` eingetragen und erscheint sofort im #58-Inventar. Details: `docs/mcp-admin.md`.
- User-eigene MCP-Server (#103): `POST/GET /api/mcp/user-servers`, `PATCH/DELETE …/{name}`, `PUT …/{name}/credential` und `POST …/{name}/test|reconnect|stop` für **jeden** authentifizierten Benutzer, strikt owner-scoped (der Owner ist der authentifizierte Name, kein Body-Feld). Fremde Namen sind uniform `404` wie unbekannte; Operator-Namenskollision `409`; ungültige Namen und verbotene Body-Felder (`command`/`args`/`env`/stdio/`principalSecret`/`permission`/`sandbox*`/`managedBy`/Dateipfade) feste `400` ohne Echo. URLs durchlaufen `mcp_egress::validate_url` beim Schreiben und erneut beim Verbinden; Credentials sind write-only (`PUT …/credential`) und erscheinen nie in Antwort, Audit, Event, Log oder DB-Klartext. Kill-Switch `mcp.userServers.enabled: false` → festes `403 UserServersDisabled` auf jeder Route und keine Angebote; 10/min-Buckets für Create/Credential/Probe → `429` mit `Retry-After`. Jeder persistierte Write ruft `App::reconcile_user_servers()`; Audit `mcp.user_server.*` und Event `mcp.user_server` tragen nur Name/Aktion/Status. Details: `docs/mcp-admin.md`.
- `queue.maxDepthPerSession` (Default 10, 1..=100) begrenzt die per-Session-Prompt-Queue (#57): `POST /api/sessions/:id/messages` mit `queue:true` oder `delivery:"queue"` antwortet bei aktiver Reservierung `202 {id,status,position}` (ohne Flag unverändert `409`); Überlauf `409 queue is full`. `GET .../inbox` (Owner-only: fremd `404`, lesend `403`) listet pending älteste zuerst, `DELETE .../inbox/:entryId` bricht ab (unbekannt/erledigt `404`). Zustellung gemergt mit der Automation-Inbox (`created_at`, dann Automation vor User-Queue, dann ID) an Run-/Step-Grenzen und auf dem Erfolgspfad vor `done`, je Eintrag genau einmal; Interrupt **behält** Einträge (nächster Run drainiert). `providers`/`models`/`providers.decision` erweitern die Provider-Konfiguration, `provider` bleibt exklusiv und rückwärtskompatibel (Env-Overrides nur dort).
- Kontext und Kompaktierung (#54): `GET /api/sessions/:id/context` (lesbar wie die Session) liefert in einem Read `{usage (Consumer-Form `{input,output,reasoning,cache:{read,write}}`, nur berichtete Felder, oder null), streaming (= active), sessionId, active, model, contextLimit?, compaction?{id,uptoMessageId,createdAt}}` (Zusatzfelder additiv). `POST .../compact` (Owner-only; strikter Body `reason?` ≤500, `idempotencyKey?` ≤200) hält die Session-Reservierung, fasst provider-sichtbare Messages älter als die neuesten `historyMessages` (mind. 2) mit einem oder mehreren Provider-Calls (effektives Session-Modell; Input pro Call ≤100k Zeichen, vorheriges Summary bei Folgechunks eingeschlossen) in ein versiegeltes Summary (≤16 KiB) zusammen; erst nach vollständiger Verarbeitung wird der neue Watermark gespeichert; Originale bleiben unverändert, spätere Turns sehen Summary + Rows mit `id > upto_message_id`. Idempotenz-Key wiederholt die vorhandene Records (`200`, kein Call), Busy antwortet `409 Conflict`, nichts zu kompaktieren `400`. Erfolg antwortet `{status:"compacted", id, summary, sessionId, uptoMessageId, createdAt}` (Summary nur an den Owner dieser Route, nie in Events/Audit/Logs), Fehler `{status:"conflict"|"nothing_to_compact"|"error", error}`. Command-/Note-/Draft-Rows sind provider-unsichtbar und werden nicht zusammengefasst. Goals und Automation-Inbox überleben (eigene Rows), Subagenten kompaktieren je Session-ID unabhängig. Audit `session.compact` nur mit Session-/Compaction-ID.
- Fork/Pin/Archiv (#55): `POST /api/sessions/:id/fork {"beforeMessageId":N}` (Integer oder String-ID, strikt, Owner-only) kopiert in einer Transaktion alle Messages mit `id < N` in eine neue eigene Session (`fork_of`/`fork_before_message_id`, additiv als `branchOf`/`branchBefore` in jeder Session-Payload exponiert, Titel + ` (fork)`, kein `parent_id`, Agent/Modell der Quelle), frisch für den Owner verschlüsselt; die Quelle wird nie verändert, Subagenten-Kinder bleiben auf die Quelle gerichtet und werden nicht kopiert/umgehängt. Unbekannte Boundary `400`. `pinned`/`archived` sind per PATCH neben `title`/`model`/`mcpServers`/`systemPrompt` setzbar (strikte Bool-Typen, unbekannte Keys `400`, leerer Body weiter `title is required`; `POST /api/sessions` und PATCH sind pro Benutzer jeweils auf 30/min begrenzt, Fork auf 10/min, `429` mit `Retry-After`); der Fork behält auch den Session-Prompt, aber frisch versiegelt; `session.updated` nennt Feldnamen plus die neuen Werte der geänderten Felder (`title`/`model`/`pinned`/`archived`, #73; `mcpServers` seit #106, siehe MCP-Abschnitt; `systemPrompt` seit #108 nur als Feldname, nie mit Inhalt). `GET /api/sessions?archived=true|false` filtert (absent = alle lesbaren, ungültig = `400`); Archivierte bleiben per ID adressierbar.
- Session-Pause (#65, `src/pause_http.rs`, Details `docs/session-pause.md`): `POST /api/sessions/:id/pause|resume` (Owner-only: fremd/unbekannt `404`, lesender Nicht-Owner `403`; strikter leerer Body, unbekannte Felder `400`; idempotent ohne doppeltes Audit/Event) persistiert `sessions.paused_at` und exponiert in jeder Session-Payload `paused`/`pausedAt`. Pause signalisiert nach dem Persistieren nur das Cancel-Flag der eigenen Session — der aktive Main-Turn endet als `run.interrupted`, Subagenten-Kinder/Schedules bleiben unberührt. Im Pausenzustand antworten `POST .../messages` (auch `queue:true`) und `POST .../command` mit `409 {"_tag":"Conflict","message":"session is paused"}` vor Body-Validierung/Queue/Audit; Automation-Inbox und User-Queue werden gehalten (Drain prüft den frischen Zustand) und beim nächsten Run nach Resume genau einmal geliefert. `session.updated` mit `fields:["paused"]` und `paused`-Bool nur bei echtem Wechsel, Audit `session.pause|resume` nur mit Session-ID. Fork einer pausierten Session startet unpausiert; Compaction/Pin/Archiv/Delete unverändert.
- `GET /api/agents` liefert die Agenten-Registry. `POST /api/sessions` akzeptiert `agent`; `GET /api/sessions/:id/children` listet die Subagenten einer Session.
- `GET /api/sessions?search=<text>&parentID=<id>` filtert die für den authentifizierten Benutzer lesbare Menge (Owner plus erlaubte Freigaben); ein fremder oder unbekannter `parentID` liefert eine leere Liste, kein Existenz-Leak.
- Freigabe-Endpunkte (nur Owner): `GET /api/sessions/:id/shares` → `{owner, users, public}`, `POST .../shares` mit `{"username":"bob"}`, `DELETE .../shares/:username` → 204, `PATCH .../shares/public` mit `{"public":true|false}` → dieselbe Form. Bei `enabled: false` liefern alle vier `403`, bei `allowPublic: false` der Public-Toggle `403` — auch wenn die Session nicht existiert. Auditiert werden nur `share.grant`, `share.revoke`, `share.public_on/off` mit Actor, Session-ID und Ziel, nie Inhalte. `GET /api/me` liefert `sharing: {enabled, allowPublic, targets}` (Usernamen, ohne den eigenen) für die UI.
- `POST /api/sessions/:id/interrupt` setzt nach der Ownership-Prüfung (404 bei fremder ID) dasselbe Cancel-Flag wie ein Client-Disconnect; der laufende Tool-Prozess wird samt Prozessgruppe beendet und die Reservierung freigegeben. In-Process-Kind-Sessions aus `task` registrieren dasselbe Flag unter ihrer eigenen Session-ID, sodass auch `interrupt(childId)` wirkt.
- Die SSE-Ereignisse umfassen zusätzlich `subagent` (Start, Schritt, Tool, Ergebnis, Ende).
- `web.corsOrigins` erlaubt exakt genannte Browser-Origins für den Rune-Web-Client; `OPTIONS`-Preflight wird vor der Authentifizierung beantwortet, ohne CORS-Header bleiben Browser-Aufrufe von anderen Origins blockiert.
- Sicherheits-Header: `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, CSP ohne externe Quellen.
- Die Web-UI ist eine einzelne HTML-Seite ohne Build-Schritt und ohne externe Assets; sie wird per `include_str!` in das Binary eingebettet.

## 8. Betrieb und Vertrieb

- **Docker:** ein Image, ein Volume `/data`, Standardport 8787. Erster Start legt mit `HANS_ADMIN_PASSWORD` die Admin-Konfiguration an; ohne Passwort startet der Container nicht. Das Image setzt `sandbox.runtime=landlock` und startet bei fehlender Kernel-Unterstützung nicht.
- **Standalone:** ein einziges `hans`-Binary im Tarball; es ist gleichzeitig der Sandbox-Helper. Kein Node, kein C-Helper, keine separaten Dateien. Build auf Debian bookworm (glibc 2.36).
- **Rootless/UID:** Der Supervisor läuft im Container als root, damit der Helper jedes Kommando auf eine eigene UID setzen kann. Kommandos selbst laufen unprivilegiert. Rootless Docker bzw. User-Namespace-Remapping hält Container-Root vom Host fern. Mit `--user 1000` entfällt die UID-Trennung; Landlock und Seccomp bleiben aktiv.
- **TLS:** Endet an einem Reverse Proxy; das Cookie wird bei `X-Forwarded-Proto: https` mit `Secure` gesetzt.
- **Auto-Update:** `hans update check` liest den Release-Feed; `hans update apply --yes` prüft SHA-256 und optional eine Ed25519-Signatur und tauscht das Binary atomar aus. Updates zeigen ausschließlich auf Hans-Releases.
- **Kompatibilität:** v0.1.0-Konfigurationen, Hashes, Cookies und DBs werden akzeptiert; `sandbox.helper` wird ignoriert.
- **Downgrade von v0.9.x auf v0.8.x:** datensicher (Extra-Tabellen/-Spalten werden ignoriert, explizite Spaltenlisten), aber still fail-open — jedes v0.9-Gate entfällt: MCP-Per-Tool-Policy (`mcp_tools` ignoriert, blockierte Tools aufrufbar), `sessions.paused_at` ignoriert (pausierte Sessions laufen), `providers`/`models`-only-Config löst zu `NoProvider` auf, `decide`-Automationen errorn als unbekannte Action. Caveats: `docs/releases/v0.9.0.md`.

## 9. Testmatrix (v0.3.0)

Automatisiert in `src/**` (Unit-Tests) und `tests/`:

| Test | Erwartung | Datei |
|---|---|---|
| scrypt-Hash, Cookie-Signatur, Basic-Parsing | korrekt/abweisend | `src/auth.rs` |
| Konfigurationsdefaults und ungültige Werte | validiert | `src/config.rs` |
| Fremde Session lesen/schreiben/löschen | `404`, kein Inhalt | `src/db.rs`, `tests/http_api.rs` |
| SQLite-Abfragen und UID-Vergabe | benutzergebunden, stabil, eindeutig | `src/db.rs` |
| Pfad-Escape (`..`, absolut) | verweigert | `src/sandbox.rs` |
| Eigener Workspace lesen/schreiben | erlaubt | `tests/http_api.rs` |
| Fremder Workspace, relativ und absolut | `EACCES`/kein Inhalt | `tests/isolation.rs` |
| Symlink in fremden Workspace | `EACCES` | `tests/isolation.rs` |
| `/etc/hostname`, `/proc`, Schreiben nach `/tmp` | `EACCES` | `tests/isolation.rs` |
| Netzwerk-Socket (`AF_INET`) | `AF_UNIX` immer erlaubt; `AF_INET` mit `sandbox.allowNetwork` (Code-Default seit 2026-12-17 `true`, explizites `false` blockiert), Download über Loopback geprüft; user-MCP-Egress ist separat SSRF-gehärtet | `tests/isolation.rs`, `src/mcp_egress.rs` |
| Timeout und Cancel | Prozessgruppe beendet, Code 124/130 | `tests/isolation.rs` |
| Zwei Benutzer über HTTP | getrennte Listen, getrennte Workspaces | `tests/http_api.rs` |
| Code Mode | Ergebnis, Host-Funktionen, Busy-Loop-Stop | `src/codemode.rs`, `tests/http_api.rs` |
| Code-Mode-Parität | 12 Globals, Owner-Scope, `plan`, Tiefenlimit, Abbruch, `ToolError` | `tests/codemode_parity.rs` |
| UID-Trennung | Prozess und Dateien unter UID 20000 (nur root) | `tests/isolation.rs` |
| Verschlüsselung at rest | Klartext nicht in der DB, falscher Schlüssel/Benutzer scheitert | `src/db.rs`, `tests/features.rs` |
| Schlüsselrotation | alle Zeilen re-verschlüsselt, alter Schlüssel scheitert, Config aktualisiert | `src/db.rs`, `tests/cli_features.rs` |
| Rate-Limits | 429 + `Retry-After`, Tool-Limit als Fehlerergebnis | `tests/features.rs`, `src/ratelimit.rs` |
| Audit-Log | Admin liest, Nicht-Admin 403, keine Nachrichteninhalte | `src/db.rs`, `tests/features.rs` |
| SSO-Header (#33) | nur von vertrauenswürdiger Gegenstelle; mehrere konfigurierbare Namen, aber genau ein Name genau einmal; Doppel/Zwei-Aliase → `401` auch mit gültigem Basic; `sso.header` weiterhin gültig, beides zusammen = Config-Fehler; unbekannte Principals standardmäßig `401`, nur mit `autoCreateUsers: true` angelegt | `src/sso.rs`, `tests/sso_headers.rs`, `tests/features.rs`, `tests/user_admin.rs` |
| User-Provisionierung (#131) | Create ist idempotent per `externalId`; Disable sperrt Basic, SSO und bestehende Cookies sofort und pausiert Hintergrundarbeit; Delete entfernt Account und kaskadiert Sessions/DB/Daten; Restdaten blockieren Namens-Wiederverwendung; Operator-MCP-Policy wird übergeben; letzter Admin geschützt; Nicht-Admin `403`, fremdes/unbekanntes Ziel `404`; Audit ohne Secrets | `tests/user_admin.rs`, `tests/user_admin_hardening.rs`, `src/config/tests.rs`, `src/user_wipe.rs`, `src/mcp_operator_handover.rs` |
| cgroup-Limits | `memory.max`/`pids.max` geschrieben, fehlende Datei schlägt fehl | `src/cgroup.rs` |
| Update-Kanal | Feed, SHA-256, Ed25519, Tarball-Extraktion, atomarer Tausch | `src/update.rs` |
| Workspace-Bindung | UID-/Inode-Wechsel verweigert, Rebind löscht Bindung | `src/db.rs`, `tests/cli_features.rs` |
| Agenten | Registry, `plan` ohne Schreibrechte, API-Validierung | `src/agents.rs`, `tests/features.rs` |
| Subagenten | `task` erzeugt Kind-Session, Antwort, Tiefenlimit, direkte Nachricht | `src/agent.rs`, `tests/features.rs` |
| Migration v0.3→v0.4 | alte Sessions lesen als `general`, `parent_id` NULL | `src/db.rs` |
| Clients | TUI-Helfer (SSE, Baum, Auth), Rune-Runtime-Elementbaum | `clients/tui/test`, `clients/desktop-rune` |
| MCP | Namens-Parsing, Ergebnis-Flattening, Schema, Allowlist, stdio-Ende-zu-Ende mit `hans mcp-echo`; sandboxierte stdio-Pools pro `(server, session_id)` inkl. Fail-closed/Idle/Admin-Stop | `src/mcp.rs`, `src/mcp/server.rs`, `src/sandbox/spawn.rs`, `tests/features.rs`, `tests/mcp_sandbox.rs` |
| User-MCP (#103) | Zwei Owner mit gleichem Namen bleiben getrennt (owner-kodierte Tool-IDs), fremder Name = unbekannt; Operator-Namen beidseitig reserviert; versiegelte AAD-Werte + Rekey/Wipe; nur öffentliches HTTPS mit IP-Pinning, keine Redirects/Proxy-Env, Body-Cap; Registrierung normalisiert Operator-Felder, Kill-Switch stoppt Verbindungen, Reconcile gewinnt; HTTP-Fläche: strikte Bodies ohne Prozess-/Policy-Felder, write-only Credential ohne Leak in Antwort/Audit/Event/DB, `429`+`Retry-After`, `403` Kill-Switch, `404` fremd, `409` Kollision, Delete stoppt Runtime und stale `mcpServers` bleiben fail-closed | `src/user_mcp_store.rs`, `src/mcp_egress.rs`, `src/mcp/user_servers.rs`, `src/user_mcp_http.rs`, `src/user_mcp_http_tests.rs`, `src/mcp/user_servers_tests.rs`, `src/mcp_egress_tests.rs`, `src/config/tests.rs` |
| MCP-Proposals (#93) | Vorschlag schreibt nichts und zeigt nur IDs/Feldnamen/Status (kein URL/Credential); Owner-Isolation mit uniform `404`; Approve wendet exakt einmal an und ist idempotent; Hash-Mismatch `409`, Ablauf `410`, Deny No-op; `plan` bekommt das Tool nicht; Rate-Limits greifen; Audit/Event ohne Werte; Operator- und User-Ziel schreiben über die bestehenden Pfade | `src/mcp_proposals.rs`, `src/mcp_proposals_tests.rs`, `src/mcp_proposal_tool.rs`, `src/mcp_proposal_http.rs`, `src/mcp_proposal_tests.rs`, `src/mcp_admin.rs` |
| OpenCode-Parität (#19) | glob/grep-Treffer und Pfad-Escapes, `replaceAll`, `workdir`/Timeout, `plan`-Ablehnung, owner-scoped Suche/Interrupt/Rename | `tests/tools_parity.rs`, `tests/tools_parity_api.rs` |
| Geteilte Ordner (#29) | Share lesbar/schreibbar per `shell`, Geschwister und Symlink-Escape verweigert, fremder Workspace weiterhin privat, Helper lehnt `dataDir`/Symlink/fehlende Pfade ab, Datei-Tools ohne impliziten Zugriff | `src/config.rs`, `tests/isolation.rs`, `tests/tools_parity.rs` |
| Browser-Sandbox-Profil (#90/#105) | Strikte `browser`-Config (Keys/Typen/Bereiche, Engine/Server-Paarung, Binary-/SocketDir-Pfade, Secret-/Proxy-Env abgelehnt); Helper `--browser` fail-closed (uid 0/nicht-root/Pfade/Symlinks/Env); `allowNetwork=false`/`local`/Nicht-root/fehlender UID-Resolver ohne Spawn; persistentes Per-User-Profil mit einem Prozess pro Benutzer, Serialisierung, Disk-Cap, Idle-Reap ohne Datenverlust, Session-Löschung ohne Profilverlust, Owner-Delete, User-Wipe; Root-Test mit echtem Landlock/seccomp/UID-Drop, Profil `0700`, Elternverzeichnis `0710`/GID `999`, Env-Scrub, kein TCP-Listener, AF_UNIX-Socket | `src/config_browser.rs`, `src/browser_sandbox_tests.rs`, `tests/browser_sandbox.rs`, `tests/isolation.rs::browser_profile_isolation` |
| Owner-visible Frames/Actions/Takeover (#92) | Owner-exklusive Routen `GET .../browser/frames/:frameID`, `POST .../browser/actions`, `GET/PATCH .../browser/control`; AEAD-Artefakte mit TTL/Caps/Cascade/Rekey, Scrub/FPS-Cap, Action-Whitelist und Konflikt-Lease mit 30-s-Gnade; Fake-CDP-Tests ohne echten Browser/Netz | `src/browser/{artifacts,control,actions,frames,frame_config}.rs`, `src/browser_http.rs`, `tests/browser_streaming.rs`, `ui-blocks/src/browser.rs` |
| Headless-Browser-Tools (#91/#88) | Gemeinsame strikte Schemas/URL-Policy/Cap/Scrub/Untrusted-Formatierung und feste Fehler; explizites `tabID`, Isolation pro `(user, session)`, Gates (disable/`allowNetwork`/Rolle/`plan`/halluzinierte Namen), Prewarm/Idle-Reap/Concurrency-Caps; CDP-Fake-Server über AF_UNIX, HTTP-MCP-Fake mit signierten Principal-Headers, kein echter Browser/Node/Netz in CI | `src/browser/{tools,config,cdp,manager,engine}.rs`, `tests/browser_engine.rs`, `tests/browser_mcp.rs`, `tests/tear_pbt.rs` |


Zusätzlich manuell validiert: Docker-Image (Default-Root-Supervisor mit UID-Trennung und `--user 1000`), Helper-Probe im Container, Landlock außerhalb des Workspace (`EACCES`), Code Mode über die HTTP-API.

## 10. Umsetzungsstand und Restpunkte

Umgesetzt in v0.3.0: Verschlüsselung at rest mit Rotation, SSO-Adapter, Update-Kanal mit Prüfsumme und optionaler Signatur, Per-User-cgroup-Limits, Workspace-Bindungshärtung, Rate-Limiting und Audit-Log.

Umgesetzt in v0.4.0: benannte Agenten mit Tool-Policy, Subagenten als Kind-Sessions mit Tiefenlimit und direkter Kommunikation, Agenten-/Subagenten-Darstellung in der Web-UI, OpenTUI-Client, Rune-Desktop-Client und MCP-Anbindung (stdio und HTTP/SSE). Issue #19 ergänzt `glob`, `grep`, `edit_file.replaceAll`, `shell.workdir`/`timeout`, `rename_session` sowie die owner-scoped Suche und den Interrupt-Endpunkt, ohne die Sandbox- oder MCP-Grenze zu ändern. Issue #30 ergänzt fail-closed `sharing` mit Leserechten pro Session; alle Schreibpfade und die Sandbox-Grenze bleiben owner-scoped. Issue #33 ergänzt mehrere konfigurierbare SSO-Header-Namen: genau ein konfigurierter Name darf genau einmal auftreten, jede Mehrdeutigkeit wird vor dem Credential-Fallback abgewiesen. Issue #39 ergänzt Rollenberechtigungen für MCP (auch HTTP-URL-Server) und schützt die Konfigurationsdatei gegen Auslesen über API oder Sandbox.

Weiterhin offen:

- Native OIDC-Validierung im Server selbst; der aktuelle Adapter setzt einen vertrauenswürdigen Reverse Proxy voraus.
- Signierte Releases sind vorbereitet (Ed25519-Prüfung), aber der Release-Workflow signiert nur, wenn `HANS_SIGNING_KEY` als CI-Secret gesetzt ist.
- CPU-Quoten (`cpu.max`) und ein per-User-Disk-Quota; aktuell werden nur Memory und Prozesszahl begrenzt.
- Key-Rotation ist eine Offline-CLI-Operation; eine Rotation im laufenden Betrieb mit Key-IDs ist nicht implementiert.
- Rate-Limiter und Audit-Log liegen im Prozess bzw. in SQLite; für mehrere Instanzen wäre ein shared Backend nötig.
- Verschlüsselung schützt die DB-Datei, nicht den entschlüsselten Speicher oder Backups, die der Operator außerhalb von Hans anlegt.

## 11. Automations (Welle 11, #43)

**Komponenten.** `src/config.rs` parst den fail-closed Block `automations`
(Default `enabled: false`); `src/cron.rs` enthält den Fünf-Feld-Cron-Parser,
UTC-/Fixed-Offset- und IANA-Zeitzonen (DST-aware über `chrono-tz`, #81) sowie
den RFC3339-Zeitstempel-Parser;
`src/automation_store.rs` besitzt Schema, owner-scoped Queries, CAS-Reservierung
mit Claim-Token, Settlement und Inbox; `src/automations.rs` enthält Validierung, Scheduler,
Actions und Slash-Kommando (Prompt-Zustellung in `src/automations_prompt.rs`, die
Notify-Regel als Leaf in `src/automation_notify.rs`); `src/automation_http.rs` die
Routen (inkl. metadata-only Notification-Receipt); Trigger schließen jetzt zusätzlich
`event` ein (`src/cron.rs`: MCP-Push-Events von HTTP-Servern, siehe
`docs/mcp-events.md`; `src/mcp_event_store.rs`, `src/automation_events.rs`,
`src/mcp_http.rs`), Actions bleiben `prompt`/`code`/`shell`/`decide` (`shell` nie für
Event-Trigger, auch nicht per `runNow` auf gespeicherte Zeilen; bei `decide`
übersteuert die `notify`-Regel des laufenden Branches die der Action). `src/db.rs`
bekommt nur einen Schema-Aufruf und die nullable Spalte `messages.metadata`;
`src/http.rs` nur Dispatch-Arme (Automationen und der metadata-only Notification-Receipt). Die Testlast liegt in
`src/automation_tests.rs`, `tests/automations_runtime.rs` und
`tests/automations_http.rs`.

**Datenfluss.** Ein Tick liest fällige IDs
(`status='active' AND claim IS NULL AND next_due_at<=now AND
(retry_at IS NULL OR retry_at<=now)`) und reserviert jede Zeile mit
`UPDATE … WHERE id=? AND username=? AND status='active' AND claim IS NULL AND
run_count=? AND next_due_at=?`, das einen frischen Claim-Token und ein
`lease_until` setzt; die Lease deckt die maximale Action-Dauer inklusive
Eskalation ab (`provider.timeoutMs * maxSteps * (maxSubagentDepth + 1)`, maximum
mit den Code-/Shell-Budgets, plus 60 s Marge, saturierend und hart auf 24 h
gekappt), damit ein laufender Turn seinen Claim bis zum `settle` behält. Nur bei
`changes()==1` wird die Zeile erneut gelesen, mit dem Owner-Key entschlüsselt
und die Action ausgeführt. `settle()` schreibt nur bei unveränderter `run_count`,
aktivem Status und übereinstimmendem Claim; abgelaufene Claim-Leases werden am
Anfang jedes Ticks freigegeben und der Slot dann einmal nachgeholt. Der Scheduler
wartet auf einen `Condvar`-Doorbell der `AutomationRuntime`-Instanz
(create/resume/runNow über dieselbe Instanz) und sonst höchstens `tickSecs`
bzw. 30 s; der Shutdown-Wecker in `main.rs` unterbricht den Schlaf.

**Actions.** `code` läuft in einer eigenen psychoscript-`Runtime` ohne Session,
ohne Provider und ohne die fünf Session-Hooks. Globals sind genau die sieben
Sandbox-Tools plus `state`, `now`, `runs`, `args`; jeder Tool-Call zählt in den
bestehenden `tools:<user>`-Bucket und läuft als Owner-UID durch
`tools::execute_tool_value`. Das Ergebnis `send:{prompt}` stellt eine Nachricht
in die Inbox der erzeugenden Session, `send:{prompt,to:{subagent}}` startet
genau ein stummes Kind über `Agent::automation_subagent` (mit `can_spawn` und
Tiefenlimit). `prompt` stellt nur in die Inbox zu (die optionale `notify`-Regel kann für `new-thread` pro Lauf eine frische Owner-Session als Ziel anlegen); `shell` führt den
einmal autorisierten Fixbefehl aus und speichert die gekürzte Ausgabe
verschlüsselt in `last_output`.

**Zustellung.** `session_inbox` nutzt die deterministische ID
`msg_aut_<id>_<run>`; `INSERT OR IGNORE` und eine transaktionale
`pending → delivered`-Reservierung verhindern Duplikate. `Agent::run`, jede Step-Grenze und der Erfolgspfad vor `done` rufen den gemergten Drain (`agent_helpers.rs`): Automation-Pending und User-Queue (#57) werden nach `created_at` (Tie-Break: Automation vor User-Queue, dann ID) je Eintrag atomar beansprucht; jede Zustellung wird als `role:"user"` gespeichert (`metadata.automation` nur für Automation) und in den aktiven SSE-Stream gespiegelt.
`GET /api/sessions/:id` meldet `pendingAutomations` nur für den Owner. Für eine
gerade nicht verbundene Session gibt es in v1 keinen Push-Kanal — die Nachricht
erscheint beim nächsten Turn oder beim nächsten Detail-Refresh.

**Run-Historie (#61).** Jeder beanspruchte Lauf schreibt genau eine Zeile in
`automation_runs` (`UNIQUE(username, automation_id, run_index)`; der
`run_index` ist die beim Reservieren inkrementierte `run_count`):
Trigger-Art (`event` bei Event-Dispatch bzw. Event-Trigger, sonst bei
`runNow` `manual`, sonst der gespeicherte `at`/`every`/`cron`-Typ), Action-Typ
(`prompt`/`code`/`shell`/`decide`), Start/Ende (Dauer ableitbar), Outcome
(`done` erfolgreich ausgeführt, `skipped` abgelaufen oder Owner/Session
verschwunden, `retry` fehlerhaft mit `retry_at`-Backoff inklusive
Tool-Rate-Limits, `failed` nur für die Lease-Expiry-Settlement) sowie
gekappte Output-/Error-Previews (Cap 32 KiB, vor dem Sealing mit dem
Owner-Key gekürzt; abwesende Preview bleibt `NULL`). `prompt`- und
`send.prompt`-Zustellungen speichern zusätzlich die deterministische
Message-ID `msg_aut_<id>_<run>`. Ein vor dem Claim abgewiesener Lauf
(deaktiviert, `runNow`-Rate-Limit, bereits laufend) beansprucht keinen
`run_index` und hinterlässt keine Zeile. Stürzt ein Runner mid-execute ab,
schreibt der Scheduler bei der Lease-Übernahme am Tick-Anfang exakt einmal
eine `failed`-Zeile mit Lease-Expiry-Fehler für den beanspruchten
`run_index` (Trigger-Art dort aus dem gespeicherten Trigger abgeleitet, da
die Herkunft beim Reservieren nicht persistiert wird) und gibt den Slot
anschließend wie bisher zum einmaligen Nachholen frei; doppelte
Übernahmen sind per Unique-Constraint No-ops. `GET
/api/automations/:id/runs?limit=N` (Owner, neueste zuerst, Default 20, Cap
100, ungültiges/`<=0`-Limit `400`, fremde ID `404`) liefert
`{id, automationId, run, trigger, action, startedAt, finishedAt,
durationMs, outcome, output, error, messageId}` entschlüsselt;
`GET /api/automations/:id` behält seine Last-Run-Felder unverändert;
`PATCH /api/automations/:id` aktualisiert `name`, `trigger`, `action`, `tz`,
`expires` und `args` partiell (Owner-gescoped, fremde ID `404`, ungültige
Felder `400`; nur ein geänderter Trigger setzt den nächsten Lauf und die
MCP-Event-Subscription in einer Transaktion neu).
Retention: `automations.historyMaxPerAutomation` (Default 100, 1..1000)
behaltet je Automation die neuesten N Zeilen; das Pruning nach dem Insert
löscht nur Historienzeilen und nie die Zähler der Automation. Löschen einer
Automation entfernt ihre Historie in derselben Transaktion. Jeder neue
Lauf publiziert `automation.run.finished` auf dem globalen Event-Bus —
nur IDs und Metadaten, nie Output-/Error-Text.

**Grenzen.** MCP-Push-Events sind auf aktivierte Automations, HTTP-Server (sandboxierte stdio-Server bieten keine Push-Events),
64 gleichzeitige Listener und 256 pending Events je Automation begrenzt
(siehe `docs/mcp-events.md`); Cron-Slots in IANA-Zeitzonen werden lokal
aufgelöst (DST-Lücken übersprungen, mehrdeutige Zeiten deterministisch) und
erst dann nach UTC umgerechnet, kein Leader-Lease (der Claim-Token pro Lauf genügt), keine Automation-Tools in
der VM, kein interaktives Permission-Ask zur Laufzeit, keine sichtbaren
Transkript-Badges in den Clients. Downgrade/Rollback (Code vor #48 auf einer
DB mit Event-Tabellen): die Tabellen bleiben ungenutzt liegen; beim nächsten
Start mit Event-Code löscht der Orphan-Sweep Zeilen ohne passende Automation.

## 12. Session-gebundene Client-Attachments (#89)

**Scope.** Reine In-Memory-Control-Plane für künftige sichtbare Browser-Panes/Remote-Aktionen (#90–#92): keine Browser-, CDP- oder Frame-Bytes, keine DB-Tabelle, keine Änderung an der per-User-Sandbox. `App.attachments: Arc<AttachmentRegistry>` hält den Zustand nur im Prozess; ein Neustart verliert alle Attachments. Der strikte Config-Block `attachments` kennt genau `idleTtlSeconds` (Default 300, Bereich 1..=3600); unbekannte Keys, falsche Typen und Werte außerhalb des Bereichs verhindern den Start (`src/config_attachments.rs`).

**Schlüssel und Lebenszyklus.** Pro `(owner, session_id, surface)` gibt es höchstens einen Controller plus bis zu vier Viewer (`role` im Attach-Body, Default `controller`; Caps: 4 Viewer pro Schlüssel, 128 Attachments pro Owner; kein globaler Cap). `POST /api/sessions/:id/attachments` (Owner-only; fremde Session-IDs `404`, lesbare Grantee/Public-Empfänger `403`) validiert strikt `surface` (`[A-Za-z0-9._-]{1,64}`), `version` (Integer 1..=100) und das Pflichtfeld `capabilities` (JSON-Objekt/-Array; wird nur serverseitig gehalten und nie gelistet); der rohe Request-Body ist auf 4 KiB begrenzt (inkl. Capabilities), und Token-/Request-IDs sind CSPRNG-Zufalls-IDs (`att_…`/`atr_…`, 96 Bit), keine Zähler. Antwort ist `{attachmentID, seq, role}` (bei `surface: browser` zusätzlich `protocol`). Ein erneutes Controller-Attach für denselben Schlüssel ersetzt den alten Controller (netto null für die Caps), lässt dessen ausstehende Requests scheitern und emittiert `attachment.replaced`; Viewer ersetzen niemanden und erhalten nie Commands. das alte Token kann weder Command abholen noch Result posten und kehrt nie automatisch zurück. `GET .../attachments` liefert nur `{surface, id, role, connected, lastSeen}`. `DELETE .../attachments/:id` detacht explizit; das Token ist danach ungültig. Idle-TTL läuft lazy bei jeder Registry-Operation und zusätzlich über einen leichten Reaper in `serve_listener` (alle ~200 ms), damit `attachment.detached` (Grund `idle`) auch ohne Folge-Request erscheint. `AttachmentRegistry::disconnect` markiert ein Attachment als getrennt, lässt Pending-Requests sofort mit festem Fehler scheitern und entfernt es nach `DISCONNECT_GRACE_MS` (10 s) mit `attachment.detached` (Grund `disconnected`). Ein Peer-Verlust wird serverseitig erkannt, wenn das Schreiben einer Long-Poll- (`204`/Command) oder Result-Antwort auf den geschlossenen Client-Socket fehlschlägt; der Handler ruft dann `disconnect` auf. Ein Disconnect beweist nie, dass eine Aktion nicht lief.

**Commands/Results.** `GET .../attachments/:id/command` long-pollt (Default 10 s, optional `timeoutMs` bis max. 25 s) und liefert genau einmal `{requestID, tool, args}` (FIFO, maximal 16 undelivered + delivered-awaiting-result Pending-Commands pro Attachment) oder `204`. `POST .../attachments/:id/result` akzeptiert strikt `{requestID, ok, result|error}` (roher Request-Body ≤64 KiB, vor dem Parsen geprüft) nur für das aktive, verbundene Token und genau einmal; falsche/abgelaufene/bereits beantwortete Request-IDs und alte Tokens antworten `404`. Timeout, Detach, Replace, Disconnect und TTL entfernen Pending-Einträge; es gibt kein Replay. `AttachmentRegistry::request` wartet mit Aufrufer-Timeout auf genau ein Result; Args sind auf 16 KiB begrenzt.

**Tool-Routing.** Die sichtbare Browser-Surface verlangt ein aktives, verbundenes Attachment desselben Owners und derselben Session für die Frame-*Produktion* (`frames.rs`) sowie die Action-/Control-Routen (`browser_http`); fehlt es, scheitert der Aufruf mit festem Fehler. Frame-`GET` liefert nur bereits erzeugte, owner-gebundene Artefakte. Headless `browser_*`-Agenten-Tools (Automationen, Subagenten, die nie einen Client haben) benötigen kein Attachment; die #92-Control (Owner-Takeover) bleibt davon unabhängig wirksam und blockiert Agenten weiterhin bei `control=owner`. Andere Tools bleiben unverändert. #90/#91/#92 bauen darauf auf.

**Events/Audit/Privacy.** Der Event-Bus publiziert nur `attachment.attached|replaced|detached|control` mit IDs/Status/Surface/Reason bzw. `requestId`; niemals Argumente, Tool-Ergebnisse, Capabilities, URLs oder Credentials. `attachment.control` kündigt nur eine Request-ID an. Audit-Zeilen (`attachment.attach|detach`) tragen nur Session-/Attachment-IDs. Args/Results/Capabilities werden weder in SQLite noch in Audit/Logs/Events geschrieben; `GET /api/events` bleibt owner-geroutet mit Ring 2048 und 8-KiB-Payload-Cap.
