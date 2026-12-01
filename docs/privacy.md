# Privatsphäre der Benutzerdaten

Stand: 2026-11-30. Hans ist ein zentraler Server mit mehreren Benutzern. Die
Grenze ist einfach: **alles, was ein Benutzer sieht oder schreibt, gehört nur
diesem Benutzer** — Sessions, Nachrichten, Workspace, Audit-Einträge und
Kind-Sessions eingeschlossen. Der Betreiber administriert den Server; ein
MCP-Server oder ein Tunnel ist kein Benutzer und erhält nie automatisch
Zugriff auf fremde Daten. Die einzige ausdrückliche Ausnahme ist
`sandbox.sharedFolders` (#29): **jeder konfigurierte Ordner ist für ALLE
Sandbox-Benutzer lesbar UND schreibbar**, ohne per-User- oder Inhaltsrichtlinie.
Dorthin darf kein Secret, keine DB/Config, kein `dataDir`, kein privater
Workspace und kein fremder Mandant zeigen.

## Datenfluss

1. Der Client sendet Basic Auth (oder ein signiertes Cookie) an den Server.
   `/api/health` ist der einzige öffentliche Endpunkt
   (`health_is_public_and_everything_else_requires_auth`).
2. Jede Session und Nachricht wird mit dem Benutzernamen gespeichert; Lese-,
   Schreib- und Löschzugriff prüft ihn erneut (`sessions_are_private_to_their_owner`).
3. Titel und Inhalte liegen **verschlüsselt** in SQLite. Der Schlüssel ist pro
   Benutzer aus dem Master-Key abgeleitet; ein falscher Key oder eine auf einen
   anderen Benutzer umgeschriebene Zeile ist nicht entschlüsselbar
   (`content_is_encrypted_at_rest_and_bound_to_the_owner`).
4. Werkzeuge laufen im per-User-Sandbox-Workspace mit eigener UID und
   Workspace-Bindung. Ein anderer Benutzer kann die Dateien nicht lesen, ein
   Symlink führt nicht aus dem Workspace heraus
   (`users_cannot_read_each_others_workspaces`, `symlinks_cannot_escape_the_workspace`,
   `workspace_bindings_reject_uid_and_inode_changes`).
5. Kind-Sessions (Subagenten) gehören demselben Benutzer wie ihre Eltern und
   werden mit ihnen gelöscht (`deleting_a_parent_removes_its_subagents`).
6. Audit-Einträge enthalten Server, Tool, Dauer und Erfolg — **nie** Payloads.
   Kein Log, kein Test und kein Commit enthält echte Benutzerdaten.

## Test → geschützte Eigenschaft

| Test (Datei) | Geschützte Eigenschaft |
|---|---|
| `tests/http_api.rs::sessions_are_private_to_their_owner` | Ein anderer Benutzer bekommt 404 beim Lesen, Schreiben und Löschen einer fremden Session. |
| `src/db.rs::sessions_and_messages_are_owner_scoped` | Auch direkt am Store sind `list_messages`, `add_message` und `delete_session` an den Benutzer gebunden. |
| `src/db.rs::content_is_encrypted_at_rest_and_bound_to_the_owner` | SQLite enthält nur Chiffre; fremder Key oder umgeschriebener Benutzername scheitert. |
| `tests/cli_features.rs::keys_rotate_reencrypts_the_database_and_updates_the_config` | Rotation verschlüsselt neu, ohne Klartext in der Datenbank zu hinterlassen. |
| `src/auth.rs::cookies_round_trip_and_reject_tampering` | Cookies sind signiert, ablaufbewusst und nicht manipulierbar. |
| `tests/isolation.rs::users_cannot_read_each_others_workspaces` | Workspace-Dateien sind zwischen Benutzern unlesbar. |
| `tests/isolation.rs::uid_isolation_applies_when_root` | Auch als root bleibt die UID-Trennung aktiv. |
| `tests/isolation.rs::symlinks_cannot_escape_the_workspace` | Symlinks dürfen die Workspace-Grenze nicht überschreiten. |
| `src/config.rs::shared_folders_default_empty`, `shared_folders_reject_bad_json_shapes`, `shared_folders_accept_a_canonical_directory`, `shared_folders_reject_unsafe_entries`, `shared_folders_reject_overlaps_and_duplicates` | Der Default ist leer; falsche Typen, relative/traversale/glob/variable Pfade, Symlinks, fehlende Pfade, Dateien, System-Roots, World-Writable sowie Überlappungen mit `db`/`dataDir`/anderen Shares sind harte Fehler. |
| `tests/isolation.rs::shared_folder_is_readable_and_writable_via_shell` | Nur der explizit freigegebene Ordner ist per `shell` lesbar und schreibbar. |
| `tests/isolation.rs::sibling_of_shared_folder_is_denied`, `symlink_escape_from_shared_is_denied` | Geschwisterverzeichnisse und Symlink-Escapes aus dem Share bleiben verweigert. |
| `tests/isolation.rs::shared_folder_does_not_expose_private_workspaces` | Auch mit Shared Folder bleiben fremde private Workspaces unlesbar. |
| `tests/isolation.rs::helper_rejects_shared_data_dir_and_unsafe_paths` | Der Helper lehnt `--shared <dataDir>`, Symlink-, fehlende Pfade und unbekannte Flags fail-closed ab. |
| `tests/tools_parity.rs::shared_folders_are_not_implicitly_exposed_to_file_tools` | Datei-Tools akzeptieren keine absoluten Shared-Pfade; kein impliziter Zugriff. |
| `src/db.rs::workspace_bindings_reject_uid_and_inode_changes` | Umgehung durch UID-/Inode-Wechsel wird erkannt. |
| `src/db.rs::deleting_a_parent_removes_its_subagents` | Cascade-Delete entfernt alle Kind-Sessions und Nachrichten. |
| `tests/features.rs::mcp_tools_are_scoped_to_the_agents_that_may_use_them` | MCP-Tools sind nur für in `mcp.agents` freigegebene Agenten sichtbar; `plan` bleibt read-only. |
| `tests/features.rs::cors_is_opt_in_and_exact` | Nur exakt konfigurierte Origins erhalten CORS-Header; Preflight läuft vor der Auth, keine Wildcards. |
| `clients/tui/test/*.js` | Basic-Auth-Header wird aus Benutzer/Passwort gebaut, Passwort steht nie in einer URL. |
| `clients/web-rune/src/lib.rs` | Der Web-Client entfernt `?password=` aus der Adresse, bevor die App startet. |
| `tests/prompt_injection.rs::injection_text_is_data_and_never_becomes_a_tool_call` | Für jeden Fall aus `tests/fixtures/injections.json`: injizierter Modelltext erzeugt keine Tool-Calls, keine Workspace-Dateien, keine fremden Marker; fremder Nutzer bekommt 404. |
| `tests/prompt_injection.rs::structured_tool_attempts_from_a_fake_model_stay_within_policy` | Auch ein **strukturierter** Tool-Call des Fake-Modells wird von `plan` abgelehnt (Schreibwerkzeuge, `task`, MCP und `ui`). |
| `e2e/tests/injection.spec.js` | Das injizierte Transkript des zweiten Nutzers ist im Browser und über die API unsichtbar. |

Die Negativtests für den Web-Client und den Tunnel laufen ohne echte
Credentials: der Tunnel-Client injiziert einen falschen SDK-Client, der
Web-Client wird gegen den lokalen `hans serve` mit Fake-Provider geprüft.

**Restrisiko geteilte Ordner (#29):** Hans garantiert dort *keine* Vertraulichkeit
zwischen Benutzern. Ein Benutzer kann Dateien eines anderen im selben freigegebenen
Ordner lesen, überschreiben oder löschen; es gibt keine Zuordnung nach User und
keine Prüfung des Inhalts. Die `local`-Laufzeit hat gar keine Kernel-Grenze und
lehnt nicht-leere `sharedFolders` deshalb ab. Bei UID-Trennung setzt Hans keine
ACLs — der Betreiber muss POSIX-ACLs verwalten, damit mehrere UIDs schreiben
können. Die Netzwerk-Isolation aus #27 (`allowNetwork`) bleibt unverändert;
geteilte Ordner öffnen keine Sockets. Das System-Prompt nennt die Freigaben
ausdrücklich beim Namen, statt weiterhin eine rein private Workspace zu behaupten.

## Was Dritte sehen können

| Instanz | Sieht | Sieht **nicht** |
|---|---|---|
| Browser / Rune-Web | Die Antworten des eigenen Benutzers, Basic-Auth-Header im Speicher | Passwörter anderer Benutzer, fremde Sessions |
| OpenTunnel-Relay (optional, #14) | Verbindungsmetadata wie Zeit und Volumen; TLS-Ciphertext | HTTP-Klartext, Basic Auth, Private Key, Session-Inhalte. TLS terminiert im Hans-Tunnel-Prozess. |
| MCP-Server (Admin-konfiguriert) | Argumente der aufgerufenen Tools des freigegebenen Agenten | Fremde Sessions, Sandbox-Dateien anderer Benutzer — sofern der Betreiber den Helfer nicht ausdrücklich anders konfiguriert |
| Hans-Betreiber | Konfiguration, Audit-Log, Master-Key | Klartext der Nachrichten ohne den jeweiligen Benutzer-Key |

MCP-Prozesse erben die Server-Umgebung (`HANS_SECRET`, `HANS_API_KEY`,
`HANS_ENCRYPTION_KEY`) und sind deshalb **vollständig vertrauenswürdige
Helfer**; sie sind keine Benutzer-Erweiterung. Ein Benutzer kann über den
`task`-Aufruf keine höheren Rechte erlangen: `plan` darf keine Subagenten
starten, und jeder Agent behält seine eigene Tool-Policy und seinen eigenen
Benutzernamen.

## Offene Punkte

- `#12`: Browser-/WebGPU-Smoke des Rune-Web-Bundles ist grün
  (`docs/evidence/rune-webgpu-smoke.json`); offen bleiben echte
  Geräte/WebViews und Store-Signierung (#15).
- `#14`: Live-Tunnel-Smoke mit echtem Profil — ohne Credentials nicht ausführbar;
  Mock-Tests und Trust-Boundary-Doku sind vorhanden.
- `#16`: dieser Nachweis; die Tabelle ist der aktuelle Stand, weitere
  Negativtests werden bei neuen Datenpflichten ergänzt.
- `#17`: der Injection-Katalog `tests/fixtures/injections.json` ist offen
  (JSON, Rust + Playwright lesen dieselben Fälle); neue Angriffsformen werden
  dort ergänzt, statt neue Testgerüste zu bauen.
