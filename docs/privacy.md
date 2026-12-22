# Privatsphäre der Benutzerdaten

Stand: 2026-12-16. Hans ist ein zentraler Server mit mehreren Benutzern. Die
Grenze ist einfach: **alles, was ein Benutzer sieht oder schreibt, gehört nur
diesem Benutzer** — Sessions, Nachrichten, Workspace, Audit-Einträge und
Kind-Sessions eingeschlossen. Der Betreiber administriert den Server; ein
MCP-Server oder ein Tunnel ist kein Benutzer und erhält nie automatisch
Zugriff auf fremde Daten. Zwei ausdrückliche Ausnahmen: `sandbox.sharedFolders`
(#29) ist **für ALLE Sandbox-Benutzer lesbar UND schreibbar**, ohne per-User-
oder Inhaltsrichtlinie; dorthin darf kein Secret, keine DB/Config, kein
`dataDir`, kein privater Workspace und kein fremder Mandant zeigen. `sharing`
(#30) ergänzt **lesende** Freigaben einzelner Sessions an namentlich
konfigurierte Benutzer oder — mit `allowPublic` — an alle authentifizierten
konfigurierten Benutzer; Schreiben, Löschen, Unterbrechen und Re-Sharing
bleiben exklusiv dem Owner.

## Datenfluss

1. Der Client sendet Basic Auth (oder ein signiertes Cookie) an den Server.
   `/api/health` ist der einzige öffentliche Endpunkt
   (`health_is_public_and_everything_else_requires_auth`).
2. Jede Session und Nachricht wird mit dem Benutzernamen gespeichert; Lese-,
   Schreib- und Löschzugriff prüft ihn erneut (`sessions_are_private_to_their_owner`).
3. Titel, der per-Session-System-Prompt (#108) und Inhalte liegen **verschlüsselt** in SQLite. Der Schlüssel ist pro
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
7. Für freigegebene Sessions (#30) entschlüsselt der Server mit `sessions.username`
   (dem Owner), nie mit dem Betrachternamen; Titel und Nachrichten bleiben für
   Empfänger lesbar, während alle Schreibpfade den Owner prüfen. Grants sind
   bei `enabled: false` wirkungslos, aber gespeichert; ein Neustart mit wieder
   aktivierter Konfiguration macht sie erneut wirksam. Der per-Session-
   System-Prompt (#108) reist als normales Session-Feld mit und ist damit für
   lesbare Grantee-/Public-Empfänger sichtbar wie Agent, Modell und Goal
   (bewusste Owner-Entscheidung, #113); `metadata.runPins` wird für Nicht-Owner
   dagegen entfernt.
8. Client-Attachments (#89) sind eine reine In-Memory-Control-Plane, strikt
   an `(Owner, Session, Surface)` gebunden und nur für den Session-Owner
   erreichbar (fremde Session-ID `404`, lesbare Grantee/Public-Empfänger
   `403`). Command-Argumente, Result-Payloads und Capabilities werden weder in
   SQLite noch in Audit-Zeilen, Logs oder Events geschrieben; der Event-Bus
   trägt nur IDs/Status (`attachment.attached|detached|replaced|control`).
   Idle-TTL (`attachments.idleTtlSeconds`, Default 300) und Disconnect-Grace
   entfernen Tokens; Pending-Requests scheitern ohne Replay, alte Tokens nach
   `replaced` kehren nicht zurück.
9. Das Browser-Sandbox-Profil (#90/#105) ist **Secret-Material** und pro
   Benutzer **persistent**: Der Profilordner
   `<sandbox.dataDir>/<username>/browser/profile` ist `0700`, gehört der
   dedizierten Sandbox-UID/GID des Benutzers und wird von allen Sessions
   dieses Benutzers geteilt (genau ein Browserprozess pro Benutzer,
   Zugriffe serialisiert). Er überlebt Idle-TTL, Session-Löschung
   (inklusive Nachfahren), Offline-Retention-Prune archivierter Bäume und
   Server-Shutdown; ein Neustart verwendet ihn weiter. Gelöscht wird er nur
   durch Owner-Löschung (`DELETE /api/sessions/:id/browser/profile`,
   owner-only, fremde Session `404`) oder den Owner-Wipe-Hook
   `App::wipe_user_data` (`remove_user` plus Sandbox-Basisbaum); ein
   User-Entfernen-Endpunkt existiert noch nicht, jeder künftige Pfad MUSS
   `App::wipe_user_data` und `policy_store::wipe_user_policy` aufrufen.
   Ein per-User-Disk-Cap (512 MiB) wird vor jedem Start und erneut durch den
   Idle-Reaper über den gesamten `browser/`-Baum geprüft (alloziierte Blöcke
   inklusive Verzeichnissen, FD-relativer Walk ohne Symlink-Folgen, begrenzt
   durch Tiefen- und Eintrags-Limit); der Reaper misst einen laufenden,
   bereiten Prozess höchstens alle 5 s pro Benutzer und stoppt einen Browser,
   der ihn überschreitet. Ein transienter Walk-Fehler (EMFILE/ENFILE/EIO)
   wird einmal wiederholt, danach schlägt er fail-closed fehl (Prozess
   gestoppt, Daten behalten, Eintrag `failed`). Über-Cap-Daten bleiben
   erhalten; es wird kein Browserprozess darauf gestartet (das
   Profilverzeichnis selbst wird vor der Cap-Prüfung geöffnet, validiert und
   gesichert). Ein laufender Browser kann den Cap zwischen Messungen (der
   Walk läuft höchstens alle 5 s pro Benutzer) weiter überschreiten. Ein Baum
   jenseits des Tiefen-Limits lässt den Start ebenfalls fail-closed
   scheitern; die Fehlermeldung nennt das manuelle Aufräumen des
   Profil-Verzeichnisses. Ein Eintrags-Budget-Fehler ist wiederholbar (jeder
   Lauf entfernt bis zu einem Budget) oder manuell zu räumen. Bei jedem Start
   (idempotent) werden Alt-Verzeichnisse aus dem
   Pre-#105-Session-Layout unter `browser/` symlink-sicher entfernt
   (`profile/` bleibt unberührt); Reste zählen weiter gegen den Cap und
   werden über die Owner-Löschung entfernt (bis zu deren per-Lauf-Grenzen),
   Enumerationsfehler scheitern am Start. Cookies/Logins sind wie Passwörter zu behandeln (keine Saved
   Logins, keine Backups/Exports durch Hans); eine Verschlüsselung at rest
   ist bewusst nicht Teil von #105. Der `--browser`-
   Helper leert die Umgebung auf feste Variablen plus explizit allowlistete
   Nicht-Secrets (`HANS_*`, Provider-Keys, Secret-/Auth-/Session-/Proxy-Namen
   werden schon in der Config und erneut im Helper abgewiesen), setzt
   Landlock nur auf Profil (rw) plus System-Runtime/Binary (ro) — ohne
   Workspace, Shared Folders, `dataDir`, Config, DB, Secrets, `/proc` oder
   `/dev/shm`; `/opt` wird nicht pauschal freigegeben, aber das
   Binary-Verzeichnis selbst (z. B. `/opt/chrome`) ist rekursiv lesbar, und
   die Config-Validierung lehnt `/` sowie jedes Verzeichnis ab, das
   geschützte Pfade enthält — und startet ohne `sandbox.allowNetwork` gar nicht.
   Im Root-Betrieb ist die per-User-Basis root-owned `0710` (Gruppe =
   Benutzer-GID), sodass der Sandbox-Benutzer `browser/` nicht umbenennen oder
   durch einen Symlink ersetzen kann; Profil-Cleanup löscht FD-relativ mit
   `O_NOFOLLOW` und folgt keinen Links. Nur mit `transport: "socket"` gibt
   es einen CDP-Socket `<profile>/cdp.sock` (AF_UNIX, kein TCP-Listener,
   kein Tool-/Session-Pfad); der Default `transport: "pipe"` spricht
   NUL-delimitiertes CDP-JSON über stdin/stdout des Helpers (Chromium fds
   3/4) und erzeugt keinen Socket. Im Socket-Modus verbindet sich der
   Root-Server nur, wenn `lstat` dort einen echten Socket
   der Sandbox-UID sieht (kein Symlink); weil der Pfad zwischen Prüfung und
   `connect` getauscht werden kann, kann ein so ersetzter fremder Socket noch
   kontaktiert werden, aber nach dem Verbinden prüft der Server
   `SO_PEERCRED` gegen dieselbe UID und weist einen fremden Peer ohne ein
   einziges Handshake-Byte ab. Ein `lstat`-Fehler nennt den OS-Grund, nie den
   Pfad. Das gemeinsame `browser/`-Elternverzeichnis ist
   im Root-Betrieb root-owned `0710` mit reservierter Supplementary-GID `999`,
   die nur der Browser-Helper trägt, sodass `shell` es nicht durchqueren und
   sich nicht an den Socket hängen kann. **Restrisiko:** Browser-Prozesse
   desselben Benutzers teilen UID/GID; da pro Benutzer nur ein
   Browserprozess läuft, teilen alle Sessions dieses Benutzers ihn bewusst
   (der Benutzer ist die Vertrauensgrenze), und es gibt keinen
   Same-User-Sibling-Browserprozess mehr. Die Grenze zum `shell`-Pfad
   bleibt das root-owned Elternverzeichnis plus Helper-only-Gruppe
   (Landlock vermittelt `AF_UNIX`-Connect nicht).

 10. Die **Headless-Browser-Tools** (#91/#88) geben Seiteninhalte nur als
    **untrusted data** an das Modell zurück: Ergebnisse werden auf
    `browser.maxTextBytes` begrenzt, konfigurierte Secrets und URL-Keys
    gescrubt und mit einem klaren Daten-/kein-Anweisungen-Prefix versehen.
    Console-/Network-Puffer und Context-State werden nicht separat in SQLite,
    Audit-Log oder Events persistiert, und Fehlermeldungen sind feste Texte
    ohne Seitentext, URL, Tool-Argument oder Backend-Detail. Die
    Tool-Ausgabe selbst wird wie jede andere Tool-Nachricht als `role:"tool"`
    im Chat-Transkript gespeichert; Seiteninhalte und URLs erscheinen also
    dort (und nur dort). Jede Seitenoperation verlangt ein explizites `tabID`, das aus
    dem authentifizierten Principal und der Session-ID abgeleitet wird —
    fremde oder veraltete Tab-IDs werden abgewiesen, `plan` und Rollen ohne
    `browser`-Recht erhalten gar keine Tools. Die Werkzeuge funktionieren ohne
    Attachment (#89); der Owner-Takeover (#92) nutzt dieselbe Engine. Das MCP-Backend
    signiert jeden Call mit `(Benutzer, Session, Tool)` und unterliegt derselben
    Oberfläche und denselben Grenzen.

 11. Der sichtbare Browser (#92) speichert Frames als **owner-gebundene
     AEAD-Chiffre** in `browser_artifacts` (Namespace `browser.frame`, wie
     KV-Werte); Session-FK-Cascade, User-Wipe, TTL und `keys rotate` entfernen
     bzw. rotieren die Zeilen. Vor jeder Kaptaufnahme maskiert ein fester,
     serverseitiger Script Formular-, Select- und Passwortfelder; das Marker-
     Secret erscheint nicht im Bild, in Events, Audit, Logs oder DB-Metadaten.
     `browser.frame`/`browser.control`-Events und Action-Audit enthalten nur
     IDs, Status, Maße und `seq` (≤8 KiB Event-Cap), nie Bytes, URLs oder
     Seitentext. Der Takeover-Lease lebt nur im Prozess und ist pro Session,
     aber die Agent-Sperre gilt owner-weit (ein Browser pro Benutzer):
     Agent/Subagent-Konflikte gelten in allen Sessions des Owners, `plan` und
     Grantee können nicht übernehmen, und nach Disconnect/Replace gilt eine
     30-s-Gnade statt sofortiger stiller Rückgabe. Alle Frames/Aktionen laufen im #90-Profil über die #91-Engine;
     der HTTP-Client erhält keine Roh-CDP-, `evaluate`- oder URL-Operation und
     keinen Token in der Frame-URL (fremd/abgelaufen → einheitlich `404`).

## Test → geschützte Eigenschaft

| Test (Datei) | Geschützte Eigenschaft |
|---|---|
| `tests/http_api.rs::sessions_are_private_to_their_owner` | Ein anderer Benutzer bekommt 404 beim Lesen, Schreiben und Löschen einer fremden Session. |
| `tests/session_prompt.rs::*`, `tests/sharing_http.rs::session_prompt_is_visible_to_grantee_and_public_viewers` | Session-System-Prompt (#108/#113): strikte Typ-/16-KiB-/Kontrollzeichen-Validierung auch am Store, versiegelt at rest und an den Owner gebunden, Rekey und Fork (frisch versiegelt, nicht byte-kopiert), Injektion nach Custom Instructions und vor Goal in jedem Prompt-Modus ohne Tool-Gewinn oder Subagent-Vererbung, metadata-only Events/Audit; lesbare Grantee-/Public-Empfänger sehen ihn wie Agent/Modell/Goal. |
| `tests/sharing_http.rs::named_grant_is_read_only_and_revoke_restores_privacy` | Ein namentlich freigegebener Benutzer sieht Detail, Nachrichten, Kinder, Liste und Suche, darf aber nicht schreiben, umbenennen, löschen oder unterbrechen; nach dem Widerruf ist die Session wieder unsichtbar. |
| `tests/sharing_http.rs::public_sharing_is_for_authenticated_users_and_audited` | `allowPublic` gilt nur für authentifizierte Benutzer (401 ohne Auth), Audit enthält Actor/Session-ID/Ziel, nie Inhalte. |
| `tests/sharing_http.rs::config_gates_fail_closed_on_the_same_database` | Deaktivierte Konfiguration sperrt Freigabe-Endpunkte mit 403 und macht gespeicherte Grants/Public-Flags auf derselben DB wirkungslos; `allowPublic: false` sperrt den Public-Toggle. |
| `tests/sharing_http.rs::share_endpoints_are_owner_only_and_strict` | Falsche Typen, unbekannte Ziele, Self-Shares und Fremde als Grantee werden abgewiesen. |
| `tests/attachment_http.rs::owner_only_foreign_404_grantee_403_and_sanitized_list`, `strict_attach_and_result_bodies`, `command_result_roundtrip_is_bounded_and_events_never_leak_payloads`, `replace_invalidates_old_token_and_pending_request`, `detach_fails_pending_and_old_token_cannot_retry`, `ttl_reaps_pending_request_and_emits_detached`, `disconnect_fails_pending_and_detaches_after_grace`, `attachment_routes_stay_owner_scoped_and_revoke_on_detach`, `config_block_is_strict_and_defaulted` | Attachments (#89) sind owner-/session-/surface-gebunden (fremd `404`, Grantee `403`), sanitized gelistet, strikt begrenzt; Replace/Detach/TTL/Disconnect invalidieren Tokens und Pending-Requests ohne Replay; Events/Listen leaken keine Capabilities/Args/Results/URLs/Credentials; die sichtbaren Browser-Surface-Routen (Frame-Produktion, Actions, Control-Takeover) verlangen ein aktives Attachment desselben Owners/Sessions und fail-closed ohne es, headless `browser_*`-Tools nicht; die Config ist strikt. |
| `src/attachment.rs::replace_invalidates_old_and_fails_pending`, `command_result_roundtrip_at_most_once_and_caps`, `timeout_detach_disconnect_and_old_token_fail_without_replay`, `idle_ttl_expires_lazily_and_attachment_lookup_fails_closed` | Registry-Semantik: genau ein aktives Attachment pro Schlüssel, at-most-once Command/Result, Größen-Caps, Timeout/Disconnect/TTL ohne Replay, feste Attachment-Fehler. |
| `src/config_browser.rs::*`, `tests/browser_sandbox.rs::browser_config_is_strict_and_wired_into_config`, `helper_browser_mode_fails_closed_for_bad_paths_and_env` | Strikte `browser`-Config (unbekannte Keys/Typen/Bereiche, Engine/Server, Binary/SocketDir-Pfade und Überlappungen), Secret-/Proxy-Env-Namen abgelehnt; Helper verweigert uid 0, Nicht-root, Symlink-/Pfad-/Env-Fehler ohne Exec. |
| `src/browser_sandbox_tests.rs::session_id_and_socket_path_are_strictly_derived`, `profile_is_shared_per_user_but_never_across_users`, `disk_cap_refuses_start_and_keeps_data`, `symlink_profile_is_refused_without_touching_target`, `symlink_swapped_browser_parent_is_never_followed`, `stop_kills_whole_browser_process_group_including_children`, `binary_must_be_executable_by_sandbox_uid_and_gid`, `lifecycle_idle_reap_and_delete_cascade`, `concurrency_caps_release_after_stop_and_mark_failed`, `spawn_failure_marks_failed_and_keeps_profile`, `failed_and_unsupported_entries_age_out_after_ttl`, `local_runtime_with_allow_network_false_refuses_without_spawning`, `src/cgroup.rs::browser_group_does_not_overwrite_shell_limits`, `tests/browser_sandbox.rs::http_delete_session_keeps_persistent_browser_profile`, `http_owner_browser_profile_delete_is_owner_scoped_and_symlink_safe`, `browser_profile_gates_fail_closed_without_spawning`, `src/retention_sessions.rs::archived_only_blockers_and_tree_delete`, `src/config_browser.rs::cdp_rejects_shared_and_operator_paths_under_readonly_system_roots` | Profilpfad nur serverseitig als `<user>/browser/profile` (nie aus Session-/Tool-Argument), Symlink-Profil/-Eltern abgewiesen bzw. nie gefolgt, Idle-Reap/Caps/Stop/HTTP-Session-Delete/Retention-Prune behalten persistente Daten (nur Prozessgruppen inkl. Enkel beendet), Owner-Delete-Endpunkt ist owner-scoped und symlink-sicher, User-Wipe löscht, Disk-Cap verweigert Start ohne Datenlöschung, zweite Session teilt Profil/Prozess, fremder User sieht nichts; Binary-Zugriff für Ziel-UID geprüft; `allowNetwork=false`/`local`/Nicht-root ohne Spawn; Read-only-System-Root-Überlappungen bei aktiviertem CDP-Browser abgewiesen; Browser-cgroup überschreibt Shell-Limits nicht. |
| `tests/isolation.rs::browser_profile_isolation` (nur root) | Echte Landlock/seccomp/UID-Drop-Isolation: getrennte UID/GID pro User, root-owned `0710`-Basis (Rename-Versuch abgewiesen), `0700`-Profile, `browser/`-Elternverzeichnis root-owned `0710`/GID `999` (same-UID-Shell ohne Gruppe abgewiesen), kein Zugriff auf existierende Workspace-/Shared-/Config-/DB-/Secret-/fremde-Profil-Dateien (Status `denied`, nicht ENOENT) oder `/proc`, Env-Scrub inkl. Wert-Prüfung ohne Secret-Marker, `HANS_BROWSER_SOCKET` exportiert, kein TCP-Listener, AF_UNIX-CDP-Socket funktioniert, `allowNetwork=false` sperrt `AF_INET`; zweite Session desselben Users teilt Profil/Prozess; Shutdown beendet Prozessgruppen, behält Profile; Owner-Removal löscht sie. |
| `src/browser/tools.rs::*`, `src/browser/config.rs::*`, `tests/browser_engine.rs::*`, `tests/browser_mcp.rs::*`, `tests/tear_pbt.rs::browser_url_policy_is_stable_under_generated_hosts_and_paths`, `websocket_frames_roundtrip_for_generated_payloads`, `src/gates.rs::browser_action_string_exposes_tool_and_target` | Headless-Tools (#91/#88): strikte Schemas/URL-Policy (nur `http`/`https`/`about:blank`, keine Userinfo/`file:`/`javascript:`/`data:`, Final-URL geprüft), Cap/Scrub/Untrusted-Prefix und feste Fehler; explizites `tabID` mit Isolation pro `(user, session)`, fremd/veraltet abgewiesen; Gates (disable/`allowNetwork`/Rolle/`plan`/halluzinierte Namen) und MCP-Server-Validierung; kein Seiteninhalt in DB/Audit/Events/Fehlern; CDP- und HTTP-MCP-Fake-Server ohne echten Browser/Node/Netz. |
| `tests/browser_streaming.rs::frames_are_scrubbed_bounded_and_metadata_only`, `rate_limit_caps_capture_frequency_per_session`, `frame_route_is_owner_only_expiring_and_no_store`, `action_route_is_strict_whitelisted_and_owner_scoped`, `control_route_is_owner_only_and_plan_cannot_take_over`, `takeover_blocks_agents_and_allows_owner_actions`, `takeover_grace_and_stale_attachment_are_enforced`, `src/browser/{artifacts,control,actions,frame_config}::tests::*` | #92: Scrub vor Capture, Byte-/Dimensions-/FPS-Caps, TTL/Caps/FK-Cascade/User-Wipe/Rekey, Chiffre statt Klartext und Wrong-Key-Fehler, einheitliche `404` für fremde/abgelaufene/Grantee-Frames, Action-Whitelist ohne `evaluate`/CDP/URL, exklusiver Lease mit Konflikt, `release`, 30-s-Gnade mit injizierter Uhr, `plan`-Ablehnung und Marker-Secret-Freiheit in Events/Audit/DB/Frames; Fake-CDP über AF_UNIX ohne echten Browser oder TCP. |
| `ui-blocks/src/browser.rs::tests::*` | Geteilte Rune-API-Helper bauen nur tokenfreie Frame-Pfade und strikte Action-/Control-Bodies und parsen metadaten-only Events; keine Image-Bytes oder Secrets im Wire-Helper. |
| `src/config.rs::sharing_defaults_and_gate_fail_closed`, `sharing_rejects_bad_types_and_duplicate_targets` | Default aus; `allowPublic` braucht `enabled`; `allowedUsers` verlangt Strings, existierende und eindeutige Benutzernamen. |
| `src/db.rs::shared_sessions_are_readable_by_grantees_and_public_viewers` | Lesbare Menge = Owner/Grant/Public (inkl. Kind-Sessions); Entschlüsselung mit Owner-Key; Laufzeit-Flags schalten Rows wirkungslos. |
| `src/db.rs::deleting_a_session_cascades_its_shares` | FK `ON DELETE CASCADE` entfernt alle Grants einer gelöschten Session. |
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
| `src/function_tests.rs::function_secrets_are_bound_to_the_owner_key`, `owner_scope_hides_foreign_rows`, `list_returns_metadata_without_source` | Funktions-Quelltext ist mit dem Owner-Key verschlüsselt und AEAD-an den Benutzernamen gebunden; fremde IDs/Namen sind unsichtbar, Listen enthalten keinen Quelltext. |
| `tests/functions_http.rs::disabled_feature_has_no_api`, `functions_are_owner_scoped_and_list_hides_the_source`, `chat_code_tool_fails_closed_when_functions_are_disabled` | `functions.enabled=false` sperrt API und Chat-Globals fail-closed (403 bzw. ToolError); fremde Funktions-IDs liefern 404. |
| `tests/functions_runtime.rs::stored_functions_run_at_depth_zero_without_function_globals`, `automation_invoke_fails_closed_when_functions_are_disabled` | Gespeicherte Funktionen erhalten keine `invoke_function`/`save_function`-Globals (Tiefe 0) und laufen nur mit den sieben Sandbox-Globals; Automations erben das Deaktiviert-Gate. |
| `src/kv_tests.rs::values_are_sealed_and_bound_to_owner_and_namespace`, `rekey_rotates_kv_values`, `limits_and_validation_are_hard_errors`, `tests/kv_storage.rs::http_global_cleanup_is_owner_scoped_and_value_free`, `chat_code_tool_global_works_automation_scope_fails_closed`, `automation_delete_cascades_only_its_namespace` | KV-Werte sind AEAD an Owner+Namespace gebunden (kopierte/umbenannte Zeilen entschlüsseln nicht), Rotensatz/ Rohdaten ohne Marker; fremde Keys sind unsichtbar (404), HTTP-Listen/Audit ohne Werte; Chat-`storage_get` ohne Automation-Kontext fail-closed; Automations-Löschen kaskadiert nur in den eigenen Namespace. |
| `tests/mcp_inventory.rs::inventory_is_sanitized_and_permission_shaped_per_caller`, `toggles_are_admin_only_audited_and_hide_tools_from_new_turns` | MCP-Inventar ohne Command/Args/Env/URL (Marker-Test), Permission-Minimalansicht, Admin-only-Toggles, Audit nur `name:action`, Tools nach Disconnect in der nächsten Turn nicht aufrufbar. |
| `tests/mcp_sandbox.rs::sandboxed_stdio_is_per_session_with_env_allowlist_and_workspace_confinement`, `sandboxed_pool_manual_stop_and_idle_reap_target_one_entry`, `sandbox_allow_network_is_a_per_server_opt_in`, `sandboxed_stdio_fails_closed_when_confinement_is_unavailable`, `sandbox_unavailable_inventory_and_admin_stop_route` | Sandboxierte stdio-MCP-Server (#77): getrennte Prozesse/UID/Workspaces pro Session, `sandboxEnv`-Allowlist und keine geerbten Secrets, Workspace-Boundary, fail-closed `sandbox-unavailable` ohne Markerleck, Idle-/Manual-Stop pro Pool-Eintrag; Admin-Stop identifiziert Username/Session. |
| `tests/workspaces.rs::jobs_are_owner_scoped_and_update_live`, `automation_run_registers_a_job` | Jobs sind owner-scoped, live (running → finished), Labels ohne Prompt-Inhalte; Automation-Läufe registrieren genau einen Job. |
| `tests/workspaces.rs::worktree_create_list_remove_round_trip` | Worktree-Roundtrip im Temp-Repo: Branch-Validierung, Dirty-Refusal (409) und Force-Pfad, Haupt-Workspace/Traversal/Unbekannt als 400/400/404, Nicht-Repo als 400. |
| `tests/workspaces.rs::search_covers_workspace_and_own_chats_only` | Suche trifft nur eigene Workspace-Dateien und eigene Chats; Symlink-Escape, Binär- und >256-KiB-Dateien werden übersprungen, fremde Chats nie gefunden. |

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

**Restrisiko Client-Attachments (#89):** Die Control-Plane ist absichtlich
nicht persistent und enthält keine Browser-/Frame-Daten. Ein Prozess-Neustart
verliert alle Attachments; Idle-TTL/Disconnect-Grace sind In-Memory-Zeitregeln.
Argumente und Resultate liegen während eines Requests kurz im Speicher des
Servers (nie in DB/Audit/Events) und können in Backups/Prozessdumps des
Operators auftauchen. Ein Disconnect, Timeout oder Detach beweist nicht, dass
eine Client-Aktion nicht ausgeführt wurde; deswegen gibt es kein Replay und
alte Tokens werden ungültig. Die sichtbaren Browser-Surface-Routen
(Frame-Produktion, Actions, Control-Takeover) verlangen ein aktives Attachment
desselben Owners und derselben Session und werden ohne es mit festem Fehler
abgewiesen; headless `browser_*`-Tools (Automationen, Subagenten) benötigen
kein Attachment.

**Restrisiko Browser-Sandbox-Profil (#90):** `sandbox.allowNetwork` bleibt
eine Familien-Entscheidung des Seccomp-Filters, auch für künftige
Browser-Prozesse: Bei `true` sind Loopback, RFC1918-, Link-Local- und
Cloud-Metadata-Endpunkte erreichbar; es gibt keine Ziel-/Port-/URL-Prüfung,
keine Allowlist, keinen Proxy, keine TLS-Inspektion und keine per-User-
Network-Namespaces. Bei `false` startet kein Browser-Prozess. Der `local`-
Modus und Nicht-root-Supervisoren ohne UID-Drop werden nicht als Fallback
genutzt; Landlock ABI < 4 oder fehlender Helper sind fail-closed
(`unsupported`). Profile sind `0700`/dedizierte UID. Da pro Benutzer genau
ein Browserprozess läuft (#105), teilen alle Sessions dieses Benutzers ihn
bewusst; der Benutzer ist die Vertrauensgrenze, und es gibt keinen
Same-User-Sibling-Browserprozess mehr. Landlock vermittelt
`AF_UNIX`-Connect nicht, DAC-Owner-Rechte gelten für alle Prozesse derselben
UID; die Shell-Isolation hängt daher am root-owned
`browser/`-Elternverzeichnis (`0710`, GID `999`) und daran, dass nur der
Browser-Helper die Supplementary-GID erhält. Das persistente Profil enthält
Credential-Material (Cookies/Logins): Es überlebt Idle-TTL, Session-Löschung,
Retention-Prune und Shutdown, wird durch Owner-Delete/User-Wipe entfernt, ist
pro Benutzer auf 512 MiB begrenzt und bewusst nicht at-rest verschlüsselt
(#105). Hans liefert keine
Browser-Binary und kein Auto-Install; SHA-256/Ed25519-Prüfung und
CVE-Ownership für einen späteren Sidecar sind noch nicht implementiert.
Netzwerk-, Profil- und Cleanup-Vertrag sind in `tests/isolation.rs` (root)
und `tests/browser_sandbox.rs` getestet.

**Restrisiko Session-Sharing (#30):** Eine Freigabe gibt das **vollständige
Transkript** einer Session inklusive Subagenten-Nachrichten frei; es gibt keine
Redaktion einzelner Nachrichten, keine zeitliche Begrenzung und kein
Widerrufs-Abonnement. Empfänger können Inhalte kopieren oder weitergeben, und
der Owner verliert die Kontrolle über bereits gelesene Daten. `enabled`/`allowPublic`
sind Konfigurationswerte und brauchen einen Neustart; deaktivierte Freigaben
bleiben in der Datenbank und werden beim erneuten Aktivieren wieder wirksam.
Öffentlich bedeutet ausschließlich „jeder authentifizierte konfigurierte
Benutzer“ — Hans kennt keine anonymen Freigaben und keine externen Gäste.
Audit und UI zeigen nur Benutzernamen, nie Nachrichteninhalte.

## Was Dritte sehen können

| Instanz | Sieht | Sieht **nicht** |
|---|---|---|
| Browser / Rune-Web | Die Antworten des eigenen Benutzers, Basic-Auth-Header im Speicher | Passwörter anderer Benutzer, fremde Sessions |
| OpenTunnel-Relay (optional, #14) | Verbindungsmetadata wie Zeit und Volumen; TLS-Ciphertext | HTTP-Klartext, Basic Auth, Private Key, Session-Inhalte. TLS terminiert im Hans-Tunnel-Prozess. |
| MCP-Server (Admin-konfiguriert) | Argumente der aufgerufenen Tools des freigegebenen Agenten; sandboxierte stdio-Server sehen nur Workspace/tmp und die per `sandboxEnv` freigegebenen Env-Werte des eigenen Benutzers | Fremde Sessions, Sandbox-Dateien anderer Benutzer — bei trusted stdio/HTTP nur sofern der Betreiber den Helfer nicht ausdrücklich anders konfiguriert |
| MCP-Server (user-eigen, #103) | Argumente der aufgerufenen Tools des Owners; das konfigurierte HTTPS-Ziel sieht Pfad/Query der Owner-URL und ggf. das write-only Credential im Request | Fremde Owner-Server und -Credentials, fremde Sessions, Hans-Config/DB/Secrets; nur öffentliche HTTPS-Ziele (SSRF-gehärtet, IP-gepinnt) |
| Browser-Prozess (#90-Grundlage; #91-Headless-Engine; #105 persistent) | Nur sein eigenes persistentes Per-User-Profil (`HOME`/`TMPDIR`), der gepinnte Binary, System-Runtime read-only und die explizit allowlisteten Env-Namen; mit `sandbox.allowNetwork` zusätzlich Familien-only-Netz (Loopback/RFC1918/Metadata erreichbar); alle Sessions desselben Benutzers teilen bewusst Profil/Prozess (der Benutzer ist die Vertrauensgrenze) | Fremde Benutzer-Profile, Workspaces, `sharedFolders`, Config, DB, Secrets, `/proc`; Pfade unterhalb der schreibgeschützten System-Roots (`/usr`, `/bin`, `/lib*`, `/etc/ssl`, `/etc/fonts`, ...) werden bei aktiviertem CDP-Browser für `sharedFolders`/`dataDir`/DB/Config abgewiesen; ohne `allowNetwork` gar kein Prozessstart |
| Hans-Betreiber | Konfiguration, Audit-Log, Master-Key | Klartext der Nachrichten ohne den jeweiligen Benutzer-Key |

Vertrauenswürdige MCP-Prozesse (stdio ohne `sandbox: true` sowie HTTP)
erben die Server-Umgebung (`HANS_SECRET`, `HANS_API_KEY`,
`HANS_ENCRYPTION_KEY`) und sind deshalb **vollständig vertrauenswürdige
Helfer**; sie sind keine Benutzer-Erweiterung. Ein Betreiber kann einen
stdio-Server stattdessen mit `sandbox: true` explizit sandboxen (#77,
`docs/mcp-sandbox.md`): Das Kind läuft dann über denselben
`hans sandbox-exec`-Helper wie native Tools (Landlock, Seccomp,
dedizierte UID, Prozessgruppe), mit geleerter Umgebung plus fester Allowlist
und ausschließlich den in `sandboxEnv` genannten Werten aus dem Server-`env`;
`HANS_SECRET`/`HANS_API_KEY`/`HANS_ENCRYPTION_KEY` werden nie geerbt. Seine
Dateisicht ist auf den eigenen Workspace und tmp beschränkt (keine
`sharedFolders`), `sandboxAllowNetwork` ist pro Server standardmäßig aus
(AF_UNIX only), und Pool-Einträge sind pro `(server, session_id)` (Fallback
ohne Session: `user:<username>`) getrennt. Ist die Sandbox nicht verfügbar
(`local`, fehlender Helper, UID-/Workspace-Fehler), bleibt der Server
`sandbox-unavailable` ohne Trusted-Fallback; Tools fehlen und Aufrufe
scheitern mit festem Fehler. Inventar/Detail zeigen Status sowie `sandbox`/
`sandboxAllowNetwork`, nie Command, Args, Env-Werte oder URL. Ein Benutzer
kann über den `task`-Aufruf keine höheren Rechte erlangen: `plan` darf keine
Subagenten starten, und jeder Agent behält seine eigene Tool-Policy und
seinen eigenen Benutzernamen.

User-eigene MCP-Server (#103, `docs/mcp-admin.md`) gehören immer genau einem
Benutzer: Die Routen unter `/api/mcp/user-servers` sind für alle
authentifizierten Benutzer offen, aber der Owner ist der authentifizierte
Name, kein Body-Feld; fremde Namen antworten uniform `404` wie unbekannte,
Operator-Namen `409`, und der Kill-Switch `mcp.userServers.enabled` antwortet
ein festes `403`. URL und Credential liegen mit dem Owner-Key versiegelt in
`user_mcp_servers` (AEAD bindet Owner/Name/Feld), Credentials sind write-only
und erscheinen nie in Antworten, Audit-Zeilen (`mcp.user_server.*`, nur Name
plus fixe Statusklasse), Events (`mcp.user_server` mit Aktion/Name/Status),
Logs oder DB-Klartext. Egress ist öffentliches HTTPS mit Auflösung und
IP-Pinning (keine Redirects, keine Proxy-Env, Body-Cap), unabhängig von
`sandbox.allowNetwork`; die 8-Verbindungen-Quote pro Benutzer wird zur
Verbindungszeit durchgesetzt (`user_slots`, inklusive `test`-Probes; eine
freigegebene, gestoppte oder ge-reapte Verbindung gibt ihren Slot wieder frei).

## Automations (Welle 11, #43)

Automations speichern zusätzliche personenbezogene Daten: Name, Trigger,
Action (Prompt-Text, Code-Quelltext oder Fixbefehl), `args`, Zustand, letzte
Ausgabe und die Nachrichten der Session-Inbox. `name`, `action`, `args`,
`state`, `last_output`, Inbox-Text und Inbox-Metadaten werden mit dem
per-Benutzer abgeleiteten Owner-Key verschlüsselt; AEAD-AAD ist der Benutzername.
Eine Zeile, die per SQL in einen anderen Account kopiert wird, lässt sich nicht
mit dessen Schlüssel öffnen. `trigger` (Zeitplan), Zeitstempel, Status und
`last_outcome` bleiben klartextfähig, weil sie keine Nachrichtentexte
enthalten. `hans keys rotate` erfasst die neuen Spalten in derselben
Transaktion wie Sessions und Nachrichten.

Jede Abfrage ist owner-scoped: fremde Automations-IDs liefern `404`, fremde
Session-IDs werden bei der Erzeugung abgelehnt und zur Laufzeit als `skipped`
pausiert. Code- und Shell-Actions laufen unter der festen UID des Owners in
dessen Sandbox; sie können keine fremde UID oder fremden Workspace erreichen.
Code-Programme bekommen keine Automation-Tools, kein `code` und keine
Session-Hooks; `send.to.subagent` erfordert `can_spawn` und genügend Tiefe und
erzeugt genau ein Kind pro Lauf unter demselben Benutzernamen.

Audit-Einträge (`automation.create`, `.run`, `.pause`, `.resume`, `.delete`)
enthalten nur ID, Action-Typ, Status und IP — nie Prompt-Text, Code-Quelltext
oder Inbox-Inhalte. Dasselbe gilt für die Session-Pause (#65): `paused_at`
ist ein Klartext-Zeitstempel ohne Inhalt (kein Rekey nötig), und
`session.pause`/`session.resume`-Audits sowie die `session.updated`-Events
(`fields:["paused"]`) führen nur die Session-ID. Zustellungen werden als `role:"user"` mit
`metadata.automation` im Transkript des Owners gespeichert und damit nicht als
System- oder Assistant-Injektion getarnt. Die Skip-/Retry-Zustände
(`error`, `skipped`) werden ebenfalls verschlüsselt bzw. als Status gespeichert;
nur eine vom System pausierte Job-Zeile (`last_outcome='skipped'`) wird nach
einer Stunde erneut geprüft; eine vom Benutzer pausierte Zeile
(`last_outcome='paused'`) bleibt dauerhaft pausiert.

Run-Historie (#61): Die `automation_runs`-Zeilen speichern je Lauf
Output-/Error-Previews (vor dem Sealing auf 32 KiB gekappt, dieselben
Regeln wie `last_output`/`last_error`); `output_preview` und
`error_preview` werden wie alle Automation-Texte mit dem Owner-Key
verschlüsselt (AEAD-AAD = Benutzername) und von `hans keys rotate` in
derselben Transaktion neu verschlüsselt. Abwesende Previews bleiben
`NULL`. Die API (`GET /api/automations/:id/runs`) ist owner-scoped
(fremde ID → `404`); die Events `automation.run.finished`, `automation.notify` und
`notification.read` auf dem globalen Bus tragen nur IDs/Metadaten, nie
Preview- oder Prompt-Text. Historie ist Owner-Daten,
kein Audit: Die Audit-Zeilen der Läufe bleiben unverändert payload-frei.
Das Löschen einer Automation entfernt ihre Historienzeilen in derselben
Transaktion; die Retention (`automations.historyMaxPerAutomation`,
Default 100) löscht nur die ältesten Historienzeilen, nie Zähler.

Observability (#120): `automation_events` speichert Log-Nachrichten und
Feld-JSON versiegelt (Owner-Key, AEAD-AAD = Benutzername); Event-/Counter-
Namen, Level, Run-Index, Zeitstempel und Counter-Summen sind Metadaten.
`automation_counters` ist ein Aggregat je Name und UTC-Tag, nie eine Zeile
je Inkrement. `hans keys rotate` erfasst beide Spalten in derselben
Transaktion. Die Bus-Events `automation.event`/`automation.counter` tragen
nur IDs, Namen und den aggregierten Counter-Wert - nie Nachricht oder
Feldwerte; Logs gehen nicht auf den Bus. Lesen ist owner-scoped (fremde ID
→ `404`); `GET …/stats` und `…/events` liefern entschlüsselte Werte nur dem
Owner. Das Löschen einer Automation entfernt ihre Observability-Zeilen in
derselben Transaktion, und ein Schreibvorgang prüft die Owner-Zeile in
seiner Transaktion erneut (keine Zeile nach Delete). Das Bus-Event wird
erst nach dem Commit publiziert: Committet ein Delete genau dazwischen,
kann für die gelöschte ID noch genau ein nicht-geheimes, owner-scoped
Event zugestellt werden - die Zeilen sind endgültig, das Event ist
best effort.

Persistierte Funktionen (#44) speichern ihren Quelltext in derselben
Verschlüsselung (Owner-Key, AEAD-AAD = Benutzername); Name, Projekt-Scope,
Zeitstempel und Zähler bleiben Klartext-Kennung ohne Inhalt. Audit-Einträge
(`function.save`, `.delete`) enthalten nur die Funktions-ID, nie den Quelltext,
und Listen liefern Metadaten ohne Source. `hans keys rotate` erfasst die
Funktions-Spalte in derselben Transaktion.

Persistenter KV-Speicher (#67) speichert je Owner strukturierte Werte in
zwei Namespaces (Automation-ID bzw. reserviert `global`; Vertrag
`docs/storage.md`). Werte sind kompaktes JSON und mit dem Owner-Key
versiegelt, AAD `hans1:<username>:<namespace>` — eine Zeile, die zu
einem anderen User oder in einen anderen Namespace kopiert wird,
entschlüsselt nicht. Schlüssel, Namespace, Zeitstempel und die
Klartext-Größe (`value_bytes`, nur Budgetzählung) sind Kennungen; der
Wert selbst steht in keiner Antwort (HTTP-Liste liefert nur Metadaten),
keinem Fehler und keinem Audit-Eintrag (`storage.global.list/delete/
purge` tragen nur Namespace/Key bzw. Zähler). `hans keys rotate`
erfasst die KV-Spalte in derselben Transaktion. Kein TTL, kein
Cross-User-Sharing, keine anonyme KV-API; das Feature ist per
`storage.enabled` fail-closed aus (Default).

Restrisiko: Der entschlüsselte Text liegt während eines Laufs im
Serverprozess; Backups außerhalb von Hans sind wie bisher Sache des Betreibers.

Retention (#76, umgesetzt 2026-12-16): Drei Ebenen, Defaults nach
Entscheidung D5 — Ebene 1 (wegwerfbare Folgerows: alte delivered/
cancelled Queue-Einträge, delivered/orphaned Inbox, beantwortete/
abgelaufene Gates, handled Handoffs, überschüssige Compactions) läuft
standardmäßig stündlich im Server-Tick mit 14-Tage-Frist, unabhängig
von `automations.enabled`; pending Zeilen werden nie nach Frist
gelöscht (nur orphaned Inbox-Zeilen ohne zugehörige Session werden
entfernt). Stale
`assistant_draft` (>24 h) löscht nur der In-Server-Tick, offline/CLI
nie. Ebene 2 (komplette archivierte Session-Bäume) ist Operator-Opt-in
(`retention.sessions.enabled`, Default aus, strikt archived-only mit
Blocker-Recheck, `archived_at`-Frist, täglichem `maxPerDay`-Cap) und
Ebene 3 (`audit_log`-Kürzung) ist CLI-only, Default aus, mit
verpflichtendem 0600-Export vor dem Löschen, wiederhergestellten
Append-only-Triggern und Tombstone-Zeile. `hans prune
[--dry-run|--apply]` führt die Ebenen offline aus; Dry-run ist
read-only, `--apply` löscht nie Drafts. `PRAGMA secure_delete=ON` ist
aktiv. Ehrlichkeitsgrenze (D6, gilt unverändert): Retention ist
Disk-Hygiene, keine garantierte Löschung — Operator-Backups (Sache des
Betreibers), die WAL vor einem Checkpoint, Client-Caches, Kopien bei
Sharing-Empfängern und provider-seitige Prompts bleiben bestehen; ein
Backup-Restore belebt Gelöschtes wieder. `hans doctor` meldet weiterhin
read-only Größen-, Orphan- und Retention-Zahlen, ohne zu löschen;
`src/retention.rs`, `src/retention_sessions.rs`,
`src/retention_audit.rs`, `src/retention_cli.rs` setzen den Vertrag
aus `docs/retention.md` um.
Bei aktiviertem `sandbox.allowNetwork` kann eine Code-/Shell-Action über
`shell` wie jeder andere Tool-Call auf das Netz zugreifen — es gibt keine
Zieladress-Allowlist (siehe `docs/architecture.md`).

## Jobs, Worktrees, Suche und MCP-Inventar (#58/#59)

`GET /api/jobs` liefert nur die eigenen Jobs (Turns, Subagenten, Automations-
und Shell-Läufe) mit Kind, Session-ID, Status und Zeitstempeln; das Label ist
die Agent- bzw. Automation-ID — nie Prompt-, Code- oder Ausgabeinhalte. Eine
fremde Session erscheint nie, auch nicht als Job-Zeile.

Worktrees entstehen ausschließlich unter `<workspace>/.worktrees/` des
Callers und laufen über die Sandbox (`Sandbox::exec` mit der UID des
Benutzers), nie als Host-`git` des Serverprozesses. Branch- und Ref-Namen
werden gegen ein sicheres Zeichenschema geprüft, Ziele kanonisch im
Worktree-Bereich enthalten geprüft; der Haupt-Workspace ist nicht entfernbar,
ein schmutziger Baum braucht explizit `force`. Fehler werden um den
Workspace-Pfad bereinigt, damit keine Host-Pfade nach außen zeigen.

API-erstellte MCP-Server (#62, `docs/mcp-admin.md`): Nur Admins dürfen
Server erstellen, testen, reconnecten und löschen (Nicht-Admins `403`,
unbekannte Namen `404`); ein Credential wird genau einmal akzeptiert,
liegt nur in der `0600`-Configdatei und erscheint nie in Antworten,
Inventar, Audit-Zeilen (`mcp.server.*`, nur der Servername), Logs oder
Fehlern — auch ein Upstream-`401`, dessen Body das Credential echot,
wird auf den festen Code `authentication_failed` abgebildet. Erstellbar
ist nur der HTTP-Transport (`https` überall, `http` nur Loopback/LAN,
nie URL-Credentials); `stdio` bleibt Operator-Datei-only, weil ein
HTTP-Request kein lokales Binary starten darf. Operator-Server sind über
die API read-only (`409` beim Löschen; nur `managedBy: "api"`-Einträge
sind löschbar). Erstellungsversuche laufen durch einen 10/min-Bucket
pro Benutzer.

`POST /api/search` liest nur zwei Quellen des Callers: Dateien im eigenen
Workspace (keine Symlinks, kein `.git`, keine Binärdateien, ≤256 KiB, ≤5000
Dateien) und die eigenen — entschlüsselten — Sessions (≤200 Sessions, ≤500
Nachrichten je Session; `command`/`note`-Zeilen sind keine Chattexte).
`sharedFolders` und fremde Workspaces werden für die Suche nie gelesen, auch
nicht, wenn Datei-Tools sie lesen dürften. Treffer sind relative Pfade bzw.
Session-/Message-IDs mit einem auf 200 Zeichen gekürzten Snippet; die
Antwort enthält nie fremde Inhalte.

Per-Tool-MCP-Steuerung (#63, `docs/mcp-tools.md`): Detail-Route, Refresh-Diff,
Approve/Reset, Enable/Mode-Patch und Run-Endpoint sind Mutationen des
Operator-Zustands und admin-only (Nicht-Admins `403` vor jedem Lookup; Detail
für Nicht-Admins nur mit Allowlist+Permission, sonst uniform `404`).
Beschreibungen und Input-Schemata (live und genehmigt) liegen versiegelt mit
dem Operator-Key (erster Admin der Config) in der DB und sind Teil der
Schlüsselrotation; konfigurierte Secrets (URL/Command/Args/Env/Auth) werden
vor dem Sealing und in jeder Antwort aus Beschreibungen/Schemata/Run-Ergebnissen
ersetzt (`[redacted]`), auch wenn ein Server sie zurückechot. Der Run-Endpoint
ist rate-limitiert (20/min) und auditiert nur Server/Tool/Outcome
(`mcp.tool.run`) — nie Argumente oder Resultate; ein `ask`-Tool ohne explizite
Freigabe antwortet `409` und führt nichts aus. Server-Löschung per API entfernt
Snapshot und Tool-Zustand mit; pending/disabled/blockierte Tools erreichen das
Modell nie und Aufrufe scheitern fail-closed mit festem Fehler.

`GET /api/mcp/servers` ist ein sanitisiertes Runtime-Inventar: Name, Status,
Protokollversion, Events-Fähigkeit, Tool-Namen/-Beschreibungen, `sandbox`/
`sandboxAllowNetwork`, Idle-Timestamps und die konfigurierten Agenten — nie
Command, Args, Env, URL oder Credentials; sandboxierte Server melden
`status: "sandbox-unavailable"` statt Befehls-/Env-Details. Wer
die `permission` eines Servers nicht hat, sieht nur `{name, status:
"permission", protocolVersion: null, eventsCapable: false,
sandbox, sandboxAllowNetwork, tools: [], agents: []}`. Connect/Disconnect (`POST .../connect|disconnect`) ist
admin-only, reiner Runtime-Zustand (Reset beim Neustart, Config auf Disk
unverändert) und wird als `mcp.toggle` mit `name:connect|disconnect`
auditiert — ohne Payloads. Ein disconnectetes Server-Angebot verschwindet
ab der nächsten Turn; ein laufender RPC wartet auf das Verbindungs-Mutex und
endet regulär (dokumentierte Semantik). Der Schlüssel `skills` ist ein
dokumentierter Platzhalter und bis auf Weiteres immer `[]`.

## Custom Instructions &amp; Regeln (#64)

Pro Benutzer und Agent gespeicherte Instructions (≤8000 Zeichen), Custom
Rules (Pattern/Modus/Notiz) und Handoff-Items werden mit dem Owner-Key
verschlüsselt (AEAD-AAD = Benutzername) und in derselben Transaktion wie
Sessions/Nachrichten rotiert (`hans keys rotate`). Jede Abfrage filtert
nach `username`; fremde IDs liefern `404`, nie `403`. Audit-Einträge
(`instructions.update`, `rule.create|update|delete|outcome`,
`handoff.create|handled`) enthalten nur IDs und Outcomes — nie
Instruction-Texte, Rule-Patterns, Notizen oder Handoff-Details; der
`handoff.requested`-Event ist ebenfalls ids-only. Owner-Cleanup entfernt
Instructions, Regeln und Handoffs (`wipe_user_policy`); Session-Löschung
kaskadiert Handoffs. Die `explicitActions`-Marker eines Turns werden
nicht persistiert und sind keine Nachrichteninhalte. Vertragsdetails:
`docs/policy.md`.

| `tests/custom_policy.rs::*` | Instructions erscheinen nur im Prompt des richtigen Agenten/Benutzers; Regeln steuern Gate-Ergebnisse inkl. Spezifität/Tie-Break; Standing-Rule aus einer Freigabe; `plan`/statisches `deny` nicht überschreibbar; versiegelte Ablage, Rotation und Wipe entfernen Marker nicht im Klartext. |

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
