# Retention: research, decision proposals, contract draft (#76)

Status: **refinement delivered, implementation pending maintainer
decision.** This document is the Vertiefungs-Artefakt: verified
current state, measured baseline, evidence for the open questions,
a strict config-parser specification, per-level eligibility
matrices, and a concrete recommendation per decision. No deletion
behaviour ships with it — Ebene 1–3 below are proposals until the
maintainer answers D1–D7. The one piece of working code is the
measurement tool (`hans doctor` storage report, read-only).

## Verified current state

Hans never deletes automatically (except the existing automation
history/mcp-event caps). `hans doctor` now reports, read-only:
DB/WAL bytes, `page_count`/`freelist_count`, row counts for 17
tables, Ebene-1 candidate counts at a fixed 14-day prototype
threshold, orphan counts (inbox/automations without a session,
sessions of config-removed users), archived-session count/age and
`hans.json.bak-*` count. It opens the DB read-only (never
`Store::open`, so no schema/draft-sweep side effects against a
running server) and never affects the doctor exit code.

Baseline measurement (fresh `hans init` DB, 2026-12-15): the empty
schema alone is 311,296 bytes / 76 pages — i.e. most of a young
installation's size is growth, not schema. No production operator
DB was available in the working environment, so period calibration
(D1) still needs one `hans doctor` run on a real installation;
the report prints exactly the numbers to calibrate by.

## Evidence for the open decisions

- **D2 (is "archived" visible everywhere?): No.** The API supports
  it (`GET /api/sessions?archived=true|false`, unarchive via PATCH),
  but no client (web UI, TUI, Rune web/desktop) references archived
  sessions outside vendored `node_modules`. Shipping archived-only
  session deletion now would delete sessions users cannot see or
  rescue in their client. **Proposal: Ebene 2 stays blocked until
  every shipped client lists archived sessions and offers
  unarchive; the same UI surface must announce that archived
  sessions may be retention-deleted.**
- **D3 (are answered gate rows read later?): No, not after the
  turn.** `list_pending_permissions` filters `status='pending'`
  (`src/gate_store.rs`); the standing-rule derivation reads one
  request's detail at approval time inside the asking turn
  (`src/gate_store.rs` "standing" helper), and status pollers only
  follow the live request id. Answered/expired rows are unread once
  the turn that created them ends. **Proposal: Ebene 1 may delete
  finished gate rows with `answered_at`/`expires_at` older than the
  disposable period; 14–30 days is ample because the only reader is
  the turn that is already over.**
- **D4 (draft lifecycle): turn-local.** `assistant_draft` rows are
  created per streaming turn (`src/agent_stream.rs`) and deleted on
  every stream-end path (`delete_message` on completion, error and
  disconnect); survivors are exactly crashed/killed turns, also
  swept at `Store::open`. A live draft is therefore always younger
  than its turn. **Proposal: an in-server Ebene-1 sweep may delete
  drafts older than 24 h; an offline/CLI prune must never delete
  drafts at all (dry-run/report only), because it cannot know live
  turns of a running server.**
- **D5 (consent/defaults): split by data class.** Ebene 1 rows are
  redundant copies (delivered queue prompts duplicate the persisted
  user message; delivered inbox, answered gates, handled handoffs,
  superseded compactions, stale drafts) — losing them loses no user
  content. **Proposal: Ebene 1 default ON only for those classes,
  pending never touched. Ebene 2 (real sessions) and Ebene 3
  (audit_log) default OFF, operator opt-in; Ebene 2 strictly
  archived-only — never CLI-delete non-archived sessions, because
  archive is the visible grace act (once D2 is fixed).**
- **D6 (backups):** operator-owned (`docs/privacy.md`: backups
  outside Hans are the operator's). **Proposal: document the
  reference expectation explicitly — a backup taken before a
  retention delete resurrects the data on restore; retention is
  disk hygiene, not guaranteed erasure (WAL pre-checkpoint,
  client caches, share recipients' copies and provider-side
  prompts also persist). Copy the honesty boundary into the
  config docs and doctor output.**
- **D1 (calibration):** run `hans doctor` on the target
  installation; pick periods from `candidates14d.archivedSessions`/
  `oldestArchivedUpdatedAt` and table growth, not from guesses.
- **D7:** this file is the Ablauf contract draft; privacy entries
  added alongside (see `docs/privacy.md`, retention paragraph).

## Proposed strict config spec (not yet parsed — proposal)

```json
"retention": {
  "disposable": { "enabled": true,  "days": 14 },
  "sessions":   { "enabled": false, "archivedDays": 90, "maxPerDay": 10 },
  "auditLog":   { "enabled": false, "days": 0 }
}
```

Parser rules (same strictness as `storage`/`automations`): unknown
keys anywhere under `retention` are a startup error; `enabled`
must be boolean; `disposable.days` integer 1..=3650 (0 only allowed
when `enabled:false`); `sessions.archivedDays` 1..=3650 when
enabled, `maxPerDay` 1..=1000 when enabled; `auditLog.days`
1..=3650 when enabled. Wrong types fail closed at startup. Any
`*Days: 0` paired with `enabled:true` is rejected rather than
meaning "delete everything".

## Eligibility matrices (proposal)

Ebene 1 (disposable, batched, `PRUNE_BATCH`-style caps, never
pending rows): `session_queue` delivered/cancelled older than
period (by `created_at`; queue rows carry no delivered-at column —
adding one is in the phase-1 scope); `session_inbox` delivered
older than period, plus orphaned rows whose session no longer
exists (pending orphans are unreachable by construction);
`permission_requests`/`question_forms` finished (answered/expired)
older than period by `answered_at`/`expires_at`; `handoff_items`
handled older than period by `handled_at`; `session_compactions`
all but the newest per session (any age — superseded rows are
unread except idempotency replay of the latest, which the newest
row preserves); `assistant_draft` older than 24 h (in-server sweep
only). Orphaned automations (target session gone): terminal-pause
once instead of hourly retry; terminal automations older than the
period are deleted so the per-user quota frees up.

Ebene 2 (sessions, default OFF, D2-blocked): delete a whole
session tree in one `BEGIN IMMEDIATE` transaction (blocker recheck
+ delete + payload-free prune audit row) only when every node is
archived longer than `archivedDays` (needs new `archived_at`,
backfilled from `updated_at`), unpinned, without shares/
`shared_public`, not paused, no active/paused goal (encrypted
goal JSON decrypted per candidate; undecryptable = skip,
fail-closed), no pending queue/inbox/gates/handoffs, no active
automations (incl. claim/retry-pause), owner still configured.
Activity = `MAX(messages.created_at)` over the tree, not
`sessions.updated_at` (rename/pin also bump it). Daily cap
`maxPerDay`; below-cap leftovers wait for the next run.

Ebene 3 (audit_log, default OFF, phase-3 CLI only): one
transaction drops the append-only triggers, batch-deletes, restores
the triggers exactly, writes one tombstone row (cutoff, count);
0600 export to an operator path beforehand. Re-evaluate after the
orphan-retry fix — source-side audit growth may already be
acceptable.

Cross-cutting proposals: `secure_delete=ON` in `Store::open` (new
deletes zero freelist pages); no VACUUM in-process — offline only
(`hans prune` after server stop, incl. `wal_checkpoint(TRUNCATE)`);
no soft-delete state machine; workspace files are user files, not
chat retention; no FK retrofit on `fork_of`; `sandbox_uids` never
auto-pruned (UID-reuse hazard).

## Phased recommendation

1. **Phase 1 (proposed next):** doctor report (delivered here) ·
   `secure_delete=ON` · Ebene-1 sweep (default ON per D5 proposal,
   in-server tick independent of `automations.enabled`) ·
   orphan-automation terminal pause · `archived_at` data model
   (column + backfill, no deletion) · strict `retention` config
   parser per spec above.
2. **Phase 2:** clients surface archived sessions (D2) → Ebene 2
   + `hans prune --dry-run/--apply` → offline checkpoint/VACUUM.
3. **Phase 3:** audit_log CLI truncation · user-removal/wipe path ·
   workspace disk quota as separate operator topic.
