import { DatabaseSync } from "node:sqlite"
import { chmodSync, mkdirSync } from "node:fs"
import path from "node:path"
import { randomBytes } from "node:crypto"

/**
 * One shared SQLite database for every user. Ownership is a column, not a
 * separate database: queries always filter by username.
 */
export class Store {
  constructor(file) {
    mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 })
    this.db = new DatabaseSync(file)
    try {
      chmodSync(file, 0o600)
    } catch {
      // best effort; the parent directory is 0700 anyway
    }
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA foreign_keys = ON;
      PRAGMA busy_timeout = 5000;
      CREATE TABLE IF NOT EXISTS sessions (
        id TEXT PRIMARY KEY,
        username TEXT NOT NULL,
        title TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS sessions_user_idx ON sessions(username, updated_at DESC);
      CREATE TABLE IF NOT EXISTS messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
        role TEXT NOT NULL,
        content TEXT NOT NULL DEFAULT '',
        tool_calls TEXT,
        tool_call_id TEXT,
        name TEXT,
        created_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS messages_session_idx ON messages(session_id, id);
      CREATE TABLE IF NOT EXISTS sandbox_uids (
        username TEXT PRIMARY KEY,
        uid INTEGER NOT NULL UNIQUE,
        created_at INTEGER NOT NULL
      );
    `)
  }

  createSession(username, title = "") {
    const id = "ses_" + randomBytes(12).toString("hex")
    const now = Date.now()
    this.db
      .prepare("INSERT INTO sessions (id, username, title, created_at, updated_at) VALUES (?, ?, ?, ?, ?)")
      .run(id, username, title.slice(0, 200), now, now)
    return this.getSession(id, username)
  }

  listSessions(username) {
    return this.db
      .prepare("SELECT id, title, created_at, updated_at FROM sessions WHERE username = ? ORDER BY updated_at DESC")
      .all(username)
      .map((row) => ({ ...row }))
  }

  getSession(id, username) {
    const row = this.db
      .prepare("SELECT id, username, title, created_at, updated_at FROM sessions WHERE id = ? AND username = ?")
      .get(id, username)
    return row ? { ...row } : undefined
  }

  renameSession(id, username, title) {
    this.db
      .prepare("UPDATE sessions SET title = ?, updated_at = ? WHERE id = ? AND username = ?")
      .run(String(title).slice(0, 200), Date.now(), id, username)
  }

  deleteSession(id, username) {
    const result = this.db.prepare("DELETE FROM sessions WHERE id = ? AND username = ?").run(id, username)
    return (result.changes ?? 0) > 0
  }

  addMessage(sessionID, message, username) {
    const now = Date.now()
    const info = this.db
      .prepare(
        `INSERT INTO messages (session_id, role, content, tool_calls, tool_call_id, name, created_at)
         SELECT ?, ?, ?, ?, ?, ?, ?
         WHERE EXISTS (SELECT 1 FROM sessions WHERE id = ? AND username = ?)`,
      )
      .run(
        sessionID,
        message.role,
        message.content ?? "",
        message.tool_calls ? JSON.stringify(message.tool_calls) : null,
        message.tool_call_id ?? null,
        message.name ?? null,
        now,
        sessionID,
        username,
      )
    if ((info.changes ?? 0) === 0) throw new Error("session not found")
    this.db
      .prepare("UPDATE sessions SET updated_at = ? WHERE id = ? AND username = ?")
      .run(now, sessionID, username)
    return { id: Number(info.lastInsertRowid), created_at: now, ...message }
  }

  listMessages(sessionID, username, limit = 1000) {
    return this.db
      .prepare(
        `SELECT * FROM (
           SELECT m.id, m.role, m.content, m.tool_calls, m.tool_call_id, m.name, m.created_at
           FROM messages m JOIN sessions s ON s.id = m.session_id
           WHERE m.session_id = ? AND s.username = ?
           ORDER BY m.id DESC LIMIT ?
         ) ORDER BY id ASC`,
      )
      .all(sessionID, username, limit)
      .map((row) => ({
        ...row,
        tool_calls: row.tool_calls ? JSON.parse(row.tool_calls) : undefined,
      }))
  }

  recentMessages(sessionID, username, limit) {
    return this.db
      .prepare(
        `SELECT * FROM (
           SELECT m.id, m.role, m.content, m.tool_calls, m.tool_call_id, m.name, m.created_at
           FROM messages m JOIN sessions s ON s.id = m.session_id
           WHERE m.session_id = ? AND s.username = ?
           ORDER BY m.id DESC LIMIT ?
         ) ORDER BY id ASC`,
      )
      .all(sessionID, username, limit)
      .map((row) => ({
        ...row,
        tool_calls: row.tool_calls ? JSON.parse(row.tool_calls) : undefined,
      }))
  }

  /**
   * Stable per-user UID for the sandbox. Persisted so a restart never changes
   * ownership; unique constraint prevents two users sharing a UID.
   */
  allocateUid(username, base = 20000) {
    const existing = this.db.prepare("SELECT uid FROM sandbox_uids WHERE username = ?").get(username)
    if (existing) return Number(existing.uid)
    const row = this.db.prepare("SELECT MAX(uid) AS max FROM sandbox_uids").get()
    const uid = Math.max(base, row?.max ? Number(row.max) + 1 : base)
    this.db
      .prepare("INSERT INTO sandbox_uids (username, uid, created_at) VALUES (?, ?, ?)")
      .run(username, uid, Date.now())
    return uid
  }

  close() {
    this.db.close()
  }
}
