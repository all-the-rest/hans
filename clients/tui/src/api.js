//! HTTP and formatting helpers for the Hans TUI.
//!
//! Everything in this file is independent of OpenTUI and of a terminal, so it
//! can be tested with `node --test` on a headless machine.

export class HttpError extends Error {
  constructor(status, message, body) {
    super(message);
    this.name = "HttpError";
    this.status = status;
    this.body = body;
  }
}

export function authHeader(user, password) {
  return "Basic " + Buffer.from(`${user}:${password}`).toString("base64");
}

export function resolveConfig(env = process.env) {
  return {
    baseUrl: env.HANS_URL || "http://127.0.0.1:8787",
    user: env.HANS_USER || "",
    password: env.HANS_PASSWORD || "",
  };
}

export function buildUrl(baseUrl, path) {
  return baseUrl.replace(/\/+$/, "") + path;
}

/** Incrementally split an SSE byte stream into parsed JSON events. */
export function parseSseChunk(buffer, chunk) {
  const combined = (buffer + chunk).replace(/\r\n/g, "\n");
  const blocks = combined.split("\n\n");
  const rest = blocks.pop();
  const events = [];
  for (const block of blocks) {
    for (const line of block.split("\n")) {
      if (!line.startsWith("data:")) continue;
      try {
        events.push(JSON.parse(line.slice(5).trim()));
      } catch {
        // A malformed event must not kill the stream; the server is trusted,
        // but a truncated frame can still appear after a disconnect.
      }
    }
  }
  return { events, rest };
}

/** Flatten sessions into parent-first rows with a nesting depth. */
export function sessionRows(sessions) {
  const byParent = new Map();
  const roots = [];
  for (const session of sessions) {
    if (session.parentId) {
      const list = byParent.get(session.parentId) || [];
      list.push(session);
      byParent.set(session.parentId, list);
    } else {
      roots.push(session);
    }
  }
  const rows = [];
  const seen = new Set();
  const walk = (session, depth) => {
    if (!session || seen.has(session.id)) return;
    seen.add(session.id);
    rows.push({ session, depth });
    for (const child of byParent.get(session.id) || []) walk(child, depth + 1);
  };
  for (const root of roots) walk(root, 0);
  for (const session of sessions) {
    if (seen.has(session.id)) continue;
    walk(session, session.parentId ? 1 : 0);
  }
  return rows;
}

export function sessionLabel(row) {
  const prefix = row.depth > 0 ? "  ".repeat(row.depth) + "↳ " : "";
  const agent = row.session.agent && row.session.agent !== "general" ? ` [${row.session.agent}]` : "";
  return prefix + (row.session.title || "Untitled session") + agent;
}

/** A single display line for a streamed event, or `null` when it only updates
 * the status bar. */
export function describeEvent(event) {
  if (!event || typeof event !== "object") return null;
  switch (event.type) {
    case "assistant":
      return event.message && event.message.content
        ? { kind: "assistant", text: event.message.content }
        : null;
    case "note":
      return event.message && event.message.content
        ? { kind: "note", text: event.message.content }
        : null;
    case "goal":
      return { kind: "note", text: describeGoal(event.goal) };
    case "tool_call":
      return {
        kind: "tool",
        text: `⚙ ${event.name} ${truncate(JSON.stringify(event.arguments || {}), 240)}`,
      };
    case "tool_result":
      return {
        kind: event.ok === false ? "error" : "tool",
        text: `↳ ${event.name} ${event.ok === false ? "failed" : "ok"}: ${truncate(event.output || "", 800)}`,
      };
    case "subagent":
      if (event.action === "start") {
        return {
          kind: "note",
          text: `↳ subagent ${event.description || "task"} (${event.agent || "general"}) started — session ${event.sessionId}`,
        };
      }
      if (event.action === "finish") {
        return {
          kind: event.ok ? "note" : "error",
          text: `↳ subagent ${event.agent || "general"} ${event.ok ? "finished" : "failed"}`,
        };
      }
      return null;
    case "error":
      return { kind: "error", text: `error: ${event.message || "unknown error"}` };
    default:
      return null;
  }
}

/** A slash input is a command, `//` escapes one slash into a normal message,
 * and everything else stays a normal message (`null`). */
export function parseCommand(text) {
  if (typeof text !== "string") return null;
  const trimmed = text.trim();
  if (!trimmed) return null;
  if (trimmed.startsWith("//")) return { command: null, text: trimmed.slice(1) };
  if (!trimmed.startsWith("/")) return null;
  const rest = trimmed.slice(1).trimStart();
  const match = /^(\S+)\s+([\s\S]*)$/.exec(rest);
  return match
    ? { command: match[1].toLowerCase(), arguments: match[2].trim() }
    : { command: rest.toLowerCase(), arguments: "" };
}

/** One transcript line for a goal event or a stored goal. */
export function describeGoal(goal) {
  if (!goal) return "goal cleared";
  return `goal: ${goal.status || "unknown"} — ${goal.text || ""}`;
}

export function statusText(event) {
  if (!event || typeof event !== "object") return "";
  if (event.type === "step") return `working · step ${event.step}`;
  if (event.type === "subagent" && event.action === "tool") {
    return `subagent ${event.sessionId.slice(-6)} · ${event.name}`;
  }
  if (event.type === "done") return "";
  return "";
}

function truncate(text, limit) {
  const value = String(text);
  return value.length > limit ? value.slice(0, limit) + "…" : value;
}

export class HansClient {
  constructor({ baseUrl, user, password, fetchImpl = globalThis.fetch }) {
    this.baseUrl = baseUrl;
    this.authorization = authHeader(user, password);
    this.fetchImpl = fetchImpl;
  }

  async request(path, options = {}) {
    const headers = { authorization: this.authorization, ...(options.headers || {}) };
    if (options.body !== undefined) headers["content-type"] = "application/json";
    const response = await this.fetchImpl(buildUrl(this.baseUrl, path), {
      method: options.method || "GET",
      headers,
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
    });
    if (response.status === 204) return null;
    const text = await response.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      data = null;
    }
    if (!response.ok) {
      throw new HttpError(
        response.status,
        (data && data.message) || `HTTP ${response.status}`,
        data,
      );
    }
    return data;
  }

  async me() {
    return this.request("/api/me");
  }

  async listAgents() {
    return (await this.request("/api/agents")).data || [];
  }

  async listSessions() {
    return (await this.request("/api/sessions")).data || [];
  }

  async getSession(id) {
    return this.request(`/api/sessions/${encodeURIComponent(id)}`);
  }

  async createSession(agent) {
    return this.request("/api/sessions", { method: "POST", body: { agent } });
  }

  async children(id) {
    return (await this.request(`/api/sessions/${encodeURIComponent(id)}/children`)).data || [];
  }

  async deleteSession(id) {
    return this.request(`/api/sessions/${encodeURIComponent(id)}`, { method: "DELETE" });
  }

  /** Stream a message. `onEvent` is called for every SSE event. */
  async sendMessage(id, content, onEvent) {
    const response = await this.postStream(
      `/api/sessions/${encodeURIComponent(id)}/messages`,
      { content },
    );
    await consumeStream(response, onEvent);
  }

  /** Run a slash command. Same auth and SSE framing as a message. */
  async sendCommand(id, command, args, onEvent) {
    const response = await this.postStream(
      `/api/sessions/${encodeURIComponent(id)}/command`,
      { command, arguments: args },
    );
    await consumeStream(response, onEvent);
  }

  async postStream(path, body) {
    const response = await this.fetchImpl(buildUrl(this.baseUrl, path), {
      method: "POST",
      headers: {
        authorization: this.authorization,
        "content-type": "application/json",
      },
      body: JSON.stringify(body),
    });
    if (!response.ok) {
      const text = await response.text();
      let message = `HTTP ${response.status}`;
      try {
        message = JSON.parse(text).message || message;
      } catch {}
      throw new HttpError(response.status, message, text);
    }
    return response;
  }
}

/** The one SSE loop shared by messages and commands. */
async function consumeStream(response, onEvent) {
  if (!response.body) throw new HttpError(0, "server returned no stream body");
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    const parsed = parseSseChunk(buffer, decoder.decode(value, { stream: true }));
    buffer = parsed.rest;
    for (const event of parsed.events) onEvent(event);
  }
  const tail = parseSseChunk(buffer + "\n\n", "");
  for (const event of tail.events) onEvent(event);
}
