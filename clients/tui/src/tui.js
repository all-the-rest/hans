//! OpenTUI client for Hans.
//!
//! Layout: sessions on the left, transcript in the middle, composer at the
//! bottom. Subagent sessions appear indented under their parent and can be
//! opened like any other session; the streamed `subagent` events are shown in
//! the transcript as well.

import {
  BoxRenderable,
  InputRenderable,
  InputRenderableEvents,
  ScrollBoxRenderable,
  SelectRenderable,
  SelectRenderableEvents,
  TextRenderable,
  createCliRenderer,
} from "@opentui/core";
import { HansClient, describeEvent, resolveConfig, sessionLabel, sessionRows, statusText } from "./api.js";

const COLORS = {
  bg: "#0d1117",
  panel: "#161b22",
  line: "#30363d",
  text: "#e6edf3",
  muted: "#8b949e",
  accent: "#2f81f7",
  user: "#79c0ff",
  tool: "#9aa5ce",
  error: "#ff9d97",
  note: "#d2a8ff",
};

export async function run({ baseUrl, user, password, fetchImpl } = {}) {
  const client = new HansClient({ baseUrl, user, password, fetchImpl });
  await client.me();

  const renderer = await createCliRenderer({ exitOnCtrlC: true, backgroundColor: COLORS.bg });
  const state = {
    agents: [],
    agentIndex: 0,
    sessions: [],
    rows: [],
    session: null,
    messages: [],
    busy: false,
    status: "",
  };

  const root = new BoxRenderable(renderer, {
    id: "hans-root",
    width: "100%",
    height: "100%",
    flexDirection: "row",
    backgroundColor: COLORS.bg,
  });
  renderer.root.add(root);

  const sidebar = new BoxRenderable(renderer, {
    id: "sidebar",
    width: 38,
    height: "100%",
    flexDirection: "column",
    backgroundColor: COLORS.panel,
    border: true,
    borderColor: COLORS.line,
    padding: 1,
  });
  root.add(sidebar);

  const sidebarTitle = new TextRenderable(renderer, {
    id: "sidebar-title",
    content: "Hans",
    fg: COLORS.text,
    height: 1,
    flexShrink: 0,
  });
  sidebar.add(sidebarTitle);

  const agentLine = new TextRenderable(renderer, {
    id: "agent-line",
    content: "",
    fg: COLORS.muted,
    height: 2,
    flexShrink: 0,
  });
  sidebar.add(agentLine);

  const sessionSelect = new SelectRenderable(renderer, {
    id: "sessions",
    flexGrow: 1,
    options: [],
    showDescription: false,
    showScrollIndicator: true,
    wrapSelection: true,
    backgroundColor: COLORS.panel,
    focusedBackgroundColor: COLORS.panel,
    textColor: COLORS.text,
    focusedTextColor: COLORS.text,
    selectedBackgroundColor: COLORS.accent,
    selectedTextColor: "#ffffff",
  });
  sidebar.add(sessionSelect);

  const sidebarFooter = new TextRenderable(renderer, {
    id: "sidebar-footer",
    content: "ctrl+n new · ctrl+a agent\nctrl+r refresh · tab focus\nctrl+c quit",
    fg: COLORS.muted,
    height: 3,
    flexShrink: 0,
  });
  sidebar.add(sidebarFooter);

  const main = new BoxRenderable(renderer, {
    id: "main",
    flexGrow: 1,
    height: "100%",
    flexDirection: "column",
    backgroundColor: COLORS.bg,
    padding: 1,
  });
  root.add(main);

  const header = new TextRenderable(renderer, {
    id: "header",
    content: "Hans",
    fg: COLORS.text,
    height: 2,
    flexShrink: 0,
  });
  main.add(header);

  const transcript = new ScrollBoxRenderable(renderer, {
    id: "transcript",
    flexGrow: 1,
    stickyScroll: true,
    stickyStart: "bottom",
    rootOptions: { backgroundColor: COLORS.bg },
    viewportOptions: { backgroundColor: COLORS.bg },
    contentOptions: { backgroundColor: COLORS.bg },
    scrollbarOptions: {
      trackOptions: { foregroundColor: COLORS.accent, backgroundColor: COLORS.panel },
    },
  });
  main.add(transcript);

  const transcriptText = new TextRenderable(renderer, {
    id: "transcript-text",
    content: "",
    fg: COLORS.text,
    width: "100%",
  });
  transcript.add(transcriptText);

  const composer = new BoxRenderable(renderer, {
    id: "composer-box",
    height: 3,
    flexShrink: 0,
    flexDirection: "row",
    border: true,
    borderColor: COLORS.line,
    backgroundColor: COLORS.panel,
  });
  main.add(composer);

  const input = new InputRenderable(renderer, {
    id: "composer",
    flexGrow: 1,
    height: 1,
    backgroundColor: COLORS.panel,
    textColor: COLORS.text,
    placeholder: "Message Hans…",
    placeholderColor: COLORS.muted,
    cursorColor: COLORS.accent,
  });
  composer.add(input);

  const statusLine = new TextRenderable(renderer, {
    id: "status-line",
    content: "",
    fg: COLORS.muted,
    height: 1,
    flexShrink: 0,
  });
  main.add(statusLine);

  const setStatus = (text) => {
    state.status = text;
    statusLine.content = text;
  };

  const renderTranscript = () => {
    transcriptText.content = state.messages
      .map((line) => (line.kind === "user" ? `you · ${line.text}` : line.text))
      .join("\n");
    transcript.scrollTo(Number.MAX_SAFE_INTEGER);
  };

  const append = (line) => {
    if (!line) return;
    state.messages.push(line);
    renderTranscript();
  };

  const renderAgents = () => {
    const agent = state.agents[state.agentIndex];
    agentLine.content = agent
      ? `agent: ${agent.id} (ctrl+a)\n${agent.description}`
      : "agent: general";
  };

  const renderSessions = () => {
    state.rows = sessionRows(state.sessions);
    sessionSelect.options = state.rows.map((row) => ({
      name: sessionLabel(row),
      description: row.session.agent || "general",
      value: row.session.id,
    }));
    const active = state.session
      ? state.rows.findIndex((row) => row.session.id === state.session.id)
      : -1;
    if (active >= 0) sessionSelect.selectedIndex = active;
  };

  const renderHeader = () => {
    if (!state.session) {
      header.content = "Hans — no session";
      return;
    }
    const agent = state.session.agent || "general";
    const subagents = state.sessions.filter((row) => row.parentId === state.session.id).length;
    header.content =
      `${state.session.title || "Untitled session"}  [${agent}]` +
      (subagents ? `  · ${subagents} subagent${subagents === 1 ? "" : "s"}` : "") +
      (state.busy ? "  · working…" : "");
  };

  const openSession = async (id) => {
    if (state.busy) return;
    const session = await client.getSession(id);
    state.session = session;
    state.messages = [];
    for (const message of session.messages || []) {
      if (message.role === "user") {
        state.messages.push({ kind: "user", text: message.content });
      } else if (message.role === "assistant") {
        if (message.content) state.messages.push({ kind: "assistant", text: message.content });
        for (const call of message.tool_calls || []) {
          state.messages.push({
            kind: "tool",
            text: `⚙ ${call.name} ${JSON.stringify(call.arguments || {})}`,
          });
        }
      } else if (message.role === "tool") {
        state.messages.push({
          kind: /^Error:/.test(message.content) ? "error" : "tool",
          text: `↳ ${message.name || "tool"}: ${message.content}`,
        });
      }
    }
    const children = await client.children(id);
    if (children.length) {
      state.messages.push({
        kind: "note",
        text:
          "subagents: " +
          children
            .map((child) => `${child.title || child.id} [${child.agent}] (${child.id})`)
            .join(", "),
      });
    }
    renderTranscript();
    renderHeader();
    renderSessions();
    input.focus();
  };

  const refresh = async () => {
    state.agents = await client.listAgents();
    if (state.agentIndex >= state.agents.length) state.agentIndex = 0;
    renderAgents();
    state.sessions = await client.listSessions();
    renderSessions();
    if (state.session) {
      const current = state.sessions.find((row) => row.id === state.session.id);
      if (current) state.session = { ...state.session, ...current };
      renderHeader();
    }
  };

  const newSession = async () => {
    const agent = state.agents[state.agentIndex]?.id || "general";
    const session = await client.createSession(agent);
    await refresh();
    await openSession(session.id);
    setStatus(`new ${agent} session`);
  };

  const send = async () => {
    if (state.busy) return;
    const text = input.value.trim();
    if (!text) return;
    if (!state.session) {
      await newSession();
    }
    input.value = "";
    state.busy = true;
    append({ kind: "user", text });
    renderHeader();
    setStatus("working…");
    try {
      await client.sendMessage(state.session.id, text, (event) => {
        append(describeEvent(event));
        const status = statusText(event);
        if (status !== "") setStatus(status);
        if (event.type === "done") setStatus("");
      });
      await refresh();
      await openSession(state.session.id);
      setStatus("");
    } catch (error) {
      append({ kind: "error", text: `error: ${error.message}` });
      setStatus("");
    } finally {
      state.busy = false;
      renderHeader();
      input.focus();
    }
  };

  sessionSelect.on(SelectRenderableEvents.ITEM_SELECTED, (_index, option) => {
    if (option && option.value) {
      openSession(option.value).catch((error) => append({ kind: "error", text: error.message }));
    }
  });
  input.on(InputRenderableEvents.ENTER, () => {
    send().catch((error) => append({ kind: "error", text: error.message }));
  });

  const keyHandler = (key) => {
    const name = key.name || "";
    if (key.ctrl && name === "n") {
      newSession().catch((error) => append({ kind: "error", text: error.message }));
    } else if (key.ctrl && name === "a") {
      if (state.agents.length) {
        state.agentIndex = (state.agentIndex + 1) % state.agents.length;
        renderAgents();
      }
    } else if (key.ctrl && name === "r") {
      refresh().catch((error) => append({ kind: "error", text: error.message }));
    } else if (name === "tab" || name === "escape") {
      if (input.focused) {
        sessionSelect.focus();
      } else {
        input.focus();
      }
    }
  };
  renderer.keyInput.on("keypress", keyHandler);

  renderer.on("destroy", () => {
    renderer.keyInput.off("keypress", keyHandler);
  });

  await refresh();
  if (state.sessions.length) {
    await openSession(state.sessions[0].id);
  } else {
    renderHeader();
    renderTranscript();
  }
  input.focus();

  return { renderer, client, state, send, openSession, newSession, refresh };
}

export async function main() {
  const config = resolveConfig();
  if (!config.user || !config.password) {
    console.error(
      "hans-tui: set HANS_USER and HANS_PASSWORD (and optionally HANS_URL, default http://127.0.0.1:8787)",
    );
    process.exit(2);
  }
  try {
    await run(config);
  } catch (error) {
    console.error(`hans-tui: ${error.message}`);
    process.exit(1);
  }
}
