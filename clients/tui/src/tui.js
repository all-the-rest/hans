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
import { savePublishedText } from "./generated.js";
import { HansClient, describeEvent, describeGoal, parseCommand, resolveConfig, sessionLabel, sessionRows, statusText } from "./api.js";
import {
  actionTarget,
  applyEvent,
  blocksFromMessages,
  copyDocumentText,
  planTranscript,
  questionMessage,
  questionValues,
  toggleQuestionValue,
} from "./blocks.js";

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

/** A rejected answer must stay visible. A 409 means a turn was still running;
 * never swallow it in a widget callback. */
export function sendErrorMessage(error) {
  const message = error?.message || String(error);
  return error?.status === 409
    ? `answer rejected (409, turn still running): ${message}`
    : `error: ${message}`;
}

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
    goal: null,
    messages: [],
    blocks: [],
    actionWidgets: [],
    /** Local question answers, keyed by the stable `Block::key()` form. */
    questionSelection: new Map(),
    questionInputs: new Map(),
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

  // Typed blocks are real widgets (cards, progress, buttons), not one text blob.
  const blockLayer = new BoxRenderable(renderer, {
    id: "block-layer",
    width: "100%",
    flexDirection: "column",
    gap: 1,
  });
  transcript.add(blockLayer);
  let blockWidgets = [];
  let widgetNumber = 0;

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

  const clearBlockWidgets = () => {
    for (const widget of blockWidgets) {
      blockLayer.remove(widget);
      widget.destroy();
    }
    blockWidgets = [];
    state.actionWidgets = [];
  };

  const makeText = (id, content, fg = COLORS.text) => {
    const widget = new TextRenderable(renderer, {
      id,
      content,
      fg,
      width: "100%",
    });
    blockLayer.add(widget);
    blockWidgets.push(widget);
    return widget;
  };

  const activate = (item) => {
    const target = actionTarget(item.block, item.option);
    if (!target) return;
    if (target.type === "message") {
      sendValue(target.value).catch((error) => setStatus(`error: ${error.message}`));
    } else {
      // The TUI has no OS link launcher; surface the URL and copy it so the
      // user can paste it. Rune's desktop/web cards open it directly.
      renderer.copyToClipboardOSC52(target.url);
      setStatus(`link copied: ${target.url}`);
    }
  };

  const submitQuestion = (item) => {
    const freeform = state.questionInputs.get(item.key) || "";
    let values;
    try {
      values = questionValues(
        item.source,
        state.questionSelection.get(item.key) || [],
        freeform,
      );
    } catch (error) {
      setStatus(`cannot answer: ${error.message}`);
      return;
    }
    // The answer uses the same message path as actions; a 409 from a running
    // turn is handled (and displayed) in sendValue.
    sendValue(questionMessage(item.source.id, values), { question: true })
      .catch((error) => setStatus(sendErrorMessage(error)));
  };

  const addCard = (item) => {
    const tone = item.tone === "error" ? COLORS.error
      : item.tone === "done" ? COLORS.note
        : item.tone === "running" ? COLORS.accent : COLORS.line;
    const card = new BoxRenderable(renderer, {
      id: item.key,
      width: "100%",
      flexDirection: "column",
      border: true,
      borderColor: tone,
      backgroundColor: COLORS.panel,
      padding: 1,
      focusable: Boolean(item.action),
      focusedBorderColor: COLORS.accent,
    });
    card.add(new TextRenderable(renderer, {
      id: `${item.key}-title`,
      content: item.title,
      fg: tone,
      width: "100%",
    }));
    for (const line of item.lines || []) {
      card.add(new TextRenderable(renderer, {
        id: `${item.key}-line-${widgetNumber++}`,
        content: line,
        fg: COLORS.muted,
        width: "100%",
      }));
    }
    if (item.action?.type === "session") {
      card.onKeyDown = (key) => {
        if (key.name === "return" || key.name === "linefeed") {
          openSession(item.action.session_id).catch((error) => setStatus(`error: ${error.message}`));
          return true;
        }
        return false;
      };
      card.onMouseUp = () => {
        openSession(item.action.session_id).catch((error) => setStatus(`error: ${error.message}`));
      };
      state.actionWidgets.push(card);
    } else if (item.action?.type === "url") {
      card.onMouseUp = () => {
        renderer.copyToClipboardOSC52(item.action.url);
        setStatus(`link copied: ${item.action.url}`);
      };
    }
    blockLayer.add(card);
    blockWidgets.push(card);
  };

  const renderTranscript = () => {
    clearBlockWidgets();
    if (!state.blocks.length) {
      transcriptText.content = state.messages
        .map((line) => (line.kind === "user" ? `you · ${line.text}` : line.text))
        .join("\n");
    } else {
      transcriptText.content = "";
      for (const item of planTranscript(state.blocks)) {
        if (item.widget === "text") {
          makeText(item.key, item.text);
          for (const [index, source] of item.sources.entries()) {
            makeText(`${item.key}-source-${index}`, `  [${index + 1}] ${source.label} · ${source.url}`, COLORS.accent);
          }
        } else if (item.widget === "progress") {
          const ratio = item.total > 0 ? Math.min(1, item.current / item.total) : 0;
          const filled = Math.round(ratio * 24);
          addCard({
            ...item,
            widget: "card",
            title: `${item.label} · ${item.current}/${item.total}`,
            lines: [`[${"█".repeat(filled)}${"░".repeat(24 - filled)}]`, ...item.steps.map((step) => `${step.status} ${step.label}`)],
          });
        } else if (item.widget === "actions") {
          const card = new BoxRenderable(renderer, {
            id: item.key,
            width: "100%",
            flexDirection: "column",
            border: true,
            borderColor: COLORS.accent,
            backgroundColor: COLORS.panel,
            padding: 1,
          });
          card.add(new TextRenderable(renderer, {
            id: `${item.key}-prompt`,
            content: item.prompt,
            fg: COLORS.text,
            width: "100%",
          }));
          for (const option of item.options) {
            const button = new BoxRenderable(renderer, {
              id: `${item.key}-${option.id}`,
              height: 1,
              focusable: true,
              focusedBorderColor: COLORS.accent,
              border: true,
              borderColor: option.style === "danger" ? COLORS.error : COLORS.accent,
              backgroundColor: COLORS.panel,
            });
            button.add(new TextRenderable(renderer, {
              id: `${item.key}-${option.id}-label`,
              content: ` ${option.label} `,
              fg: option.style === "danger" ? COLORS.error : COLORS.accent,
            }));
            button.onKeyDown = (key) => {
              if (key.name === "return" || key.name === "linefeed") {
                activate({ block: item.source, option });
                return true;
              }
              return false;
            };
            button.onMouseUp = () => activate({ block: item.source, option });
            card.add(button);
            state.actionWidgets.push(button);
          }
          blockLayer.add(card);
          blockWidgets.push(card);
        } else if (item.widget === "question") {
          const card = new BoxRenderable(renderer, {
            id: item.key,
            width: "100%",
            flexDirection: "column",
            border: true,
            borderColor: COLORS.accent,
            backgroundColor: COLORS.panel,
            padding: 1,
          });
          if (item.header) {
            card.add(new TextRenderable(renderer, {
              id: `${item.key}-header`,
              content: item.header,
              fg: COLORS.muted,
              width: "100%",
            }));
          }
          card.add(new TextRenderable(renderer, {
            id: `${item.key}-prompt`,
            content: item.prompt,
            fg: COLORS.text,
            width: "100%",
          }));
          for (const option of item.options) {
            if (option.url) {
              const link = new BoxRenderable(renderer, {
                id: `${item.key}-${option.id}`,
                height: 1,
                focusable: true,
                focusedBorderColor: COLORS.accent,
                border: true,
                borderColor: COLORS.line,
                backgroundColor: COLORS.panel,
              });
              link.add(new TextRenderable(renderer, {
                id: `${item.key}-${option.id}-label`,
                content: ` ↗ ${option.label} `,
                fg: COLORS.accent,
              }));
              const openLink = () => {
                renderer.copyToClipboardOSC52(option.url);
                setStatus(`link copied: ${option.url}`);
              };
              link.onKeyDown = (key) => {
                if (key.name === "return" || key.name === "linefeed") {
                  openLink();
                  return true;
                }
                return false;
              };
              link.onMouseUp = openLink;
              card.add(link);
              state.actionWidgets.push(link);
              continue;
            }
            if (!option.value) continue;
            const choice = new BoxRenderable(renderer, {
              id: `${item.key}-${option.id}`,
              height: 1,
              focusable: true,
              focusedBorderColor: COLORS.accent,
              border: true,
              borderColor: COLORS.accent,
              backgroundColor: COLORS.panel,
            });
            const label = new TextRenderable(renderer, {
              id: `${item.key}-${option.id}-label`,
              content: "",
              fg: COLORS.accent,
            });
            const paint = () => {
              const on = (state.questionSelection.get(item.key) || []).includes(option.value);
              label.content = item.multiple
                ? ` ${on ? "[x]" : "[ ]"} ${option.label} `
                : ` ${on ? "(•)" : "( )"} ${option.label} `;
            };
            paint();
            choice.add(label);
            const toggle = () => {
              state.questionSelection.set(
                item.key,
                toggleQuestionValue(state.questionSelection.get(item.key) || [], option.value, item.multiple),
              );
              paint();
            };
            choice.onKeyDown = (key) => {
              if (key.name === "return" || key.name === "linefeed" || key.name === "space") {
                toggle();
                return true;
              }
              return false;
            };
            choice.onMouseUp = toggle;
            card.add(choice);
            state.actionWidgets.push(choice);
          }
          if (item.allowFreeform) {
            const field = new InputRenderable(renderer, {
              id: `${item.key}-freeform`,
              height: 1,
              flexGrow: 1,
              backgroundColor: COLORS.panel,
              textColor: COLORS.text,
              placeholder: "Free-form answer…",
              placeholderColor: COLORS.muted,
              cursorColor: COLORS.accent,
            });
            field.value = state.questionInputs.get(item.key) || "";
            field.on(InputRenderableEvents.CHANGE, () => {
              state.questionInputs.set(item.key, field.value);
            });
            field.on(InputRenderableEvents.ENTER, () => {
              state.questionInputs.set(item.key, field.value);
              submitQuestion(item);
            });
            card.add(field);
            state.actionWidgets.push(field);
          }
          const send = new BoxRenderable(renderer, {
            id: `${item.key}-send`,
            height: 1,
            focusable: true,
            focusedBorderColor: COLORS.accent,
            border: true,
            borderColor: COLORS.accent,
            backgroundColor: COLORS.panel,
          });
          send.add(new TextRenderable(renderer, {
            id: `${item.key}-send-label`,
            content: " Send answer ",
            fg: COLORS.accent,
          }));
          send.onKeyDown = (key) => {
            if (key.name === "return" || key.name === "linefeed") {
              submitQuestion(item);
              return true;
            }
            return false;
          };
          send.onMouseUp = () => submitQuestion(item);
          card.add(send);
          state.actionWidgets.push(send);
          blockLayer.add(card);
          blockWidgets.push(card);
        } else if (item.widget === "generated-output") {
          const card = new BoxRenderable(renderer, {
            id: item.key, width: "100%", flexDirection: "column", border: true,
            borderColor: COLORS.accent, backgroundColor: COLORS.panel, padding: 1,
          });
          card.add(new TextRenderable(renderer, {
            id: `${item.key}-title`, content: item.title, fg: COLORS.accent, width: "100%",
          }));
          card.add(new TextRenderable(renderer, {
            id: `${item.key}-metadata`, content: item.lines.join(" "), fg: COLORS.muted,
          }));
          const path = new InputRenderable(renderer, {
            id: `${item.key}-path`, height: 1, flexGrow: 1,
            backgroundColor: COLORS.panel, textColor: COLORS.text,
            placeholder: "Local destination (no overwrite)", placeholderColor: COLORS.muted,
          });
          path.value = item.source.displayName;
          card.add(path);
          state.actionWidgets.push(path);
          const save = new BoxRenderable(renderer, {
            id: `${item.key}-save`, height: 1, focusable: true, border: true,
            focusedBorderColor: COLORS.accent, borderColor: COLORS.line,
            backgroundColor: COLORS.panel,
          });
          save.add(new TextRenderable(renderer, {
            id: `${item.key}-save-label`, content: " Save local file ", fg: COLORS.accent,
          }));
          const sourceSession = state.session?.id;
          let pending = false;
          const submit = async () => {
            if (pending || !sourceSession || sourceSession !== state.session?.id) return;
            pending = true;
            try {
              await savePublishedText(client, sourceSession, item.source, path.value);
              setStatus("File saved.");
            } catch {
              setStatus("Could not save file (unavailable, integrity, or destination already exists).");
            } finally { pending = false; }
          };
          save.onKeyDown = (key) => {
            if (key.name === "return" || key.name === "linefeed") {
              void submit();
              return true;
            }
            return false;
          };
          save.onMouseUp = () => { void submit(); };
          card.add(save);
          state.actionWidgets.push(save);
          blockLayer.add(card);
          blockWidgets.push(card);
        } else if (item.widget === "document") {
          // Native document card: title/revision badge, content preview and
          // normal-message accept/reject controls. No widget state on the server.
          const card = new BoxRenderable(renderer, {
            id: item.key,
            width: "100%",
            flexDirection: "column",
            border: true,
            borderColor: COLORS.accent,
            backgroundColor: COLORS.panel,
            padding: 1,
          });
          card.add(new TextRenderable(renderer, {
            id: `${item.key}-title`,
            content: item.title,
            fg: COLORS.accent,
            width: "100%",
          }));
          card.add(new TextRenderable(renderer, {
            id: `${item.key}-preview`,
            content: item.preview || "(empty document)",
            fg: COLORS.muted,
            width: "100%",
          }));
          for (const action of item.actions || []) {
            const button = new BoxRenderable(renderer, {
              id: `${item.key}-${action.id}`,
              height: 1,
              focusable: true,
              focusedBorderColor: COLORS.accent,
              border: true,
              borderColor: action.id === "reject" ? COLORS.error : COLORS.accent,
              backgroundColor: COLORS.panel,
            });
            button.add(new TextRenderable(renderer, {
              id: `${item.key}-${action.id}-label`,
              content: ` ${action.label} `,
              fg: action.id === "reject" ? COLORS.error : COLORS.accent,
            }));
            const submit = () => {
              if (action.id === "copy") {
                // Explicit local copy of the exact document revision already
                // available in this transcript, never a message or file path.
                setStatus(copyDocumentText(renderer, action.clipboardText));
                return;
              }
              sendValue(action.value, { document: true })
                .catch((error) => setStatus(sendErrorMessage(error)));
            };
            button.onKeyDown = (key) => {
              if (key.name === "return" || key.name === "linefeed") {
                submit();
                return true;
              }
              return false;
            };
            button.onMouseUp = submit;
            card.add(button);
            state.actionWidgets.push(button);
          }
          blockLayer.add(card);
          blockWidgets.push(card);
        } else {
          addCard(item);
        }
      }
    }
    transcript.scrollTo(Number.MAX_SAFE_INTEGER);
  };

  const append = (line) => {
    if (!line) return;
    state.messages.push(line);
    renderTranscript();
  };

  async function sendValue(text, { question = false, document = false } = {}) {
    if (!text) return;
    const wasBusy = state.busy;
    // A normal click during a running turn is a no-op, but a question answer or
    // a document decision must reach the server so its 409 is visible.
    if (wasBusy && !question && !document) return;
    if (!state.session) await newSession();
    state.busy = true;
    // A leading slash is a command (OpenCode style); `//` escapes one slash
    // back into a normal message. Everything else goes to the model unchanged.
    const parsed = parseCommand(text);
    const isCommand = Boolean(parsed && parsed.command !== null);
    const sentText = parsed && parsed.command === null ? parsed.text : text;
    append({ kind: "user", text: sentText });
    renderHeader();
    setStatus("working…");
    try {
      const onEvent = (event) => {
        if (event.type === "goal") state.goal = event.goal || null;
        state.blocks = applyEvent(state.blocks, event);
        append(describeEvent(event));
        const status = statusText(event);
        if (status !== "") setStatus(status);
        if (event.type === "done") setStatus("");
      };
      if (isCommand) {
        await client.sendCommand(state.session.id, parsed.command, parsed.arguments, onEvent);
      } else {
        await client.sendMessage(state.session.id, sentText, onEvent);
      }
      await refresh();
      await openSession(state.session.id);
      setStatus("");
    } catch (error) {
      const message = sendErrorMessage(error);
      append({ kind: "error", text: message });
      setStatus(message);
    } finally {
      state.busy = wasBusy;
      renderHeader();
      input.focus();
    }
  }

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
      (state.goal ? `  · goal ${state.goal.status || "unknown"}` : "") +
      (state.busy ? "  · working…" : "");
  };

  const openSession = async (id) => {
    if (state.busy) return;
    const session = await client.getSession(id);
    state.session = session;
    state.goal = session.goal || null;
    state.messages = [];
    state.blocks = blocksFromMessages(session.messages || []);
    // The goal is out-of-band state, not a transcript block; show its status
    // on reopen even when the server emitted no new live event.
    if (state.goal) state.messages.push({ kind: "note", text: describeGoal(state.goal) });
    state.questionSelection.clear();
    state.questionInputs.clear();
    const children = await client.children(id);
    for (const child of children) {
      state.blocks.push({
        kind: "subagent",
        session_id: child.id,
        agent: child.agent || "general",
        description: child.title || child.id,
        status: "done",
        depth: 1,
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
    const text = input.value.trim();
    if (!text) return;
    input.value = "";
    await sendValue(text);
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
      const ring = [input, sessionSelect, ...state.actionWidgets];
      const current = ring.findIndex((widget) => widget.focused || widget.hasFocusedDescendant);
      ring[(current + 1) % ring.length].focus();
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
