import { generatedFromMessage } from "./generated.js";

//! Typed UI blocks for the Hans TUI — the JavaScript counterpart of the
//! `ui-blocks` Rust crate. Pure data, no OpenTUI and no terminal, so it can be
//! tested with `node --test` on a headless host.

export const SCHEMA_VERSION = 3;
export const MAX_BLOCKS = 64;
export const MAX_TEXT_LEN = 8000;
export const MAX_OPTIONS = 8;
export const MAX_ID_LEN = 128;
export const MAX_TITLE_LEN = 200;
export const MAX_VERSION_LEN = 64;
export const SHA256_HEX_LEN = 64;
export const MAX_DOCUMENT_CONTENT_LEN = 200_000;

const KIND = new Set(["text", "tool", "subagent", "progress", "actions", "question", "applet", "document"]);
const SHA256_HEX = /^[0-9a-f]{64}$/;
// Rust `char::is_whitespace()` + `is_control()`; Unicode White_Space excludes
// U+FEFF but includes U+0085. JS `\s` includes U+FEFF, so keep this explicit.
const RUST_WS_CONTROL = /[\p{White_Space}\u0085\u0000-\u001f\u007f-\u009f]/u;
const STATUS = new Set(["pending", "running", "done", "error"]);
const STYLE = new Set(["quiet", "primary", "danger"]);

function safeUrl(value) {
  if (typeof value !== "string") return false;
  const lower = value.toLowerCase();
  return (lower.startsWith("http://") || lower.startsWith("https://")) &&
    !RUST_WS_CONTROL.test(value);
}

function optionalString(value, fallback = "") {
  return typeof value === "string" ? value : fallback;
}

function httpsSrc(value) {
  return typeof value === "string" && value.toLowerCase().startsWith("https://") &&
    !RUST_WS_CONTROL.test(value);
}

function validVersion(value) {
  // Array.from counts Unicode code points like Rust `chars().count()`;
  // `is_control()` covers C0, DEL and C1 (U+0080..U+009F).
  const length = typeof value === "string" ? Array.from(value).length : 0;
  return typeof value === "string" && length >= 1 && length <= MAX_VERSION_LEN &&
    !/[\u0000-\u001f\u007f-\u009f]/.test(value);
}

function validSha256(value) {
  return typeof value === "string" && SHA256_HEX.test(value);
}

/** Badge for a vetted bundle: never include the URL (it can carry a token). */
export function appletBadge(block) {
  const parts = [];
  if (validVersion(block?.version)) {
    parts.push(/^v/i.test(block.version) ? block.version : `v${block.version}`);
  }
  if (validSha256(block?.sha256)) parts.push(`sha256:${block.sha256.slice(0, 12)}…`);
  return parts.length ? parts.join(" · ") : "";
}

/** Request a local clipboard copy of the exact selected document text. */
export function copyDocumentText(renderer, text) {
  try {
    if (renderer.copyToClipboardOSC52(text)) {
      return "Copy requested; paste the text in a clipboard-enabled app.";
    }
  } catch (_error) {
    // Unsupported terminals and failed writes both need honest feedback.
  }
  return "Could not request clipboard copy.";
}

/** One accept/reject click is an ordinary user message, `document:<id> … r<n>`. */
export function documentMessage(id, revision, decision) {
  if (decision !== "accept" && decision !== "reject") throw new Error("bad document decision");
  return `document:${id} ${decision} r${revision}`;
}

/** Local mirror of `ui_blocks::diff::line_diff`: unified-style, context 3. */
export function lineDiff(oldText, newText) {
  const split = (text) => {
    const value = String(text || "").replace(/\r\n/g, "\n");
    return value === "" ? [] : value.replace(/\n$/, "").split("\n");
  };
  const oldLines = split(oldText);
  const newLines = split(newText);
  const n = oldLines.length;
  const m = newLines.length;
  let prefix = 0;
  while (prefix < n && prefix < m && oldLines[prefix] === newLines[prefix]) prefix += 1;
  let suffix = 0;
  while (suffix < n - prefix && suffix < m - prefix &&
    oldLines[n - 1 - suffix] === newLines[m - 1 - suffix]) suffix += 1;
  const ops = [];
  const push = (marker, line) => ops.push({ marker, line });
  for (let i = 0; i < prefix; i += 1) push(" ", oldLines[i]);
  const rows = n - prefix;
  const cols = m - prefix;
  if (rows * cols > 1_000_000) {
    for (let i = prefix; i < n - suffix; i += 1) push("-", oldLines[i]);
    for (let j = prefix; j < m - suffix; j += 1) push("+", newLines[j]);
  } else {
    const width = cols + 1;
    const table = new Uint32Array((rows + 1) * width);
    for (let i = rows - 1; i >= 0; i -= 1) {
      for (let j = cols - 1; j >= 0; j -= 1) {
        table[i * width + j] = oldLines[prefix + i] === newLines[prefix + j]
          ? table[(i + 1) * width + j + 1] + 1
          : Math.max(table[(i + 1) * width + j], table[i * width + j + 1]);
      }
    }
    let i = 0;
    let j = 0;
    while (i < rows && j < cols) {
      if (oldLines[prefix + i] === newLines[prefix + j]) {
        push(" ", oldLines[prefix + i]); i += 1; j += 1;
      } else if (table[(i + 1) * width + j] >= table[i * width + j + 1]) {
        push("-", oldLines[prefix + i]); i += 1;
      } else {
        push("+", newLines[prefix + j]); j += 1;
      }
    }
    while (i < rows) { push("-", oldLines[prefix + i]); i += 1; }
    while (j < cols) { push("+", newLines[prefix + j]); j += 1; }
  }
  for (let k = n - suffix; k < n; k += 1) push(" ", oldLines[k]);
  if (!ops.some((op) => op.marker !== " ")) return "";
  const ranges = [];
  for (let index = 0; index < ops.length; index += 1) {
    if (ops[index].marker === " ") continue;
    const start = Math.max(0, index - 3);
    const end = Math.min(ops.length, index + 4);
    const last = ranges[ranges.length - 1];
    if (last && start <= last.end) last.end = Math.max(last.end, end);
    else ranges.push({ start, end });
  }
  let out = "";
  for (const range of ranges) {
    const before = ops.slice(0, range.start);
    const hunk = ops.slice(range.start, range.end);
    const oldBefore = before.filter((op) => op.marker !== "+").length;
    const newBefore = before.filter((op) => op.marker !== "-").length;
    const oldCount = hunk.filter((op) => op.marker !== "+").length;
    const newCount = hunk.filter((op) => op.marker !== "-").length;
    out += `@@ -${oldCount ? oldBefore + 1 : oldBefore},${oldCount} +${newCount ? newBefore + 1 : newBefore},${newCount} @@\n`;
    for (const op of hunk) out += `${op.marker}${op.line}\n`;
  }
  return out;
}

// Name used by the shared Rust helper; kept as an alias for schema parity.
export const line_diff = lineDiff;

function normalizeSource(raw) {
  const source = raw && typeof raw === "object" ? raw : {};
  return {
    label: optionalString(source.label),
    url: optionalString(source.url),
    ...(typeof source.quote === "string" ? { quote: source.quote } : {}),
  };
}

/** Parse and validate one tagged block. Throws on malformed input; callers
 * feed it only data from their own server, but a bad tool payload must show
 * up as an error rather than as a broken screen. */
export function parseBlock(raw) {
  if (!raw || typeof raw !== "object" || !KIND.has(raw.kind)) {
    throw new Error("unknown block kind");
  }
  switch (raw.kind) {
    case "text": {
      const text = optionalString(raw.text);
      if (text.length > MAX_TEXT_LEN) throw new Error("text too long");
      const sources = Array.isArray(raw.sources) ? raw.sources.map(normalizeSource) : [];
      for (const source of sources) {
        if (!source.label || !safeUrl(source.url)) throw new Error("bad source url");
      }
      return {
        kind: "text",
        text,
        sources,
        ...(typeof raw.language === "string" ? { language: raw.language } : {}),
      };
    }
    case "tool": {
      const name = optionalString(raw.name);
      if (!name) throw new Error("tool name is required");
      return {
        kind: "tool",
        id: optionalString(raw.id),
        name,
        arguments: raw.arguments && typeof raw.arguments === "object" ? raw.arguments : {},
        status: STATUS.has(raw.status) ? raw.status : "running",
        ...(typeof raw.output === "string" ? { output: raw.output } : {}),
        ...(Number.isFinite(raw.duration_ms) ? { duration_ms: raw.duration_ms } : {}),
      };
    }
    case "subagent": {
      const sessionId = optionalString(raw.session_id ?? raw.sessionId);
      if (!sessionId) throw new Error("subagent session_id is required");
      return {
        kind: "subagent",
        session_id: sessionId,
        agent: optionalString(raw.agent, "general"),
        description: optionalString(raw.description),
        status: STATUS.has(raw.status) ? raw.status : "running",
        depth: Number.isInteger(raw.depth) ? raw.depth : 0,
      };
    }
    case "progress": {
      const steps = Array.isArray(raw.steps) ? raw.steps.map((step) => ({
        label: optionalString(step?.label),
        status: STATUS.has(step?.status) ? step.status : "pending",
      })) : [];
      return {
        kind: "progress",
        id: optionalString(raw.id),
        label: optionalString(raw.label),
        steps,
        current: Number.isInteger(raw.current) ? raw.current : 0,
        total: Number.isInteger(raw.total) ? raw.total : steps.length,
      };
    }
    case "actions": {
      const options = Array.isArray(raw.options) ? raw.options.map((option) => ({
        id: optionalString(option?.id),
        label: optionalString(option?.label),
        value: optionalString(option?.value),
        style: STYLE.has(option?.style) ? option.style : "quiet",
        ...(typeof option?.url === "string" ? { url: option.url } : {}),
      })) : [];
      if (!options.length || options.length > MAX_OPTIONS) throw new Error("bad action options");
      const ids = new Set();
      for (const option of options) {
        if (!option.id || !option.label || ids.has(option.id)) throw new Error("bad action id");
        ids.add(option.id);
        if (!option.value && !option.url) throw new Error("action needs value or url");
        if (option.url && !safeUrl(option.url)) throw new Error("action url must be http(s)");
      }
      return { kind: "actions", id: optionalString(raw.id), prompt: optionalString(raw.prompt), options };
    }
    case "question": {
      const id = optionalString(raw.id);
      const prompt = optionalString(raw.prompt);
      if (!id || !prompt) throw new Error("question id and prompt are required");
      const options = Array.isArray(raw.options) ? raw.options.map((option) => ({
        id: optionalString(option?.id),
        label: optionalString(option?.label),
        ...(typeof option?.value === "string" && option.value ? { value: option.value } : {}),
        ...(typeof option?.url === "string" ? { url: option.url } : {}),
      })) : [];
      if (!options.length || options.length > MAX_OPTIONS) throw new Error("bad question options");
      const ids = new Set();
      let answerable = false;
      for (const option of options) {
        if (!option.id || !option.label || ids.has(option.id)) throw new Error("bad question option id");
        ids.add(option.id);
        if (!option.value && !option.url) throw new Error("question needs value or url");
        if (option.url && !safeUrl(option.url)) throw new Error("question url must be http(s)");
        answerable ||= Boolean(option.value);
      }
      const allowFreeform = raw.allowFreeform === true;
      if (!answerable && !allowFreeform) throw new Error("question needs value or allowFreeform");
      return {
        kind: "question",
        id,
        ...(typeof raw.header === "string" ? { header: raw.header } : {}),
        prompt,
        multiple: raw.multiple === true,
        allowFreeform,
        options,
      };
    }
    case "applet": {
      const title = optionalString(raw.title);
      if (!title || !safeUrl(raw.src)) throw new Error("applet needs title and http(s) src");
      const version = typeof raw.version === "string" ? raw.version : null;
      const sha256 = typeof raw.sha256 === "string" ? raw.sha256 : null;
      if (version !== null && !validVersion(version)) throw new Error("bad applet version");
      if (sha256 !== null && !validSha256(sha256)) throw new Error("bad applet sha256");
      // Pinned bundles are https-only; plain http stays a valid fallback card.
      if ((version !== null || sha256 !== null) && !httpsSrc(raw.src)) {
        throw new Error("applet with version or sha256 requires an https src");
      }
      return {
        kind: "applet",
        id: optionalString(raw.id),
        title,
        src: raw.src,
        ...(version !== null ? { version } : {}),
        ...(sha256 !== null ? { sha256 } : {}),
        ...(Number.isInteger(raw.height) ? { height: raw.height } : {}),
        ...(typeof raw.fallback === "string" ? { fallback: raw.fallback } : {}),
      };
    }
    case "document": {
      const id = optionalString(raw.id);
      const title = optionalString(raw.title);
      const revision = raw.revision;
      const content = optionalString(raw.content);
      if (Array.from(id).length < 1 || Array.from(id).length > MAX_ID_LEN) {
        throw new Error("document id must be 1..=128 characters");
      }
      if (Array.from(title).length < 1 || Array.from(title).length > MAX_TITLE_LEN) {
        throw new Error("document title must be 1..=200 characters");
      }
      if (!Number.isInteger(revision) || revision < 1) throw new Error("bad document revision");
      if (Array.from(content).length > MAX_DOCUMENT_CONTENT_LEN) {
        throw new Error("document content too long");
      }
      return { kind: "document", id, title, revision, content };
    }
    default:
      throw new Error("unreachable");
  }
}

export function parseBlocks(value) {
  if (!Array.isArray(value)) throw new Error("blocks must be an array");
  if (!value.length || value.length > MAX_BLOCKS) throw new Error("bad block count");
  return value.map(parseBlock);
}

/** Markdown links become citation chips: the prose stays readable and the
 * source can be activated in every UI. */
export function textWithSources(content) {
  const sources = [];
  const text = String(content || "").replace(
    /\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g,
    (_all, label, url) => {
      sources.push({ label, url });
      return label;
    },
  );
  return { kind: "text", text, sources };
}

/** Turn the stored messages of one session into display blocks. Tool results
 * are merged into the matching tool card instead of becoming a second line. */
export function blocksFromMessages(messages) {
  if (!Array.isArray(messages)) return [];
  const blocks = [];
  for (const message of messages) {
    if (!message || typeof message !== "object") continue;
    if (message.role === "ui" || Array.isArray(message.blocks)) {
      let parsed = [];
      if (Array.isArray(message.blocks)) {
        parsed = parseBlocks(message.blocks).map((block) =>
          block.kind === "text" && !block.sources.length && block.text.includes("](")
            ? textWithSources(block.text)
            : block,
        );
      } else {
        try {
          parsed = parseBlocks(JSON.parse(message.content || "[]"));
        } catch {
          parsed = [textWithSources(message.content)];
        }
      }
      blocks.push(...parsed);
      const generated = generatedFromMessage(message);
      if (generated) blocks.push(generated);
      continue;
    }
    // A tool result's text belongs inside its tool card, not as a second line.
    if (message.content && message.role !== "tool") {
      blocks.push(textWithSources(message.content));
    }
    for (const call of message.tool_calls || []) {
      blocks.push({
        kind: "tool",
        id: String(call.id || call.name || `call_${blocks.length}`),
        name: String(call.name || "tool"),
        arguments: call.arguments || {},
        status: "pending",
      });
    }
    if (message.role === "tool") {
      const failed = /^Error:/.test(message.content || "");
      const match = blocks.findLast(
        (block) => block.kind === "tool" && block.status !== "done" &&
          (!message.tool_call_id || block.id === message.tool_call_id) &&
          (!message.name || block.name === message.name),
      );
      const result = {
        status: failed ? "error" : "done",
        output: message.content || "",
      };
      if (match) Object.assign(match, result);
      else blocks.push({ kind: "tool", id: String(message.tool_call_id || "tool"), name: message.name || "tool", ...result });
      const generated = generatedFromMessage(message);
      if (generated) blocks.push(generated);
    }
  }
  return blocks;
}

/** Apply one SSE event to a block list. Returns a new array; the caller can
 * replace its transcript state and re-render. */
export function applyEvent(blocks, event) {
  if (!event || typeof event !== "object") return blocks;
  const next = [...blocks];
  const replaceByKey = (block) => {
    const at = next.findIndex((candidate) => blockKey(candidate) === blockKey(block));
    if (at >= 0) next[at] = block;
    else next.push(block);
    return block;
  };
  switch (event.type) {
    case "ui":
      try {
        for (const block of parseBlocks(event.message?.blocks ?? event.blocks)) replaceByKey(block);
      } catch {
        // A malformed stream frame must not kill the session view.
      }
      break;
    case "assistant":
    case "user":
      if (event.message?.content) next.push(textWithSources(event.message.content));
      break;
    case "tool_call":
      // The `ui` tool's widgets arrive as the `ui` event below, not as a card.
      if (event.name === "ui") break;
      replaceByKey({
        kind: "tool",
        id: String(event.id || event.toolCallId || `call_${next.length}`),
        name: String(event.name || "tool"),
        arguments: event.arguments || {},
        status: "running",
      });
      break;
    case "tool_result": {
      if (event.name === "ui") break;
      const id = String(event.id || event.toolCallId || "");
      const failed = event.ok === false;
      const at = next.findIndex((block) => block.kind === "tool" &&
        ((id && block.id === id) || (!id && block.status === "running" && block.name === event.name)));
      const result = { status: failed ? "error" : "done", output: String(event.output || "") };
      if (at >= 0) Object.assign(next[at], result);
      else next.push({ kind: "tool", id: id || String(event.name || "tool"), name: String(event.name || "tool"), ...result });
      const generated = generatedFromMessage(event.message);
      if (!failed && generated) replaceByKey(generated);
      break;
    }
    case "subagent": {
      const sessionId = String(event.sessionId || "");
      if (event.action === "start" || !sessionId) {
        next.push({
          kind: "subagent",
          session_id: sessionId,
          agent: String(event.agent || "general"),
          description: String(event.description || "task"),
          status: "running",
          depth: 0,
        });
      } else {
        const at = next.findIndex((block) => block.kind === "subagent" && block.session_id === sessionId);
        if (at >= 0) {
          next[at] = {
            ...next[at],
            status: event.action === "finish"
              ? (event.ok === false ? "error" : "done")
              : next[at].status,
          };
        }
      }
      break;
    }
    case "step":
      replaceByKey({
        kind: "progress",
        id: "run",
        label: "Working",
        steps: [],
        current: Number(event.step) || 0,
        total: Number(event.total) || 0,
      });
      break;
    case "error":
      next.push(textWithSources(`error: ${event.message || "unknown error"}`));
      break;
    case "done":
      for (const block of next) {
        if (block.status === "running" || block.status === "pending") block.status = "done";
      }
      break;
    default:
      break;
  }
  return next;
}

/** Stable key used by renderers and by stream replacement. */
export function blockKey(block, index = 0) {
  if (block?.kind === "document") return `document:${block.id}`;
  const id = block.id || block.session_id || `${block.kind}-${index}`;
  return `block-${block.kind}-${id}`;
}

/** What should happen when a user activates an action button. */
export function actionTarget(block, option) {
  if (block?.kind !== "actions" || !option) return null;
  if (option.url) return { type: "url", url: option.url };
  if (option.value) return { type: "message", value: option.value };
  return null;
}

/** Toggle one value on a question card. Toggling is local state; the order here
 * follows the user's presses, while `questionValues` restores option order. */
export function toggleQuestionValue(current, value, multiple) {
  const values = Array.isArray(current) ? [...current] : [];
  if (!multiple) return [value];
  const at = values.indexOf(value);
  if (at >= 0) values.splice(at, 1);
  else values.push(value);
  return values;
}

/** The JS counterpart of `ui_blocks::question_answer`. Freeform replaces the
 * selection for single-select and is appended once for multi-select. */
export function questionValues(block, selectedValues, freeform) {
  if (block?.kind !== "question") throw new Error("not a question block");
  const selected = Array.isArray(selectedValues) ? selectedValues : [];
  for (const value of selected) {
    if (!block.options.some((option) => option.value === value)) {
      throw new Error(`unknown question value: ${value}`);
    }
  }
  const text = typeof freeform === "string" ? freeform.trim() : "";
  if (text && !block.allowFreeform) throw new Error("question does not allow freeform");
  let values = [];
  for (const option of block.options) {
    if (option.value && selected.includes(option.value) && !values.includes(option.value)) {
      values.push(option.value);
    }
  }
  if (text) {
    if (block.multiple) {
      if (!values.includes(text)) values.push(text);
    } else {
      values = [text];
    }
  }
  if (!block.multiple && values.length !== 1) throw new Error("single-select needs exactly one value");
  return values;
}

/** The answer is an ordinary user message; the server keeps no widget state. */
export function questionMessage(id, values) {
  return `question:${id} → ${JSON.stringify(values || [])}`;
}

/** Decide which native widget each block becomes. Pure so it can be tested
 * without a TTY; `tui.js` only turns this plan into renderables. */
export function planTranscript(blocks) {
  return (blocks || []).map((block, index) => {
    const key = blockKey(block, index);
    switch (block.kind) {
      case "text":
        return { key, widget: "text", source: block, text: block.text, sources: block.sources || [] };
      case "tool":
        return {
          key,
          source: block,
          widget: "card",
          tone: block.status === "error" ? "error" : block.status === "done" ? "done" : "running",
          title: `⚙ ${block.name} · ${block.status}${block.duration_ms ? ` · ${block.duration_ms} ms` : ""}`,
          lines: [
            truncate(JSON.stringify(block.arguments || {}), 120),
            ...(block.output ? [truncate(block.output, 400)] : []),
          ],
        };
      case "subagent":
        return {
          key,
          source: block,
          widget: "card",
          tone: block.status === "error" ? "error" : "note",
          title: `${"  ".repeat(block.depth)}↳ ${block.agent} · ${block.status}`,
          lines: [block.description, block.session_id],
          action: { type: "session", session_id: block.session_id },
        };
      case "progress":
        return {
          key,
          source: block,
          widget: "progress",
          label: block.label || "Progress",
          current: block.current,
          total: block.total,
          steps: block.steps || [],
        };
      case "actions":
        return { key, source: block, widget: "actions", prompt: block.prompt, options: block.options };
      case "question":
        return {
          key,
          source: block,
          widget: "question",
          header: block.header || "",
          prompt: block.prompt,
          multiple: block.multiple,
          allowFreeform: block.allowFreeform,
          options: block.options,
        };
      case "applet": {
        const badge = appletBadge(block);
        return {
          key,
          source: block,
          widget: "card",
          tone: "note",
          title: `▣ ${block.title}`,
          lines: [block.src, ...(badge ? [badge] : []), block.fallback || "Open in browser"],
          action: { type: "url", url: block.src },
        };
      }
      case "generated-output":
        return {
          key, widget: "generated-output", source: block,
          title: block.displayName,
          lines: [`${block.mime} · ${block.byteLength} bytes`],
        };
      case "document":
        return {
          key,
          source: block,
          widget: "document",
          title: `▤ ${block.title} · r${block.revision}`,
          badge: `r${block.revision}`,
          preview: truncate(block.content.replace(/\s+/g, " ").trim(), 240),
          lines: [truncate(block.content, 240)],
          actions: [
            { id: "accept", label: "Accept", value: documentMessage(block.id, block.revision, "accept") },
            { id: "reject", label: "Reject", value: documentMessage(block.id, block.revision, "reject") },
            { id: "copy", label: "Copy text", clipboardText: block.content },
          ],
        };
      default:
        return { key, source: block, widget: "text", text: describeBlock(block), sources: [] };
    }
  });
}

function truncate(value, limit) {
  const text = String(value || "");
  return text.length > limit ? `${text.slice(0, limit)}…` : text;
}

/** Short summary for status lines and tests. */
export function describeBlock(block) {
  switch (block?.kind) {
    case "text": return block.text;
    case "tool": return `⚙ ${block.name} ${block.status}`;
    case "subagent": return `↳ ${block.agent} ${block.status}`;
    case "progress": return `${block.label || "Progress"} ${block.current}/${block.total}`;
    case "actions": return `${block.prompt} (${block.options.length} choices)`;
    case "question": return `${block.prompt} (${block.multiple ? "multi" : "single"}: ${block.options.length})`;
    case "applet": return `▣ ${block.title}${appletBadge(block) ? ` · ${appletBadge(block)}` : ""}`;
    case "document": return `▤ ${block.title} · r${block.revision}`;
    default: return "";
  }
}
