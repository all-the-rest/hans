import assert from "node:assert/strict";
import test from "node:test";
import {
  MAX_BLOCKS,
  actionTarget,
  applyEvent,
  blockKey,
  blocksFromMessages,
  SCHEMA_VERSION,
  appletBadge,
  describeBlock,
  documentMessage,
  lineDiff,
  parseBlock,
  parseBlocks,
  planTranscript,
  questionMessage,
  questionValues,
  textWithSources,
  toggleQuestionValue,
} from "../src/blocks.js";
import { sendErrorMessage } from "../src/tui.js";

test("all seven kinds parse and keep their wire fields", () => {
  const blocks = parseBlocks([
    { kind: "text", text: "hi" },
    { kind: "tool", id: "c1", name: "shell", arguments: { command: "ls" }, status: "running" },
    { kind: "subagent", session_id: "ses_x", agent: "build", depth: 1 },
    { kind: "progress", id: "p", label: "Work", steps: [{ label: "a" }], current: 1, total: 1 },
    { kind: "actions", id: "a", prompt: "?", options: [{ id: "yes", label: "Yes", value: "yes" }] },
    {
      kind: "question", id: "q", header: "Vorgehen", prompt: "Welche Schritte?",
      multiple: true, allowFreeform: true,
      options: [
        { id: "t", label: "Tests", value: "tests" },
        { id: "web", label: "Web", url: "https://example.test" },
      ],
    },
    { kind: "applet", id: "app", title: "Explorer", src: "https://example.test/app" },
  ]);
  assert.equal(blocks.length, 7);
  assert.deepEqual(blocks.map((block) => block.kind), [
    "text", "tool", "subagent", "progress", "actions", "question", "applet",
  ]);
  assert.equal(blocks[2].depth, 1);
  assert.equal(blocks[5].header, "Vorgehen");
  assert.equal(blocks[5].allowFreeform, true);
  assert.equal(blocks[5].options[1].url, "https://example.test");
  assert.equal(blocks[6].src, "https://example.test/app");
  assert.equal(blockKey(blocks[1]), "block-tool-c1");
  assert.equal(blockKey(blocks[5], 5), "block-question-q");
});

test("validation matches the rust crate guardrails", () => {
  assert.throws(() => parseBlocks([]), /block count/);
  assert.throws(() => parseBlocks(new Array(MAX_BLOCKS + 1).fill({ kind: "text" })), /block count/);
  assert.throws(() => parseBlock({ kind: "applet", title: "x", src: "javascript:alert(1)" }), /http\(s\)/);
  assert.throws(
    () => parseBlock({ kind: "actions", options: [{ id: "x", label: "X" }] }),
    /value or url/,
  );
  assert.throws(
    () => parseBlock({ kind: "actions", options: [{ id: "x", label: "X", value: "x" }, { id: "x", label: "Y", value: "y" }] }),
    /bad action id/,
  );

  const question = {
    kind: "question", id: "q", prompt: "?", multiple: true,
    options: [
      { id: "a", label: "A", value: "a" },
      { id: "b", label: "B", url: "https://example.test" },
    ],
  };
  assert.deepEqual(parseBlock(question).options.length, 2);
  assert.throws(() => parseBlock({ ...question, options: [] }), /bad question options/);
  assert.throws(
    () => parseBlock({ ...question, options: new Array(9).fill({ id: "x", label: "X", value: "x" }) }),
    /bad question options/,
  );
  assert.throws(
    () => parseBlock({ ...question, options: [{ id: "a", label: "A", value: "a" }, { id: "a", label: "B", value: "b" }] }),
    /bad question option id/,
  );
  assert.throws(() => parseBlock({ ...question, options: [{ id: "a", label: "A" }] }), /value or url/);
  assert.throws(
    () => parseBlock({ ...question, options: [{ id: "a", label: "A", url: "javascript:alert(1)" }] }),
    /http\(s\)/,
  );
  assert.throws(() => parseBlock({ ...question, id: "" }), /id and prompt/);
  assert.throws(() => parseBlock({ ...question, prompt: "" }), /id and prompt/);
  assert.throws(
    () => parseBlock({ ...question, options: [{ id: "b", label: "B", url: "https://example.test" }] }),
    /needs value or allowFreeform/,
  );
  assert.doesNotThrow(() => parseBlock({
    ...question,
    options: [{ id: "b", label: "B", url: "https://example.test" }],
    allowFreeform: true,
  }));
});

test("markdown links become citation chips", () => {
  const block = textWithSources("see [docs](https://example.test/docs) now");
  assert.equal(block.text, "see docs now");
  assert.deepEqual(block.sources, [{ label: "docs", url: "https://example.test/docs" }]);
});

test("stored messages become cards and tool results merge into their call", () => {
  const blocks = blocksFromMessages([
    { role: "user", content: "hello" },
    {
      role: "assistant",
      content: "",
      tool_calls: [{ id: "c1", name: "read_file", arguments: { path: "a.rs" } }],
    },
    { role: "tool", content: "file body", tool_call_id: "c1", name: "read_file" },
    { role: "ui", content: JSON.stringify([{ kind: "actions", id: "a1", prompt: "Next?", options: [{ id: "go", label: "Go", value: "go" }] }]) },
  ]);
  assert.equal(blocks.length, 3);
  assert.equal(blocks[1].kind, "tool");
  assert.equal(blocks[1].status, "done");
  assert.equal(blocks[1].output, "file body");
  assert.equal(blocks[2].kind, "actions");
});

test("a failed tool result turns its card red", () => {
  const blocks = blocksFromMessages([
    { role: "assistant", tool_calls: [{ id: "c2", name: "shell", arguments: {} }] },
    { role: "tool", content: "Error: denied", tool_call_id: "c2", name: "shell" },
  ]);
  assert.equal(blocks[0].status, "error");
  assert.equal(planTranscript(blocks)[0].tone, "error");
});

test("SSE events update blocks instead of adding duplicate lines", () => {
  let blocks = applyEvent([], { type: "tool_call", id: "c3", name: "shell", arguments: {} });
  assert.equal(blocks[0].status, "running");
  blocks = applyEvent(blocks, { type: "tool_result", id: "c3", name: "shell", ok: true, output: "ok" });
  assert.equal(blocks.length, 1);
  assert.equal(blocks[0].status, "done");
  blocks = applyEvent(blocks, {
    type: "ui",
    blocks: [{ kind: "progress", id: "p", label: "Review", steps: [], current: 1, total: 2 }],
  });
  // The server emits the SSE frame as {"type":"ui","message":{blocks:[…]}}.
  blocks = applyEvent(blocks, {
    type: "ui",
    message: { blocks: [{ kind: "progress", id: "p", label: "Review", steps: [], current: 2, total: 2 }] },
  });
  assert.equal(blocks.length, 2);
  assert.equal(blocks[1].current, 2);
  // The real SSE frame wraps blocks in `message` (see src/http.rs).
  blocks = applyEvent(blocks, {
    type: "ui",
    message: {
      blocks: [{
        kind: "question", id: "q1", prompt: "Weiter?", multiple: false,
        allowFreeform: false,
        options: [{ id: "yes", label: "Yes", value: "yes" }],
      }],
    },
  });
  assert.equal(blocks.length, 3);
  assert.equal(blocks[2].kind, "question");
  assert.equal(planTranscript(blocks)[2].widget, "question");
  blocks = applyEvent(blocks, { type: "subagent", action: "start", sessionId: "ses_child", agent: "build" });
  assert.equal(blocks[3].kind, "subagent");
  blocks = applyEvent(blocks, { type: "subagent", action: "finish", sessionId: "ses_child", ok: true });
  assert.equal(blocks[3].status, "done");
});

test("actions resolve to a message or a link", () => {
  const block = parseBlock({
    kind: "actions",
    id: "a",
    prompt: "Next?",
    options: [
      { id: "go", label: "Go", value: "go" },
      { id: "docs", label: "Docs", url: "https://example.test" },
    ],
  });
  assert.deepEqual(actionTarget(block, block.options[0]), { type: "message", value: "go" });
  assert.deepEqual(actionTarget(block, block.options[1]), { type: "url", url: "https://example.test" });
  assert.equal(describeBlock(block), "Next? (2 choices)");
});

test("the render plan uses native widget kinds", () => {
  const plan = planTranscript(parseBlocks([
    { kind: "text", text: "hello" },
    { kind: "tool", id: "c", name: "shell", status: "done", output: "ok" },
    { kind: "subagent", session_id: "ses_x", agent: "build", depth: 1 },
    { kind: "progress", id: "p", label: "Work", steps: [], current: 1, total: 2 },
    { kind: "actions", id: "a", prompt: "?", options: [{ id: "go", label: "Go", value: "go" }] },
    { kind: "question", id: "q", prompt: "?", multiple: true, options: [{ id: "a", label: "A", value: "a" }] },
    { kind: "applet", id: "app", title: "Explorer", src: "https://example.test" },
  ]));
  assert.deepEqual(plan.map((item) => item.widget), [
    "text", "card", "card", "progress", "actions", "question", "card",
  ]);
  assert.equal(plan[2].action.type, "session");
  assert.equal(plan[6].action.type, "url");
  assert.equal(plan[3].current, 1);
  assert.equal(plan[5].key, "block-question-q");
});

test("question answers use option order and the normal message path", () => {
  const block = parseBlock({
    kind: "question", id: "next", header: "Vorgehen", prompt: "Welche Schritte?",
    multiple: true, allowFreeform: true,
    options: [
      { id: "t", label: "Tests", value: "tests" },
      { id: "d", label: "Doku", value: "docs" },
      { id: "web", label: "Web", url: "https://example.test" },
    ],
  });
  let selected = [];
  selected = toggleQuestionValue(selected, "docs", true);
  selected = toggleQuestionValue(selected, "tests", true);
  selected = toggleQuestionValue(selected, "tests", true); // No duplicates.
  assert.deepEqual(selected, ["docs"]);
  assert.deepEqual(questionValues(block, selected, " note "), ["docs", "note"]);
  assert.equal(questionMessage("next", questionValues(block, ["tests", "docs"], "")),
    'question:next → ["tests","docs"]');
  assert.deepEqual(questionValues(block, [], ""), []);

  const single = parseBlock({
    kind: "question", id: "q", prompt: "?", multiple: false, allowFreeform: true,
    options: [{ id: "a", label: "A", value: "one" }],
  });
  assert.deepEqual(questionValues(single, ["one"], "custom"), ["custom"]);
  assert.throws(() => questionValues(single, [], ""), /exactly one value/);
  assert.throws(() => questionValues(single, ["missing"], ""), /unknown question value/);
});

test("a 409 from a running turn stays visible", () => {
  const message = sendErrorMessage({ status: 409, message: "session is busy" });
  assert.match(message, /409/);
  assert.match(message, /session is busy/);
  assert.match(sendErrorMessage({ status: 500, message: "boom" }), /boom/);
});

test("schema 3 document blocks validate and keep a stable key", () => {
  assert.equal(SCHEMA_VERSION, 3);
  const block = parseBlock({
    kind: "document", id: "spec", title: "Spec", revision: 3,
    content: "one\ntwo\nthree",
  });
  assert.deepEqual(block, {
    kind: "document", id: "spec", title: "Spec", revision: 3, content: "one\ntwo\nthree",
  });
  assert.equal(blockKey(block), "document:spec");
  assert.equal(describeBlock(block), "▤ Spec · r3");
  assert.throws(() => parseBlock({ ...block, id: "" }), /document id/);
  assert.throws(() => parseBlock({ ...block, title: "" }), /document title/);
  assert.throws(() => parseBlock({ ...block, revision: 0 }), /revision/);
  assert.throws(() => parseBlock({ ...block, content: "x".repeat(200_001) }), /too long/);
});

test("real ui SSE frames render document cards and vetted applet badges", () => {
  const blocks = applyEvent([], {
    type: "ui",
    message: {
      blocks: [
        { kind: "document", id: "spec", title: "Spec", revision: 2, content: "alpha\nbeta" },
        {
          kind: "applet", id: "bundle", title: "Vetted", src: "https://app.example/app",
          version: "v1.2.3", sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        },
      ],
    },
  });
  assert.equal(blocks.length, 2);
  const plan = planTranscript(blocks);
  assert.equal(plan[0].widget, "document");
  assert.equal(plan[0].title, "▤ Spec · r2");
  assert.match(plan[0].preview, /alpha beta/);
  assert.deepEqual(plan[0].actions.filter((action) => action.id !== "copy").map((action) => action.value), [
    "document:spec accept r2", "document:spec reject r2",
  ]);
  assert.deepEqual(plan[0].actions.find((action) => action.id === "copy"), {
    id: "copy", label: "Copy text", clipboardText: "alpha\nbeta",
  });
  assert.equal(plan[1].action.type, "url");
  assert.match(plan[1].lines.join(" "), /v1\.2\.3 · sha256:0123456789ab…/);
  assert.equal(documentMessage("spec", 2, "reject"), "document:spec reject r2");
  assert.throws(() => documentMessage("spec", 2, "maybe"), /decision/);
});

test("applet metadata is strict and http bundles without metadata still work", () => {
  const sha = "a".repeat(64);
  assert.match(appletBadge({ version: "v1", sha256: sha }), /sha256:aaaaaaaaaaaa…/);
  assert.equal(appletBadge({ src: "http://app.example/app" }), "");
  assert.throws(
    () => parseBlock({ kind: "applet", title: "x", src: "http://app.example", version: "v1" }),
    /https src/,
  );
  assert.throws(
    () => parseBlock({ kind: "applet", title: "x", src: "https://app.example", sha256: "ABC" }),
    /sha256/,
  );
  assert.equal(parseBlock({ kind: "applet", title: "x", src: "http://app.example/app" }).src,
    "http://app.example/app");
});

test("lineDiff produces a readable unified diff with context", () => {
  const before = ["one", "two", "three", "four", "five", "six"].join("\n");
  const after = ["one", "two", "changed", "four", "five", "six"].join("\n");
  const diff = lineDiff(before, after);
  assert.match(diff, /@@ -\d+,\d+ \+\d+,\d+ @@/);
  assert.match(diff, /-three/);
  assert.match(diff, /\+\+\+changed|\+changed/);
  assert.match(diff, / one\n/);
  assert.equal(lineDiff(before, before), "");
});


test("document copy provides full UTF-8 revision text, not the truncated preview or an agent message", () => {
  const content = "Grüße — selected revision\n" + "Long text ".repeat(100);
  const [item] = planTranscript([{ kind: "document", id: "export", title: "Notes", revision: 3, content }]);
  const action = item.actions.find((entry) => entry.id === "copy");
  assert.ok(item.preview.length < content.length);
  assert.equal(action.clipboardText, content);
  assert.equal(action.value, undefined);
});
