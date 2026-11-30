import assert from "node:assert/strict";
import test from "node:test";
import {
  MAX_BLOCKS,
  actionTarget,
  applyEvent,
  blockKey,
  blocksFromMessages,
  describeBlock,
  parseBlock,
  parseBlocks,
  planTranscript,
  textWithSources,
} from "../src/blocks.js";

test("all six kinds parse and keep their wire fields", () => {
  const blocks = parseBlocks([
    { kind: "text", text: "hi" },
    { kind: "tool", id: "c1", name: "shell", arguments: { command: "ls" }, status: "running" },
    { kind: "subagent", session_id: "ses_x", agent: "build", depth: 1 },
    { kind: "progress", id: "p", label: "Work", steps: [{ label: "a" }], current: 1, total: 1 },
    { kind: "actions", id: "a", prompt: "?", options: [{ id: "yes", label: "Yes", value: "yes" }] },
    { kind: "applet", id: "app", title: "Explorer", src: "https://example.test/app" },
  ]);
  assert.equal(blocks.length, 6);
  assert.deepEqual(blocks.map((block) => block.kind), [
    "text", "tool", "subagent", "progress", "actions", "applet",
  ]);
  assert.equal(blocks[2].depth, 1);
  assert.equal(blocks[5].src, "https://example.test/app");
  assert.equal(blockKey(blocks[1]), "block-tool-c1");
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
  blocks = applyEvent(blocks, { type: "subagent", action: "start", sessionId: "ses_child", agent: "build" });
  assert.equal(blocks[2].kind, "subagent");
  blocks = applyEvent(blocks, { type: "subagent", action: "finish", sessionId: "ses_child", ok: true });
  assert.equal(blocks[2].status, "done");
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
    { kind: "applet", id: "app", title: "Explorer", src: "https://example.test" },
  ]));
  assert.deepEqual(plan.map((item) => item.widget), [
    "text", "card", "card", "progress", "actions", "card",
  ]);
  assert.equal(plan[2].action.type, "session");
  assert.equal(plan[5].action.type, "url");
  assert.equal(plan[3].current, 1);
});
