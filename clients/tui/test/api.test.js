import assert from "node:assert/strict";
import test from "node:test";
import {
  HansClient,
  HttpError,
  authHeader,
  buildUrl,
  describeEvent,
  parseSseChunk,
  resolveConfig,
  sessionLabel,
  sessionRows,
} from "../src/api.js";

test("basic auth encodes user and password", () => {
  assert.equal(authHeader("alice", "secret"), "Basic YWxpY2U6c2VjcmV0");
});

test("config uses defaults and overrides", () => {
  assert.deepEqual(resolveConfig({}), {
    baseUrl: "http://127.0.0.1:8787",
    user: "",
    password: "",
  });
  assert.deepEqual(
    resolveConfig({ HANS_URL: "https://hans.example/", HANS_USER: "a", HANS_PASSWORD: "b" }),
    { baseUrl: "https://hans.example/", user: "a", password: "b" },
  );
});

test("buildUrl does not double the slash", () => {
  assert.equal(buildUrl("http://x:1/", "/api/me"), "http://x:1/api/me");
  assert.equal(buildUrl("http://x:1", "/api/me"), "http://x:1/api/me");
});

test("SSE frames split across chunks are reassembled", () => {
  const first = parseSseChunk("", 'data: {"type":"step","step":1}\n\ndata: {"type":"ass');
  assert.equal(first.events.length, 1);
  assert.equal(first.events[0].step, 1);
  assert.match(first.rest, /ass$/);

  const second = parseSseChunk(first.rest, 'istant","message":{"content":"hi"}}\n\n');
  assert.equal(second.events.length, 1);
  assert.equal(second.events[0].message.content, "hi");
  assert.equal(second.rest, "");
});

test("CRLF frames and malformed data are tolerated", () => {
  const parsed = parseSseChunk(
    "",
    'data: {"type":"done","steps":2}\r\n\r\ndata: not-json\r\n\r\n',
  );
  assert.equal(parsed.events.length, 1);
  assert.equal(parsed.events[0].type, "done");
});

test("session rows put children under their parent recursively", () => {
  const sessions = [
    { id: "c", parentId: "b", title: "grandchild", agent: "plan" },
    { id: "a", title: "root", agent: "general" },
    { id: "b", parentId: "a", title: "child", agent: "build" },
    { id: "d", parentId: "missing", title: "orphan", agent: "general" },
  ];
  const rows = sessionRows(sessions);
  assert.deepEqual(
    rows.map((row) => [row.session.id, row.depth]),
    [
      ["a", 0],
      ["b", 1],
      ["c", 2],
      ["d", 1],
    ],
  );
  assert.equal(sessionLabel(rows[0]), "root");
  assert.equal(sessionLabel(rows[1]), "  ↳ child [build]");
  assert.equal(sessionLabel(rows[2]), "    ↳ grandchild [plan]");
});

test("streamed events become transcript lines", () => {
  assert.deepEqual(describeEvent({ type: "assistant", message: { content: "hello" } }), {
    kind: "assistant",
    text: "hello",
  });
  assert.equal(describeEvent({ type: "step", step: 2 }), null);
  const subagent = describeEvent({
    type: "subagent",
    action: "start",
    description: "look",
    agent: "build",
    sessionId: "ses_1",
  });
  assert.equal(subagent.kind, "note");
  assert.match(subagent.text, /subagent look \(build\) started/);
  const failure = describeEvent({ type: "tool_result", name: "shell", ok: false, output: "no" });
  assert.equal(failure.kind, "error");
  assert.match(failure.text, /shell failed/);
});

test("client sends basic auth and streams parsed events", async () => {
  const requests = [];
  const body =
    'data: {"type":"step","step":1}\n\n' +
    'data: {"type":"assistant","message":{"content":"hi"}}\n\n' +
    'data: {"type":"done","steps":1}\n\n';
  const client = new HansClient({
    baseUrl: "http://hans.test",
    user: "alice",
    password: "pw",
    fetchImpl: async (url, options) => {
      requests.push({ url, options });
      return new Response(body, { status: 200, headers: { "content-type": "text/event-stream" } });
    },
  });
  const events = [];
  await client.sendMessage("ses_1", "hello", (event) => events.push(event.type));
  assert.deepEqual(events, ["step", "assistant", "done"]);
  assert.equal(requests[0].url, "http://hans.test/api/sessions/ses_1/messages");
  assert.equal(requests[0].options.method, "POST");
  assert.equal(requests[0].options.headers.authorization, authHeader("alice", "pw"));
  assert.equal(JSON.parse(requests[0].options.body).content, "hello");
});

test("client surfaces HTTP errors with the server message", async () => {
  const client = new HansClient({
    baseUrl: "http://hans.test",
    user: "alice",
    password: "pw",
    fetchImpl: async () =>
      new Response(JSON.stringify({ message: "rate limited" }), { status: 429 }),
  });
  await assert.rejects(client.listSessions(), (error) => {
    assert.ok(error instanceof HttpError);
    assert.equal(error.status, 429);
    assert.equal(error.message, "rate limited");
    return true;
  });
});
