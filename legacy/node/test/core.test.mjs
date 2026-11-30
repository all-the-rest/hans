import test from "node:test"
import assert from "node:assert/strict"
import { mkdtempSync, rmSync, statSync } from "node:fs"
import { tmpdir } from "node:os"
import path from "node:path"
import { hashPassword, verifyPassword, signCookie, verifyCookie, parseBasic } from "../src/auth.js"
import { validateConfig } from "../src/config.js"
import { Store } from "../src/db.js"
import { resolveInWorkspace } from "../src/sandbox.js"
import { FakeProvider, createProvider } from "../src/provider.js"
import { basic } from "./support.mjs"

test("password hashing, cookies and Basic auth parsing", () => {
  const hash = hashPassword("correct horse")
  assert.equal(verifyPassword("correct horse", hash), true)
  assert.equal(verifyPassword("wrong", hash), false)
  assert.equal(verifyPassword("correct horse", "nope"), false)

  const expires = Math.floor(Date.now() / 1000) + 60
  const token = signCookie("a-secret-with-enough-length", "alice", expires)
  assert.equal(verifyCookie("a-secret-with-enough-length", token), "alice")
  assert.equal(verifyCookie("a-secret-with-enough-length", signCookie("a-secret-with-enough-length", "john.doe", expires)), "john.doe")
  assert.equal(verifyCookie("another-secret-enough", token), undefined)
  assert.equal(verifyCookie("a-secret-with-enough-length", token, (expires + 1) * 1000), undefined)
  assert.deepEqual(parseBasic(basic("alice", "pw:with:colons")), { username: "alice", password: "pw:with:colons" })
})

test("config validation applies sandbox defaults and rejects bad runtimes", () => {
  const config = validateConfig({
    secret: "0123456789abcdef",
    users: [{ username: "alice", passwordHash: hashPassword("pw") }],
  })
  assert.equal(config.users[0].role, "admin")
  assert.equal(config.sandbox.runtime, "auto")
  assert.equal(config.sandbox.uidBase, 20000)
  assert.equal(config.provider.type, "none")

  assert.throws(
    () =>
      validateConfig({
        secret: "0123456789abcdef",
        users: [{ username: "alice", passwordHash: hashPassword("pw") }],
        sandbox: { runtime: "docker" },
      }),
    /sandbox.runtime/,
  )

  process.env.HANS_PROVIDER = "fake"
  process.env.HANS_SANDBOX_RUNTIME = "landlock"
  try {
    const overridden = validateConfig({
      secret: "0123456789abcdef",
      users: [{ username: "alice", passwordHash: hashPassword("pw") }],
    })
    assert.equal(overridden.provider.type, "fake")
    assert.equal(overridden.sandbox.runtime, "landlock")
  } finally {
    delete process.env.HANS_PROVIDER
    delete process.env.HANS_SANDBOX_RUNTIME
  }
})

test("shared SQLite store filters sessions by owner and allocates stable UIDs", (t) => {
  const dir = mkdtempSync(path.join(tmpdir(), "hans-db-"))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const store = new Store(path.join(dir, "hans.db"))
  t.after(() => store.close())
  assert.equal(statSync(path.join(dir, "hans.db")).mode & 0o777, 0o600)

  const alice = store.createSession("alice", "alice session")
  const bob = store.createSession("bob", "bob session")
  assert.equal(store.listSessions("alice").length, 1)
  assert.equal(store.listSessions("bob").length, 1)
  assert.equal(store.getSession(bob.id, "alice"), undefined)
  assert.equal(store.deleteSession(bob.id, "alice"), false)
  assert.equal(store.deleteSession(bob.id, "bob"), true)

  const aliceUid = store.allocateUid("alice", 20000)
  const bobUid = store.allocateUid("bob", 20000)
  assert.notEqual(aliceUid, bobUid)
  assert.equal(store.allocateUid("alice", 20000), aliceUid)
  assert.ok(aliceUid >= 20000)

  store.addMessage(alice.id, { role: "user", content: "hello" }, "alice")
  store.addMessage(alice.id, { role: "assistant", content: "hi" }, "alice")
  assert.throws(() => store.addMessage(alice.id, { role: "user", content: "intruder" }, "bob"))
  assert.equal(store.listMessages(alice.id, "bob").length, 0)
  assert.deepEqual(
    store.listMessages(alice.id, "alice").map((message) => message.content),
    ["hello", "hi"],
  )
  assert.deepEqual(
    store.listMessages(alice.id, "alice", 1).map((message) => message.content),
    ["hi"],
  )
})

test("workspace paths cannot escape /workspace", () => {
  assert.equal(resolveInWorkspace("src/index.js"), "/workspace/src/index.js")
  assert.equal(resolveInWorkspace("/workspace/a/../b"), "/workspace/b")
  assert.throws(() => resolveInWorkspace("../../etc/passwd"), /escapes/)
  assert.throws(() => resolveInWorkspace("/etc/passwd"), /escapes/)
})

test("fake provider runs a shell tool call before answering", async () => {
  const provider = createProvider({ type: "fake" })
  const first = await provider.chat({ messages: [{ role: "user", content: "shell: echo hi" }], tools: [] })
  assert.equal(first.toolCalls[0].name, "shell")
  assert.equal(first.toolCalls[0].arguments.command, "echo hi")
  const second = await provider.chat({
    messages: [
      { role: "user", content: "shell: echo hi" },
      { role: "tool", content: "hi", name: "shell" },
    ],
    tools: [],
  })
  assert.match(second.content, /Tool result/)
})

test("fake provider follows a configured script", async () => {
  const provider = new FakeProvider({ script: [{ content: "scripted answer" }] })
  const response = await provider.chat({ messages: [{ role: "user", content: "anything" }], tools: [] })
  assert.equal(response.content, "scripted answer")
})
