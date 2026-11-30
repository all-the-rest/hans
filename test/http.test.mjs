import test from "node:test"
import assert from "node:assert/strict"
import http from "node:http"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import path from "node:path"
import { hashPassword } from "../src/auth.js"
import { validateConfig } from "../src/config.js"
import { createServer } from "../src/server.js"
import { basic, freePort, hasHelper, helperPath } from "./support.mjs"

function parseSSE(text) {
  const events = []
  for (const block of text.split("\n\n")) {
    const line = block.split("\n").find((entry) => entry.startsWith("data:"))
    if (!line) continue
    try {
      events.push(JSON.parse(line.slice(5).trim()))
    } catch {
      // ignore malformed keepalive
    }
  }
  return events
}

test("HTTP API isolates sessions and runs the agent in the sandbox", async (t) => {
  const dir = mkdtempSync(path.join(tmpdir(), "hans-http-"))
  const config = validateConfig({
    secret: "0123456789abcdef0123456789abcdef",
    host: "127.0.0.1",
    port: 8787,
    db: path.join(dir, "hans.db"),
    users: [
      { username: "alice", passwordHash: hashPassword("alicepw"), role: "admin" },
      { username: "bob", passwordHash: hashPassword("bobpw"), role: "user" },
    ],
    sandbox: {
      runtime: hasHelper() ? "landlock" : "local",
      helper: helperPath(),
      dataDir: path.join(dir, "sandboxes"),
      uidBase: 20000,
      commandTimeoutMs: 20_000,
      maxOutputBytes: 64 * 1024,
    },
    provider: { type: "fake" },
    agent: { maxSteps: 8, historyMessages: 40 },
  })

  const { server, store, sandbox } = await createServer(config, {
    logger: { info: () => {}, warn: () => {} },
  })
  const port = await freePort()
  await new Promise((resolve) => server.listen(port, "127.0.0.1", resolve))
  const base = `http://127.0.0.1:${port}`
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve))
    await sandbox.stopAll()
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })

  const auth = (username, password) => ({ authorization: basic(username, password) })
  const alice = auth("alice", "alicepw")
  const bob = auth("bob", "bobpw")
  const jsonHeaders = (headers) => ({ ...headers, "content-type": "application/json" })

  const health = await fetch(`${base}/api/health`)
  assert.equal(health.status, 200)
  assert.equal((await health.json()).sandbox, sandbox.kind)

  assert.equal((await fetch(`${base}/api/me`)).status, 401)
  assert.equal((await fetch(`${base}/api/me`, { headers: auth("alice", "wrong") })).status, 401)

  const me = await fetch(`${base}/api/me`, { headers: alice })
  assert.equal(me.status, 200)
  assert.equal((await me.json()).username, "alice")
  const cookie = me.headers.get("set-cookie")
  assert.match(cookie, /hans_session=/)
  const viaCookie = await fetch(`${base}/api/me`, { headers: { cookie: cookie.split(";")[0] } })
  assert.equal((await viaCookie.json()).username, "alice")

  const create = async (headers) =>
    (await (await fetch(`${base}/api/sessions`, { method: "POST", headers: jsonHeaders(headers), body: "{}" })).json())
  const aliceSession = await create(alice)
  const bobSession = await create(bob)
  assert.notEqual(aliceSession.id, bobSession.id)

  const list = async (headers) =>
    (await (await fetch(`${base}/api/sessions`, { headers })).json()).data.map((session) => session.id)
  assert.deepEqual(await list(alice), [aliceSession.id])
  assert.deepEqual(await list(bob), [bobSession.id])
  assert.equal((await fetch(`${base}/api/sessions/${aliceSession.id}`, { headers: bob })).status, 404)
  assert.equal((await fetch(`${base}/api/sessions/${aliceSession.id}`, { method: "DELETE", headers: bob })).status, 404)

  async function message(headers, sessionID, content) {
    const response = await fetch(`${base}/api/sessions/${sessionID}/messages`, {
      method: "POST",
      headers: jsonHeaders(headers),
      body: JSON.stringify({ content }),
    })
    assert.equal(response.status, 200)
    return parseSSE(await response.text())
  }

  const writeEvents = await message(alice, aliceSession.id, "write: secret.txt | alice-secret")
  const writeResult = writeEvents.find((event) => event.type === "tool_result" && event.name === "write_file")
  assert.ok(writeResult)
  assert.equal(writeResult.ok, true)
  assert.match(writeResult.output, /alice-secret|wrote/)

  const readEvents = await message(alice, aliceSession.id, "shell: cat secret.txt")
  const readResult = readEvents.find((event) => event.type === "tool_result" && event.name === "shell")
  assert.match(readResult.output, /alice-secret/)
  assert.ok(readEvents.some((event) => event.type === "done"))

  const stored = await (await fetch(`${base}/api/sessions/${aliceSession.id}`, { headers: alice })).json()
  assert.ok(stored.messages.length >= 4)
  assert.ok(stored.messages.some((entry) => entry.role === "tool" && entry.name === "shell"))

  if (sandbox.kind === "landlock") {
    const crossEvents = await message(bob, bobSession.id, "shell: cat ../../alice/workspace/secret.txt")
    const crossResult = crossEvents.find((event) => event.type === "tool_result" && event.name === "shell")
    assert.match(crossResult.output, /Permission denied|No such file/)
    assert.ok(!crossResult.output.includes("alice-secret"))
  }

  assert.equal((await fetch(`${base}/api/sessions/${bobSession.id}`, { method: "DELETE", headers: bob })).status, 204)
  assert.equal((await fetch(`${base}/api/sessions/${bobSession.id}`, { headers: bob })).status, 404)
})


test("a disconnected client aborts the run and releases the session lock", async (t) => {
  const dir = mkdtempSync(path.join(tmpdir(), "hans-abort-"))
  const config = validateConfig({
    secret: "0123456789abcdef0123456789abcdef",
    host: "127.0.0.1",
    port: 8787,
    db: path.join(dir, "hans.db"),
    users: [{ username: "alice", passwordHash: hashPassword("alicepw"), role: "admin" }],
    sandbox: {
      runtime: hasHelper() ? "landlock" : "local",
      helper: helperPath(),
      dataDir: path.join(dir, "sandboxes"),
      uidBase: 20000,
      commandTimeoutMs: 20_000,
      maxOutputBytes: 64 * 1024,
    },
    provider: { type: "fake" },
    agent: { maxSteps: 8, historyMessages: 40 },
  })

  const { server, store, sandbox } = await createServer(config, {
    logger: { info: () => {}, warn: () => {} },
  })
  const port = await freePort()
  await new Promise((resolve) => server.listen(port, "127.0.0.1", resolve))
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve))
    await sandbox.stopAll()
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })

  const headers = {
    authorization: basic("alice", "alicepw"),
    "content-type": "application/json",
  }
  const session = await (
    await fetch(`http://127.0.0.1:${port}/api/sessions`, {
      method: "POST",
      headers,
      body: "{}",
    })
  ).json()

  await new Promise((resolve, reject) => {
    const request = http.request(
      {
        host: "127.0.0.1",
        port,
        path: `/api/sessions/${session.id}/messages`,
        method: "POST",
        headers,
      },
      (response) => {
        let text = ""
        const timer = setTimeout(() => {
          request.destroy()
          resolve()
        }, 5_000)
        response.on("data", (chunk) => {
          text += chunk.toString("utf8")
          if (text.includes('"type":"tool_call"')) {
            clearTimeout(timer)
            request.destroy()
            resolve()
          }
        })
        response.on("error", () => {})
      },
    )
    request.on("error", reject)
    request.end(JSON.stringify({ content: "shell: sleep 5" }))
  })

  await new Promise((resolve) => setTimeout(resolve, 250))
  const started = Date.now()
  const response = await fetch(`http://127.0.0.1:${port}/api/sessions/${session.id}/messages`, {
    method: "POST",
    headers,
    body: JSON.stringify({ content: "shell: echo after-abort" }),
  })
  assert.equal(response.status, 200)
  const events = parseSSE(await response.text())
  assert.ok(events.some((event) => event.type === "tool_result" && /after-abort/.test(event.output)))
  assert.ok(Date.now() - started < 4_000, "the aborted sleep must not hold the session lock")
})
