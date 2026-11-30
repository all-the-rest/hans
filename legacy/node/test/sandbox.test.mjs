import test from "node:test"
import assert from "node:assert/strict"
import { mkdirSync, mkdtempSync, rmSync, symlinkSync } from "node:fs"
import { tmpdir } from "node:os"
import path from "node:path"
import { LandlockSandbox, LocalSandbox } from "../src/sandbox.js"
import { executeTool } from "../src/tools.js"
import { helperPath, hasHelper } from "./support.mjs"

function sandboxConfig(dir) {
  return {
    runtime: "local",
    dataDir: path.join(dir, "sandboxes"),
    uidBase: 20000,
    commandTimeoutMs: 20_000,
    maxOutputBytes: 64 * 1024,
  }
}

function quote(value) {
  return "'" + String(value).replace(/'/g, "'\\''") + "'"
}

test("local sandbox keeps one directory tree per user", async (t) => {
  const dir = mkdtempSync(path.join(tmpdir(), "hans-local-"))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const sandbox = new LocalSandbox(sandboxConfig(dir))

  await sandbox.writeFile("alice", "notes.txt", "alice-data")
  await sandbox.writeFile("bob", "notes.txt", "bob-data")
  assert.equal(await sandbox.readFile("alice", "notes.txt"), "alice-data")
  assert.equal(await sandbox.readFile("bob", "notes.txt"), "bob-data")

  const aliceDir = sandbox.paths("alice").workspace
  const bobDir = sandbox.paths("bob").workspace
  assert.notEqual(aliceDir, bobDir)
  assert.match(await sandbox.listFiles("alice"), /notes\.txt/)

  await assert.rejects(() => sandbox.readFile("alice", "../../etc/passwd"), /escapes/)
  await assert.rejects(() => executeTool(sandbox, "alice", "read_file", { path: "../../etc/passwd" }))
})

test("landlock sandbox confines commands to the user's workspace", async (t) => {
  if (!hasHelper()) {
    t.skip("hans-sandbox helper not built (run: docker build -f sandbox/Dockerfile -t hans-sandbox-build sandbox)")
    return
  }
  const dir = mkdtempSync(path.join(tmpdir(), "hans-landlock-"))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const sandbox = new LandlockSandbox({ ...sandboxConfig(dir), helper: helperPath() })

  const probe = await sandbox.probe()
  assert.equal(probe.ok, true, `probe failed: ${probe.reason}`)
  assert.ok(probe.abi >= 1)

  await sandbox.writeFile("alice", "secret.txt", "alice-secret")
  await sandbox.writeFile("bob", "secret.txt", "bob-secret")
  assert.equal(await sandbox.readFile("alice", "secret.txt"), "alice-secret")
  assert.match(await sandbox.listFiles("bob"), /secret\.txt/)

  const aliceDir = sandbox.paths("alice").workspace
  const absolute = await sandbox.exec("bob", `cat ${quote(path.join(aliceDir, "secret.txt"))}`)
  assert.notEqual(absolute.code, 0)
  assert.ok(!absolute.stdout.includes("alice-secret"), "bob must not read alice's file by absolute path")

  const relative = await sandbox.exec("bob", "cat ../../alice/workspace/secret.txt")
  assert.notEqual(relative.code, 0)
  assert.ok(!relative.stdout.includes("alice-secret"))

  const symlink = await sandbox.exec(
    "bob",
    `ln -sf ${quote(path.join(aliceDir, "secret.txt"))} steal && cat steal`,
  )
  assert.notEqual(symlink.code, 0)
  assert.ok(!symlink.stdout.includes("alice-secret"))

  const hostFile = await sandbox.exec("alice", "cat /etc/hostname")
  assert.notEqual(hostFile.code, 0, "paths outside the allowlist must be denied")

  const writeOutside = await sandbox.exec("alice", "echo x > /tmp/hans-escape")
  assert.notEqual(writeOutside.code, 0)

  const curl = await sandbox.exec("alice", "command -v curl >/dev/null 2>&1")
  if (curl.code === 0) {
    const network = await sandbox.exec("alice", "curl -sS --max-time 3 http://1.1.1.1 >/dev/null")
    assert.notEqual(network.code, 0, "network sockets must be blocked")
  }
})

test("edit_file never rewrites a file it could only read truncated", async (t) => {
  if (!hasHelper()) {
    t.skip("hans-sandbox helper not built")
    return
  }
  const dir = mkdtempSync(path.join(tmpdir(), "hans-edit-"))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const sandbox = new LandlockSandbox({ ...sandboxConfig(dir), helper: helperPath() })

  const content = "start\n" + "x".repeat(90_000) + "\nEND\n"
  await sandbox.writeFile("alice", "big.txt", content)
  const edited = await executeTool(sandbox, "alice", "edit_file", {
    path: "big.txt",
    old_text: "END",
    new_text: "DONE",
  })
  assert.match(edited, /edited/)
  const after = await sandbox.readFileDetailed("alice", "big.txt")
  assert.equal(after.truncated, false)
  assert.ok(after.text.endsWith("DONE\n"))
  assert.equal(after.bytes, content.length + 1)

  await sandbox.exec("alice", "yes x | head -c 1200000 > too-big.txt")
  await assert.rejects(
    () => executeTool(sandbox, "alice", "edit_file", { path: "too-big.txt", old_text: "x", new_text: "y" }),
    /larger than 1 MiB/,
  )
})

test("a planted symlink is not accepted as a sandbox workspace", async (t) => {
  const dir = mkdtempSync(path.join(tmpdir(), "hans-symlink-"))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const sandbox = new LandlockSandbox({ ...sandboxConfig(dir), helper: helperPath() })
  const dirs = sandbox.paths("alice")
  mkdirSync(dirs.base, { recursive: true, mode: 0o700 })
  symlinkSync(tmpdir(), dirs.workspace)
  await assert.rejects(() => sandbox.ensure("alice"), /cannot prepare sandbox directory/)
})

test("landlock sandbox kills commands that exceed the timeout", async (t) => {
  if (!hasHelper()) {
    t.skip("hans-sandbox helper not built")
    return
  }
  const dir = mkdtempSync(path.join(tmpdir(), "hans-timeout-"))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const sandbox = new LandlockSandbox({ ...sandboxConfig(dir), helper: helperPath() })
  const result = await sandbox.exec("alice", "sleep 10", { timeoutMs: 700 })
  assert.equal(result.code, 124)
  assert.match(result.stderr, /killed/)
})
