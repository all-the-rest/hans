import test from "node:test"
import assert from "node:assert/strict"
import { spawnSync } from "node:child_process"
import { mkdtempSync, rmSync, readFileSync } from "node:fs"
import { tmpdir } from "node:os"
import path from "node:path"
import { root, hasHelper, helperPath } from "./support.mjs"

function run(args, env = {}) {
  return spawnSync(process.execPath, [path.join(root, "bin", "hans.js"), ...args], {
    cwd: root,
    env: { ...process.env, ...env },
    encoding: "utf8",
    timeout: 30_000,
  })
}

test("hans init writes a usable config next to itself", (t) => {
  const dir = mkdtempSync(path.join(tmpdir(), "hans-init-"))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = path.join(dir, "hans.json")
  const result = run(["init", "test-password"], { HANS_CONFIG: file })
  assert.equal(result.status, 0, result.stderr)
  assert.match(result.stdout, /wrote .*hans\.json/)

  const config = JSON.parse(readFileSync(file, "utf8"))
  assert.equal(config.db, path.join(dir, "hans.db"))
  assert.equal(config.sandbox.dataDir, path.join(dir, "sandboxes"))
  assert.equal(config.users[0].username, "admin")
  assert.equal(config.users[0].role, "admin")
  assert.match(config.users[0].passwordHash, /^scrypt\$/)

  const again = run(["init", "other"], { HANS_CONFIG: file })
  assert.notEqual(again.status, 0)
  assert.match(again.stderr, /already exists/)
})

test("hans hash and version work without a config", () => {
  const hash = run(["hash", "hunter2"], { HANS_CONFIG: "/nonexistent/hans.json" })
  assert.equal(hash.status, 0, hash.stderr)
  assert.match(hash.stdout.trim(), /^scrypt\$/)

  const version = run(["version"])
  assert.equal(version.status, 0)
  assert.match(version.stdout, /^hans \d+\.\d+\.\d+/)
})

test("hans sandbox probe reports the Landlock ABI", (t) => {
  if (!hasHelper()) {
    t.skip("hans-sandbox helper not built")
    return
  }
  const result = run(["sandbox", "probe"], {
    HANS_CONFIG: "/nonexistent/hans.json",
    HANS_SANDBOX_HELPER: helperPath(),
  })
  assert.equal(result.status, 0, result.stderr)
  const probe = JSON.parse(result.stdout)
  assert.equal(probe.ok, true)
  assert.ok(probe.abi >= 1)
})
