#!/usr/bin/env node
import { accessSync, constants, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs"
import path from "node:path"
import { randomBytes } from "node:crypto"
import { hashPassword } from "../src/auth.js"
import { loadConfig } from "../src/config.js"
import { createServer } from "../src/server.js"
import { createSandbox, probeSandbox } from "../src/sandbox.js"
import { createProvider } from "../src/provider.js"
import { VERSION } from "../src/version.js"

const command = process.argv[2] ?? "serve"

function configPath() {
  return process.env.HANS_CONFIG ?? path.resolve(process.cwd(), "hans.json")
}

/**
 * Check that the database file and its directory are usable without creating
 * either. A first run may not have the directory yet, so walk up to the nearest
 * existing ancestor and require it to be writable.
 */
function checkDatabase(file) {
  try {
    if (existsSync(file)) accessSync(file, constants.R_OK | constants.W_OK)
    let dir = path.dirname(file)
    while (!existsSync(dir) && path.dirname(dir) !== dir) dir = path.dirname(dir)
    accessSync(dir, constants.W_OK)
    return { path: file, writable: true }
  } catch (error) {
    return { path: file, error: error.message }
  }
}

function printHelp() {
  console.log(`hans ${VERSION}

Usage:
  hans init [password] [--force]   write a starter config (default: ./hans.json)
  hans init --password <password>  same, safe for passwords starting with --
  hans serve                       start the server
  hans hash <password>             create a scrypt password hash
  hans sandbox probe               check the Landlock/seccomp helper
  hans doctor                      check config, helper, database and provider
  hans version                     print the version

Environment:
  HANS_CONFIG            path to hans.json
  HANS_SECRET            overrides config.secret
  HANS_API_KEY           overrides provider.apiKey
  HANS_HOST / HANS_PORT  overrides host/port
  HANS_DB                overrides config.db
  HANS_SANDBOX_HELPER    path to the hans-sandbox helper
  HANS_SANDBOX_RUNTIME   auto | landlock | local
  HANS_PROVIDER          none | openai | fake
  HANS_PROVIDER_BASE_URL OpenAI-compatible base URL
  HANS_PROVIDER_MODEL    model name
`)
}

async function main() {
  if (command === "version" || command === "--version" || command === "-v") {
    console.log(`hans ${VERSION}`)
    return
  }

  if (command === "help" || command === "--help" || command === "-h") {
    printHelp()
    return
  }

  if (command === "hash") {
    const password = process.argv[3]
    if (!password) throw new Error("usage: hans hash <password>")
    console.log(hashPassword(password))
    return
  }

  if (command === "init") {
    const args = process.argv.slice(3)
    let force = false
    let password
    for (let index = 0; index < args.length; index++) {
      const arg = args[index]
      if (arg === "--force") {
        force = true
      } else if (arg === "--password") {
        password = args[++index]
        if (password === undefined) throw new Error("usage: hans init --password <password>")
      } else if (!arg.startsWith("--") && password === undefined) {
        password = arg
      }
    }
    if (password === undefined) password = randomBytes(12).toString("base64url")
    const file = configPath()
    if (existsSync(file) && !force) {
      throw new Error(`${file} already exists (use --force to overwrite)`)
    }
    const baseDir = path.dirname(file)
    const example = {
      secret: randomBytes(32).toString("base64url"),
      host: "127.0.0.1",
      port: 8787,
      db: path.join(baseDir, "hans.db"),
      users: [{ username: "admin", passwordHash: hashPassword(password), role: "admin" }],
      sandbox: {
        runtime: "auto",
        dataDir: path.join(baseDir, "sandboxes"),
        uidBase: 20000,
        commandTimeoutMs: 120000,
        maxOutputBytes: 65536,
      },
      provider: { type: "none" },
      agent: { maxSteps: 16, historyMessages: 40 },
    }
    mkdirSync(path.dirname(file), { recursive: true })
    writeFileSync(file, JSON.stringify(example, null, 2) + "\n", { mode: 0o600 })
    console.log(`wrote ${file}`)
    console.log(`admin password: ${password}`)
    console.log("set provider.type/baseUrl/apiKey/model to use a model, then run: hans serve")
    return
  }

  if (command === "sandbox") {
    const sub = process.argv[3] ?? "probe"
    if (sub !== "probe") throw new Error("usage: hans sandbox probe")
    const config = existsSync(configPath())
      ? loadConfig(configPath())
      : {
          sandbox: {
            runtime: "landlock",
            helper: process.env.HANS_SANDBOX_HELPER,
            dataDir: path.resolve("data", "sandboxes"),
            uidBase: 20000,
            commandTimeoutMs: 120000,
            maxOutputBytes: 65536,
          },
        }
    const probe = await probeSandbox(config.sandbox)
    console.log(JSON.stringify(probe, null, 2))
    if (!probe.ok) process.exitCode = 2
    return
  }

  if (command === "doctor") {
    const file = configPath()
    const config = loadConfig(file)
    const probe = await probeSandbox(config.sandbox)
    let sandbox
    try {
      sandbox = await createSandbox(config.sandbox, { logger: { info: () => {}, warn: () => {} } })
    } catch (error) {
      sandbox = { kind: `error: ${error.message}` }
    }
    let provider
    try {
      provider = createProvider(config.provider).constructor.name
    } catch (error) {
      provider = `error: ${error.message}`
    }
    const report = {
      version: VERSION,
      config: file,
      db: checkDatabase(config.db),
      users: config.users.map((user) => ({ username: user.username, role: user.role })),
      sandbox: { runtime: config.sandbox.runtime, active: sandbox.kind, helper: probe },
      provider: { type: config.provider.type, model: config.provider.model ?? null, client: provider },
    }
    console.log(JSON.stringify(report, null, 2))
    if (report.db.error) process.exitCode = 2
    if (!probe.ok && config.sandbox.runtime !== "local") process.exitCode = 2
    return
  }

  if (command !== "serve") throw new Error(`unknown command: ${command} (try: hans help)`)

  const file = configPath()
  const config = loadConfig(file)
  const { server, store, sandbox } = await createServer(config)
  const host = config.host
  const port = config.port

  server.on("error", (error) => {
    console.error(`hans: server error: ${error.message}`)
    process.exit(1)
  })

  server.listen(port, host, () => {
    console.log(`hans ${VERSION} listening on http://${host}:${port}`)
    console.log(`hans: config=${file} users=${config.users.length} sandbox=${sandbox.kind} provider=${config.provider.type}`)
  })

  let shuttingDown = false
  const shutdown = async (signal) => {
    if (shuttingDown) return
    shuttingDown = true
    console.log(`hans: ${signal} received, shutting down`)
    server.close()
    try {
      await sandbox.stopAll()
    } finally {
      store.close()
      process.exit(0)
    }
  }
  process.on("SIGINT", () => shutdown("SIGINT"))
  process.on("SIGTERM", () => shutdown("SIGTERM"))
}

main().catch((error) => {
  console.error(`hans: ${error.message}`)
  process.exit(1)
})
