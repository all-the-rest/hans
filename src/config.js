import { readFileSync } from "node:fs"
import path from "node:path"

const USERNAME = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/

export const DEFAULT_DB = "/var/lib/hans/hans.db"

function fail(message) {
  throw new Error(message)
}

function normalizeUser(user, index) {
  if (!user || typeof user !== "object") fail(`users[${index}] must be an object`)
  if (typeof user.username !== "string" || !USERNAME.test(user.username)) {
    fail(`users[${index}].username must match ${USERNAME}`)
  }
  if (typeof user.passwordHash !== "string" || !user.passwordHash.startsWith("scrypt$")) {
    fail(`users[${index}].passwordHash is missing or not a scrypt hash (use "hans hash <password>")`)
  }
  const role = user.role ?? "user"
  if (role !== "user" && role !== "admin") fail(`users[${index}].role must be "user" or "admin"`)
  return { username: user.username, passwordHash: user.passwordHash, role }
}

export function validateConfig(input, file = "<config>") {
  if (!input || typeof input !== "object") fail(`${file}: config must be a JSON object`)

  const secret = process.env.HANS_SECRET ?? input.secret
  if (typeof secret !== "string" || secret.length < 16) {
    fail("config.secret must be a string with at least 16 characters")
  }

  if (!Array.isArray(input.users) || input.users.length === 0) fail("config.users must not be empty")
  const users = input.users.map(normalizeUser)
  const names = new Set()
  for (const user of users) {
    if (names.has(user.username)) fail(`duplicate username: ${user.username}`)
    names.add(user.username)
  }
  if (!users.some((user) => user.role === "admin")) users[0].role = "admin"

  const port = Number(process.env.HANS_PORT ?? input.port ?? 8787)
  if (!Number.isInteger(port) || port < 1 || port > 65535) fail("config.port must be a valid TCP port")

  const host = process.env.HANS_HOST ?? input.host ?? "127.0.0.1"
  if (typeof host !== "string" || host.length === 0) fail("config.host must be a non-empty string")

  const db = path.resolve(process.env.HANS_DB ?? input.db ?? DEFAULT_DB)

  const sandboxInput = input.sandbox ?? {}
  const sandbox = {
    runtime: process.env.HANS_SANDBOX_RUNTIME ?? sandboxInput.runtime ?? "auto",
    helper: sandboxInput.helper ?? process.env.HANS_SANDBOX_HELPER,
    dataDir: path.resolve(sandboxInput.dataDir ?? path.join(path.dirname(db), "sandboxes")),
    uidBase: Number(sandboxInput.uidBase ?? 20000),
    commandTimeoutMs: Number(sandboxInput.commandTimeoutMs ?? 120_000),
    maxOutputBytes: Number(sandboxInput.maxOutputBytes ?? 64 * 1024),
  }
  if (!["auto", "landlock", "local"].includes(sandbox.runtime)) {
    fail('sandbox.runtime must be "auto", "landlock" or "local"')
  }
  if (!Number.isInteger(sandbox.uidBase) || sandbox.uidBase < 1000) {
    fail("sandbox.uidBase must be an integer >= 1000")
  }
  if (!Number.isFinite(sandbox.commandTimeoutMs) || sandbox.commandTimeoutMs < 1000) {
    fail("sandbox.commandTimeoutMs must be >= 1000")
  }
  const relativeDB = path.relative(sandbox.dataDir, db)
  if (relativeDB === "" || (!relativeDB.startsWith("..") && !path.isAbsolute(relativeDB))) {
    fail("config.db must not be inside sandbox.dataDir — sandboxed commands must not reach the database")
  }

  const providerInput = input.provider ?? { type: "none" }
  const provider = {
    type: process.env.HANS_PROVIDER ?? providerInput.type ?? "none",
    baseUrl: process.env.HANS_PROVIDER_BASE_URL ?? providerInput.baseUrl,
    apiKey: process.env.HANS_API_KEY ?? providerInput.apiKey,
    model: process.env.HANS_PROVIDER_MODEL ?? providerInput.model,
    temperature: Number(providerInput.temperature ?? 0.2),
    maxTokens: providerInput.maxTokens,
    timeoutMs: Number(providerInput.timeoutMs ?? 120_000),
    script: Array.isArray(providerInput.script) ? providerInput.script : undefined,
  }
  if (!["none", "openai", "fake"].includes(provider.type)) {
    fail('provider.type must be "none", "openai" or "fake"')
  }
  if (provider.type === "openai") {
    if (typeof provider.baseUrl !== "string" || !/^https?:\/\//.test(provider.baseUrl)) {
      fail("provider.baseUrl must be an http(s) URL")
    }
    if (typeof provider.model !== "string" || provider.model.length === 0) fail("provider.model is required")
    if (typeof provider.apiKey !== "string" || provider.apiKey.length === 0) {
      fail("provider.apiKey is required (or set HANS_API_KEY)")
    }
  }

  const agentInput = input.agent ?? {}
  const agent = {
    maxSteps: Number(agentInput.maxSteps ?? 16),
    historyMessages: Number(agentInput.historyMessages ?? 40),
  }
  if (!Number.isInteger(agent.maxSteps) || agent.maxSteps < 1) fail("agent.maxSteps must be >= 1")
  if (!Number.isInteger(agent.historyMessages) || agent.historyMessages < 2) {
    fail("agent.historyMessages must be >= 2")
  }

  return {
    secret,
    host,
    port,
    db,
    users,
    sandbox,
    provider,
    agent,
    source: file,
  }
}

export function loadConfig(file = process.env.HANS_CONFIG ?? path.resolve(process.cwd(), "hans.json")) {
  let raw
  try {
    raw = readFileSync(file, "utf8")
  } catch (error) {
    throw new Error(`cannot read config ${file}: ${error.message}`)
  }
  let parsed
  try {
    parsed = JSON.parse(raw)
  } catch (error) {
    throw new Error(`invalid JSON in ${file}: ${error.message}`)
  }
  return validateConfig(parsed, file)
}
