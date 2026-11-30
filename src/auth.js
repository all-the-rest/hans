import { createHmac, randomBytes, scrypt, scryptSync, timingSafeEqual } from "node:crypto"
import { promisify } from "node:util"

const scryptAsync = promisify(scrypt)

const SCRYPT_N = 16384
const SCRYPT_R = 8
const SCRYPT_P = 1
const KEYLEN = 32

export const COOKIE_NAME = "hans_session"
export const COOKIE_TTL_SECONDS = 30 * 24 * 60 * 60

export function hashPassword(password) {
  if (typeof password !== "string" || password.length === 0) throw new Error("password must not be empty")
  const salt = randomBytes(16).toString("base64url")
  const derived = scryptSync(password, salt, KEYLEN, { N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P })
  return `scrypt$${SCRYPT_N}$${salt}$${derived.toString("base64url")}`
}

export function verifyPassword(password, encoded) {
  if (typeof encoded !== "string" || typeof password !== "string") return false
  const parts = encoded.split("$")
  if (parts.length !== 4 || parts[0] !== "scrypt") return false
  const n = Number(parts[1])
  if (!Number.isSafeInteger(n) || n < 1) return false
  let derived
  try {
    derived = scryptSync(password, parts[2], KEYLEN, { N: n, r: SCRYPT_R, p: SCRYPT_P })
  } catch {
    return false
  }
  const expected = Buffer.from(parts[3], "base64url")
  return expected.length === derived.length && timingSafeEqual(expected, derived)
}

export function findUser(config, username, password) {
  const user = config.users.find((entry) => entry.username === username)
  if (!user || !verifyPassword(password, user.passwordHash)) return undefined
  return user
}

/** Async variant used by the server so a login flood cannot block the event loop. */
export async function verifyPasswordAsync(password, encoded) {
  if (typeof encoded !== "string" || typeof password !== "string") return false
  const parts = encoded.split("$")
  if (parts.length !== 4 || parts[0] !== "scrypt") return false
  const n = Number(parts[1])
  if (!Number.isSafeInteger(n) || n < 1) return false
  let derived
  try {
    derived = await scryptAsync(password, parts[2], KEYLEN, { N: n, r: SCRYPT_R, p: SCRYPT_P })
  } catch {
    return false
  }
  const expected = Buffer.from(parts[3], "base64url")
  return expected.length === derived.length && timingSafeEqual(expected, derived)
}

export async function findUserAsync(config, username, password) {
  const user = config.users.find((entry) => entry.username === username)
  if (!user || !(await verifyPasswordAsync(password, user.passwordHash))) return undefined
  return user
}

export function signCookie(secret, username, expires, now = Date.now()) {
  if (expires * 1000 <= now) throw new Error("expired")
  const name = Buffer.from(username, "utf8").toString("base64url")
  const payload = `${name}.${expires}`
  const mac = createHmac("sha256", secret).update("hans-session-v1").update(payload).digest("base64url")
  return `${payload}.${mac}`
}

export function verifyCookie(secret, token, now = Date.now()) {
  if (typeof token !== "string") return undefined
  const parts = token.split(".")
  if (parts.length !== 3) return undefined
  const [name, expiresText] = parts
  const expires = Number(expiresText)
  if (!Number.isSafeInteger(expires) || expires * 1000 <= now) return undefined
  let username
  try {
    username = Buffer.from(name, "base64url").toString("utf8")
  } catch {
    return undefined
  }
  let expected
  try {
    expected = signCookie(secret, username, expires, now)
  } catch {
    return undefined
  }
  const a = Buffer.from(expected)
  const b = Buffer.from(token)
  if (a.length !== b.length || !timingSafeEqual(a, b)) return undefined
  return username
}

export function parseBasic(header) {
  if (typeof header !== "string") return undefined
  const match = /^Basic\s+([A-Za-z0-9+/=]+)$/i.exec(header)
  if (!match) return undefined
  let decoded
  try {
    decoded = Buffer.from(match[1], "base64").toString("utf8")
  } catch {
    return undefined
  }
  const separator = decoded.indexOf(":")
  if (separator < 0) return undefined
  return { username: decoded.slice(0, separator), password: decoded.slice(separator + 1) }
}

function cookieValue(header, name) {
  for (const part of (header ?? "").split(";")) {
    const [key, ...rest] = part.trim().split("=")
    if (key === name) return rest.join("=")
  }
  return undefined
}

/**
 * Resolve the authenticated username. Basic auth wins, the signed cookie is a
 * convenience for browsers. Deleted users are rejected by re-checking config.
 */
export async function authenticate(req, config, now = Date.now()) {
  const basic = parseBasic(req.headers.authorization)
  if (basic) {
    const user = await findUserAsync(config, basic.username, basic.password)
    if (!user) return {}
    const expires = Math.floor(now / 1000) + COOKIE_TTL_SECONDS
    return { username: user.username, issueCookie: signCookie(config.secret, user.username, expires, now) }
  }
  const username = verifyCookie(config.secret, cookieValue(req.headers.cookie, COOKIE_NAME), now)
  if (!username) return {}
  const user = config.users.find((entry) => entry.username === username)
  if (!user) return {}
  return { username: username }
}

export function unauthorized(res) {
  res.writeHead(401, {
    "content-type": "application/json",
    "www-authenticate": 'Basic realm="Hans", charset="UTF-8"',
  })
  res.end(JSON.stringify({ _tag: "UnauthorizedError", message: "Authentication required" }))
}

export function notFound(res) {
  res.writeHead(404, { "content-type": "application/json" })
  res.end(JSON.stringify({ _tag: "NotFoundError", message: "Not found" }))
}
