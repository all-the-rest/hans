import http from "node:http"
import { authenticate, unauthorized, notFound, COOKIE_NAME, COOKIE_TTL_SECONDS } from "./auth.js"
import { Store } from "./db.js"
import { Agent } from "./agent.js"
import { createProvider } from "./provider.js"
import { createSandbox } from "./sandbox.js"
import { UI } from "./ui.js"
import { VERSION } from "./version.js"

function decodeSegment(value) {
  try {
    return decodeURIComponent(value)
  } catch {
    return undefined
  }
}

function json(res, status, body) {
  const text = JSON.stringify(body)
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(text),
    "cache-control": "no-store",
  })
  res.end(text)
}

function readJson(req, limit = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0
    const chunks = []
    req.on("data", (chunk) => {
      size += chunk.length
      if (size > limit) {
        reject(Object.assign(new Error("request body too large"), { status: 413 }))
        req.destroy()
        return
      }
      chunks.push(chunk)
    })
    req.on("end", () => {
      if (chunks.length === 0) {
        resolve({})
        return
      }
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")))
      } catch {
        reject(Object.assign(new Error("invalid JSON body"), { status: 400 }))
      }
    })
    req.on("error", reject)
  })
}

function securityHeaders(res) {
  res.setHeader("x-content-type-options", "nosniff")
  res.setHeader("x-frame-options", "DENY")
  res.setHeader("referrer-policy", "no-referrer")
}

function publicUser(config, username) {
  const user = config.users.find((entry) => entry.username === username)
  return { username, role: user?.role ?? "user" }
}

export async function createServer(config, { logger = console } = {}) {
  const store = new Store(config.db)
  const sandbox = await createSandbox(config.sandbox, { store, logger })
  const provider = createProvider(config.provider)
  const agent = new Agent({ store, sandbox, provider, config })

  logger.info?.(
    `hans: storage ${config.db}; sandbox ${sandbox.kind}; provider ${config.provider.type}; ${config.users.length} users`,
  )
  if (sandbox.kind === "local") {
    logger.warn?.("hans: filesystem-only sandbox active — per-user directories, but NO kernel isolation")
  }

  async function handle(req, res) {
    securityHeaders(res)
    const url = new URL(req.url ?? "/", "http://hans.local")
    const pathname = url.pathname.replace(/\/+$/, "") || "/"

    if (pathname === "/api/health") {
      return json(res, 200, { ok: true, version: VERSION, sandbox: sandbox.kind, provider: config.provider.type })
    }

    const auth = await authenticate(req, config)
    if (!auth.username) return unauthorized(res)
    const username = auth.username
    if (auth.issueCookie) {
      const secure = req.headers["x-forwarded-proto"] === "https" ? "; Secure" : ""
      res.setHeader(
        "set-cookie",
        `${COOKIE_NAME}=${auth.issueCookie}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${COOKIE_TTL_SECONDS}${secure}`,
      )
    }

    if (pathname === "/" && req.method === "GET") {
      res.writeHead(200, {
        "content-type": "text/html; charset=utf-8",
        "cache-control": "no-store",
        "content-security-policy":
          "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",
      })
      return res.end(UI)
    }

    if (pathname === "/api/me" && req.method === "GET") {
      return json(res, 200, {
        ...publicUser(config, username),
        sandbox: sandbox.kind,
        provider: config.provider.type,
        version: VERSION,
      })
    }

    if (pathname === "/api/sessions" && req.method === "GET") {
      return json(res, 200, { data: store.listSessions(username) })
    }

    if (pathname === "/api/sessions" && req.method === "POST") {
      const body = await readJson(req)
      const title = typeof body.title === "string" ? body.title.slice(0, 200) : ""
      return json(res, 201, store.createSession(username, title))
    }

    const sessionMatch = /^\/api\/sessions\/([^/]+)$/.exec(pathname)
    if (sessionMatch) {
      const sessionID = decodeSegment(sessionMatch[1])
      if (!sessionID) return notFound(res)
      const session = store.getSession(sessionID, username)
      if (!session) return notFound(res)

      if (req.method === "GET") {
        return json(res, 200, { ...session, messages: store.listMessages(sessionID, username) })
      }
      if (req.method === "PATCH") {
        const body = await readJson(req)
        if (typeof body.title !== "string" || body.title.trim().length === 0) {
          return json(res, 400, { _tag: "BadRequest", message: "title is required" })
        }
        store.renameSession(sessionID, username, body.title.trim())
        return json(res, 200, store.getSession(sessionID, username))
      }
      if (req.method === "DELETE") {
        store.deleteSession(sessionID, username)
        res.writeHead(204)
        return res.end()
      }
      return json(res, 405, { _tag: "MethodNotAllowed" })
    }

    const messageMatch = /^\/api\/sessions\/([^/]+)\/messages$/.exec(pathname)
    if (messageMatch && req.method === "POST") {
      const sessionID = decodeSegment(messageMatch[1])
      if (!sessionID) return notFound(res)
      const session = store.getSession(sessionID, username)
      if (!session) return notFound(res)
      const body = await readJson(req)
      if (typeof body.content !== "string" || body.content.trim().length === 0) {
        return json(res, 400, { _tag: "BadRequest", message: "content is required" })
      }

      const lock = agent.reserve(sessionID)
      if (!lock) {
        return json(res, 409, { _tag: "SessionBusy", message: "session is already running" })
      }

      const abort = new AbortController()
      let finished = false
      const disconnect = () => {
        if (!finished) abort.abort()
      }
      const emit = (event) => {
        if (res.writableEnded || res.destroyed) return
        res.write(`data: ${JSON.stringify(event)}\n\n`)
      }
      try {
        res.on("close", disconnect)
        req.on("aborted", disconnect)
        res.writeHead(200, {
          "content-type": "text/event-stream; charset=utf-8",
          "cache-control": "no-store, no-transform",
          connection: "keep-alive",
          "x-accel-buffering": "no",
        })
        res.write(": hans stream\n\n")
        await agent.run({ session, username, text: body.content, emit, signal: abort.signal, lock })
      } catch (error) {
        if (!abort.signal.aborted) emit({ type: "error", message: error.message })
      } finally {
        finished = true
        res.off("close", disconnect)
        req.off("aborted", disconnect)
        agent.release(sessionID, lock)
        if (!res.writableEnded && !res.destroyed) res.end()
      }
      return
    }

    if (pathname.startsWith("/api/")) return notFound(res)
    return notFound(res)
  }

  const server = http.createServer((req, res) => {
    Promise.resolve(handle(req, res)).catch((error) => {
      if (res.headersSent) {
        res.end()
        return
      }
      const status = Number(error?.status) || 500
      json(res, status, { _tag: status === 500 ? "InternalError" : "BadRequest", message: error.message })
    })
  })

  server.on("clientError", (error, socket) => {
    if (socket.writable) socket.end("HTTP/1.1 400 Bad Request\r\n\r\n")
  })

  return { server, store, sandbox, provider, agent, version: VERSION }
}
