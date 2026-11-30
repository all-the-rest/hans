import { accessSync, constants } from "node:fs"
import { createServer as createNetServer } from "node:net"
import path from "node:path"
import { fileURLToPath } from "node:url"

export const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")

export function basic(username, password) {
  return "Basic " + Buffer.from(`${username}:${password}`).toString("base64")
}

export function freePort() {
  return new Promise((resolve, reject) => {
    const server = createNetServer()
    server.on("error", reject)
    server.listen(0, "127.0.0.1", () => {
      const port = server.address().port
      server.close(() => resolve(port))
    })
  })
}

export function helperPath() {
  const candidates = [
    process.env.HANS_SANDBOX_HELPER,
    path.join(root, "bin", "hans-sandbox"),
    path.join(root, "dist", "hans-sandbox"),
    "/usr/local/bin/hans-sandbox",
  ]
  for (const candidate of candidates) {
    if (!candidate) continue
    try {
      accessSync(candidate, constants.X_OK)
      return candidate
    } catch {
      // try next
    }
  }
  return undefined
}

export function hasHelper() {
  return helperPath() !== undefined
}
