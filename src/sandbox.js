import { spawn } from "node:child_process"
import {
  accessSync,
  chmodSync,
  closeSync,
  constants as fsConstants,
  fchmodSync,
  lchownSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  rmSync,
} from "node:fs"
import path from "node:path"

export const WORKSPACE = "/workspace"

const DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export const MAX_FILE_BYTES = 1024 * 1024

function shQuote(value) {
  return "'" + String(value).replace(/'/g, "'\\''") + "'"
}

export function resolveInWorkspace(input) {
  const raw = typeof input === "string" && input.length > 0 ? input : "."
  const absolute = raw.startsWith("/")
    ? path.posix.normalize(raw)
    : path.posix.normalize(path.posix.join(WORKSPACE, raw))
  if (absolute !== WORKSPACE && !absolute.startsWith(WORKSPACE + "/")) {
    throw new Error(`path escapes the sandbox workspace: ${raw}`)
  }
  return absolute
}

function truncate(text, maxBytes) {
  const buffer = Buffer.from(text)
  if (buffer.length <= maxBytes) return { text, truncated: false }
  return {
    text: buffer.subarray(0, maxBytes).toString("utf8") + `\n[hans: output truncated at ${maxBytes} bytes]`,
    truncated: true,
  }
}

function killGroup(child) {
  try {
    process.kill(-child.pid, "SIGKILL")
  } catch {
    try {
      child.kill("SIGKILL")
    } catch {
      // already gone
    }
  }
}

/**
 * Spawn a command, cap the output and kill the whole process group on timeout
 * or abort. The sandbox helper and local fallback share this so their
 * guarantees match.
 */
export function runProcess(file, args, options = {}) {
  const timeoutMs = options.timeoutMs ?? 120_000
  const maxOutputBytes = options.maxOutputBytes ?? 64 * 1024
  const signal = options.signal
  return new Promise((resolve) => {
    let child
    try {
      child = spawn(file, args, {
        cwd: options.cwd,
        env: options.env,
        detached: process.platform !== "win32",
        stdio: ["pipe", "pipe", "pipe"],
      })
    } catch (error) {
      resolve({ code: 1, stdout: "", stderr: error.message, truncated: false })
      return
    }

    let stdout = ""
    let stderr = ""
    let truncated = false
    let timedOut = false
    let aborted = false

    const collect = (current, chunk) => {
      if (Buffer.byteLength(current) >= maxOutputBytes * 2) {
        truncated = true
        return current
      }
      return current + chunk.toString("utf8")
    }

    child.stdout.on("data", (chunk) => {
      stdout = collect(stdout, chunk)
    })
    child.stderr.on("data", (chunk) => {
      stderr = collect(stderr, chunk)
    })

    const timer = setTimeout(() => {
      timedOut = true
      killGroup(child)
    }, timeoutMs)
    timer.unref?.()

    const onAbort = () => {
      aborted = true
      killGroup(child)
    }
    if (signal) {
      if (signal.aborted) onAbort()
      else signal.addEventListener("abort", onAbort, { once: true })
    }

    const cleanup = () => {
      clearTimeout(timer)
      signal?.removeEventListener("abort", onAbort)
    }

    child.on("error", (error) => {
      cleanup()
      resolve({ code: 1, stdout: "", stderr: error.message, truncated: false })
    })

    child.on("close", (code) => {
      cleanup()
      const out = truncate(stdout, maxOutputBytes)
      const err = truncate(stderr, maxOutputBytes)
      const notes = []
      if (timedOut) notes.push(`[hans: killed after ${timeoutMs} ms]`)
      if (aborted) notes.push("[hans: aborted]")
      resolve({
        code: aborted ? 130 : timedOut ? 124 : (code ?? 1),
        stdout: out.text,
        stderr: [err.text, ...notes].filter(Boolean).join("\n"),
        truncated: truncated || out.truncated || err.truncated,
      })
    })

    child.stdin.on("error", () => {})
    child.stdin.end(options.input ?? "")
  })
}

function safeEnv(username, workspace, tmp) {
  return {
    PATH: process.env.PATH || DEFAULT_PATH,
    HOME: workspace,
    TMPDIR: tmp,
    USER: `hans-${username}`,
    LOGNAME: `hans-${username}`,
    SHELL: "/bin/sh",
    TERM: "dumb",
    LANG: process.env.LANG || "C.UTF-8",
    LC_ALL: process.env.LC_ALL || "C.UTF-8",
    NO_COLOR: "1",
  }
}

function executable(file) {
  if (!file) return false
  try {
    accessSync(file, fsConstants.X_OK)
    return true
  } catch {
    return false
  }
}

/**
 * Create a directory that is guaranteed to be a real directory, not a symlink,
 * and make it private. O_NOFOLLOW closes the window where a planted symlink
 * could redirect a privileged chmod to another path.
 */
function makePrivateDir(dir) {
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    const fd = openSync(dir, fsConstants.O_RDONLY | fsConstants.O_DIRECTORY | fsConstants.O_NOFOLLOW)
    try {
      fchmodSync(fd, 0o700)
    } finally {
      closeSync(fd)
    }
  } catch (error) {
    throw new Error(`cannot prepare sandbox directory ${dir}: ${error.message}`)
  }
}

/** Recursively hand a workspace to its sandbox UID without following symlinks. */
function chownTree(entry, uid, gid) {
  let stats
  try {
    stats = lstatSync(entry)
  } catch {
    return
  }
  if (stats.isDirectory()) {
    let children
    try {
      children = readdirSync(entry)
    } catch {
      return
    }
    // Children first so a partially migrated tree never looks finished at the
    // top; ensure() re-walks whenever the root does not yet belong to the UID.
    for (const child of children) chownTree(path.join(entry, child), uid, gid)
  }
  if (stats.uid !== uid || stats.gid !== gid) {
    try {
      lchownSync(entry, uid, gid)
    } catch {
      // best effort; the owning command still gets EACCES rather than wrong access
    }
  }
}

function isRoot() {
  return typeof process.getuid === "function" && process.getuid() === 0
}

/**
 * Shared workspace plumbing. File operations go through exec(), not through
 * the server's filesystem APIs, so files are created with the sandbox user's
 * UID and Landlock checks apply to them too.
 */
class WorkspaceSandbox {
  constructor(config) {
    this.config = config
    this.root = config.dataDir
  }

  paths(username) {
    const base = path.join(this.root, username)
    return { base, workspace: path.join(base, "workspace"), tmp: path.join(base, "tmp") }
  }

  /**
   * The shared sandbox root must stay traversable for dedicated sandbox UIDs,
   * while remaining non-listable. Per-user directories below it are 0700.
   */
  ensureRoot() {
    mkdirSync(this.root, { recursive: true, mode: 0o711 })
    try {
      chmodSync(this.root, 0o711)
    } catch {
      // A pre-provisioned root owned by someone else is fine as long as it is traversable.
    }
  }

  hostPath(username, input) {
    const resolved = resolveInWorkspace(input)
    const workspace = this.paths(username).workspace
    if (resolved === WORKSPACE) return workspace
    return path.join(workspace, resolved.slice(WORKSPACE.length + 1))
  }

  async readFile(username, input, { signal } = {}) {
    const file = this.hostPath(username, input)
    const result = await this.exec(username, `cat -- ${shQuote(file)}`, { signal })
    if (result.code !== 0) throw new Error(result.stderr.trim() || `cannot read ${file}`)
    return result.stdout
  }

  /**
   * Read a whole file for editing. Unlike readFile(), this never silently
   * returns truncated text: callers must check `truncated` and refuse to
   * rewrite a file they did not fully see.
   */
  async readFileDetailed(username, input, { maxBytes = MAX_FILE_BYTES + 64, signal } = {}) {
    const file = this.hostPath(username, input)
    const result = await this.exec(username, `cat -- ${shQuote(file)}`, { maxBytes, signal })
    if (result.code !== 0) throw new Error(result.stderr.trim() || `cannot read ${file}`)
    return { text: result.stdout, truncated: result.truncated, bytes: Buffer.byteLength(result.stdout) }
  }

  async writeFile(username, input, content, { signal } = {}) {
    if (typeof content !== "string") throw new Error("content must be a string")
    if (Buffer.byteLength(content) > MAX_FILE_BYTES) throw new Error("file content exceeds 1 MiB")
    const file = this.hostPath(username, input)
    const dir = path.posix.dirname(file)
    const result = await this.exec(username, `mkdir -p ${shQuote(dir)} && cat > ${shQuote(file)}`, {
      input: content,
      signal,
    })
    if (result.code !== 0) throw new Error(result.stderr.trim() || `cannot write ${file}`)
    return { path: file, bytes: Buffer.byteLength(content) }
  }

  async listFiles(username, input = ".", { signal } = {}) {
    const dir = this.hostPath(username, input)
    const result = await this.exec(username, `ls -la -- ${shQuote(dir)}`, { signal })
    if (result.code !== 0) throw new Error(result.stderr.trim() || `cannot list ${dir}`)
    return result.stdout
  }

  async destroy(username) {
    rmSync(this.paths(username).base, { recursive: true, force: true })
  }

  async stopAll() {}
}

/**
 * Local fallback: separate directories per user, but no kernel isolation.
 * Only for hosts without the sandbox helper; the UI and logs say so.
 */
export class LocalSandbox extends WorkspaceSandbox {
  constructor(config) {
    super(config)
    this.kind = "local"
  }

  async available() {
    return true
  }

  async probe() {
    return { ok: true, kind: "local" }
  }

  async ensure(username) {
    this.ensureRoot()
    const dirs = this.paths(username)
    for (const dir of [dirs.base, dirs.workspace, dirs.tmp]) makePrivateDir(dir)
    return { ...dirs, uid: 0, gid: 0 }
  }

  async exec(username, command, { input, timeoutMs, signal, maxBytes } = {}) {
    if (typeof command !== "string" || command.length === 0) throw new Error("command must not be empty")
    const dirs = await this.ensure(username)
    return runProcess("sh", ["-c", command], {
      cwd: dirs.workspace,
      env: safeEnv(username, dirs.workspace, dirs.tmp),
      input,
      signal,
      timeoutMs: timeoutMs ?? this.config.commandTimeoutMs,
      maxOutputBytes: maxBytes ?? this.config.maxOutputBytes,
    })
  }
}

/**
 * Kernel-enforced sandbox: one process per command, Landlock filesystem
 * allowlist, seccomp network/syscall filter, optional per-user UID.
 */
export class LandlockSandbox extends WorkspaceSandbox {
  constructor(config, { uidFor } = {}) {
    super(config)
    this.kind = "landlock"
    this.helper = config.helper
    this.uidFor = uidFor
  }

  async available() {
    return executable(this.helper)
  }

  async probe() {
    if (!executable(this.helper)) {
      return { ok: false, reason: `sandbox helper not found: ${this.helper ?? "(unset)"}` }
    }
    const result = await runProcess(this.helper, ["--probe"], {
      env: { PATH: DEFAULT_PATH },
      timeoutMs: 10_000,
      maxOutputBytes: 4096,
    })
    const match = /landlock_abi=(\d+)/.exec(result.stdout)
    if (result.code === 0 && match && Number(match[1]) >= 1) {
      return { ok: true, abi: Number(match[1]) }
    }
    return {
      ok: false,
      reason: result.stderr.trim() || result.stdout.trim() || "Landlock probe failed",
    }
  }

  async ensure(username) {
    this.ensureRoot()
    const dirs = this.paths(username)

    try {
      for (const dir of [dirs.base, dirs.workspace, dirs.tmp]) makePrivateDir(dir)
    } catch (error) {
      throw new Error(
        `${error.message}. The workspace may belong to a different UID; run Hans with the user that created it, or chown the data directory.`,
      )
    }

    let uid = 0
    let gid = 0
    if (isRoot() && this.uidFor) {
      uid = this.uidFor(username)
      gid = uid
      // A previous non-root run may have left files owned by the service UID.
      // Skip the walk once the tree already belongs to the sandbox UID.
      try {
        if (lstatSync(dirs.base).uid !== uid) chownTree(dirs.base, uid, gid)
      } catch {
        chownTree(dirs.base, uid, gid)
      }
    }
    return { ...dirs, uid, gid }
  }

  async exec(username, command, { input, timeoutMs, signal, maxBytes } = {}) {
    if (typeof command !== "string" || command.length === 0) throw new Error("command must not be empty")
    if (!executable(this.helper)) throw new Error(`sandbox helper not found: ${this.helper ?? "(unset)"}`)
    const dirs = await this.ensure(username)

    const args = ["--workspace", dirs.workspace, "--tmp", dirs.tmp]
    if (dirs.uid > 0) args.push("--uid", String(dirs.uid), "--gid", String(dirs.gid))
    args.push("--", "sh", "-c", command)

    return runProcess(this.helper, args, {
      cwd: dirs.workspace,
      env: safeEnv(username, dirs.workspace, dirs.tmp),
      input,
      signal,
      timeoutMs: timeoutMs ?? this.config.commandTimeoutMs,
      maxOutputBytes: maxBytes ?? this.config.maxOutputBytes,
    })
  }
}

function resolveHelper(config) {
  // An operator-provided helper is authoritative: a typo must fail the probe
  // (and therefore `landlock` startup), not silently fall back to another path.
  const explicit = config.helper || process.env.HANS_SANDBOX_HELPER
  if (explicit) return path.isAbsolute(explicit) ? explicit : path.resolve(explicit)

  const candidates = [
    "/usr/local/bin/hans-sandbox",
    path.resolve(path.dirname(process.execPath), "hans-sandbox"),
  ]
  // Source checkout: `node bin/hans.js serve`. No CWD candidate: the server
  // must never execute a helper planted in an attacker-writable directory.
  const entry = process.argv[1]
  if (entry && /[\\/]hans\.js$/.test(entry)) {
    candidates.push(path.join(path.dirname(path.resolve(entry)), "hans-sandbox"))
  }
  for (const candidate of candidates) {
    if (executable(candidate)) return candidate
  }
  return undefined
}

export async function probeSandbox(config) {
  const helper = resolveHelper(config)
  const sandbox = new LandlockSandbox({ ...config, helper })
  const probe = await sandbox.probe()
  return { ...probe, helper, runtime: "landlock" }
}

export async function createSandbox(config, { store, logger = console } = {}) {
  const uidFor = store ? (username) => store.allocateUid(username, config.uidBase) : undefined

  if (config.runtime === "local") return new LocalSandbox(config)

  const helper = resolveHelper(config)
  const landlock = new LandlockSandbox({ ...config, helper }, { uidFor })
  const probe = await landlock.probe()

  if (probe.ok) {
    logger.info?.(`hans: Landlock sandbox active (ABI ${probe.abi}, helper ${helper})`)
    return landlock
  }

  if (config.runtime === "landlock") {
    throw new Error(`Landlock sandbox unavailable: ${probe.reason}`)
  }

  logger.warn?.(`hans: Landlock sandbox unavailable (${probe.reason})`)
  logger.warn?.("hans: using filesystem-only sandbox — per-user directories, but NO kernel isolation")
  return new LocalSandbox(config)
}
