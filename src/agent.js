import { executeTool, toolDefinitions } from "./tools.js"

const SYSTEM_PROMPT = `You are Hans, a coding agent.

You work exclusively inside the current user's isolated Linux sandbox. Your working directory is a private workspace directory and the only persistent place. The sandbox has no network access and cannot reach other users' data.

Rules:
- Address files with paths relative to the workspace; the workspace is the working directory.
- Absolute paths outside the workspace are blocked by the kernel. Use the tools to inspect and change files.
- Never claim that a command ran or a file changed unless a tool result proves it.
- Prefer small, verifiable steps. Read before editing.
- Answer in the language the user writes in.
- If a task needs network access or credentials, explain that the sandbox intentionally blocks it.`

function toProviderMessages(history) {
  const messages = []
  let start = history.findIndex((message) => message.role === "user")
  if (start < 0) start = 0
  for (const message of history.slice(start)) {
    if (message.role === "user") {
      messages.push({ role: "user", content: message.content })
    } else if (message.role === "assistant") {
      if (Array.isArray(message.tool_calls) && message.tool_calls.length > 0) {
        messages.push({
          role: "assistant",
          content: message.content || null,
          tool_calls: message.tool_calls.map((call) => ({
            id: call.id,
            type: "function",
            function: { name: call.name, arguments: JSON.stringify(call.arguments ?? {}) },
          })),
        })
      } else {
        messages.push({ role: "assistant", content: message.content })
      }
    } else if (message.role === "tool") {
      messages.push({
        role: "tool",
        tool_call_id: message.tool_call_id,
        name: message.name,
        content: message.content,
      })
    }
  }
  return messages
}

function titleFrom(text) {
  const first = text.split("\n").find((line) => line.trim().length > 0) ?? "New session"
  return first.trim().slice(0, 80)
}

export class Agent {
  constructor({ store, sandbox, provider, config }) {
    this.store = store
    this.sandbox = sandbox
    this.provider = provider
    this.config = config
    this.locks = new Map()
  }

  isBusy(sessionID) {
    return this.locks.has(sessionID)
  }

  /** Atomic reservation used by the HTTP layer before it starts an SSE stream. */
  reserve(sessionID) {
    if (this.locks.has(sessionID)) return undefined
    const token = {}
    this.locks.set(sessionID, token)
    return token
  }

  release(sessionID, token) {
    if (this.locks.get(sessionID) === token) this.locks.delete(sessionID)
  }

  async run({ session, username, text, emit = () => {}, signal, lock }) {
    let token = lock
    let owned = false
    if (!token) {
      token = this.reserve(session.id)
      owned = true
      if (!token) throw Object.assign(new Error("session is already running"), { status: 409 })
    }
    try {
      return await this.runUnlocked({ session, username, text, emit, signal })
    } finally {
      if (owned) this.release(session.id, token)
    }
  }

  async runUnlocked({ session, username, text, emit, signal }) {
    const content = String(text ?? "").trim()
    if (!content) throw new Error("message must not be empty")
    if (Buffer.byteLength(content) > 128 * 1024) throw new Error("message exceeds 128 KiB")

    const userMessage = this.store.addMessage(session.id, { role: "user", content }, username)
    if (!session.title) this.store.renameSession(session.id, username, titleFrom(content))
    emit({ type: "user", message: userMessage })

    const systemMessage = {
      role: "system",
      content: SYSTEM_PROMPT + `\n\nSandbox user: ${username}\nWorkspace: the current working directory`,
    }

    for (let step = 1; step <= this.config.agent.maxSteps; step++) {
      if (signal?.aborted) throw new Error("aborted")
      emit({ type: "step", step })
      const history = this.store.recentMessages(session.id, username, this.config.agent.historyMessages)
      const messages = [systemMessage, ...toProviderMessages(history)]

      const response = await this.provider.chat({ messages, tools: toolDefinitions, signal })
      const calls = response.toolCalls ?? []

      if (calls.length === 0) {
        const assistant = this.store.addMessage(session.id, {
          role: "assistant",
          content: response.content || "",
        }, username)
        emit({ type: "assistant", message: assistant })
        emit({ type: "done", steps: step })
        return { message: assistant }
      }

      const assistant = this.store.addMessage(session.id, {
        role: "assistant",
        content: response.content || "",
        tool_calls: calls,
      }, username)
      emit({ type: "assistant", message: assistant })

      for (const call of calls) {
        if (signal?.aborted) throw new Error("aborted")
        emit({ type: "tool_call", id: call.id, name: call.name, arguments: call.arguments })
        let output
        let ok = true
        try {
          output = await executeTool(this.sandbox, username, call.name, call.arguments, { signal })
        } catch (error) {
          ok = false
          output = `Error: ${error.message}`
        }
        const toolMessage = this.store.addMessage(session.id, {
          role: "tool",
          content: output,
          tool_call_id: call.id,
          name: call.name,
        }, username)
        emit({ type: "tool_result", id: call.id, name: call.name, ok, output, message: toolMessage })
      }
    }

    const limitMessage = this.store.addMessage(session.id, {
      role: "assistant",
      content: `Stopped after the configured maximum of ${this.config.agent.maxSteps} tool steps.`,
    }, username)
    emit({ type: "assistant", message: limitMessage })
    emit({ type: "done", steps: this.config.agent.maxSteps })
    return { message: limitMessage }
  }
}
