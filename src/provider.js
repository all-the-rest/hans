import { randomBytes } from "node:crypto"

function normalizeToolCalls(raw) {
  if (!Array.isArray(raw)) return []
  const calls = []
  for (const entry of raw) {
    const fn = entry?.function ?? entry
    const name = fn?.name
    if (typeof name !== "string") continue
    let args = fn?.arguments ?? entry?.arguments ?? {}
    if (typeof args === "string") {
      try {
        args = args.length ? JSON.parse(args) : {}
      } catch {
        args = { _raw: args }
      }
    }
    if (!args || typeof args !== "object" || Array.isArray(args)) args = {}
    calls.push({ id: entry?.id ?? "call_" + randomBytes(6).toString("hex"), name, arguments: args })
  }
  return calls
}

export class OpenAIProvider {
  constructor(config) {
    this.config = config
  }

  async chat({ messages, tools, signal }) {
    const url = this.config.baseUrl.replace(/\/+$/, "") + "/chat/completions"
    const body = {
      model: this.config.model,
      messages,
      temperature: this.config.temperature,
    }
    if (tools?.length) {
      body.tools = tools
      body.tool_choice = "auto"
    }
    if (Number.isFinite(this.config.maxTokens) && this.config.maxTokens > 0) body.max_tokens = this.config.maxTokens

    const timeout = AbortSignal.timeout(this.config.timeoutMs)
    const combined = signal ? AbortSignal.any([signal, timeout]) : timeout
    let response
    try {
      response = await fetch(url, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${this.config.apiKey}`,
        },
        body: JSON.stringify(body),
        signal: combined,
      })
    } catch (error) {
      throw new Error(`provider request failed: ${error.message}`)
    }
    const text = await response.text()
    if (!response.ok) {
      throw new Error(`provider returned HTTP ${response.status}: ${text.slice(0, 500)}`)
    }
    let payload
    try {
      payload = JSON.parse(text)
    } catch {
      throw new Error(`provider returned invalid JSON: ${text.slice(0, 200)}`)
    }
    const message = payload?.choices?.[0]?.message
    if (!message) throw new Error("provider response contains no message")
    return {
      content: typeof message.content === "string" ? message.content : "",
      toolCalls: normalizeToolCalls(message.tool_calls),
      usage: payload.usage,
    }
  }
}

/**
 * Deterministic provider used by the test suite and for smoke tests without
 * model credentials. It either follows a configured script or understands the
 * shortcuts `shell: <command>` and `write: <path> | <content>`.
 */
export class FakeProvider {
  constructor(config) {
    this.script = Array.isArray(config.script) ? [...config.script] : []
  }

  async chat({ messages }) {
    const last = messages[messages.length - 1]
    if (this.script.length > 0) {
      const entry = this.script.shift()
      if (entry && typeof entry.content === "string") return { content: entry.content, toolCalls: [] }
      if (entry && typeof entry.tool === "string") {
        return {
          content: "",
          toolCalls: [
            {
              id: "call_" + randomBytes(6).toString("hex"),
              name: entry.tool,
              arguments: entry.args ?? {},
            },
          ],
        }
      }
    }

    if (last?.role === "tool") {
      const output = String(last.content ?? "")
      return { content: `Tool result:\n${output}`, toolCalls: [] }
    }

    const userText = last?.role === "user" ? String(last.content ?? "") : ""
    const shell = /^shell:\s*([\s\S]+)$/.exec(userText)
    if (shell) {
      return {
        content: "",
        toolCalls: [{ id: "call_" + randomBytes(6).toString("hex"), name: "shell", arguments: { command: shell[1] } }],
      }
    }
    const write = /^write:\s*([^|\n]+)\|([\s\S]*)$/.exec(userText)
    if (write) {
      return {
        content: "",
        toolCalls: [
          {
            id: "call_" + randomBytes(6).toString("hex"),
            name: "write_file",
            arguments: { path: write[1].trim(), content: write[2] },
          },
        ],
      }
    }
    return { content: `Echo: ${userText}`, toolCalls: [] }
  }
}

export class NoProvider {
  async chat() {
    return {
      content:
        "No model provider is configured. Add a provider block (type \"openai\", baseUrl, apiKey, model) to hans.json and restart Hans.",
      toolCalls: [],
    }
  }
}

export function createProvider(config) {
  switch (config.type) {
    case "openai":
      return new OpenAIProvider(config)
    case "fake":
      return new FakeProvider(config)
    default:
      return new NoProvider()
  }
}
