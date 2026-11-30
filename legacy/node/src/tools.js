import { MAX_FILE_BYTES, resolveInWorkspace } from "./sandbox.js"

export const toolDefinitions = [
  {
    type: "function",
    function: {
      name: "shell",
      description:
        "Run a shell command inside the user's isolated Linux sandbox. The working directory is the user's private workspace, which is the only persistent writable location. There is no network access.",
      parameters: {
        type: "object",
        properties: { command: { type: "string", description: "Shell command to execute." } },
        required: ["command"],
        additionalProperties: false,
      },
    },
  },
  {
    type: "function",
    function: {
      name: "read_file",
      description: "Read a UTF-8 text file from the sandbox workspace.",
      parameters: {
        type: "object",
        properties: {
          path: { type: "string", description: "File path, relative to the workspace." },
          offset: { type: "integer", description: "1-based line to start at." },
          limit: { type: "integer", description: "Maximum number of lines to return." },
        },
        required: ["path"],
        additionalProperties: false,
      },
    },
  },
  {
    type: "function",
    function: {
      name: "write_file",
      description: "Create or overwrite a file in the sandbox workspace. Parent directories are created.",
      parameters: {
        type: "object",
        properties: {
          path: { type: "string", description: "File path, relative to the workspace." },
          content: { type: "string", description: "Complete new file content." },
        },
        required: ["path", "content"],
        additionalProperties: false,
      },
    },
  },
  {
    type: "function",
    function: {
      name: "edit_file",
      description: "Replace the first occurrence of old_text with new_text in a workspace file.",
      parameters: {
        type: "object",
        properties: {
          path: { type: "string", description: "File path, relative to the workspace." },
          old_text: { type: "string", description: "Exact text to replace." },
          new_text: { type: "string", description: "Replacement text." },
        },
        required: ["path", "old_text", "new_text"],
        additionalProperties: false,
      },
    },
  },
  {
    type: "function",
    function: {
      name: "list_files",
      description: "List the contents of a directory in the sandbox workspace.",
      parameters: {
        type: "object",
        properties: { path: { type: "string", description: "Directory path, defaults to the workspace root." } },
        additionalProperties: false,
      },
    },
  },
]

function requireString(args, key) {
  if (typeof args?.[key] !== "string") throw new Error(`${key} must be a string`)
  return args[key]
}

function format(result) {
  const parts = []
  if (result.stdout) parts.push(result.stdout)
  if (result.stderr) parts.push(`[stderr]\n${result.stderr}`)
  parts.push(`[exit code ${result.code}]`)
  return parts.join("\n").trim()
}

export async function executeTool(sandbox, username, name, rawArgs, { signal } = {}) {
  const args = rawArgs && typeof rawArgs === "object" ? rawArgs : {}
  switch (name) {
    case "shell": {
      const command = requireString(args, "command")
      return format(await sandbox.exec(username, command, { signal }))
    }
    case "read_file": {
      const file = resolveInWorkspace(requireString(args, "path"))
      let text = await sandbox.readFile(username, file, { signal })
      if (Number.isInteger(args.offset) || Number.isInteger(args.limit)) {
        const lines = text.split("\n")
        const start = Math.max(0, (Number.isInteger(args.offset) ? args.offset : 1) - 1)
        const end = Number.isInteger(args.limit) ? start + Math.max(0, args.limit) : lines.length
        text = lines.slice(start, end).join("\n")
      }
      return text.length === 0 ? "[empty file]" : text
    }
    case "write_file": {
      const result = await sandbox.writeFile(
        username,
        requireString(args, "path"),
        requireString(args, "content"),
        { signal },
      )
      return `wrote ${result.bytes} bytes to ${result.path}`
    }
    case "edit_file": {
      const file = resolveInWorkspace(requireString(args, "path"))
      const oldText = requireString(args, "old_text")
      const newText = requireString(args, "new_text")
      const current = await sandbox.readFileDetailed(username, file, {
        maxBytes: MAX_FILE_BYTES + 64,
        signal,
      })
      if (current.truncated || current.bytes > MAX_FILE_BYTES) {
        throw new Error(`refusing to edit ${file}: files larger than 1 MiB are not rewritten in place`)
      }
      const index = current.text.indexOf(oldText)
      if (index < 0) throw new Error(`old_text not found in ${file}`)
      const updated = current.text.slice(0, index) + newText + current.text.slice(index + oldText.length)
      if (Buffer.byteLength(updated) > MAX_FILE_BYTES) {
        throw new Error(`refusing to edit ${file}: result would exceed 1 MiB`)
      }
      const result = await sandbox.writeFile(username, file, updated, { signal })
      return `edited ${result.path} (${result.bytes} bytes)`
    }
    case "list_files": {
      return await sandbox.listFiles(username, typeof args.path === "string" ? args.path : ".", { signal })
    }
    default:
      throw new Error(`unknown tool: ${name}`)
  }
}
