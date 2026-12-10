# Hans guide

You use this guide when you are new to Hans and want to do a task without
reading the whole [README](../../README.md) first. Each page is short,
task-oriented, and links to the next step. Operator/security depth lives in
[docs/architecture.md](../architecture.md) and
[docs/privacy.md](../privacy.md).

## Reading order

1. Start here if you have never run Hans: install it, probe the sandbox,
   log in, and send your first message.
2. Then learn how sessions, agents, subagents and slash commands work.
3. Add background automations and reusable Code Mode functions when a
   one-off chat turn is no longer enough.
4. Read the access/security page before you add users, enable SSO or
   sharing, or rotate keys.
5. Pick a client last — every client uses the same API and sessions.

## Pages

| Page | You use it when… |
|---|---|
| [Getting started](getting-started.md) | You want the binary or Docker running for the first time, your first login, or your first session. |
| [Chat, agents and commands](chat-agents-commands.md) | You want to know what `general`/`build`/`plan` may do, how subagents appear, or how `/goal` and other slash commands work. |
| [Automations](automations.md) | You want work to run on a schedule (once, every N seconds, or cron) without a chat turn. |
| [Code Mode and persisted functions](code-mode.md) | You want to batch tool calls in one confined JavaScript program, or save a named program and call it later. |
| [Access and security](access-security.md) | You add users or roles, gate MCP servers, turn on SSO or session sharing, rotate encryption keys, or read the audit log. |
| [Clients](clients.md) | You want the bundled web UI, the terminal client, a desktop/web Rune client, a tunnel sidecar, or typed `ui` widgets. |

## Where things live

- Project overview, full configuration reference and API list:
  [README](../../README.md)
- Enforcement model (sandbox, data flow, limits):
  [docs/architecture.md](../architecture.md)
- Privacy properties and the tests that prove them:
  [docs/privacy.md](../privacy.md)
- Typed transcript blocks (`ui` tool): [docs/ui-blocks.md](../ui-blocks.md)

If you only remember three things: every other user's session answers
`404`; `plan` can never modify or delegate; and a goal becomes `verified`
only when the server runs your verification command and it exits 0.
