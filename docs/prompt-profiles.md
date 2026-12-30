# Operator prompt profiles (#206)

The installation may set `agent.promptProfile` in the operator-owned Hans
configuration. It is restart-only: the config reloader rejects changes to the
`agent` top-level key with restart-required. Existing sessions use the new
profile on their next native model request after restart. Removing the profile
and restarting restores defaults; no session data or history is rewritten.

Defaults keep the previous static prose, including the Hans identity and
GitHub-flavored Markdown. The capability discovery instruction is now explicitly
offer-dependent. A minimal rebrand is:

```json
{"agent":{"promptProfile":{"productName":"OpenChat"}}}
```

Append layers work with inherit (default) **and** replace. For an application
that genuinely supports special presentation formats, a profile may be:

```json
{
  "agent": {
    "promptProfile": {
      "base": {"mode": "replace", "text": "You are OpenChat. Answer in the user's language. Use GFM unless the application supports a more suitable presentation."},
      "append": [
        {"id": "application.presentation", "roles": ["general"], "text": "Use HTML or Preact islands only when the client explicitly indicates that support."},
        {"id": "application.concise", "text": "Prefer concise, useful answers."}
      ],
      "roleOverrides": {"general": "You are a general-purpose assistant."}
    }
  }
}
```

Replacement discards the original static identity, coding workflow, default
presentation style and inherited authored role prose. Write the product identity
in the replacement text itself (`productName` is used only in inherit mode).
No forced model-facing Hans branding is added. Neither the application name nor
an OpenAI-compatible protocol proves the actual model/provider identity.
The example does not implement, activate, or validate an HTML/Preact renderer;
OpenChat owns that client contract and must not advertise unsupported features.

The prompt order is static base + invariant neutral rules, optional role prose,
operator append layers in declaration order, configured model-specific guidance,
dynamic workspace/runtime/role/delegation facts, owner instructions, session
instructions, existing registered plugin guidance (session-scoped), current
authorized capabilities and actual offer-derived instructions. Project/AGENTS
and live context reconciliation remain in their existing message positions.
Automation default mode omits only authored role prose; app layers still apply.
Subagents use the same installation profile with their own role/scope and continue
not inheriting a parent's session-specific prompt.

Password and tool permissions, sandbox, read-only plan, automation pins and live
revocations are independent of all prose. Normal tool schemas/results and
user/project/session data cannot register installation layers. Existing trusted
plugin promptSection hooks remain separate and do not acquire authorizer
authority. No client-supplied profile selector or new persistence layer.
The external/delegated OpenCode provider's own prompt handling is not rewritten.

Each configured text is nonblank and bounded to 8192 UTF-8 bytes, aggregate
configured prose to 32768 bytes, product name to 128 bytes, append count to 16,
append IDs to 64 ASCII characters (letters/digits plus dot, underscore and
hyphen, starting alphanumeric). IDs are unique, roles must be known, scope
must be nonempty and contain no duplicates if provided; unknown keys/modes,
disallowed controls and invalid shapes fail config validation. Ordering is
deterministic; the serialized validated installation profile has a stable
SHA-256 content fingerprint, not a permission token. Other dynamic layers
retain their existing limits and independent revision tracking. Reload/disappearance
of plugin guidance continues following existing plugin semantics.

Discovery guidance is conditional on the actual tools: find first for genuinely
needed missing capabilities; activate only with the returned ID/revision when
activation is offered; call only the subsequent authorized tool. No result or
denial does not justify policy circumvention, including via shell. Normal text
tasks need no gratuitous discovery. Hidden catalogs are not appended.

## Evaluation
Hermetic fixtures verify provider message assembly, tool offers and execution
contracts, not spontaneous model choice. For a real-model A/B, use synthetic
tasks with identical seeds/settings and 10–20 repeats per available model
family: needed missing capability, already-active capability, denied capability,
empty search result, and ordinary no-tool answer. Report lookup/activation/task
success, false refusals, invented tools, gratuitous lookup, tokens and latency.
No real provider calls without budget approval and no private data.
