# Provider formats: OpenAI, Anthropic Messages and Jev System One

Hans keeps its internal message transport as `serde_json::Value` (OpenAI chat
shape). Each provider adapter translates that shape to and from its own wire
format. No message store or tool schema is duplicated.

| `provider.type` | Endpoint | Authentication | Wire format |
| --- | --- | --- | --- |
| `openai` | `POST <baseUrl>/chat/completions` | `authorization: Bearer …` | Chat Completions (baseline, unchanged) |
| `anthropic` | `POST <baseUrl>/v1/messages` | `x-api-key`, `anthropic-version: 2023-06-01` | Messages content blocks |
| `system-one`, `jev` | `POST <baseUrl>/v1/systemone` | `authorization: Bearer …` | Typed decision: `state` + `questions` → `answers` |
| `fake`, `none` | — | — | Local test / disabled provider |

## Configuration

`HANS_API_KEY` is the key source for every remote provider (it overrides
`provider.apiKey`). `anthropic`, `system-one` and `jev` require an http(s)
`baseUrl`, a `model` and a key — exactly like `openai`. Nothing in this repo
contains a real key; the examples below rely on the environment variable.

```sh
export HANS_API_KEY='<your key>'   # never commit this value
```

```json
{
  "provider": {
    "type": "openai",
    "baseUrl": "https://api.openai.com/v1",
    "model": "gpt-4o-mini",
    "temperature": 0.2,
    "maxTokens": 512,
    "timeoutMs": 120000
  }
}
```

```json
{
  "provider": {
    "type": "anthropic",
    "baseUrl": "https://api.anthropic.com",
    "model": "claude-sonnet-4-5",
    "maxTokens": 1024
  }
}
```

```json
{
  "provider": {
    "type": "system-one",
    "baseUrl": "https://api.typesafe.ai",
    "model": "system-one",
    "questions": {
      "tool": {
        "type": "choice",
        "criteria": {"shell": null, "write_file": null}
      }
    }
  }
}
```

`provider.questions` is an optional JSON object and is accepted **only** for
`system-one`/`jev`. For other provider types, validation fails with
`provider.questions is only supported for "system-one"/"jev"`. A non-object
value is rejected. `HANS_PROVIDER`, `HANS_PROVIDER_BASE_URL` and
`HANS_PROVIDER_MODEL` continue to override the config file.

The provider falls back to `https://api.anthropic.com` and
`https://api.typesafe.ai` if constructed without a base URL; config validation
still demands an explicit http(s) URL so a deployment cannot silently talk to
an unexpected host.

Every provider request identifies itself with
`user-agent: hans/<CARGO_PKG_VERSION>`. Chat turns (`chat_for_session`)
additionally carry `x-opencode-session: <session key>`; decision and
embedding-style calls use the plain `chat` path and never send it.

## OpenAI Chat Completions (baseline)

Request headers: `content-type: application/json`, `authorization: Bearer <key>`,
`user-agent: hans/<version>`.

```json
{
  "model": "gpt-4o-mini",
  "messages": [{"role": "user", "content": "hi"}],
  "temperature": 0.2,
  "tools": [{"type": "function", "function": {"name": "shell", "parameters": {"type": "object"}}}],
  "tool_choice": "auto",
  "max_tokens": 512
}
```

Response: `choices[0].message.{content,tool_calls}` and `usage`. Tool calls are
normalized to `{id, name, arguments}`; string arguments are parsed as JSON.
Nothing about this contract changed (case `case_openai_roundtrip_baseline`).

## Anthropic Messages

Request headers: `content-type: application/json`, `x-api-key: <key>`,
`anthropic-version: 2023-06-01`, `user-agent: hans/<version>`. No bearer
header is sent.

```json
{
  "model": "claude-sonnet-4-5",
  "max_tokens": 1024,
  "system": "be brief",
  "messages": [
    {"role": "user", "content": [{"type": "text", "text": "where am I?"}]},
    {"role": "assistant", "content": [
      {"type": "tool_use", "id": "tu_1", "name": "shell", "input": {"command": "pwd"}}
    ]},
    {"role": "user", "content": [
      {"type": "tool_result", "tool_use_id": "tu_1", "content": "/tmp"}
    ]}
  ],
  "tools": [{"name": "shell", "description": "…", "input_schema": {"type": "object"}}]
}
```

Internal → Anthropic mapping (the internal side is unchanged):

- `role: "system"` message → top-level `system` string; never a message block.
- `content` string → `{"type":"text","text":…}` block. `null` content is empty.
- OpenAI `tool_calls[].function.arguments` (JSON string) → `tool_use.input`
  (parsed object: id, name, input).
- `role: "tool"` → `tool_result` block with `tool_use_id` from `tool_call_id`
  and the string `content`; consecutive results are merged into one `user`
  message because the Messages API requires that.
- Tool definitions: `function.name` → `name`, `function.description` →
  `description`, `function.parameters` → `input_schema`. No separate schema.

Response:

```json
{
  "content": [
    {"type": "text", "text": "I will "},
    {"type": "tool_use", "id": "tu_1", "name": "shell", "input": {"command": "pwd"}}
  ],
  "usage": {"input_tokens": 5, "output_tokens": 7}
}
```

Text blocks are concatenated into `ChatResponse.content`; `tool_use` blocks
become `ToolCall {id, name, arguments: input}`; `usage` is copied through.

## Jev / TypeSafe System One (decision model)

Request headers: `content-type: application/json`, `authorization: Bearer <key>`,
`user-agent: hans/<version>`.

```json
{
  "state": "[{\"role\":\"user\",\"content\":\"decide\"}]",
  "questions": {
    "tool": {"type": "choice", "criteria": {"shell": null, "write_file": null}}
  },
  "model": "system-one"
}
```

`state` is the compact JSON serialization of the full internal message array
(including the system message). When `provider.questions` is absent, the
adapter builds exactly one `choice` question named `tool` whose `criteria` map
every offered tool name to `null`. Tool names come from the agent's already
policy-filtered tool list; the adapter never invents a name.

Response (all cases read from `answers`):

```json
{
  "answers": {
    "tool": {
      "type": "choice",
      "choice": "shell",
      "confidence": 0.93,
      "probabilities": {"shell": 0.93, "write_file": 0.07}
    }
  },
  "usage": {"tokens": 4}
}
```

Exact semantics:

- Supported answer types: `choice`, `noul`, `score`, `box`. The selected answer
  is rendered verbatim as **compact JSON** in `ChatResponse.content` — e.g.
  `{"type":"choice","choice":"shell","confidence":0.93,"probabilities":{…}}`.
  If several answers are returned, the `tool` answer wins; otherwise the first
  one is used. `usage` is copied through.
- A `choice` produces **exactly one** `ToolCall` only when its `choice` label
  exactly matches a tool name offered on this call. Arguments are `{}` because
  a decision model supplies no arguments. Any other label (including a
  non-tool label such as `finish`) produces no tool call and stays text data.
- Missing `answers`, an empty answer set, or an unknown/missing answer type is
  an error: `system-one answer "<topic>" has unsupported or missing type: "<type>"`
  or `system-one response contains no answers`.
- Jev is a typed decision, **not** a chat model: no free text is generated by
  the adapter, and no tool outside the agent's policy can be selected. The
  agent remains the only component that executes tool calls.

## Trust and key handling

- Keys are read from `HANS_API_KEY` (or `provider.apiKey`) and sent only in the
  configured provider's header. They are never logged, echoed in errors, or
  written to the database; the HTTP adapter replaces any occurrence of the key
  in a response body with `[redacted]` before forming a diagnostic.
- `baseUrl` must be http(s) for all three remote providers; deployment URLs are
  explicit in config, and the built-in defaults are the vendor endpoints.
- Tests use local one-shot TCP stubs (`127.0.0.1:0`) with a dummy key
  `unit-test-key`. No credentials and no outbound network are involved.
- Encryption, owner scope, sandbox and audit logging are untouched.

## Evidence (local run, 2026-11-30)

```
$ export PATH=$HOME/.cargo/bin:$PATH
$ cargo fmt --all -- --check
(exit 0, no output)

$ cargo clippy --all-targets -- -D warnings
    Checking hans v0.4.0 (/projects/hans)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 1.15s

$ cargo test --test provider_formats
    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.28s
     Running tests/provider_formats.rs (target/debug/build/hans/28056662c5cc9c7c/out/provider_formats-28056662c5cc9c7c)

running 9 tests
test case_anthropic_tool_result_mapping ... ok
test case_anthropic_text_and_tool_use_roundtrip ... ok
test case_http_error_surfaces_status_without_leaking_key ... ok
test case_jev_alias_with_configured_question_selects_offered_tool ... ok
test case_jev_choice_renders_compact_json_without_tool_call ... ok
test case_jev_noul_score_and_box_answers_render_as_json ... ok
test case_validation_rejects_missing_credentials_and_misplaced_questions ... ok
test case_jev_unknown_answer_type_is_rejected ... ok
test case_openai_roundtrip_baseline ... ok

test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.04s

$ cargo test --lib provider
    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.24s
     Running unittests src/lib.rs (target/debug/build/hans/025fa1aa033d6221/out/hans-025fa1aa033d6221)

running 3 tests
test agent::tests::provider_messages_keep_tool_pairs ... ok
test provider::tests::fake_provider_understands_code_shortcut ... ok
test provider::tests::normalizes_string_arguments ... ok

test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 60 filtered out; finished in 0.01s

$ git diff --check
(exit 0, no output)
```

File sizes (400-line review budget): `src/provider.rs` 344 lines,
`tests/provider_formats.rs` 394 lines, this document 256 lines. The ratchet
baseline (`source-file-max-lines: 1427`) is unchanged.
