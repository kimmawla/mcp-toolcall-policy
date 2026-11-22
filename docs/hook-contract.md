# Claude Code PreToolUse hook contract

Source: the Claude Code hooks reference, <https://code.claude.com/docs/en/hooks> (raw markdown at
`/docs/en/hooks.md`; `docs.claude.com/en/docs/claude-code/hooks` redirects there), plus the MCP page
<https://code.claude.com/docs/en/mcp> and the Agent SDK TypeScript reference
<https://code.claude.com/docs/en/agent-sdk/typescript> (`McpServerProvenance`).
Fetched 2026-11-21 and re-checked the same day (PreToolUse input and decision control,
`McpServerProvenance`). Summarized, not copied. Re-check before changing `hook.py`.

Sections used: "Hook input and output" (common input fields, exit code output, JSON output),
"PreToolUse" (input, decision control), "Match MCP tools", "Timeouts", "Block the action when a
hook fails".

## Transport

- A `command` hook gets one JSON object on stdin and answers with an exit code, stdout, and stderr.
- For structured control, print exactly one JSON object on stdout with nothing but whitespace around
  it, and exit 0. Other stdout is read as plain text or a parse failure.
- Exit 2 is a blocking error for PreToolUse. If stdout also holds a valid JSON decision, its reason is
  used; otherwise stderr is the reason. With exit 2 the call stays blocked even if the JSON says allow.
- Any other exit code, a crash, a timeout, or invalid JSON is a **non-blocking error**: the call goes
  ahead through the normal permission flow. Setting `"onFailure": "block"` on the hook entry
  (Claude Code v2.1.295+) makes those failures block instead.
- Default timeout for a `command` hook on PreToolUse is 600 s. A timed-out hook does not block unless
  `onFailure` is `"block"`.

## Input (stdin) for an MCP tool call

Common fields: `session_id`, `prompt_id` (absent before the first prompt), `transcript_path`, `cwd`,
`scratchpad_dir` (optional), `permission_mode`, `effort` (object with `level`), `hook_event_name`,
and in subagents `agent_id` / `agent_type`.

PreToolUse adds `tool_name`, `tool_input`, `tool_use_id`, and for MCP tools `mcp_server`
(v2.1.274+). Shape we rely on (values invented):

```json
{
  "session_id": "zqvex-session",
  "transcript_path": "/home/zqvex/.claude/projects/p/t.jsonl",
  "cwd": "/home/zqvex/project",
  "permission_mode": "default",
  "hook_event_name": "PreToolUse",
  "tool_name": "mcp__zqvex-files__read_file",
  "tool_input": {"path": "/home/zqvex/project/README.md"},
  "tool_use_id": "toolu_zqvex01",
  "mcp_server": {"name": "zqvex-files", "source": "project"}
}
```

- `tool_name` for MCP tools is `mcp__<server>__<tool>`. Plugin servers use
  `mcp__plugin_<plugin>_<server>__<tool>`, with characters outside `[A-Za-z0-9_-]` replaced by `_`.
- Server names added via `claude mcp` use only letters, digits, `-`, `_`.
- `mcp_server` is `McpServerProvenance = {name: string; source: string}` (SDK type; the hook input
  declares it optional). There is **no separate tool field**: the tool part exists only inside
  `tool_name`. `tool_input` is typed `unknown`.
- `mcp_server.name` is "the name the server is registered under". For plugins it is
  `plugin:<plugin>:<server>`, which differs from the tool-name segment.
- `mcp_server.source` is `sdk`, `plugin`, or a config scope (`user`, `project`, `local`, `dynamic`,
  `managed`, `enterprise`, `claudeai`, `agent`). The docs say: "The set is open, so treat a value you
  don't recognize as a configured source, never as `sdk`." So there is **no documented stable value
  set**, and v0.1 does not match on `source` (logged only; see `spec-policy.md` 2.3).
- The docs say to base trust on `source`, not on `name` or the `mcp__<server>__` prefix, and that
  `name` is untrusted text for any source other than `sdk` ("escape it before display"). We use
  `name` only to split `tool_name`, and only when `tool_name` starts with exactly `mcp__<name>__`
  (`spec-policy.md` 2.2). We never display it.
- The docs say file tools (`Read`, `Write`, `Edit`) get absolute, `~`-expanded paths. **Nothing says
  this for MCP `tool_input`**, and nothing says it is validated against the tool's `inputSchema`
  before the hook runs. We treat MCP arguments as raw model output and type-check them ourselves.

## Output (stdout + exit code)

All three decisions use `hookSpecificOutput` (the old top-level `decision`/`reason` is deprecated for
PreToolUse):

```json
{"hookSpecificOutput": {"hookEventName": "PreToolUse",
                        "permissionDecision": "allow | deny | ask",
                        "permissionDecisionReason": "<text>"}}
```

| Decision | What Claude Code does | Who sees the reason | Our exit code |
|---|---|---|---|
| `allow` | Skips the permission prompt. Deny/ask permission rules still apply; some actions and `requiresUserInteraction` MCP tools still prompt | Debug log only | 0 |
| `deny` | Blocks the call | Claude | **2** (JSON on stdout too, reason also on stderr) |
| `ask` | Shows the permission prompt, labeled with the hook source | The user, in the prompt | 0 |
| (no output) | Normal permission flow | n/a | 0 |

- Across several PreToolUse hooks, precedence is `deny` > `defer` > `ask` > `allow`.
- Length caps are documented for `additionalContext`, `systemMessage`, `initialUserMessage`, and plain
  stdout (10,000 characters). None is documented for `permissionDecisionReason` or stderr; we cap our
  reason at 500 characters, rule id first, with no argument values.
- `updatedInput`, `additionalContext`, and `defer` exist; this project never emits them in v0.1.
- `continue: false` does not block a PreToolUse call; we never emit it.
- Why exit 2 for deny: if our JSON were ever rejected by schema validation, exit 0 would let the call
  through; exit 2 still blocks, with stderr as the reason.
- Why allow defaults to "no output": `allow` skips the user's prompt, which is a stronger statement than
  "policy permits". See `on_allow` in `spec-policy.md`.

## Recommended settings entry

`matcher: "mcp__.*"`, `type: "command"`, exec form (`command` + `args`, no shell), and
`"onFailure": "block"` so a missing binary, crash, or timeout blocks rather than allows.

## Open questions (not guessed)

Answered by the 2026-11-21 re-check: the `mcp_server` shape (`{name, source}`, both strings), that the
`source` set is open, and that no separate tool field exists. Still open:

1. **Extra keys inside `mcp_server`**: the type has two fields. We ignore unknown keys inside it but
   require `name`/`source` to be strings when present.
2. **Is MCP `tool_input` validated** against the tool's `inputSchema` before the hook runs? Not
   documented (`tool_input: unknown`). We assume raw.
3. **Does Claude Code ever forward duplicate keys** in `tool_input`? Not documented. We reject them.
4. **Stdin size limit**: none documented. We cap at our own `max_input_bytes`.
5. **`__` in names**: no escaping rule is documented. We never split on `__`; we use
   `mcp_server.name` or policy-declared servers (`spec-policy.md` 2.2). Is `mcp_server.name` always
   the exact tool-name segment for non-plugin servers? The docs imply it ("the name the server is
   registered under") but do not say so. A mismatch fails closed.
6. **Plugin segment rule**: the replacement of characters outside `[A-Za-z0-9_-]` with `_` in
   `plugin_<plugin>_<server>` was not confirmed verbatim in the re-check. We never derive the segment
   from `name`; plugin servers must be declared in the policy by their segment.
7. **`allow` and permission rules**: docs say deny and ask rules "are still evaluated regardless". Does
   an `allow` rule in settings also short-circuit before the hook? (Matters only for "passthrough".)
8. **Windows**: whether MCP path arguments arrive with backslashes is undocumented; v0.1 rejects
   backslashes, drive letters, and `//` prefixes in path arguments.
