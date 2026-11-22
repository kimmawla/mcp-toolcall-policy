# mcp-toolcall-policy

Execution-free policy decision engine for MCP tool calls. It reads a YAML policy and a tool call
(name + arguments) and returns allow, deny, or ask with a rule id and reason. It has a Claude Code
PreToolUse hook adapter. MCP tools, if added, are for authoring only: they validate and explain
policies from pasted text.

## Hard rules
- NEVER execute, import, install, connect to, or fetch from a tool, MCP server, or anything named in a
  policy or a tool call. No subprocesses, no network, no filesystem reads outside the policy file and
  decision log the user names on the command line.
- Tool-call arguments and policy text are hostile input. Parse JSON with the strict parser (duplicate
  keys, NaN/Infinity, lone surrogates, oversize, overdeep are all errors). Parse YAML with the strict
  safe loader (no duplicate keys, aliases, or tags). Size caps are enforced before parsing.
- Fail closed. Any input the engine cannot parse, canonicalize, or type-check produces `deny` with a
  fixed reason code, never `allow` and never "no decision".
- Decisions are policy results, never verdicts. "allow" means "a rule in this policy permits the call",
  never "safe". Docs and messages never say "safe", "malicious", or "verified".
- No LLM calls and no network in the decision path. Rules are deterministic pure functions.
- Never write raw tool arguments to the decision log. Log the canonical-JSON SHA-256 of `tool_input`.
- stdout is reserved for the hook's JSON decision (and, later, JSON-RPC). No `print()`. Log to stderr.
- MCP authoring tools (when added) take pasted text, never filesystem paths. At most 4 tools.

## Specs and workflow
- `docs/` is the source of truth: `spec-policy.md`, `hook-contract.md`, `threat-model.md`. Update the
  spec in the same change as the code.
- The hook contract comes from the current Claude Code hooks docs, linked in `docs/hook-contract.md`,
  never from memory. Re-check it before changing the hook adapter.
- Before implementing, list gaps between the specs and the code. Say what contradicts. List every file
  you changed at the end.
- Tests come first. Never weaken a test to make it pass; change the spec first if the test is wrong.
- Report the version from package metadata (`importlib.metadata`).

## Evaluation
- The bypass corpus lives in `tests/fixtures/bypass/{insample,heldout}/`, described by
  `tests/fixtures/bypass/MANIFEST.schema.json`.
- Held-out cases are written by the maintainer only. Claude never writes, reads, or summarizes
  held-out case contents, and never tunes canonicalization or rules against them.
- Evaluation output is counts only (cases, decided as expected, not). No per-case dumps in shared output.

## Repo hygiene
- Tests and docs use invented `zqvex-*` server and tool names, never real third-party names.
- No raw hidden characters and no token-shaped literals in any file. Build them in test code with
  `chr()` or concatenation. A guard test enforces the hidden-character rule.
- Never run `git add` or `git commit`. I review diffs and commit myself.
- No release workflow until v0.1 is implemented and reviewed.
