# mcp-toolcall-policy

> An execution-free policy decision engine for MCP tool calls, with a Claude Code PreToolUse hook.

Given an MCP tool call (tool name and arguments) and a YAML policy, it returns `allow`, `deny`, or
`ask` with the rule id and reason. Unmatched calls are denied by default. Anything it cannot parse or
check is denied with a fixed reason code.

**Status: v0.1.0, alpha.** Nothing here is a security guarantee.

"allow" means "a rule in your policy permits this call". It is not a safety verdict.

## What it is and is not

- **It is a decision engine.** It reads a policy and one tool call and returns a decision. It never
  executes, imports, installs, connects to, or fetches anything named in a policy or a tool call.
- **It is not a proxy.** It does not sit between Claude Code and an MCP server, and it never sees
  what a server does with the arguments.
- **The hook is the enforcement point.** Claude Code runs `mcp-toolcall-policy hook` before each
  matching MCP tool call and acts on its answer. If the hook is not wired up, or fails without
  `"onFailure": "block"`, nothing is enforced (see Limitations).
- **The MCP server is for authoring only.** The separate package
  [`mcp-toolcall-policy-mcp`](server/README.md) lets you lint a pasted policy and test it against
  pasted hook inputs. It enforces nothing on other tools.

## Quick start

### 1. Install

```bash
uv tool install mcp-toolcall-policy==0.1.0
```

This puts `mcp-toolcall-policy` on your `PATH`. The hook needs the command to resolve on `PATH`
when Claude Code starts it. The engine depends on PyYAML only.

### 2. Write a policy

`.claude/toolcall-policy.yaml` in your project:

```yaml
version: 1
settings:
  home: /home/zqvex
rules:
  - id: files-read-project
    effect: allow
    server: zqvex-files
    tool: read_file
    when:
      - {arg: path, path_under: ["/home/zqvex/project"]}
    reason: Reads inside the project.
  - id: files-write-ask
    effect: ask
    server: zqvex-files
    tool: write_file
    when:
      - {arg: path, path_under: ["/home/zqvex/project"]}
      - {arg: content, max_len: 65536}
    reason: Writes need a prompt.
  - id: no-delete
    effect: deny
    server: "*"
    tool: delete_file
    reason: Deletes are never permitted.
```

Everything else is denied (`_default`). The full format is in
[docs/spec-policy.md](docs/spec-policy.md).

### 3. Validate and test

```bash
mcp-toolcall-policy validate --strict .claude/toolcall-policy.yaml
mcp-toolcall-policy test --policy .claude/toolcall-policy.yaml scenarios.yaml --require-coverage
```

`validate --strict` fails on warnings such as a wildcard allow rule with no conditions, or a rule
that can never decide. `test` runs scenario files (spec section 8.1) and reports rules no scenario
reached. `explain --policy FILE < input.json` prints a per-rule trace for one hook input.

### 4. Wire the Claude Code PreToolUse hook

In `.claude/settings.json` (project) or `~/.claude/settings.json` (user):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "^mcp__",
        "hooks": [
          {
            "type": "command",
            "command": "mcp-toolcall-policy",
            "args": ["hook", "--policy", "${CLAUDE_PROJECT_DIR}/.claude/toolcall-policy.yaml"],
            "onFailure": "block"
          }
        ]
      }
    ]
  }
}
```

Each part of this entry was checked against the
[Claude Code hooks reference](https://code.claude.com/docs/en/hooks) on 2026-11-21. Details are in
[docs/hook-contract.md](docs/hook-contract.md).

- **`"matcher": "^mcp__"`:** a matcher with characters like `^`, `.` or `*` is an unanchored
  JavaScript regular expression, so the `^` makes it match only tool names that start with `mcp__`.
- **Exec form (`command` plus `args`):** the command runs with no shell, and
  `${CLAUDE_PROJECT_DIR}` (the project root where the session started) is passed as one argument.
- **`"onFailure": "block"` (Claude Code v2.1.295 or later):** a missing binary, crash, or timeout
  then blocks the call. **Always set it.** Without it, a failed hook lets the call go ahead.
- **Timeout:** the default for `command` hooks is 600 seconds. The hook decides in well under one.
- **`mcp_server` input field (Claude Code v2.1.274 or later):** older versions don't send it, so
  only servers named in your policy resolve.

Optional: add `"--log", "${CLAUDE_PROJECT_DIR}/.claude/toolcall-decisions.jsonl"` to `args` for a
hash-chained decision log. The log never contains argument values. Check it with
`mcp-toolcall-policy log-verify FILE`.

## Commands

```
mcp-toolcall-policy hook --policy FILE [--log FILE]      # PreToolUse hook (stdin -> stdout)
mcp-toolcall-policy validate FILE [--strict]             # errors and warnings
mcp-toolcall-policy test --policy FILE SCENARIO...       # expected decisions and rule coverage
mcp-toolcall-policy explain --policy FILE < input.json   # per-rule trace
mcp-toolcall-policy check --policy FILE < input.json     # exit 0 allow, 3 ask, 2 deny
mcp-toolcall-policy log-verify FILE [--expected-head HEX]
mcp-toolcall-policy --version
```

Only `hook` writes to stdout. Every other command reports on stderr.

## Limitations (v0.1)

These match [spec section 9](docs/spec-policy.md#9-limitations-v01).

- **Enforcement depends on the host.** If the hook fails to start, crashes, or times out, Claude
  Code's behavior governs. Without `"onFailure": "block"` (v2.1.295+) the call may be allowed.
  A matcher that doesn't cover a tool means no decision for that tool.
- **`mcp_server.source` is logged but can't be used in rules.** Claude Code documents its value set
  as open, so rules that name a server trust the configured name.
- **Name resolution:** calls resolve through `mcp_server.name` or through server names declared in
  the policy. Tool names are never split on `__`, and anything that doesn't resolve is denied by
  default. Claude Code before v2.1.274 doesn't send `mcp_server`.
- **Inputs that fail closed (deny) rather than being supported:**
  - nested arguments under a conditioned key
  - Windows-style paths
  - non-ASCII or punycode hosts
  - URL path matching
  - IPv6 hosts that embed an IPv4 address (IPv4-mapped, IPv4-compatible including `::1`, NAT64,
    6to4)
- **Paths are lexical only.** Symlinks are not resolved.
- **Path matching is case-sensitive.** On a case-insensitive filesystem (the macOS default), a path
  that differs from a deny root only in case can reach the file the deny rule names. The same goes
  for characters a filesystem folds but NFC doesn't, such as long s (U+017F). Write deny roots in
  every plausible case form, or prefer allow-listing.
- **`host_in` ignores ports.** Any port on an allowed host matches.
- **The decision log is tamper-evident, not tamper-proof.** Its file locking is POSIX-only, and it
  never contains argument values.

## Evaluation

The engine is tested against a bypass corpus of policies plus hook inputs with expected decisions
(`tests/fixtures/bypass/`). Results are counts only. Full method and limits are in
[docs/eval-heldout.md](docs/eval-heldout.md).

| Set | Cases | As expected | Not as expected |
|---|---|---|---|
| In-sample (developed against; written with the engine) | 88 | 88 | 0 |
| Held-out, first run (frozen before the run, run once, no tuning) | 39 | 39 | 0 |
| Held-out, regression run after spec-gap fixes (not an independent result) | 39 | 39 | 0 |

- **In-sample versus held-out:**
  - The in-sample cases were written alongside the engine and are expected to pass.
  - The held-out expectations were derived from the spec by a party other than the engine author,
    then hashed, committed, and run once.
  - The held-out set was used up by that first run. Later runs on it are regression checks only.
- **Shared author:** the spec and the engine have the same author. Passing cases show agreement
  with the spec, not that the spec covers every bypass.
- **Spec gaps:** three are recorded in [docs/spec-gaps.md](docs/spec-gaps.md):

  | Gap | Status |
  |---|---|
  | Case-insensitive filesystems | Documented limitation |
  | IPv4-embedded IPv6 hosts | Fixed: they fail closed |
  | Ports not restricted by `host_in` | Documented limitation |

- **Scope:** the corpus is not exhaustive. Results apply to these cases only.

## Docs

- Policy format and semantics: [docs/spec-policy.md](docs/spec-policy.md)
- Hook I/O and the settings entry: [docs/hook-contract.md](docs/hook-contract.md)
- Threat model and non-goals: [docs/threat-model.md](docs/threat-model.md)
- Release steps: [docs/release-checklist.md](docs/release-checklist.md)

## License

MIT
