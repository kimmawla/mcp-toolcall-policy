# Threat model (v0.1)

## What it is

A deterministic function from (policy, tool call) to allow / deny / ask, run as a Claude Code
PreToolUse hook. It sees only the tool name and arguments the model produced. It never sees what the
MCP server does with them.

**"allow" is not a safety verdict.** It means a rule in the policy matched. The policy can be wrong,
the server can interpret the arguments differently, and the tool can do harmful things with
permitted arguments.

## Assets

- The user's intent as written in the policy.
- The integrity of the decision (no call allowed that the policy would deny).
- The decision log as an after-the-fact record.

## Adversaries

- **Model-produced arguments** steered by prompt injection from tool output, files, or web content.
- **A hostile or confused MCP server** whose tool names and schemas are chosen to slip past rules.
- **Local tampering** with the policy file or decision log by a process running as the user. This
  includes the agent itself, through built-in tools the hook does not see (see "Agent tampering with
  policy and hook configuration").

## Bypass classes and mitigations

| Class | Example | v0.1 mitigation | Residual |
|---|---|---|---|
| Path traversal | `/srv/data/../../etc/x` | Lexical `..` resolution before `path_under` | Server-side resolution may differ (see symlinks) |
| Encodings | `%2e%2e`, `%2F..%2F`, double encoding | Literal and decoded interpretations; allow needs both, deny needs either; residual `%XX` rejected | Servers that decode more than once, or other schemes (e.g. `+`, base64) |
| Unicode | NFD vs NFC, fullwidth `／`, one-dot leader `․`, bidi or zero-width chars | NFC; reject chars whose NFKC adds `/ . % \ ~`; reject Cc/Cf | Servers applying NFKC or case-folding to other characters |
| Case | `ZQVEX.TEST` vs `zqvex.test`; `Read_File`; key `Path` vs `path` | Hosts case-folded; tool and server names exact; an input key equal to a conditioned `arg` after NFKC + case folding but not exactly is `ambiguous_key` (deny) | Case-insensitive filesystems (macOS default) make `/Srv` equal `/srv` for the server but not for us; this fails closed for allow lists and **open for deny lists** |
| Symlinks | allowed root contains a link to `/` | None: lexical only, never touches the filesystem | Documented non-goal; choose roots without outward links |
| Extra keys | `{"path": ok, "path2": bad}`, or a server reading an undeclared key | allow/ask rules are closed by default (`extra_keys: deny`) | Nested keys under an unconditioned key are not inspected when `extra_keys: allow` |
| Nested values | `{"path": {"value": "/bad"}}` | An object or array under a conditioned key is `type_mismatch` (deny) | n/a |
| Type confusion | `path: ["/ok", "/bad"]`, `true` vs `1`, `"1"` vs `1` | Strict per-operator types; mismatch fails closed | Servers that coerce types |
| Duplicate JSON keys | `{"path":"/ok","path":"/bad"}` parsed differently by us and the server; NFC/NFD twins | Rejected at any depth, including keys equal after NFC | n/a |
| Huge or deep args | 100 MB string, 10,000-deep nesting | Byte cap before parsing; depth pre-scan before parsing; key-count, string-length, and key-length caps | Hook timeout: per the hooks reference (documented, not verified), Claude Code lets the call through on timeout unless `onFailure: "block"` |
| Host tricks | `ok.test@evil.test`, `evil.test\@ok.test`, `0x7f.1`, trailing dot, `%2e`, `xn--` | userinfo/backslash/non-canonical IPv4 rejected; percent-decode once; trailing dot stripped; non-ASCII and punycode rejected; IPv4-embedded IPv6 (`::ffff:0:0/96`, `::/96`, `64:ff9b::/96`, `2002::/16`) rejected | DNS rebinding; redirects; ports are not restricted by `host_in` |
| Windows paths | `C:\x`, `C:/x`, `\\h\s`, `//h/s` | Backslash, relative, and `//` prefix rejected (deny) | n/a |
| URL paths | `https://ok.test/api/../admin` against a URL glob | `glob` values containing `://` are rejected by `validate`; `host_in` matches the host only | Policies cannot restrict URL paths in v0.1 |
| Name ambiguity | `mcp__a__b__c` | Never split on `__`: resolve via `mcp_server.name` (exact prefix) or policy-declared servers; several matches deny (`ambiguous_name`); declared names may not contain `__` | Unresolvable servers are denied by default, even under `server: "*"` rules |
| Number edge cases | `NaN`, `1e400`, integers beyond 2**53-1 (read differently by double-based parsers) | Rejected | n/a |
| YAML tricks in the policy | `yes`/`no` booleans, `017` octal, `<<` merge, aliases, tags | Strict loader: only `true`/`false`, decimal integers; merge, aliases, tags rejected | n/a |

## Policy that fails open

- **Deny lists are weak.** Any spelling the canonicalizer misses passes a deny rule. Write allow rules
  for what is permitted and rely on default deny.
- `"*"` server or tool on an `allow` rule with no predicates allows everything for that scope. The
  validator accepts it; `validate` warns (`allow_wildcard_unconditional`), and `--strict` rejects it.
  It also warns about shadowed and unreachable rules.
- `extra_keys: allow` reopens the extra-keys class for that rule.
- `on_allow: grant` skips the user's permission prompt for every allowed call.
- **Hook not running is fail-open.** A hook that cannot start (for example a wrong path) let the call
  through unless the hook entry set `"onFailure": "block"` (observed 2026-11-28, `smoke-test.md`).
  Per the hooks reference, a crash or a timeout behaves the same (documented, not verified). A matcher that does not cover a tool (for example plugin
  tools under `mcp__plugin_...`) means no decision at all.
- Rules that match on server name trust a name the server or config chose; the docs say to base trust
  on `mcp_server.source`, which v0.1 does not match on: the docs call its value set open, so there is
  no stable set to match against. `source` is logged only.

## Enforcement depends on the host

The engine decides; Claude Code enforces. The hook is the only enforcement point, and Claude Code's
own behavior governs what happens when the hook does not produce a decision:

- If the hook fails to start (missing binary, wrong path), crashes, exits with a code other than 0
  or 2, prints invalid JSON, or times out, the hooks reference (checked 2026-11-21) calls it a
  non-blocking error and "the action goes ahead", unless the hook entry sets `"onFailure": "block"`.
  With `"block"`, a failure does what exit code 2 does: the call is blocked. Only the fails-to-start
  case was observed (2026-11-28, `smoke-test.md`); the other failure modes are documented, not
  verified by us.
- The reference gives v2.1.295 as the minimum version for `onFailure` (reported, not verified). On
  versions without it, per the reference, a failed hook does not block.
- The matcher decides which calls reach the hook at all. The recommended matcher is `^mcp__`; a
  narrower matcher leaves other MCP tools undecided.
- The authoring MCP server (`mcp-toolcall-policy-mcp`) never enforces anything. It only reports what
  the engine would decide for pasted text.

Recommendation (README quick start): always set `"onFailure": "block"`, and keep the policy file and
the `mcp-toolcall-policy` executable where the hook command expects them.

## Hook fails to start

Observed in the smoke test (2026-11-28; results and environment in `smoke-test.md`).

- **Threat:** the hook command cannot start (for example, the executable is not on `PATH`). With no
  `onFailure` on the hook entry, Claude Code showed "Executable not found in $PATH" and the tool call
  **ran**. Nothing was enforced for that call, and no decision-log record was written.
- **Mitigation:** set `"onFailure": "block"` on the hook entry. In the same test, the call was then
  blocked, shown as `hook error: failed; blocking because onFailure is "block"`. The README quick
  start includes the field and a one-step check (point `command` at a nonexistent name and confirm
  the call is blocked).
- **Residual risk:** a Claude Code version that ignores `onFailure` lets the call run. The minimum
  version (v2.1.295) is reported by the hooks reference, not verified by the maintainer. Run the
  README check after each Claude Code upgrade. Only the cannot-start case was tested; crashes,
  timeouts, and invalid output were not.

## Agent tampering with policy and hook configuration

Found in the smoke test (2026-11-27). The agent whose MCP calls the hook governs can read every
denial reason. With access to Edit, Write, or Bash, it can also change the files that decide what
the hook does. The hook never sees those changes, because they don't happen through MCP tools.
Settings and permission details below were checked against <https://code.claude.com/docs/en/settings>,
<https://code.claude.com/docs/en/permissions>, and <https://code.claude.com/docs/en/hooks>, fetched
2026-11-27.

- **Policy and log inside the project directory.** The quick start puts the policy at
  `.claude/toolcall-policy.yaml` and the optional log under `.claude/`. Both are ordinary files in the
  working tree. Built-in file tools can edit them, and so can any Bash command. If the policy is
  rewritten, the next MCP call is decided by the rewritten policy. If the log is rewritten as a whole,
  `log-verify` passes unless it is given a head hash stored elsewhere (see "Log tampering").
- **Hook configured in project settings.** `.claude/settings.json` and `.claude/settings.local.json`
  are files in the project too. Removing the hook entry, narrowing its matcher, or dropping
  `"onFailure": "block"` turns enforcement off. The settings docs say Claude Code "watches your
  settings files and reloads them when they change", including edits to `hooks` and `permissions`,
  so such an edit can take effect in the running session. The same applies to
  `~/.claude/settings.json`, which the user (and therefore the agent) can also write.
- **Built-in tools are not covered by the matcher.** `^mcp__` matches only MCP tool names. Bash,
  Edit, Write, NotebookEdit and the other built-in tools never reach the hook, so the engine makes no
  decision about them, including the calls that edit the policy, the log, or the settings. Wiring
  the hook to built-in tools doesn't help: the engine denies every non-MCP name as `not_mcp_tool`,
  which would block all built-in tool use. It has no rules for them.
- **Denial reasons are visible to the model.** The hooks docs say `permissionDecisionReason` for
  `deny` is "shown to Claude", and exit-2 stderr becomes the denial reason. Our reason names the rule
  id and the rule's `reason` text (never argument values). That tells the agent which rule fired and
  which file to change. It also helps an agent probe the policy by trying variants. Claude Code also
  shows the user the denial, as a "hook error" (observed 2026-11-27, `hook-contract.md`).

**What the engine can do:** decide each MCP call it is given from the policy file named on the
command line, and fail closed if that file is missing, unreadable, or invalid. Keep argument values
out of reasons and the log. Make whole-log rewrites detectable when the verifier is given an
externally stored head hash. Keep reasons short and fixed in form.

**What the engine cannot do:** stop writes to its own policy file, its log, or Claude Code's settings.
It does not see built-in tool calls, runs only when Claude Code starts it, and has no privileges
beyond the user's. It can't tell whether the policy it reads is the one the user wrote. It can't
hide the reason from the model and still give a reason: Claude Code shows `deny` reasons to Claude
by design. Rule ids and `reason` text are policy-author content; write them knowing the agent reads
them.

**Mitigations outside the engine** (README "Hardening"):
- Keep the policy outside the project, owned by another account and read-only to the user who runs
  Claude Code.
- Configure the hook in user or managed settings, not project settings. Managed settings files are
  in system directories, and `allowManagedHooksOnly` restricts hooks to managed ones.
- Add `Edit` deny permission rules for the policy and log paths.

The permissions docs limit how far deny rules go. In Bash they cover redirection targets and file
commands Claude Code recognizes. They "don't apply to arbitrary subprocesses that read or write files
indirectly, like a Python or Node script", and a Bash rule "isn't a security boundary around the
program". File ownership is the only layer here that doesn't depend on Claude Code recognizing the
command. The log must stay writable by the hook, which runs as the user, so it can only be made
tamper-evident, not read-only.

## Log tampering

The hash chain detects edits, insertions, deletions in the middle, and reordering. It does **not**
prevent a local process from rewriting the whole chain, and it detects tail truncation only if the
verifier is given a head hash stored elsewhere. It is tamper-evident, not tamper-proof. Logs contain
argument hashes and filtered top-level key names, not argument values; equal hashes reveal equal
arguments, and short arguments can be brute-forced from their hash. Key names that pass the filter
are written as-is, so a key name itself can carry data.

## False assurance

- A passing policy run says nothing about what the tool did.
- Tests and the bypass corpus cover known classes only. Held-out results are counts, not a guarantee.
- Users may read "allow" as "approved by a security tool". Every user-facing string says "policy
  permits", never "safe".

## Non-goals (v0.1)

- Executing, sandboxing, or proxying tools or MCP servers; inspecting tool results (PostToolUse).
- Resolving symlinks, checking file existence, DNS, or any filesystem or network access at decision time.
- Non-MCP tools (Bash, Write, ...): they are denied as `not_mcp_tool` if the hook is wired to them.
- Nested-argument predicates, regular expressions, negation, OR within a rule (nested values under a
  conditioned key deny).
- IDN hosts, URL path matching, Windows path semantics (each denies; `spec-policy.md` 4.1).
- Matching on `mcp_server.source`.
- Protecting the policy file, log, or Claude Code settings from a local attacker with the user's
  privileges, including the agent through built-in tools (see "Agent tampering with policy and hook
  configuration"; mitigations are host and OS configuration).
- Judging intent. The engine matches rules; it does not judge.
