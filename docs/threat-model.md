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
- **Local tampering** with the policy file or decision log by a process running as the user.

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
| Huge or deep args | 100 MB string, 10,000-deep nesting | Byte cap before parsing; depth pre-scan before parsing; key-count, string-length, and key-length caps | Hook timeout: Claude Code lets the call through on timeout unless `onFailure: "block"` |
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
- **Hook not running is fail-open.** A wrong path, a crash, or a timeout lets the call through unless the
  hook entry sets `"onFailure": "block"`. A matcher that does not cover a tool (for example plugin
  tools under `mcp__plugin_...`) means no decision at all.
- Rules that match on server name trust a name the server or config chose; the docs say to base trust
  on `mcp_server.source`, which v0.1 does not match on: the docs call its value set open, so there is
  no stable set to match against. `source` is logged only.

## Enforcement depends on the host

The engine decides; Claude Code enforces. The hook is the only enforcement point, and Claude Code's
own behavior governs what happens when the hook does not produce a decision:

- If the hook fails to start (missing binary, wrong path), crashes, exits with a code other than 0
  or 2, prints invalid JSON, or times out, the hooks reference (checked 2026-11-21) calls it a
  non-blocking error and "the action goes ahead", unless the hook entry sets `"onFailure": "block"`
  (Claude Code v2.1.295 or later). With `"block"`, a failure does what exit code 2 does: the call is
  blocked.
- On Claude Code versions without `onFailure`, a failed hook does not block.
- The matcher decides which calls reach the hook at all. The recommended matcher is `^mcp__`; a
  narrower matcher leaves other MCP tools undecided.
- The authoring MCP server (`mcp-toolcall-policy-mcp`) never enforces anything. It only reports what
  the engine would decide for pasted text.

Recommendation (README quick start): always set `"onFailure": "block"`, and keep the policy file and
the `mcp-toolcall-policy` executable where the hook command expects them.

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
- Protecting the policy file or log from a local attacker with the user's privileges.
- Judging intent. The engine matches rules; it does not judge.
