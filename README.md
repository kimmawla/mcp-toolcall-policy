# mcp-toolcall-policy

Status: pre-alpha. The v0.1 engine is implemented and under review. Not released.

An execution-free policy decision engine for MCP tool calls. Given a tool name and its arguments,
it returns `allow`, `deny`, or `ask` with the rule id and reason, from a YAML policy that denies by
default. A Claude Code `PreToolUse` hook adapter turns that decision into hook output.

It never executes tools, MCP servers, or anything named in a policy or a tool call.

"allow" means "a rule in your policy permits this call". It is not a safety verdict.

- Policy format: [docs/spec-policy.md](docs/spec-policy.md)
- Hook I/O: [docs/hook-contract.md](docs/hook-contract.md)
- Threat model and non-goals: [docs/threat-model.md](docs/threat-model.md)

## Commands

```
mcp-toolcall-policy hook --policy FILE [--log FILE]      # PreToolUse hook (stdin -> stdout)
mcp-toolcall-policy validate FILE [--strict]             # errors and warnings
mcp-toolcall-policy test --policy FILE SCENARIO...       # expected decisions and rule coverage
mcp-toolcall-policy explain --policy FILE < input.json   # per-rule trace
mcp-toolcall-policy check --policy FILE < input.json     # exit 0 allow, 3 ask, 2 deny
mcp-toolcall-policy log-verify FILE [--expected-head HEX]
```

Only `hook` writes to stdout. Every other command reports on stderr.

## Limitations (v0.1)

- `mcp_server.source` is logged but cannot be used in rules: Claude Code documents its value set as
  open. Rules that name a server trust the configured name.
- Tool names are never split on `__`. A call is resolved through `mcp_server.name` or through server
  names declared in the policy; anything else is denied by default.
- These fail closed (deny) rather than being supported: nested arguments under a conditioned key,
  Windows-style paths, non-ASCII or punycode hosts, URL path matching.
- Paths are lexical only; symlinks are not resolved.
- Path matching is case-sensitive. On a case-insensitive filesystem (the macOS default), a path that
  differs from a deny root only in case can reach the file the deny rule names. Write deny roots in
  every plausible case form, or prefer allow-listing.
- `host_in` ignores ports: any port on an allowed host matches.
- IPv6 hosts that embed an IPv4 address (IPv4-mapped, IPv4-compatible including `::1`, NAT64, 6to4)
  fail closed instead of being matched.
- The decision log is tamper-evident, not tamper-proof, and its file locking is POSIX-only. It never
  contains argument values.
