# Changelog

## 0.1.0 - 2026-11-28

First release. Two distributions, same version:

- `mcp-toolcall-policy` (engine and hook; depends on PyYAML only).
- `mcp-toolcall-policy-mcp` (authoring MCP server; depends on `mcp-toolcall-policy==0.1.0` and
  `fastmcp==4.2.4`).

### mcp-toolcall-policy

- Engine: strict YAML policy loader and validator with warnings, canonicalization (paths, hosts,
  text), decision engine (default deny, deny-overrides, ask), tool-name resolution without splitting
  on `__`, Claude Code PreToolUse hook adapter, hash-chained decision log.
- CLI: `hook`, `validate [--strict]`, `test`, `explain`, `check`, `log-verify`, `--version`.
- Out-of-scope inputs fail closed: nested arguments under a conditioned key, Windows-style paths,
  non-ASCII or punycode hosts, URL path matching.
- Hosts: IPv6 addresses that embed an IPv4 address (`::ffff:0:0/96`, `::/96`, `64:ff9b::/96`,
  `2002::/16`) fail closed with `canon_error` (`ipv4_embedded_ipv6`) and are not accepted as
  policy hosts. This includes `::1` and `::`. Other IPv6 addresses are unchanged.
- Fail-closed requires `"onFailure": "block"` on the hook entry. In a smoke test (2026-11-28), a
  hook command that could not start blocked the call with `"block"` and let it run with no
  `onFailure`. The README quick start shows how to check this; see `docs/smoke-test.md`. The
  minimum Claude Code version for `onFailure` (v2.1.295) is reported by the hooks reference, not
  verified. Crash and timeout behavior is documented in the hooks reference, not verified.
- Documented limitations: path matching is case-sensitive (case-insensitive filesystems),
  `host_in` ignores ports, and enforcement depends on the host running the hook.
- Bypass corpus: 88 in-sample cases and `scripts/eval_bypass.py` (counts only). The held-out set
  (39 cases) was frozen and run once; see `docs/eval-heldout.md`.

### mcp-toolcall-policy-mcp

- Authoring MCP server with three paste-only tools: `evaluate_policy`, `explain_decision`,
  `lint_policy`. Same size caps as the CLI; never echoes argument values or input keys; fails
  closed. It enforces nothing on other tools.
- Registry entry `io.github.kimmawla/mcp-toolcall-policy-mcp` (`server/server.json`).
