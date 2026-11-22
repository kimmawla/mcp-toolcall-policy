# Changelog

## Unreleased

- v0.1 engine: strict YAML policy loader and validator with warnings, canonicalization (paths,
  hosts, text), decision engine (default deny, deny-overrides, ask), tool-name resolution without
  splitting on `__`, Claude Code PreToolUse hook adapter, hash-chained decision log.
- CLI: `hook`, `validate [--strict]`, `test`, `explain`, `check`, `log-verify`, `--version`.
- Out-of-scope inputs fail closed: nested arguments under a conditioned key, Windows-style paths,
  non-ASCII or punycode hosts, URL path matching.
- Hosts: IPv6 addresses that embed an IPv4 address (`::ffff:0:0/96`, `::/96`, `64:ff9b::/96`,
  `2002::/16`) fail closed with `canon_error` (`ipv4_embedded_ipv6`) and are not accepted as
  policy hosts. This includes `::1` and `::`. Other IPv6 addresses are unchanged.
- Documented limitations: path matching is case-sensitive (case-insensitive filesystems), and
  `host_in` ignores ports.
- In-sample bypass corpus and `scripts/eval_bypass.py` (counts only). Added cases for unparseable
  input, hook input shape, NFC against composed deny rules, lone surrogates, and characters that
  change under case folding or normalization (hosts and paths).
- Project scaffold: specs, threat model, hook contract.
