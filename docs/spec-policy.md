# Policy specification (v0.1)

A policy is a YAML document that maps an MCP tool call to one of three **decisions**: `allow`,
`deny`, `ask`. Every decision carries a `rule_id` and a `reason`. The engine never runs the tool.

"allow" means "a rule in this policy permits this call". It is not a safety verdict.

## 1. Format

```yaml
version: 1
settings:                      # optional
  on_allow: passthrough        # passthrough (default) | grant
  home: /home/zqvex            # optional; enables "~/" expansion in path arguments
  max_input_bytes: 1048576     # optional; 1 .. 8388608, default 1048576
rules:
  - id: files-read-project
    effect: allow              # allow | deny | ask
    server: zqvex-files        # exact server name, or "*"
    tool: read_file            # exact tool name, or "*"
    when:                      # optional; all predicates must hold (AND)
      - {arg: path, path_under: ["/home/zqvex/project"]}
    extra_keys: deny           # allow/ask rules only: deny (default) | allow
    reason: Reads inside the project.
```

### 1.1 Top level

- Required keys: `version` (integer `1`), `rules` (list, may be empty). Optional: `settings`.
- Any other key is an error. The root must be a mapping.

### 1.2 Rule keys

| Key | Required | Type | Notes |
|---|---|---|---|
| `id` | yes | string | `^[a-z0-9][a-z0-9._-]{0,63}$`; unique; ids starting `_` are reserved (`reserved_rule_id`, checked before the pattern) |
| `effect` | yes | string | `allow`, `deny`, `ask` |
| `server` | yes | string | `^[A-Za-z0-9_-]{1,128}$` and no `__` anywhere, or `"*"` (section 2) |
| `tool` | yes | string | `^[A-Za-z0-9_.-]{1,128}$` or `"*"` |
| `when` | no | list of predicates | empty or absent = always true |
| `extra_keys` | no | `deny` / `allow` | only on `allow` and `ask` rules; error on `deny` rules |
| `reason` | yes | string | 1..200 characters, no control or format characters (Cc, Cf) |

Unknown keys are errors. There is no `source` key (section 2.3).

### 1.3 Predicates

Each predicate is a mapping with `arg` (a top-level key of `tool_input`: a string of 1..128
characters, NFC, no control or format characters), exactly one operator key, and optionally `canon`
(`text` default, `path`, `host`; only on `equals`, `in`, `glob`).

| Operator | Value | Holds when |
|---|---|---|
| `equals` | string, integer, or boolean | the argument has the same JSON type and value (`true` is not `1`) |
| `in` | non-empty list (max 256) of strings, or of integers | argument equals one element, same type |
| `glob` | string (max 256 chars, max 8 `*`) | `*` = any run of non-`/` characters, `**` = any run, `?` = one non-`/` character; no classes or escapes (`[`, `]`, `\` are rejected); `***` is rejected; case-sensitive; whole-string match |
| `path_under` | non-empty list (max 64) of absolute canonical paths | canonical path equals a root or is inside one (segment boundary: `/srv/data` does not cover `/srv/database`) |
| `host_in` | non-empty list (max 256) of canonical hosts; `*.example.test` matches subdomains only | canonical host of the argument matches an entry |
| `max_len` | positive integer (booleans rejected) | argument is a string of at most N code points after NFC |

There is **no regex operator** in v0.1, and no user-supplied text is ever compiled as a regular
expression. `regex`, `not`, `any`, `or`, and unknown operators are validation errors
(`unsupported_op`). There is no negation, so a rule cannot fail open by negating a predicate on bad
input.

`path_under` implies `canon: path`; `host_in` implies `canon: host`. Policy values (roots, hosts) must
already be in canonical form; a non-canonical value is a validation error, not silently rewritten.
For `equals`/`in` string values: `canon: text` values must be NFC without U+0000; `canon: path` values
must pass the `path_under` root check; `canon: host` values must be exact canonical hosts (no `*.`).
`canon` on a non-string `equals`/`in` value is `bad_value`. Integer values must lie in
`-(2**53-1) .. 2**53-1`.

### 1.4 Validation

Loading enforces, before anything else: text size at most 256 KiB; UTF-8; strict YAML. Then the schema
above. Errors are `PolicyError` with a fixed `code` (and an optional structural location such as
`rules[2].when[0]`, never input text):

`too_large`, `yaml_syntax`, `duplicate_key`, `yaml_alias`, `yaml_tag`, `multi_document`, `not_mapping`,
`unknown_key`, `missing_key`, `bad_version`, `bad_type`, `bad_id`, `duplicate_rule_id`,
`reserved_rule_id`, `bad_effect`, `bad_name`, `unsupported_op`, `multiple_ops`, `bad_value`,
`non_canonical_value`, `extra_keys_on_deny`, `bad_setting`.

**Strict YAML** is PyYAML's safe loader with these differences:

- duplicate keys at any depth: `duplicate_key`;
- anchors, aliases, and merge keys (`<<`): `yaml_alias`;
- any explicit tag (`!!int`, `!foo`) or `%TAG` directive: `yaml_tag`;
- more than one document: `multi_document`;
- booleans are only `true`/`false` (any case style PyYAML accepts for those two words); `yes`, `no`,
  `on`, `off` are strings;
- integers are only decimal (`-?(0|[1-9][0-9]*)`); `017`, `0x1f`, `1_000`, `1:30` are strings;
- timestamps are strings.

A policy that fails validation is never used. The hook denies every call when its policy cannot load.

### 1.5 Warnings (`validate`)

`validate` also reports warnings. They do not stop the policy from loading; with `--strict` any
warning makes `validate` exit 1. Each warning has a fixed code and the rule id it concerns.

| Code | When |
|---|---|
| `allow_wildcard_unconditional` | an `allow` rule has `server: "*"` or `tool: "*"` and no `when` predicates |
| `shadowed_rule` | an earlier rule with the **same effect** covers this rule, so this rule can never be the one reported |
| `unreachable_rule` | an `allow` or `ask` rule is covered by a rule (anywhere in the file) with a stronger effect (`deny` over `ask`/`allow`, `ask` over `allow`), so it can never decide |

"Rule A covers rule B" is a conservative syntactic check: A's `server` is `"*"` or equals B's; A's
`tool` is `"*"` or equals B's; every predicate of A is also a predicate of B (same `arg`, operator,
value, and `canon`); and either A is a `deny` rule, or A has `extra_keys: allow`, or B has
`extra_keys: deny` and A's predicates name every `arg` that B's do. A rule may be shadowed or
unreachable in ways this check misses; it never reports a rule that can decide.

There is no warning for an allow rule without a `source` condition, because `source` predicates do
not exist in v0.1 (section 2.3).

## 2. Tool names (Claude Code)

`tool_name` is `mcp__<server>__<tool>`, but server names may contain `_`, and the docs give no
escaping rule, so `mcp__a__b__c` cannot be split by parsing. The engine **never splits on `__`**.

### 2.1 Checks before resolution

1. Must start with `mcp__`. Anything else: fail closed (`not_mcp_tool`).
2. The remainder after `mcp__` must be 1..300 characters of `[A-Za-z0-9_.-]`. Otherwise: fail closed
   (`bad_name`).

### 2.2 Resolution

1. **Structured field.** If the hook input has `mcp_server.name` and that name matches
   `^[A-Za-z0-9_-]{1,128}$`, then `tool_name` must start with `mcp__<name>__` followed by a valid tool
   name (`^[A-Za-z0-9_.-]{1,128}$`). If it does, server = `name`, tool = the rest. If it does not, the
   input is inconsistent: fail closed (`bad_name`). A `name` that does not match the pattern (for
   example the plugin form `plugin:<plugin>:<server>`) is ignored for resolution and step 2 applies.
2. **Policy-declared servers.** Otherwise, collect every distinct non-`"*"` `server` value in the
   policy. A declared server `S` matches if the remainder is `S + "__" + T` and `T` is a valid tool
   name. Exactly one match: server = `S`, tool = `T`. More than one match: fail closed
   (`ambiguous_name`). No match: **default deny** (`_default`, `no_rule_matched`), because no rule can
   name that server. This happens even if a `server: "*"` rule would otherwise apply: without a
   resolved server name there is no tool name to match either.
3. Plugin servers appear in `tool_name` as `plugin_<plugin>_<server>` and are matched as that opaque
   string. Declare that string as `server` in the policy.
4. Matching is exact and case-sensitive.

Because `validate` rejects declared server names that contain `__`, two declared servers can match
the same remainder only when they differ by trailing underscores (for example `zqvex` and `zqvex_`
for `mcp__zqvex___t`). That case is denied as `ambiguous_name`.

### 2.3 `mcp_server.source`

`mcp_server.source` is logged (section 7) but never matched in v0.1. The Claude Code docs describe
its value set as **open** ("The set is open"), so no predicate over it is defined. This is a listed
limitation: rules that name a server trust a name the configuration chose. See `threat-model.md`.

## 3. Decision semantics

1. Parse and check the input (section 4). Any failure: `deny`, `rule_id = "_fail_closed"`,
   `reason = <code>`.
2. Resolve the tool name (section 2). Unresolved: default deny.
3. Select **candidate rules**: `server` and `tool` match (`"*"` matches any name).
4. **Confusable keys.** If any top-level key of `tool_input` differs from an `arg` named by a
   candidate's predicates but is equal to it after NFKC and Unicode case folding (for example `Path`
   or `ｐａｔｈ` against `path`), fail closed (`ambiguous_key`). A server that folds keys would read
   that key as the conditioned argument.
5. For **every** candidate and **every** predicate (no short-circuit), evaluate it against the
   canonicalized argument. If any predicate hits a type mismatch or canonicalization error on an
   argument that is present, the whole decision fails closed (`type_mismatch`, `canon_error`). A
   missing argument makes that predicate false.
6. For `allow` and `ask` rules with `extra_keys: deny` (the default), the rule matches only if every
   top-level key in `tool_input` is named by one of its predicates' `arg`.
7. **Deny-overrides**: if any matching rule is `deny`, the decision is `deny`. Otherwise, if any is
   `ask`, `ask`. Otherwise, if any is `allow`, `allow`. Within the winning effect, the **first matching
   rule in file order** supplies `rule_id` and `reason`.
8. **Default deny**: no matching rule gives `deny`, `rule_id = "_default"`, `reason = "no_rule_matched"`.

Precedence `deny > ask > allow` mirrors Claude Code's own hook precedence.

Each decision also carries a `detail` string for the log only (section 7): fixed codes, rule ids,
policy `arg` names, operator names, and JSON type names. It never contains argument values or input
keys.

### 3.1 Type checks

`tool_input` is untrusted. The engine does not rely on any schema check by Claude Code or the server.

| Operator | Required argument type |
|---|---|
| `equals`, `in` | the JSON type of the policy value: string, integer (not boolean, not float), or boolean |
| `glob`, `path_under`, `host_in`, `max_len` | string |

Anything else on a present argument (`null`, float for an integer, object, array) is `type_mismatch`.

## 4. Fail-closed input handling

The hook input and `tool_input` are parsed by a strict JSON parser. Each of these yields `deny` /
`_fail_closed` with the code shown:

| Condition | Code |
|---|---|
| stdin larger than `max_input_bytes` (checked before parsing) | `input_too_large` |
| not UTF-8, not JSON, trailing data, top level not an object | `input_unparseable` |
| duplicate key at any depth, including keys equal after NFC | `input_duplicate_key` |
| `NaN`, `Infinity`, `-Infinity`, a number that overflows to infinity, or an integer outside `-(2**53-1) .. 2**53-1` | `input_bad_number` |
| lone surrogate escape in any string or key | `input_bad_string` |
| nesting depth over 32, more than 1024 keys in one object, a string over 131072 code points, or a key over 1024 code points | `input_too_complex` |
| `hook_event_name` is not `"PreToolUse"` | `wrong_event` |
| `tool_name` missing or not a string; `tool_input` missing or not an object; `mcp_server` present but not an object whose `name` and `source` are strings (other keys inside it are ignored) | `input_wrong_type` |
| tool name rules in section 2 | `not_mcp_tool`, `bad_name`, `ambiguous_name` |
| confusable key (section 3 step 4) | `ambiguous_key` |
| predicate type mismatch on a present argument (section 3.1) | `type_mismatch` |
| canonicalization error on a present argument | `canon_error` |
| policy failed to load | `policy_unavailable` |
| decision log required but could not be written | `log_unavailable` |

The integer range keeps `equals`/`in` comparisons the same as in servers that parse JSON numbers
as IEEE doubles.

### 4.1 Out of scope, fail closed

These are not supported in v0.1. Each one **denies**; none is skipped or passed through.

| Out of scope | What happens | Code (`detail`) |
|---|---|---|
| Nested arguments under a conditioned key (`{"path": {"value": "/x"}}`, `{"path": ["/x"]}`) | type check fails | `type_mismatch` (`nested_unsupported`) |
| Windows-style paths: backslashes, drive letters (`C:\x`, `C:/x`), UNC or device prefixes (`\\h\s`, `//h/s`) | path canonicalization fails | `canon_error` (`backslash`, `relative`, `unc_prefix`) |
| Non-ASCII hosts and punycode (`xn--`) labels, raw or percent-encoded | host canonicalization fails | `canon_error` (`non_ascii_host`, `punycode_host`) |
| URL path matching | no operator; a URL in a `canon: path` argument is relative; a `glob` value containing `://` is a validation error | `canon_error` (`relative`) / `bad_value` |

Nested keys under an **unconditioned** key are covered by `extra_keys` only: with the default
`extra_keys: deny` an unnamed key makes an allow/ask rule not match; with `extra_keys: allow` its
contents are not inspected (documented limitation).

## 5. Canonicalization (before matching)

Applied to an argument value according to the predicate's `canon`. Policy values are never
canonicalized at match time; they must be canonical at load time.

### 5.1 `text`
Unicode NFC. Strings containing U+0000 are a `canon_error`.

### 5.2 `path` (lexical only; the filesystem is never touched)
1. Reject (`canon_error`): empty string, U+0000, any backslash, any control or format character
   (general categories Cc, Cf), and any character whose NFKC form contains `/`, `.`, `%`, `\`, or `~`
   but is not that character (e.g. fullwidth solidus, one-dot leader).
2. NFC.
3. `~` expansion: a leading `~/` or bare `~` becomes `settings.home`; error if `home` is unset.
   `~user` is an error.
4. Relative paths (not starting with `/` after step 3) are an error: the engine does not know the
   MCP server's working directory. This also rejects drive letters (`C:/x`) and URLs (`file:///x`).
5. A path starting with exactly `//` (two slashes, then a non-slash) is an error (`unc_prefix`):
   POSIX leaves its meaning implementation-defined and Windows reads it as a UNC share.
6. Two interpretations are built: **literal** (as given) and **decoded** (percent-decoded once, strict
   UTF-8; invalid `%` sequences or a decoded result that still contains `%XX` are errors; a decoded
   U+0000 or backslash is an error; the decoded form is re-checked against steps 1 and 5 and NFC'd
   again). Each is normalized lexically: split on `/`, drop empty and `.` segments, `..` pops one
   segment (never above `/`), rejoin with a single leading `/`.
7. If the two interpretations differ, an allow/ask predicate holds only if it holds for **both**, and
   a deny predicate holds if it holds for **either**. This closes `%2F..%2F` tricks in both directions.

A canonical **policy root** passes step 1, is NFC, starts with `/`, does not start with `//`, contains
no `%`, does not start with `~`, and equals its own lexical normalization.

### 5.3 `host`
Input is a bare host (optionally with `:port`) or an absolute URL (`scheme://...`).
1. Reject: backslash anywhere, whitespace, control characters, empty host. A bare host containing
   `/`, `?`, `#`, or `@` is an error.
2. For a URL, the authority runs from after `://` to the first `/`, `?`, or `#`. Userinfo (`@` in the
   authority) is an error.
3. Take the host part (strip a decimal port of at most 65535; IPv6 in brackets).
4. Percent-decode once (strict UTF-8); any remaining `%` is an error.
5. Non-ASCII after decoding is an error (`non_ascii_host`). Any label starting with `xn--` is an error
   (`punycode_host`). v0.1 has no IDNA mapping. Step 6 also rejects most non-ASCII characters, so
   for those the `non_ascii_host` check is defense in depth. It is not redundant: it runs before
   case-folding, and some non-ASCII characters lowercase to ASCII (KELVIN SIGN U+212A becomes `k`),
   which step 6 alone would accept. Unit tests exercise it with the allowed-character set widened.
6. Only `[A-Za-z0-9_-]` and `.` are allowed. ASCII case-fold; strip one trailing `.`; empty labels,
   labels over 63 characters, and hosts over 253 characters are errors.
7. IP literals: if the last label is all digits or starts with `0x`, the host must be dotted-quad
   decimal without leading zeros, each part 0..255; any other numeric or hex form (`127.1`,
   `0x7f.0.0.1`, `017.0.0.1`, `2130706433`) is an error. IPv6 (bracketed in input) is compressed to
   canonical lowercase form without brackets, except that an address in a range that embeds an IPv4
   address is an error (`ipv4_embedded_ipv6`), in any spelling: `::ffff:0:0/96` (IPv4-mapped),
   `::/96` (IPv4-compatible; this includes `::` and `::1`), `64:ff9b::/96` (NAT64), and `2002::/16`
   (6to4). Such a form can reach an IPv4 address that a deny rule names in dotted-quad form without
   matching it. Other IPv6 addresses, including neighbours of these ranges such as
   `64:ff9b:1::/48`, are compressed and matched as ordinary IPv6.

A canonical **policy host** is a bare host equal to its own canonicalization, an unbracketed IPv6
address in compressed form outside the IPv4-embedding ranges of step 7, or `*.` followed by a
canonical non-IP host.

### 5.4 `glob`

Glob matching runs on the canonical text (or, with `canon: path`, on each path interpretation; with
`canon: host`, on the canonical host). The matcher is a linear-time state machine over the pattern;
no regular expression is built from policy text.

## 6. Hook adapter (Claude Code)

See `hook-contract.md`. Mapping:

| Decision | `on_allow` | stdout | exit |
|---|---|---|---|
| allow | `passthrough` (default) | empty | 0 |
| allow | `grant` | `permissionDecision: "allow"` JSON | 0 |
| ask | either | `permissionDecision: "ask"` JSON | 0 |
| deny | either | `permissionDecision: "deny"` JSON; reason also on stderr | 2 |

`permissionDecisionReason` is `"<rule_id>: <reason>"`: the rule id always comes first, control and
format characters are removed, and the whole string is cut to at most 500 characters. The reason is
a policy-authored reason or a fixed code; it never contains argument values. The longer `detail`
goes to the decision log only. stdout holds exactly one JSON object (ASCII) and a trailing newline,
nothing else. Unexpected internal errors exit 2 with a fixed stderr message and no stdout.

## 7. Decision log (hash-chained JSONL)

Optional (`--log PATH`). When a log path is given, it is **required**: failure to append makes the
decision `deny` / `log_unavailable`. A log whose last line does not parse as a record is a failure to
append (the chain cannot be continued).

Each line is one JSON object, keys sorted, compact separators, ASCII-only:

| Field | Value |
|---|---|
| `v` | `1` |
| `seq` | 0-based, consecutive |
| `ts` | UTC RFC 3339 with `Z`, supplied by an injectable clock |
| `server`, `tool` | resolved names, or `null` if resolution failed |
| `source` | `mcp_server.source` if it matches `^[a-z0-9_-]{1,32}$`, else `null`. Logged only, never matched |
| `decision`, `rule_id`, `reason` | as decided |
| `detail` | the decision's `detail` (section 3), at most 300 characters, or `null` |
| `arg_keys` | sorted top-level keys of `tool_input` that match `^[A-Za-z0-9_.-]{1,64}$` (at most the first 64 in sorted order), or `null` if there is no parsed `tool_input` |
| `arg_keys_omitted` | number of top-level keys left out of `arg_keys` (0 when `arg_keys` is `null`) |
| `args_sha256` | SHA-256 hex of canonical JSON of `tool_input` (sorted keys, compact, ASCII), or `null` |
| `prev` | `hash` of the previous record; 64 zeros for `seq` 0 |
| `hash` | SHA-256 hex of the canonical JSON of the record without `hash` |

**Raw argument values are never logged**, and there is no option to log them (project hard rule).
Keys that do not match the pattern are counted, not written.

Appends take an exclusive `flock` (POSIX only) on the log file and re-read the last line to get
`prev` and `seq`. The file is opened append-only and created with mode `0600`.

`verify` re-parses every line strictly and recomputes the chain. It reports `ok`, the number of
records, and `first_bad` (0-based line index) with a fixed reason: `bad_json`, `bad_schema`,
`bad_seq`, `bad_prev`, `bad_hash`, checked in that order per line. A trailing newline is required
after each record; an empty file verifies with 0 records. If `expected_head` is given and differs from
the last record's `hash`, the result is `bad_hash` with `first_bad` equal to the record count.

**Tamper-evident, not tamper-proof.** Anyone who can write the file can rewrite the whole chain.
Deleting records from the end is not detected unless the verifier is given an expected head hash
(`expected_head`) recorded elsewhere.

## 8. CLI

stdout is reserved for the hook's JSON decision. Every other command writes its report to stderr.
The CLI reads only the files named on its command line.

| Command | Reads | Exit codes |
|---|---|---|
| `hook --policy FILE [--log FILE]` | stdin (hook input) | per section 6 |
| `validate FILE [--strict]` | policy | 0 valid; 1 error (code on stderr) or, with `--strict`, any warning |
| `test --policy FILE SCENARIO...` | policy, scenario files | 0 all scenarios pass (and, with `--require-coverage`, every rule reported at least once); 1 otherwise |
| `explain --policy FILE` | policy, stdin (hook input) | 0; prints the decision and a per-rule, per-predicate trace |
| `check --policy FILE` | policy, stdin (hook input) | 0 allow, 3 ask, 2 deny (incl. fail closed), 1 usage error |
| `log-verify FILE [--expected-head HEX]` | log | 0 chain verifies, 1 otherwise |
| `--version` | package metadata | 0 |

Reports never print argument values or input keys. `explain` prints rule ids, policy `arg` names,
operators, and results (`holds`, `false`, `missing`, `error:<code>`).

### 8.1 Scenario files (`test`)

Strict YAML (section 1.4):

```yaml
version: 1
scenarios:
  - id: read-inside            # same pattern as rule ids
    tool_name: mcp__zqvex-files__read_file
    mcp_server: {name: zqvex-files, source: project}   # optional
    tool_input: {path: /home/zqvex/project/README.md}
    expect: {decision: allow, rule_id: read-project}  # rule_id optional
```

Each scenario is turned into a PreToolUse hook input (JSON), run through the same path as `hook`, and
compared. `tool_input` values must be JSON types (string, integer, boolean, null, finite float, list,
mapping with string keys). A malformed scenario file is a usage error (exit 1). Coverage lists every
rule id that no scenario reported.

## 9. Limitations (v0.1)

- `mcp_server.source` is logged, not matched (section 2.3).
- No nested-argument predicates, Windows paths, IDN hosts, or URL path matching; each fails closed
  (section 4.1).
- Calls are resolved only via `mcp_server.name` or policy-declared server names (section 2.2). Claude
  Code versions before v2.1.274 do not send `mcp_server` ("The `mcp_server` field requires Claude Code
  v2.1.274 or later", hooks reference, checked 2026-11-21); then only declared servers resolve.
- Enforcement depends on the host. Observed (2026-11-28, `smoke-test.md`): when the hook fails to
  start, the call goes ahead without `"onFailure": "block"` and is blocked with it. Crashes and
  timeouts are covered by the hooks reference, which documents the same `onFailure` behavior for
  them; that is documented, not verified here. The reference gives v2.1.295 as the minimum Claude
  Code version for `onFailure` (reported, not verified). See `hook-contract.md`.
- Only MCP tool calls are decided. Built-in tools (Bash, Edit, Write, ...) do not reach a `^mcp__`
  hook, so the agent can use them to change the policy file, the log, or the hook settings. The
  engine cannot prevent this; see `threat-model.md`, "Agent tampering with policy and hook
  configuration", and README "Hardening".
- `deny` reasons are shown to the model (documented) and to the user as a "hook error" (observed
  2026-11-27). They name the rule that fired.
- Decision log locking uses `fcntl.flock` and is POSIX-only.
- Symlinks are not resolved (lexical paths only).
- Path matching is case-sensitive and lexical. On a case-insensitive filesystem (the macOS
  default), a path that differs from a deny root only in case (`/Users/zqvex/.SSH` against a deny
  root `/Users/zqvex/.ssh`) does not match the deny rule but can reach the file it names. The same
  holds for characters that a filesystem folds or normalizes but NFC does not (for example long s,
  U+017F). Write deny roots in every plausible case form, or prefer allow-listing: an allow root
  in the wrong case fails closed.
- `host_in` ignores ports (section 5.3 step 3): any port on an allowed host matches.
