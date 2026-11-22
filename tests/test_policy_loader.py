"""Policy loader and validator (spec-policy.md sections 1 and 1.4)."""

import textwrap

import pytest

from mcp_toolcall_policy.policy import (
    DEFAULT_MAX_INPUT_BYTES,
    MAX_POLICY_BYTES,
    Policy,
    PolicyError,
    Predicate,
    Rule,
    Settings,
    load_policy,
)

VALID = """\
version: 1
settings:
  on_allow: grant
  home: /home/zqvex
  max_input_bytes: 65536
rules:
  - id: files-read-project
    effect: allow
    server: zqvex-files
    tool: read_file
    when:
      - {arg: path, path_under: ["/home/zqvex/project"]}
    reason: Reads inside the project.
  - id: fetch-ask
    effect: ask
    server: zqvex-web
    tool: "*"
    when:
      - {arg: url, host_in: ["docs.zqvex.test", "*.zqvex.test"]}
      - {arg: method, in: ["GET", "HEAD"]}
    extra_keys: allow
    reason: Fetches from zqvex hosts need a prompt.
  - id: no-delete
    effect: deny
    server: "*"
    tool: delete_file
    reason: Deletes are never permitted.
"""


def test_valid_policy_round_trip():
    p = load_policy(VALID)
    assert isinstance(p, Policy)
    assert p.version == 1
    assert p.settings == Settings(
        on_allow="grant", home="/home/zqvex", max_input_bytes=65536
    )
    assert [r.id for r in p.rules] == ["files-read-project", "fetch-ask", "no-delete"]
    first = p.rules[0]
    assert first == Rule(
        id="files-read-project",
        effect="allow",
        server="zqvex-files",
        tool="read_file",
        reason="Reads inside the project.",
        when=(
            Predicate(
                arg="path",
                op="path_under",
                value=("/home/zqvex/project",),
                canon="path",
            ),
        ),
        extra_keys="deny",
    )
    assert p.rules[1].when[0].canon == "host"
    assert p.rules[1].extra_keys == "allow"
    assert p.rules[2].when == ()


def test_bytes_input_accepted():
    assert load_policy(VALID.encode()).version == 1


def test_defaults_applied():
    p = load_policy("version: 1\nrules: []\n")
    assert p.settings == Settings()
    assert p.settings.on_allow == "passthrough"
    assert p.settings.home is None
    assert p.settings.max_input_bytes == DEFAULT_MAX_INPUT_BYTES
    assert p.rules == ()


def test_canon_option_on_glob():
    p = load_policy(
        textwrap.dedent("""\
        version: 1
        rules:
          - id: r1
            effect: allow
            server: zqvex-files
            tool: read_file
            when:
              - {arg: path, glob: "/home/zqvex/**.md", canon: path}
            reason: Markdown only.
        """)
    )
    assert p.rules[0].when[0] == Predicate(
        arg="path", op="glob", value="/home/zqvex/**.md", canon="path"
    )


def _one_rule(body: str) -> str:
    return (
        "version: 1\nrules:\n  - "
        + textwrap.indent(textwrap.dedent(body), "    ").lstrip()
    )


RULE_OK = """\
id: r1
effect: allow
server: zqvex-files
tool: read_file
reason: ok
"""

# (case id, policy text, expected code)
INVALID = [
    ("yaml-syntax", "version: 1\nrules: [\n", "yaml_syntax"),
    ("not-mapping", "- 1\n- 2\n", "not_mapping"),
    ("scalar-root", "just text\n", "not_mapping"),
    ("empty-doc", "", "not_mapping"),
    (
        "multi-doc",
        "version: 1\nrules: []\n---\nversion: 1\nrules: []\n",
        "multi_document",
    ),
    ("dup-top-key", "version: 1\nversion: 1\nrules: []\n", "duplicate_key"),
    (
        "dup-rule-key",
        _one_rule(RULE_OK + "effect: deny\n"),
        "duplicate_key",
    ),
    (
        "alias",
        "version: 1\nx: &a {k: v}\nrules: []\ny: *a\n",
        "yaml_alias",
    ),
    ("tag", "version: !!int 1\nrules: []\n", "yaml_tag"),
    ("python-tag", "version: 1\nrules: !!python/object:os.system {}\n", "yaml_tag"),
    ("missing-version", "rules: []\n", "missing_key"),
    ("missing-rules", "version: 1\n", "missing_key"),
    ("bad-version", "version: 2\nrules: []\n", "bad_version"),
    ("version-string", "version: '1'\nrules: []\n", "bad_version"),
    ("version-bool", "version: true\nrules: []\n", "bad_version"),
    ("unknown-top", "version: 1\nrules: []\nimports: [x]\n", "unknown_key"),
    ("rules-not-list", "version: 1\nrules: {}\n", "bad_type"),
    ("rule-not-mapping", "version: 1\nrules: [r1]\n", "bad_type"),
    (
        "missing-id",
        _one_rule("effect: allow\nserver: s\ntool: t\nreason: r\n"),
        "missing_key",
    ),
    (
        "missing-reason",
        _one_rule("id: r1\neffect: allow\nserver: s\ntool: t\n"),
        "missing_key",
    ),
    ("bad-id-upper", _one_rule(RULE_OK.replace("id: r1", "id: R1")), "bad_id"),
    ("bad-id-space", _one_rule(RULE_OK.replace("id: r1", "id: 'r 1'")), "bad_id"),
    ("bad-id-long", _one_rule(RULE_OK.replace("id: r1", "id: " + "a" * 65)), "bad_id"),
    (
        "reserved-id",
        _one_rule(RULE_OK.replace("id: r1", "id: _default")),
        "reserved_rule_id",
    ),
    (
        "dup-rule-id",
        "version: 1\nrules:\n"
        + "".join("  - " + textwrap.indent(RULE_OK, "    ").lstrip() for _ in range(2)),
        "duplicate_rule_id",
    ),
    (
        "bad-effect",
        _one_rule(RULE_OK.replace("effect: allow", "effect: permit")),
        "bad_effect",
    ),
    (
        "bad-server",
        _one_rule(RULE_OK.replace("server: zqvex-files", "server: 'zq vex'")),
        "bad_name",
    ),
    (
        "server-glob",
        _one_rule(RULE_OK.replace("server: zqvex-files", "server: 'zqvex-*'")),
        "bad_name",
    ),
    (
        "bad-tool",
        _one_rule(RULE_OK.replace("tool: read_file", "tool: 'read/file'")),
        "bad_name",
    ),
    ("unknown-rule-key", _one_rule(RULE_OK + "priority: 1\n"), "unknown_key"),
    (
        "reason-empty",
        _one_rule(RULE_OK.replace("reason: ok", "reason: ''")),
        "bad_value",
    ),
    (
        "reason-long",
        _one_rule(RULE_OK.replace("reason: ok", "reason: " + "x" * 201)),
        "bad_value",
    ),
    (
        "reason-control",
        _one_rule(RULE_OK.replace("reason: ok", 'reason: "a\\u0007b"')),
        "bad_value",
    ),
    ("when-not-list", _one_rule(RULE_OK + "when: {arg: a, equals: b}\n"), "bad_type"),
    (
        "regex-op",
        _one_rule(RULE_OK + "when:\n  - {arg: a, regex: '.*'}\n"),
        "unsupported_op",
    ),
    (
        "not-op",
        _one_rule(RULE_OK + "when:\n  - {arg: a, not: {equals: b}}\n"),
        "unsupported_op",
    ),
    (
        "any-op",
        _one_rule(RULE_OK + "when:\n  - {arg: a, any: [x]}\n"),
        "unsupported_op",
    ),
    ("no-op", _one_rule(RULE_OK + "when:\n  - {arg: a}\n"), "unsupported_op"),
    (
        "two-ops",
        _one_rule(RULE_OK + "when:\n  - {arg: a, equals: b, in: [c]}\n"),
        "multiple_ops",
    ),
    ("missing-arg", _one_rule(RULE_OK + "when:\n  - {equals: b}\n"), "missing_key"),
    (
        "arg-not-string",
        _one_rule(RULE_OK + "when:\n  - {arg: 1, equals: b}\n"),
        "bad_type",
    ),
    (
        "equals-list",
        _one_rule(RULE_OK + "when:\n  - {arg: a, equals: [b]}\n"),
        "bad_value",
    ),
    (
        "equals-float",
        _one_rule(RULE_OK + "when:\n  - {arg: a, equals: 1.5}\n"),
        "bad_value",
    ),
    (
        "equals-null",
        _one_rule(RULE_OK + "when:\n  - {arg: a, equals: null}\n"),
        "bad_value",
    ),
    ("in-empty", _one_rule(RULE_OK + "when:\n  - {arg: a, in: []}\n"), "bad_value"),
    ("in-mixed", _one_rule(RULE_OK + "when:\n  - {arg: a, in: [x, 1]}\n"), "bad_value"),
    (
        "in-too-many",
        _one_rule(
            RULE_OK
            + "when:\n  - {arg: a, in: ["
            + ",".join(f"v{i}" for i in range(257))
            + "]}\n"
        ),
        "bad_value",
    ),
    (
        "glob-class",
        _one_rule(RULE_OK + "when:\n  - {arg: a, glob: 'x[ab]'}\n"),
        "bad_value",
    ),
    (
        "glob-escape",
        _one_rule(RULE_OK + "when:\n  - {arg: a, glob: 'x\\\\*'}\n"),
        "bad_value",
    ),
    (
        "glob-stars",
        _one_rule(RULE_OK + "when:\n  - {arg: a, glob: '" + "*a" * 9 + "'}\n"),
        "bad_value",
    ),
    (
        "glob-long",
        _one_rule(RULE_OK + "when:\n  - {arg: a, glob: '" + "a" * 257 + "'}\n"),
        "bad_value",
    ),
    (
        "path-relative",
        _one_rule(RULE_OK + "when:\n  - {arg: p, path_under: [project]}\n"),
        "non_canonical_value",
    ),
    (
        "path-dotdot",
        _one_rule(RULE_OK + "when:\n  - {arg: p, path_under: [/home/zqvex/../x]}\n"),
        "non_canonical_value",
    ),
    (
        "path-trailing",
        _one_rule(RULE_OK + "when:\n  - {arg: p, path_under: [/home/zqvex/]}\n"),
        "non_canonical_value",
    ),
    (
        "path-tilde",
        _one_rule(RULE_OK + "when:\n  - {arg: p, path_under: ['~/x']}\n"),
        "non_canonical_value",
    ),
    (
        "path-percent",
        _one_rule(RULE_OK + "when:\n  - {arg: p, path_under: ['/a/%2e%2e']}\n"),
        "non_canonical_value",
    ),
    (
        "path-empty-list",
        _one_rule(RULE_OK + "when:\n  - {arg: p, path_under: []}\n"),
        "bad_value",
    ),
    (
        "host-upper",
        _one_rule(RULE_OK + "when:\n  - {arg: u, host_in: [ZQVEX.test]}\n"),
        "non_canonical_value",
    ),
    (
        "host-trailing-dot",
        _one_rule(RULE_OK + "when:\n  - {arg: u, host_in: [zqvex.test.]}\n"),
        "non_canonical_value",
    ),
    (
        "host-url",
        _one_rule(RULE_OK + "when:\n  - {arg: u, host_in: ['https://zqvex.test']}\n"),
        "non_canonical_value",
    ),
    (
        "host-mid-wildcard",
        _one_rule(RULE_OK + "when:\n  - {arg: u, host_in: ['a.*.zqvex.test']}\n"),
        "non_canonical_value",
    ),
    (
        "max-len-zero",
        _one_rule(RULE_OK + "when:\n  - {arg: a, max_len: 0}\n"),
        "bad_value",
    ),
    (
        "max-len-bool",
        _one_rule(RULE_OK + "when:\n  - {arg: a, max_len: true}\n"),
        "bad_value",
    ),
    (
        "max-len-string",
        _one_rule(RULE_OK + "when:\n  - {arg: a, max_len: '10'}\n"),
        "bad_value",
    ),
    (
        "canon-bad",
        _one_rule(RULE_OK + "when:\n  - {arg: a, equals: b, canon: url}\n"),
        "bad_value",
    ),
    (
        "canon-on-path-under",
        _one_rule(RULE_OK + "when:\n  - {arg: p, path_under: [/a], canon: text}\n"),
        "bad_value",
    ),
    (
        "extra-keys-on-deny",
        _one_rule(
            RULE_OK.replace("effect: allow", "effect: deny") + "extra_keys: allow\n"
        ),
        "extra_keys_on_deny",
    ),
    ("extra-keys-bad", _one_rule(RULE_OK + "extra_keys: maybe\n"), "bad_value"),
    (
        "on-allow-bad",
        "version: 1\nsettings: {on_allow: always}\nrules: []\n",
        "bad_setting",
    ),
    (
        "home-relative",
        "version: 1\nsettings: {home: zqvex}\nrules: []\n",
        "bad_setting",
    ),
    (
        "max-input-zero",
        "version: 1\nsettings: {max_input_bytes: 0}\nrules: []\n",
        "bad_setting",
    ),
    (
        "max-input-huge",
        "version: 1\nsettings: {max_input_bytes: 8388609}\nrules: []\n",
        "bad_setting",
    ),
    (
        "server-double-underscore",
        _one_rule(RULE_OK.replace("server: zqvex-files", "server: zqvex__files")),
        "bad_name",
    ),
    (
        "server-double-underscore-edge",
        _one_rule(RULE_OK.replace("server: zqvex-files", "server: __zqvex")),
        "bad_name",
    ),
    ("source-key", _one_rule(RULE_OK + "source: project\n"), "unknown_key"),
    (
        "source-predicate",
        _one_rule(RULE_OK + "when:\n  - {arg: a, source: [project]}\n"),
        "unsupported_op",
    ),
    ("merge-key", "version: 1\nrules: []\nsettings: {<<: {home: /x}}\n", "yaml_alias"),
    ("anchor-only", "version: 1\nrules: &r []\n", "yaml_alias"),
    (
        "tag-directive",
        "%TAG !z! tag:zqvex.test,2026:\n---\nversion: 1\nrules: []\n",
        "yaml_tag",
    ),
    ("local-tag", "version: 1\nrules: !zqvex []\n", "yaml_tag"),
    (
        "equals-int-too-big",
        _one_rule(RULE_OK + "when:\n  - {arg: a, equals: 9007199254740992}\n"),
        "bad_value",
    ),
    (
        "glob-triple-star",
        _one_rule(RULE_OK + "when:\n  - {arg: a, glob: 'a/***'}\n"),
        "bad_value",
    ),
    (
        "glob-url",
        _one_rule(RULE_OK + "when:\n  - {arg: a, glob: 'https://zqvex.test/*'}\n"),
        "bad_value",
    ),
    (
        "arg-empty",
        _one_rule(RULE_OK + "when:\n  - {arg: '', equals: b}\n"),
        "bad_value",
    ),
    (
        "arg-control",
        _one_rule(RULE_OK + 'when:\n  - {arg: "a\\u0007", equals: b}\n'),
        "bad_value",
    ),
    (
        "equals-not-nfc",
        _one_rule(RULE_OK + 'when:\n  - {arg: a, equals: "e\\u0301"}\n'),
        "non_canonical_value",
    ),
    (
        "equals-host-wildcard",
        _one_rule(
            RULE_OK + "when:\n  - {arg: a, equals: '*.zqvex.test', canon: host}\n"
        ),
        "non_canonical_value",
    ),
    (
        "equals-path-noncanon",
        _one_rule(RULE_OK + "when:\n  - {arg: a, in: [/a/../b], canon: path}\n"),
        "non_canonical_value",
    ),
    (
        "canon-on-int",
        _one_rule(RULE_OK + "when:\n  - {arg: a, equals: 1, canon: text}\n"),
        "bad_value",
    ),
    (
        "path-unc-root",
        _one_rule(RULE_OK + "when:\n  - {arg: p, path_under: ['//host/share']}\n"),
        "non_canonical_value",
    ),
    (
        "unknown-setting",
        "version: 1\nsettings: {log_level: debug}\nrules: []\n",
        "unknown_key",
    ),
]


@pytest.mark.parametrize(
    ("text", "code"), [(t, c) for _, t, c in INVALID], ids=[i for i, _, _ in INVALID]
)
def test_invalid_policy_rejected_with_code(text, code):
    with pytest.raises(PolicyError) as exc:
        load_policy(text)
    assert exc.value.code == code


def test_too_large_checked_before_parsing():
    # Unparseable *and* oversized: size must win, proving the cap runs first.
    text = "[" * (MAX_POLICY_BYTES + 1)
    with pytest.raises(PolicyError) as exc:
        load_policy(text)
    assert exc.value.code == "too_large"


def test_non_utf8_bytes_rejected():
    with pytest.raises(PolicyError) as exc:
        load_policy(b"version: 1\nrules: []\n# \xff\xfe\n")
    assert exc.value.code == "yaml_syntax"


def test_error_message_never_echoes_input():
    marker = "zqvex-marker-should-not-echo"
    with pytest.raises(PolicyError) as exc:
        load_policy(f"version: 1\nrules: []\n{marker}: 1\n")
    assert marker not in str(exc.value)


# --- strict YAML scalars (spec 1.4) -------------------------------------------------------------


def _equals_value(raw: str):
    p = load_policy(_one_rule(RULE_OK + "when:\n  - {arg: a, equals: " + raw + "}\n"))
    return p.rules[0].when[0].value


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("yes", "yes"),
        ("no", "no"),
        ("on", "on"),
        ("off", "off"),
        ("true", True),
        ("False", False),
        ("017", "017"),
        ("0x1f", "0x1f"),
        ("1_000", "1_000"),
        ("1:30", "1:30"),
        ("2026-01-01", "2026-01-01"),
        ("42", 42),
        ("-7", -7),
        ("0", 0),
    ],
)
def test_strict_scalars(raw, expected):
    value = _equals_value(raw)
    assert value == expected and type(value) is type(expected)


def test_error_has_structural_location_only():
    with pytest.raises(PolicyError) as exc:
        load_policy(_one_rule(RULE_OK + "when:\n  - {arg: a, regex: 'zqvex-marker'}\n"))
    assert exc.value.where == "rules[0].when[0]"
    assert "zqvex-marker" not in str(exc.value)


def test_declared_servers():
    p = load_policy(VALID)
    assert p.declared_servers == frozenset({"zqvex-files", "zqvex-web"})
