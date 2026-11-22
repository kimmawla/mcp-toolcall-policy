"""Decision semantics: tool-name mapping, default deny, deny-overrides, ask (spec sections 2-3)."""

import pytest
from conftest import policy_from

from mcp_toolcall_policy.engine import (
    DEFAULT_RULE_ID,
    FAIL_CLOSED_RULE_ID,
    NO_RULE_MATCHED,
    Decision,
    ToolCall,
    ToolNameError,
    evaluate,
    resolve_tool_name,
)

# --- tool names (spec section 2): never split on "__" -----------------------------------------

# (tool_name, declared servers, mcp_server.name or None, expected (server, tool))
RESOLVED = [
    (
        "mcp__zqvex-files__read_file",
        {"zqvex-files"},
        None,
        ("zqvex-files", "read_file"),
    ),
    ("mcp__zqvex_files__read", {"zqvex_files"}, None, ("zqvex_files", "read")),
    (
        "mcp__plugin_zqvex-kit_db__query",
        {"plugin_zqvex-kit_db"},
        None,
        ("plugin_zqvex-kit_db", "query"),
    ),
    ("mcp__z__t.v2", {"z"}, None, ("z", "t.v2")),
    # A declared server resolves a name that parsing could not split.
    ("mcp__a__b__c", {"a"}, None, ("a", "b__c")),
    # The structured field resolves without any declared server.
    ("mcp__a__b__c", set(), "a", ("a", "b__c")),
    # The structured field wins over declared servers.
    ("mcp__a__b__c", {"a"}, "a__b", ("a__b", "c")),
    # A plugin-form name is not a segment: ignored, declared servers resolve.
    (
        "mcp__plugin_zqvex-kit_db__query",
        {"plugin_zqvex-kit_db"},
        "plugin:zqvex-kit:db",
        ("plugin_zqvex-kit_db", "query"),
    ),
]


@pytest.mark.parametrize(("name", "declared", "structured", "expected"), RESOLVED)
def test_resolve_tool_name(name, declared, structured, expected):
    assert (
        resolve_tool_name(name, declared_servers=declared, structured_name=structured)
        == expected
    )


# Unresolved names return None; the engine turns that into default deny.
UNRESOLVED = [
    ("mcp__zqvex-other__read", {"zqvex-files"}, None),
    ("mcp__zqvex", {"zqvex"}, None),
    ("mcp____read", {"zqvex"}, None),
    ("mcp__zqvex__", {"zqvex"}, None),
    ("mcp__zqvex-files__read_file", set(), None),
    ("mcp__plugin_zqvex-kit_db__query", set(), "plugin:zqvex-kit:db"),
]


@pytest.mark.parametrize(("name", "declared", "structured"), UNRESOLVED)
def test_unresolved_tool_name(name, declared, structured):
    assert (
        resolve_tool_name(name, declared_servers=declared, structured_name=structured)
        is None
    )


BAD_NAMES = [
    ("Read", set(), None, "not_mcp_tool"),
    ("mcp_zqvex__read", set(), None, "not_mcp_tool"),
    ("MCP__zqvex__read", set(), None, "not_mcp_tool"),
    ("mcp__", set(), None, "bad_name"),
    ("mcp__zq vex__read", {"zq vex"}, None, "bad_name"),
    ("mcp__zqvex__re/ad", {"zqvex"}, None, "bad_name"),
    ("mcp__zqvex__read" + chr(0x200B), {"zqvex"}, None, "bad_name"),
    ("mcp__zqvex__" + "a" * 300, {"zqvex"}, None, "bad_name"),
    # Structured name present but inconsistent with tool_name.
    ("mcp__zqvex-other__read", {"zqvex-other"}, "zqvex-files", "bad_name"),
    ("mcp__zqvex__", set(), "zqvex", "bad_name"),
    # Two declared servers match the same remainder.
    ("mcp__zqvex___read", {"zqvex", "zqvex_"}, None, "ambiguous_name"),
]


@pytest.mark.parametrize(("name", "declared", "structured", "code"), BAD_NAMES)
def test_bad_tool_names(name, declared, structured, code):
    with pytest.raises(ToolNameError) as exc:
        resolve_tool_name(name, declared_servers=declared, structured_name=structured)
    assert exc.value.code == code


# --- semantics ---------------------------------------------------------------------------------

POLICY = """\
version: 1
settings: {home: /home/zqvex}
rules:
  - id: read-project
    effect: allow
    server: zqvex-files
    tool: read_file
    when:
      - {arg: path, path_under: [/home/zqvex/project]}
    reason: Reads inside the project.
  - id: read-secrets-deny
    effect: deny
    server: zqvex-files
    tool: read_file
    when:
      - {arg: path, path_under: [/home/zqvex/project/.secrets]}
    reason: Secrets folder.
  - id: write-ask
    effect: ask
    server: zqvex-files
    tool: write_file
    when:
      - {arg: path, path_under: [/home/zqvex/project]}
      - {arg: content, max_len: 1000}
    reason: Writes need a prompt.
  - id: write-allow-docs
    effect: allow
    server: zqvex-files
    tool: write_file
    when:
      - {arg: path, path_under: [/home/zqvex/project/docs]}
      - {arg: content, max_len: 1000}
    reason: Docs writes.
  - id: any-server-delete-deny
    effect: deny
    server: "*"
    tool: delete_file
    reason: Deletes are never permitted.
  - id: web-get
    effect: allow
    server: zqvex-web
    tool: fetch
    when:
      - {arg: url, host_in: [docs.zqvex.test]}
      - {arg: method, equals: GET}
    reason: Docs fetches.
  - id: web-any-ask
    effect: ask
    server: zqvex-web
    tool: "*"
    extra_keys: allow
    reason: Other web calls need a prompt.
"""


@pytest.fixture(scope="module")
def policy():
    return policy_from(POLICY)


def call(server, tool, **args):
    return ToolCall(server=server, tool=tool, args=args)


def test_allow_inside_root(policy):
    d = evaluate(
        policy, call("zqvex-files", "read_file", path="/home/zqvex/project/README.md")
    )
    assert d == Decision("allow", "read-project", "Reads inside the project.")


def test_root_itself_is_under(policy):
    assert (
        evaluate(
            policy, call("zqvex-files", "read_file", path="/home/zqvex/project")
        ).effect
        == "allow"
    )


def test_default_deny_outside_root(policy):
    d = evaluate(policy, call("zqvex-files", "read_file", path="/home/zqvex/other"))
    assert d == Decision("deny", DEFAULT_RULE_ID, NO_RULE_MATCHED)


def test_segment_boundary(policy):
    d = evaluate(
        policy, call("zqvex-files", "read_file", path="/home/zqvex/project2/x")
    )
    assert d.rule_id == DEFAULT_RULE_ID


def test_default_deny_unknown_server(policy):
    d = evaluate(
        policy, call("zqvex-unknown", "read_file", path="/home/zqvex/project/a")
    )
    assert d == Decision("deny", DEFAULT_RULE_ID, NO_RULE_MATCHED)


def test_default_deny_unknown_tool(policy):
    assert (
        evaluate(
            policy, call("zqvex-files", "list_dir", path="/home/zqvex/project")
        ).effect
        == "deny"
    )


def test_empty_policy_denies_everything():
    p = policy_from("version: 1\nrules: []\n")
    assert evaluate(p, call("zqvex-files", "read_file")).rule_id == DEFAULT_RULE_ID


def test_deny_overrides_earlier_allow(policy):
    # read-project (allow) is first in file order and matches; the later deny still wins.
    d = evaluate(
        policy, call("zqvex-files", "read_file", path="/home/zqvex/project/.secrets/k")
    )
    assert d == Decision("deny", "read-secrets-deny", "Secrets folder.")


def test_ask_overrides_allow(policy):
    d = evaluate(
        policy,
        call(
            "zqvex-files",
            "write_file",
            path="/home/zqvex/project/docs/a.md",
            content="x",
        ),
    )
    assert d == Decision("ask", "write-ask", "Writes need a prompt.")


def test_ask_alone(policy):
    d = evaluate(
        policy,
        call(
            "zqvex-files",
            "write_file",
            path="/home/zqvex/project/src/a.py",
            content="x",
        ),
    )
    assert d.effect == "ask" and d.rule_id == "write-ask"


def test_and_semantics_one_predicate_false(policy):
    d = evaluate(
        policy,
        call(
            "zqvex-files",
            "write_file",
            path="/home/zqvex/project/a",
            content="x" * 1001,
        ),
    )
    assert d.rule_id == DEFAULT_RULE_ID


def test_wildcard_server_deny(policy):
    for server in ("zqvex-files", "zqvex-web", "zqvex-anything"):
        assert (
            evaluate(policy, call(server, "delete_file", path="/x")).rule_id
            == "any-server-delete-deny"
        )


def test_wildcard_tool_ask_with_extra_keys_allowed(policy):
    d = evaluate(policy, call("zqvex-web", "post", url="https://zqvex.test", body="b"))
    assert d == Decision("ask", "web-any-ask", "Other web calls need a prompt.")


def test_ask_beats_allow_for_matching_web_get(policy):
    # web-get allows, but web-any-ask (wildcard tool) also matches: ask > allow.
    d = evaluate(
        policy,
        call("zqvex-web", "fetch", url="https://docs.zqvex.test/a", method="GET"),
    )
    assert d.effect == "ask"


def test_first_matching_rule_of_winning_effect_reports():
    p = policy_from(
        """\
        version: 1
        rules:
          - {id: a-allow, effect: allow, server: s, tool: t, extra_keys: allow, reason: A}
          - {id: b-deny, effect: deny, server: s, tool: t, reason: B}
          - {id: c-deny, effect: deny, server: "*", tool: t, reason: C}
        """
    )
    assert evaluate(p, call("s", "t")) == Decision("deny", "b-deny", "B")


def test_missing_arg_makes_predicate_false(policy):
    assert evaluate(policy, call("zqvex-files", "read_file")).rule_id == DEFAULT_RULE_ID


def test_extra_keys_closed_by_default(policy):
    d = evaluate(
        policy,
        call(
            "zqvex-files", "read_file", path="/home/zqvex/project/a", follow_links=True
        ),
    )
    assert d.rule_id == DEFAULT_RULE_ID


def test_extra_keys_irrelevant_for_deny(policy):
    d = evaluate(policy, call("zqvex-files", "delete_file", anything="x", more=1))
    assert d.rule_id == "any-server-delete-deny"


def test_names_are_case_sensitive(policy):
    assert (
        evaluate(
            policy, call("ZQVEX-FILES", "read_file", path="/home/zqvex/project/a")
        ).effect
        == "deny"
    )
    assert (
        evaluate(
            policy, call("zqvex-files", "Read_File", path="/home/zqvex/project/a")
        ).effect
        == "deny"
    )


# --- operators ---------------------------------------------------------------------------------

OPS = """\
version: 1
rules:
  - {id: eq-str, effect: allow, server: s, tool: eq_str, when: [{arg: a, equals: x}], reason: r}
  - {id: eq-int, effect: allow, server: s, tool: eq_int, when: [{arg: a, equals: 1}], reason: r}
  - {id: eq-bool, effect: allow, server: s, tool: eq_bool, when: [{arg: a, equals: true}], reason: r}
  - {id: in-str, effect: allow, server: s, tool: in_str, when: [{arg: a, in: [x, y]}], reason: r}
  - {id: in-int, effect: allow, server: s, tool: in_int, when: [{arg: a, in: [1, 2]}], reason: r}
  - {id: glob, effect: allow, server: s, tool: glob, when: [{arg: a, glob: "src/*.py"}], reason: r}
  - {id: glob2, effect: allow, server: s, tool: glob2, when: [{arg: a, glob: "src/**.py"}], reason: r}
  - {id: globq, effect: allow, server: s, tool: globq, when: [{arg: a, glob: "v?"}], reason: r}
  - {id: hosts, effect: allow, server: s, tool: hosts, when: [{arg: a, host_in: [zqvex.test, "*.sub.zqvex.test"]}], reason: r}
  - {id: len, effect: allow, server: s, tool: len, when: [{arg: a, max_len: 3}], reason: r}
"""

# (tool, value, expected effect)
OP_CASES = [
    ("eq_str", "x", "allow"),
    ("eq_str", "X", "deny"),
    ("eq_int", 1, "allow"),
    ("eq_int", 2, "deny"),
    ("eq_bool", True, "allow"),
    ("in_str", "y", "allow"),
    ("in_str", "z", "deny"),
    ("in_int", 2, "allow"),
    ("glob", "src/a.py", "allow"),
    ("glob", "src/a/b.py", "deny"),
    ("glob", "xsrc/a.py", "deny"),
    ("glob", "src/a.pyc", "deny"),
    ("glob2", "src/a/b.py", "allow"),
    ("globq", "v1", "allow"),
    ("globq", "v12", "deny"),
    ("globq", "v/", "deny"),
    ("hosts", "zqvex.test", "allow"),
    ("hosts", "https://zqvex.test/a", "allow"),
    ("hosts", "a.sub.zqvex.test", "allow"),
    ("hosts", "sub.zqvex.test", "deny"),
    ("hosts", "evilzqvex.test", "deny"),
    ("hosts", "zqvex.test.evil.test", "deny"),
    ("len", "abc", "allow"),
    ("len", "abcd", "deny"),
    ("len", "e" + chr(0x301) + "ab", "allow"),  # NFC folds to 3 code points
]


@pytest.mark.parametrize(("tool", "value", "effect"), OP_CASES)
def test_operator(tool, value, effect):
    p = policy_from(OPS)
    assert evaluate(p, call("s", tool, a=value)).effect == effect


# Type mismatches on a present argument fail closed (deny, not just "no match").
TYPE_MISMATCH = [
    ("eq_str", 1),
    ("eq_int", True),  # bool is not int
    ("eq_int", "1"),
    ("eq_int", 1.0),
    ("eq_bool", 1),
    ("in_str", ["x"]),
    ("in_int", "1"),
    ("glob", None),
    ("hosts", {"host": "zqvex.test"}),
    ("len", 123),
    ("len", ["abc"]),
]


@pytest.mark.parametrize(("tool", "value"), TYPE_MISMATCH)
def test_type_mismatch_fails_closed(tool, value):
    p = policy_from(OPS)
    assert evaluate(p, call("s", tool, a=value)) == Decision(
        "deny", FAIL_CLOSED_RULE_ID, "type_mismatch"
    )


def test_type_mismatch_in_deny_rule_still_denies():
    p = policy_from(
        """\
        version: 1
        rules:
          - {id: d, effect: deny, server: s, tool: t, when: [{arg: p, path_under: [/x]}], reason: r}
          - {id: a, effect: allow, server: s, tool: t, extra_keys: allow, reason: r}
        """
    )
    assert evaluate(p, call("s", "t", p=["/x"])) == Decision(
        "deny", FAIL_CLOSED_RULE_ID, "type_mismatch"
    )


# --- confusable keys and nested values (spec section 3 step 4, section 4.1) --------------------


@pytest.mark.parametrize(
    "key",
    ["Path", "PATH", chr(0xFF50) + "ath", "pa" + chr(0x0442) + "h"],
    ids=["title", "upper", "fullwidth-p", "cyrillic-te"],
)
def test_confusable_key_fails_closed(policy, key):
    args = {"path": "/home/zqvex/project/a", key: "/etc/x"}
    d = evaluate(policy, ToolCall("zqvex-files", "read_file", args))
    if key == "pa" + chr(0x0442) + "h":
        # Cyrillic te does not fold to "t": not confusable by NFKC + casefold, just an extra key.
        assert d == Decision("deny", DEFAULT_RULE_ID, NO_RULE_MATCHED)
    else:
        assert d == Decision("deny", FAIL_CLOSED_RULE_ID, "ambiguous_key")


def test_confusable_key_alone_fails_closed_even_for_deny_scope(policy):
    # Only "Path" is present; the deny rule on "path" would silently not apply.
    d = evaluate(
        policy,
        ToolCall(
            "zqvex-files", "read_file", {"Path": "/home/zqvex/project/.secrets/k"}
        ),
    )
    assert d == Decision("deny", FAIL_CLOSED_RULE_ID, "ambiguous_key")


@pytest.mark.parametrize(
    "value",
    [{"value": "/home/zqvex/project/a"}, ["/home/zqvex/project/a"], [], {}],
    ids=["object", "array", "empty-array", "empty-object"],
)
def test_nested_value_under_conditioned_key_fails_closed(policy, value):
    d = evaluate(policy, ToolCall("zqvex-files", "read_file", {"path": value}))
    assert d == Decision("deny", FAIL_CLOSED_RULE_ID, "type_mismatch")
    assert "nested_unsupported" in d.detail


def test_detail_never_contains_argument_values(policy):
    marker = "/home/zqvex/zqvex-marker-should-not-echo"
    for args in ({"path": marker}, {"path": [marker]}, {"path": marker + "\\x"}):
        d = evaluate(policy, ToolCall("zqvex-files", "read_file", args))
        assert "zqvex-marker" not in d.detail
        assert "zqvex-marker" not in d.reason


def test_float_is_not_integer_and_null_is_mismatch():
    p = policy_from(OPS)
    assert evaluate(p, call("s", "eq_int", a=None)).reason == "type_mismatch"
    assert evaluate(p, call("s", "in_int", a=2.0)).reason == "type_mismatch"


def test_all_candidates_evaluated_no_short_circuit():
    # The first rule's predicate is false; the second rule's predicate hits a type error. The
    # whole decision fails closed regardless of order.
    p = policy_from(
        """\
        version: 1
        rules:
          - {id: a, effect: allow, server: s, tool: t, when: [{arg: x, equals: "no"}], extra_keys: allow, reason: r}
          - {id: b, effect: allow, server: s, tool: t, when: [{arg: y, max_len: 3}], extra_keys: allow, reason: r}
        """
    )
    assert evaluate(p, call("s", "t", x="yes", y=7)).reason == "type_mismatch"
