"""Authoring MCP server: tool schemas, size caps, no value echo, errors fail closed.

The server takes pasted text only. It never reads files, opens sockets, or runs anything.
"""

import ast
import asyncio
import json
from importlib import metadata
from pathlib import Path

import pytest
from fastmcp import Client
from mcp_toolcall_policy_mcp import server
from mcp_toolcall_policy_mcp.server import (
    NOTES,
    evaluate_policy,
    explain_decision,
    lint_policy,
)

from mcp_toolcall_policy.policy import MAX_MAX_INPUT_BYTES, MAX_POLICY_BYTES

SERVER_SRC = Path(server.__file__)

POLICY = """\
version: 1
settings: {home: /home/zqvex, on_allow: grant}
rules:
  - id: read-data
    effect: allow
    server: zqvex-files
    tool: read_file
    when: [{arg: path, path_under: [/srv/data]}]
    reason: Reads under data.
  - id: no-delete
    effect: deny
    server: "*"
    tool: delete_file
    reason: Deletes are never permitted.
  - id: write-ask
    effect: ask
    server: zqvex-files
    tool: write_file
    when: [{arg: path, path_under: [/srv/data]}]
    reason: Writes need a prompt.
"""

# Sentinels for "never echo argument values or input keys". Built, not written literally.
VALUE = "zqvex" + "VALUEsentinel" + "7f3a"
KEY = "zqvex" + "KEYsentinel" + "91c2"


def hook_input(tool, args, server_name="zqvex-files", raw_args=None):
    args_text = raw_args if raw_args is not None else json.dumps(args)
    return (
        '{"session_id": "zqvex-s", "cwd": "/home/zqvex", "permission_mode": "default", '
        '"hook_event_name": "PreToolUse", '
        f'"tool_name": "mcp__{server_name}__{tool}", "tool_input": {args_text}, '
        '"tool_use_id": "toolu_zqvex", '
        f'"mcp_server": {{"name": "{server_name}", "source": "project"}}}}'
    )


def run(coro):
    return asyncio.run(coro)


# --- tool schemas ---------------------------------------------------------------------------------

EXPECTED_PARAMS = {
    "evaluate_policy": ["hook_input_json", "policy_yaml"],
    "explain_decision": ["hook_input_json", "policy_yaml"],
    "lint_policy": ["policy_yaml"],
}


@pytest.fixture(scope="module")
def tools():
    async def _list():
        async with Client(server.build_server()) as c:
            return {t.name: t for t in await c.list_tools()}

    return run(_list())


def test_exactly_three_tools(tools):
    assert sorted(tools) == sorted(EXPECTED_PARAMS)
    assert len(tools) <= 4  # CLAUDE.md: at most 4 authoring tools


@pytest.mark.parametrize("name", sorted(EXPECTED_PARAMS))
def test_tool_schema_takes_pasted_strings_only(tools, name):
    schema = tools[name].input_schema
    props = schema["properties"]
    assert sorted(props) == EXPECTED_PARAMS[name]
    assert sorted(schema["required"]) == EXPECTED_PARAMS[name]
    for p in props.values():
        assert p["type"] == "string"
    # Paste-only: no parameter that names a file, path, or URL.
    assert not any(w in n for n in props for w in ("path", "file", "url", "dir"))


@pytest.mark.parametrize("name", sorted(EXPECTED_PARAMS))
def test_tool_annotations_local_read_only(tools, name):
    a = tools[name].annotations
    assert a.read_only_hint is True
    assert a.destructive_hint is False
    assert a.idempotent_hint is True
    assert a.open_world_hint is False


@pytest.mark.parametrize("name", sorted(EXPECTED_PARAMS))
def test_tool_description_says_authoring_only(tools, name):
    d = tools[name].description.lower()
    assert "does not enforce" in d
    assert "paste" in d


def test_server_instructions_carry_the_notes():
    instructions = server.build_server().instructions
    for note in NOTES:
        assert note in instructions


def test_call_through_protocol_matches_direct_call():
    stdin = hook_input("read_file", {"path": "/srv/data/a"})

    async def _call():
        async with Client(server.build_server()) as c:
            return await c.call_tool(
                "evaluate_policy", {"policy_yaml": POLICY, "hook_input_json": stdin}
            )

    res = run(_call())
    assert res.structured_content == evaluate_policy(POLICY, stdin)


def test_argument_validation_error_does_not_echo_input():
    async def _call():
        async with Client(server.build_server()) as c:
            return await c.call_tool(
                "evaluate_policy",
                {"policy_yaml": POLICY, "hook_input_json": {KEY: VALUE}},
                raise_on_error=False,
            )

    res = run(_call())
    assert res.is_error
    text = json.dumps([getattr(c, "text", "") for c in res.content])
    assert VALUE not in text and KEY not in text


# --- decisions -----------------------------------------------------------------------------------

DECISIONS = [
    ("read_file", {"path": "/srv/data/a"}, "allow", "read-data", 0),
    ("delete_file", {"path": "/srv/data/a"}, "deny", "no-delete", 2),
    ("write_file", {"path": "/srv/data/a"}, "ask", "write-ask", 0),
    ("read_file", {"path": "/etc/x"}, "deny", "_default", 2),
]


@pytest.mark.parametrize(("tool", "args", "effect", "rule_id", "exit_code"), DECISIONS)
def test_evaluate_policy_decisions(tool, args, effect, rule_id, exit_code):
    r = evaluate_policy(POLICY, hook_input(tool, args))
    assert (r["decision"], r["rule_id"], r["hook_exit_code"]) == (
        effect,
        rule_id,
        exit_code,
    )
    assert r["notes"] == list(NOTES)


def test_explain_decision_trace():
    r = explain_decision(POLICY, hook_input("read_file", {"path": "/etc/x"}))
    assert (r["decision"], r["rule_id"]) == ("deny", "_default")
    assert r["resolved"] == {"server": "zqvex-files", "tool": "read_file"}
    assert r["rules_evaluated"] is True
    assert r["rules"] == [
        {
            "rule_id": "read-data",
            "effect": "allow",
            "matched": False,
            "extra_keys_ok": True,
            "predicates": [{"arg": "path", "op": "path_under", "result": "false"}],
        }
    ]


def test_explain_early_decision_has_no_trace():
    r = explain_decision(POLICY, "{}")
    assert (r["decision"], r["rule_id"], r["reason"]) == (
        "deny",
        "_fail_closed",
        "wrong_event",
    )
    assert r["rules_evaluated"] is False and r["rules"] == []
    assert r["resolved"] is None


def test_lint_policy_clean_and_warning():
    r = lint_policy(POLICY)
    assert (r["valid"], r["rule_count"], r["errors"], r["warnings"]) == (
        True,
        3,
        [],
        [],
    )
    wide = "version: 1\nrules:\n  - {id: wide, effect: allow, server: '*', tool: '*', reason: r}\n"
    r = lint_policy(wide)
    assert r["valid"] is True
    assert r["warnings"] == [
        {"code": "allow_wildcard_unconditional", "rule_id": "wide"}
    ]


def test_lint_policy_error_has_code_and_location_only():
    bad = POLICY.replace("effect: ask", "effect: maybe")
    r = lint_policy(bad)
    assert r["valid"] is False and r["rule_count"] is None
    assert r["errors"] == [{"code": "bad_effect", "where": "rules[2]"}]


# --- size caps (same as the CLI) -------------------------------------------------------------------


def test_caps_match_the_engine():
    assert server.MAX_POLICY_CHARS == MAX_POLICY_BYTES
    assert server.MAX_HOOK_INPUT_CHARS == MAX_MAX_INPUT_BYTES


def test_policy_over_cap_fails_closed():
    big = POLICY + "#" * (MAX_POLICY_BYTES + 1)
    stdin = hook_input("read_file", {"path": "/srv/data/a"})
    for r in (evaluate_policy(big, stdin), explain_decision(big, stdin)):
        assert (r["decision"], r["rule_id"], r["reason"]) == (
            "deny",
            "_fail_closed",
            "policy_unavailable",
        )
        assert r["policy_error"] == "too_large"
    assert lint_policy(big)["errors"] == [{"code": "too_large", "where": None}]


def test_policy_over_cap_in_bytes_not_chars_fails_closed():
    big = POLICY + "# " + chr(0xE9) * (MAX_POLICY_BYTES // 2)  # 2 bytes per character
    assert len(big) <= MAX_POLICY_BYTES < len(big.encode())
    assert lint_policy(big)["errors"] == [{"code": "too_large", "where": None}]


def test_hook_input_over_policy_cap_fails_closed():
    small = POLICY.replace(
        "on_allow: grant}", "on_allow: grant, max_input_bytes: 1024}"
    )
    stdin = hook_input("read_file", {"path": "/srv/data/" + "a" * 2000})
    r = evaluate_policy(small, stdin)
    assert (r["decision"], r["reason"]) == ("deny", "input_too_large")


def test_hook_input_over_absolute_cap_fails_closed():
    stdin = " " * (MAX_MAX_INPUT_BYTES + 1)
    for r in (evaluate_policy(POLICY, stdin), explain_decision(POLICY, stdin)):
        assert (r["decision"], r["rule_id"], r["reason"]) == (
            "deny",
            "_fail_closed",
            "input_too_large",
        )


# --- no value echo -----------------------------------------------------------------------------------

ECHO_INPUTS = [
    ("allow", hook_input("read_file", {"path": "/srv/data/" + VALUE})),
    ("deny-default", hook_input("read_file", {"path": "/etc/" + VALUE})),
    ("extra-key", hook_input("read_file", {"path": "/srv/data/a", KEY: VALUE})),
    ("nested", hook_input("read_file", {"path": {KEY: VALUE}})),
    ("relative", hook_input("read_file", {"path": VALUE})),
    ("wrong-type", hook_input("read_file", {"path": 7, KEY: [VALUE]})),
    (
        "duplicate-key",
        hook_input("read_file", None, raw_args=f'{{"{KEY}": "{VALUE}", "{KEY}": "x"}}'),
    ),
    ("confusable-key", hook_input("read_file", {"Path": VALUE})),
    ("unparseable", '{"' + KEY + '": "' + VALUE),
]


@pytest.mark.parametrize(
    "stdin", [s for _, s in ECHO_INPUTS], ids=[i for i, _ in ECHO_INPUTS]
)
@pytest.mark.parametrize(
    "tool", [evaluate_policy, explain_decision], ids=lambda f: f.__name__
)
def test_no_argument_value_or_key_echo(tool, stdin):
    text = json.dumps(tool(POLICY, stdin))
    assert VALUE not in text
    assert KEY not in text
    assert "Path" not in text  # the confusable input key


def test_lint_does_not_echo_policy_text():
    bad = POLICY.replace(
        "reason: Reads under data.", f"reason: Reads.\n    {KEY}: {VALUE}"
    )
    r = lint_policy(bad + f"# {VALUE}\n")
    assert r["errors"] == [{"code": "unknown_key", "where": "rules[0]"}]
    text = json.dumps(r)
    assert VALUE not in text and KEY not in text


# --- errors fail closed -----------------------------------------------------------------------------

FAIL_CLOSED = [
    (
        "invalid-yaml",
        "version: 1\nrules: [\n",
        hook_input("read_file", {"path": "/srv/data/a"}),
    ),
    ("empty-policy", "", hook_input("read_file", {"path": "/srv/data/a"})),
    ("empty-input", POLICY, ""),
    ("not-json", POLICY, "not json"),
    ("not-object", POLICY, "[]"),
    ("wrong-event", POLICY, "{}"),
    (
        "lone-surrogate-input",
        POLICY,
        hook_input("read_file", {"path": "/srv/data/a"}) + chr(0xD800),
    ),
    (
        "lone-surrogate-policy",
        POLICY + "# " + chr(0xD800),
        hook_input("read_file", {"path": "/srv/data/a"}),
    ),
    ("non-str-policy", None, hook_input("read_file", {"path": "/srv/data/a"})),
    ("non-str-input", POLICY, 5),
]


@pytest.mark.parametrize(
    ("policy", "stdin"),
    [(p, s) for _, p, s in FAIL_CLOSED],
    ids=[i for i, _, _ in FAIL_CLOSED],
)
@pytest.mark.parametrize(
    "tool", [evaluate_policy, explain_decision], ids=lambda f: f.__name__
)
def test_errors_fail_closed(tool, policy, stdin):
    r = tool(policy, stdin)
    assert r["decision"] == "deny"
    assert r["rule_id"] == "_fail_closed"
    assert r["notes"] == list(NOTES)


def test_non_str_input_code():
    assert evaluate_policy(POLICY, 5)["reason"] == "input_wrong_type"
    r = evaluate_policy(None, "{}")
    assert (r["reason"], r["policy_error"]) == ("policy_unavailable", "bad_type")


@pytest.mark.parametrize("bad", [None, 5, "", "version: 1\nrules: [\n"])
def test_lint_errors_are_invalid(bad):
    r = lint_policy(bad)
    assert r["valid"] is False and r["errors"] and r["notes"] == list(NOTES)


def test_internal_error_fails_closed(monkeypatch):
    def boom(*_a, **_k):
        raise RuntimeError(VALUE)

    monkeypatch.setattr(server, "evaluate_with_trace", boom)
    stdin = hook_input("read_file", {"path": "/srv/data/a"})
    for r in (evaluate_policy(POLICY, stdin), explain_decision(POLICY, stdin)):
        assert (r["decision"], r["rule_id"], r["reason"]) == (
            "deny",
            "_fail_closed",
            "internal_error",
        )
        assert VALUE not in json.dumps(r)
    monkeypatch.setattr(server, "policy_warnings", boom)
    r = lint_policy(POLICY)
    assert r["valid"] is False and r["errors"] == [
        {"code": "internal_error", "where": None}
    ]
    assert VALUE not in json.dumps(r)


# --- paste only, metadata ---------------------------------------------------------------------------

BANNED_IMPORTS = {
    "os", "pathlib", "io", "shutil", "tempfile", "subprocess", "socket", "ssl", "http",
    "urllib", "httpx", "requests", "asyncio", "multiprocessing", "ctypes", "importlib",
}  # fmt: skip
BANNED_CALLS = {"open", "print", "eval", "exec", "compile", "__import__", "input"}
ALLOWED_FROM = {"importlib.metadata"}  # version from package metadata (CLAUDE.md)


def test_server_module_is_paste_only():
    tree = ast.parse(SERVER_SRC.read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                assert a.name.split(".")[0] not in BANNED_IMPORTS, a.name
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if module not in ALLOWED_FROM:
                assert module.split(".")[0] not in BANNED_IMPORTS, module
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in BANNED_CALLS, node.func.id


def test_console_script_and_version():
    dist = metadata.distribution("mcp-toolcall-policy-mcp")
    scripts = {
        e.name: e.value for e in dist.entry_points if e.group == "console_scripts"
    }
    assert scripts == {"mcp-toolcall-policy-mcp": "mcp_toolcall_policy_mcp.server:main"}
    assert server.package_version() == dist.version
    requires = dist.requires or []
    assert f"mcp-toolcall-policy=={metadata.version('mcp-toolcall-policy')}" in requires
