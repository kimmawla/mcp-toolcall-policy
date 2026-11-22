"""Fail-closed behavior (spec-policy.md section 4 and 5.2 step 6).

Every case must produce deny with rule_id _fail_closed and a fixed code, never allow and never
"no output".
"""

import json

import pytest
from conftest import policy_from

from mcp_toolcall_policy.engine import FAIL_CLOSED_RULE_ID, Decision, ToolCall, evaluate
from mcp_toolcall_policy.hook import InputError, parse_strict_json, run_hook

# A policy that would allow everything on zqvex-files/read_file if the input were accepted.
PERMISSIVE = """\
version: 1
settings: {on_allow: grant, max_input_bytes: 16384}
rules:
  - id: allow-all-read
    effect: allow
    server: zqvex-files
    tool: read_file
    extra_keys: allow
    reason: Everything.
"""


@pytest.fixture(scope="module")
def permissive():
    return policy_from(PERMISSIVE)


def envelope(
    tool_input='{"path": "/srv/a"}',
    tool_name='"mcp__zqvex-files__read_file"',
    event='"PreToolUse"',
):
    return (
        '{"session_id": "zqvex-s", "cwd": "/srv", "permission_mode": "default",'
        f' "hook_event_name": {event}, "tool_name": {tool_name},'
        f' "tool_input": {tool_input}, "tool_use_id": "toolu_zqvex"}}'
    ).encode()


def assert_fail_closed(result, code):
    assert result.exit_code == 2
    out = json.loads(result.stdout)
    hso = out["hookSpecificOutput"]
    assert hso["hookEventName"] == "PreToolUse"
    assert hso["permissionDecision"] == "deny"
    assert hso["permissionDecisionReason"] == f"{FAIL_CLOSED_RULE_ID}: {code}"
    assert code in result.stderr


def test_control_permissive_policy_allows(permissive):
    # Sanity: the envelope itself is accepted, so failures below are caused by the mutation.
    r = run_hook(envelope(), permissive)
    assert r.exit_code == 0
    assert json.loads(r.stdout)["hookSpecificOutput"]["permissionDecision"] == "allow"


HOOK_CASES = [
    ("not-json", b"not json", "input_unparseable"),
    ("empty", b"", "input_unparseable"),
    ("array-top", b"[]", "input_unparseable"),
    ("trailing-data", envelope() + b" {}", "input_unparseable"),
    ("not-utf8", envelope().replace(b"/srv/a", b"/srv/\xff"), "input_unparseable"),
    (
        "dup-top-key",
        envelope().replace(b'"cwd": "/srv",', b'"cwd": "/srv", "cwd": "/x",'),
        "input_duplicate_key",
    ),
    (
        "dup-tool-name",
        envelope().replace(
            b'"tool_use_id"',
            b'"tool_name": "mcp__zqvex-files__write_file", "tool_use_id"',
        ),
        "input_duplicate_key",
    ),
    (
        "dup-arg-key",
        envelope('{"path": "/srv/a", "path": "/etc/x"}'),
        "input_duplicate_key",
    ),
    ("dup-nested-key", envelope('{"opts": {"a": 1, "a": 2}}'), "input_duplicate_key"),
    (
        "dup-escaped-key",
        envelope('{"path": "/srv/a", "p\\u0061th": "/etc/x"}'),
        "input_duplicate_key",
    ),
    ("nan", envelope('{"n": NaN}'), "input_bad_number"),
    ("infinity", envelope('{"n": Infinity}'), "input_bad_number"),
    ("neg-infinity", envelope('{"n": -Infinity}'), "input_bad_number"),
    ("overflow", envelope('{"n": 1e400}'), "input_bad_number"),
    ("lone-surrogate", envelope('{"path": "/srv/\\ud800"}'), "input_bad_string"),
    ("lone-surrogate-key", envelope('{"\\udfff": 1}'), "input_bad_string"),
    ("too-deep", envelope('{"a": ' + "[" * 40 + "]" * 40 + "}"), "input_too_complex"),
    (
        "too-many-keys",
        envelope("{" + ",".join(f'"k{i}": 0' for i in range(1025)) + "}"),
        "input_too_complex",
    ),
    ("wrong-event", envelope(event='"PostToolUse"'), "wrong_event"),
    ("tool-name-number", envelope(tool_name="7"), "input_wrong_type"),
    ("tool-name-null", envelope(tool_name="null"), "input_wrong_type"),
    ("tool-input-string", envelope('"{\\"path\\": \\"/srv/a\\"}"'), "input_wrong_type"),
    ("tool-input-list", envelope('["/srv/a"]'), "input_wrong_type"),
    ("tool-input-null", envelope("null"), "input_wrong_type"),
    ("not-mcp", envelope(tool_name='"Read"'), "not_mcp_tool"),
    (
        "dup-nfc-key",
        envelope('{"caf\\u00e9": 1, "cafe\\u0301": 2}'),
        "input_duplicate_key",
    ),
    ("int-over-2-53", envelope('{"n": 9007199254740992}'), "input_bad_number"),
    ("int-under-2-53", envelope('{"n": -9007199254740992}'), "input_bad_number"),
    (
        "mcp-server-mismatch",
        envelope().replace(
            b'"tool_use_id"',
            b'"mcp_server": {"name": "zqvex-other", "source": "user"}, "tool_use_id"',
        ),
        "bad_name",
    ),
    (
        "mcp-server-not-object",
        envelope().replace(
            b'"tool_use_id"', b'"mcp_server": "zqvex-files", "tool_use_id"'
        ),
        "input_wrong_type",
    ),
    (
        "mcp-server-source-missing",
        envelope().replace(
            b'"tool_use_id"', b'"mcp_server": {"name": "zqvex-files"}, "tool_use_id"'
        ),
        "input_wrong_type",
    ),
    ("bad-name", envelope(tool_name='"mcp__zqvex files__read_file"'), "bad_name"),
]


@pytest.mark.parametrize(
    ("stdin", "code"),
    [(s, c) for _, s, c in HOOK_CASES],
    ids=[i for i, _, _ in HOOK_CASES],
)
def test_hook_fails_closed(permissive, stdin, code):
    assert_fail_closed(run_hook(stdin, permissive), code)


def test_unsplittable_name_is_default_deny_not_parsed(permissive):
    # No mcp_server and no declared server prefix: never split on "__", default deny.
    r = run_hook(envelope(tool_name='"mcp__zqvex__files__read_file"'), permissive)
    assert r.exit_code == 2
    assert (
        json.loads(r.stdout)["hookSpecificOutput"]["permissionDecisionReason"]
        == "_default: no_rule_matched"
    )


def test_ambiguous_declared_servers_fail_closed():
    p = policy_from(
        """\
        version: 1
        rules:
          - {id: a, effect: allow, server: zqvex, tool: "*", extra_keys: allow, reason: r}
          - {id: b, effect: allow, server: zqvex_, tool: "*", extra_keys: allow, reason: r}
        """
    )
    assert_fail_closed(
        run_hook(envelope(tool_name='"mcp__zqvex___read"'), p), "ambiguous_name"
    )


def test_missing_tool_input_key(permissive):
    stdin = (
        b'{"hook_event_name": "PreToolUse", "tool_name": "mcp__zqvex-files__read_file"}'
    )
    assert_fail_closed(run_hook(stdin, permissive), "input_wrong_type")


def test_oversized_input_checked_before_parsing(permissive):
    # Over max_input_bytes (16384) AND unparseable: size must win.
    assert_fail_closed(run_hook(b"{" * 16385, permissive), "input_too_large")


def test_oversized_valid_json(permissive):
    big = envelope('{"path": "/srv/' + "a" * 20000 + '"}')
    assert_fail_closed(run_hook(big, permissive), "input_too_large")


def test_policy_unavailable_denies():
    assert_fail_closed(run_hook(envelope(), None), "policy_unavailable")


def test_log_unavailable_denies(permissive, tmp_path):
    missing_dir = tmp_path / "no-such-dir" / "log.jsonl"
    assert_fail_closed(
        run_hook(envelope(), permissive, log_path=missing_dir), "log_unavailable"
    )


# --- strict parser directly --------------------------------------------------------------------

STRICT_OK = [
    (b'{"a": 1}', {"a": 1}),
    (b'  {"a": [1, 2.5, true, null, "x"]}\n', {"a": [1, 2.5, True, None, "x"]}),
    (b'{"a": "\\ud83d\\ude00"}', {"a": chr(0x1F600)}),  # valid surrogate pair
]


@pytest.mark.parametrize(("data", "expected"), STRICT_OK)
def test_strict_json_accepts(data, expected):
    assert parse_strict_json(data, max_bytes=1024) == expected


def test_strict_json_rejects_duplicate():
    with pytest.raises(InputError) as exc:
        parse_strict_json(b'{"a": 1, "a": 1}', max_bytes=1024)
    assert exc.value.code == "input_duplicate_key"


def test_strict_json_string_cap():
    data = b'{"a": "' + b"x" * 131073 + b'"}'
    with pytest.raises(InputError) as exc:
        parse_strict_json(data, max_bytes=1 << 20)
    assert exc.value.code == "input_too_complex"
    assert parse_strict_json(b'{"a": "' + b"x" * 131072 + b'"}', max_bytes=1 << 20)


def test_strict_json_key_cap():
    with pytest.raises(InputError) as exc:
        parse_strict_json(b'{"' + b"k" * 1025 + b'": 1}', max_bytes=1 << 20)
    assert exc.value.code == "input_too_complex"


def test_strict_json_deep_nesting_does_not_recurse():
    # 100k levels would overflow a recursive parser; the pre-scan rejects it first.
    data = b'{"a": ' + b"[" * 100_000 + b"]" * 100_000 + b"}"
    with pytest.raises(InputError) as exc:
        parse_strict_json(data, max_bytes=1 << 20)
    assert exc.value.code == "input_too_complex"


def test_strict_json_brackets_inside_strings_do_not_count():
    data = b'{"a": "' + b"[" * 100 + b'"}'
    assert parse_strict_json(data, max_bytes=1024) == {"a": "[" * 100}


def test_strict_json_integer_bounds():
    assert parse_strict_json(b'{"a": 9007199254740991}', max_bytes=1024) == {
        "a": 9007199254740991
    }
    with pytest.raises(InputError):
        parse_strict_json(b'{"a": 9007199254740992}', max_bytes=1024)


def test_strict_json_huge_integer():
    with pytest.raises(InputError) as exc:
        parse_strict_json(b'{"a": ' + b"9" * 5000 + b"}", max_bytes=10_000)
    assert exc.value.code == "input_bad_number"


# --- engine-level: canonicalization errors and two interpretations ------------------------------

PATHS = """\
version: 1
settings: {home: /home/zqvex}
rules:
  - id: data-read
    effect: allow
    server: zqvex-files
    tool: read_file
    when: [{arg: path, path_under: [/srv/data]}]
    reason: Data.
  - id: secret-deny
    effect: deny
    server: zqvex-files
    tool: stat
    when: [{arg: path, path_under: [/srv/secret]}]
    reason: Secret.
  - id: stat-any
    effect: allow
    server: zqvex-files
    tool: stat
    when: [{arg: path, glob: "/**", canon: path}]
    reason: Stat anything else.
  - id: host-ok
    effect: allow
    server: zqvex-web
    tool: fetch
    when: [{arg: url, host_in: [docs.zqvex.test]}]
    reason: Docs.
"""

CANON_ERROR_CASES = [
    ("read_file", {"path": "relative/x"}),
    ("read_file", {"path": "/srv/data\\..\\x"}),
    ("read_file", {"path": "/srv/data/" + chr(0xFF0E) * 2 + "/x"}),
    ("read_file", {"path": "/srv/data/%252e%252e/x"}),
    ("stat", {"path": "/srv/" + chr(0x200B) + "secret/k"}),
    ("fetch", {"url": "https://docs.zqvex.test@evil.test/"}),
    ("fetch", {"url": "https://0x7f.0.0.1/"}),
]


@pytest.mark.parametrize(("tool", "args"), CANON_ERROR_CASES)
def test_canon_error_fails_closed(tool, args):
    server = "zqvex-web" if tool == "fetch" else "zqvex-files"
    d = evaluate(policy_from(PATHS), ToolCall(server, tool, args))
    assert d == Decision("deny", FAIL_CLOSED_RULE_ID, "canon_error")


def test_allow_needs_both_interpretations():
    # Decoded form is /srv/data/f (inside); literal form is outside. Allow must not hold.
    d = evaluate(
        policy_from(PATHS),
        ToolCall("zqvex-files", "read_file", {"path": "/srv/other/%2F..%2Fdata/f"}),
    )
    assert d.effect == "deny" and d.rule_id == "_default"


def test_allow_when_both_interpretations_inside():
    d = evaluate(
        policy_from(PATHS),
        ToolCall("zqvex-files", "read_file", {"path": "/srv/data/a%20b"}),
    )
    assert d.effect == "allow"


def test_deny_on_either_interpretation():
    # Literal stays under /srv/data; decoded resolves into /srv/secret. Deny must hold.
    d = evaluate(
        policy_from(PATHS),
        ToolCall("zqvex-files", "stat", {"path": "/srv/data/%2e%2e/secret/k"}),
    )
    assert d == Decision("deny", "secret-deny", "Secret.")


def test_traversal_into_denied_root():
    d = evaluate(
        policy_from(PATHS),
        ToolCall("zqvex-files", "stat", {"path": "/srv/data/../secret/k"}),
    )
    assert d.rule_id == "secret-deny"


def test_tilde_resolves_against_policy_home():
    p = policy_from(PATHS.replace("/srv/data]", "/home/zqvex/data]"))
    d = evaluate(p, ToolCall("zqvex-files", "read_file", {"path": "~/data/x"}))
    assert d.effect == "allow"
