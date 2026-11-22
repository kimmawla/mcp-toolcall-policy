"""Out-of-scope inputs fail closed, never skipped (spec-policy.md section 4.1)."""

import json

import pytest
from conftest import policy_from

from mcp_toolcall_policy.canonicalize import CanonError, canonical_host, canonical_path
from mcp_toolcall_policy.engine import FAIL_CLOSED_RULE_ID, Decision, ToolCall, evaluate
from mcp_toolcall_policy.hook import run_hook
from mcp_toolcall_policy.policy import PolicyError, load_policy

BS = "\\"

# Allow and deny rules on the same arguments: out-of-scope input must deny under both.
POLICY = """\
version: 1
settings: {home: /home/zqvex, on_allow: grant}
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
  - id: stat-rest
    effect: allow
    server: zqvex-files
    tool: stat
    extra_keys: allow
    reason: Stat other paths.
  - id: docs-fetch
    effect: allow
    server: zqvex-web
    tool: fetch
    when: [{arg: url, host_in: [docs.zqvex.test, "*.zqvex.test"]}]
    reason: Docs.
"""


@pytest.fixture(scope="module")
def policy():
    return policy_from(POLICY)


def fail_closed(code):
    return Decision("deny", FAIL_CLOSED_RULE_ID, code)


# --- nested arguments under a conditioned key ---------------------------------------------------

NESTED = [
    ("read_file", {"path": {"p": "/srv/data/a"}}),
    ("read_file", {"path": ["/srv/data/a"]}),
    ("read_file", {"path": [["/srv/data/a"]]}),
    ("stat", {"path": {"p": "/srv/secret/k"}}),  # deny rule's arg nested: still deny
    ("fetch", {"url": {"host": "docs.zqvex.test"}}),
]


@pytest.mark.parametrize(("tool", "args"), NESTED)
def test_nested_under_conditioned_key(policy, tool, args):
    server = "zqvex-web" if tool == "fetch" else "zqvex-files"
    d = evaluate(policy, ToolCall(server, tool, args))
    assert d == fail_closed("type_mismatch")
    assert "nested_unsupported" in d.detail


def test_nested_under_unconditioned_key_with_extra_keys_allow_is_not_inspected(policy):
    # Documented limitation: extra_keys: allow does not look inside unnamed keys.
    d = evaluate(
        policy, ToolCall("zqvex-files", "stat", {"opts": {"path": "/srv/secret/k"}})
    )
    assert d.effect == "allow" and d.rule_id == "stat-rest"


# --- Windows-style paths --------------------------------------------------------------------------

WINDOWS = [
    ("drive-backslash", "C:" + BS + "srv" + BS + "data", "backslash"),
    ("drive-slash", "C:/srv/data", "relative"),
    ("drive-only", "C:", "relative"),
    ("unc-backslash", BS + BS + "host" + BS + "share", "backslash"),
    ("unc-slash", "//host/share/x", "unc_prefix"),
    ("unc-decoded", "/%2Fhost/share/x", "unc_prefix"),
    ("device", BS + BS + "?" + BS + "C:" + BS + "x", "backslash"),
    ("mixed", "/srv/data" + BS + "..", "backslash"),
    ("file-url", "file:///srv/data/a", "relative"),
]


@pytest.mark.parametrize(
    ("raw", "code"), [(r, c) for _, r, c in WINDOWS], ids=[i for i, _, _ in WINDOWS]
)
def test_windows_paths_canon_error(raw, code):
    with pytest.raises(CanonError) as exc:
        canonical_path(raw, home="/home/zqvex")
    assert exc.value.code == code


@pytest.mark.parametrize(
    "raw", [r for _, r, _ in WINDOWS], ids=[i for i, _, _ in WINDOWS]
)
@pytest.mark.parametrize("tool", ["read_file", "stat"])
def test_windows_paths_fail_closed(policy, raw, tool):
    d = evaluate(policy, ToolCall("zqvex-files", tool, {"path": raw}))
    assert d == fail_closed("canon_error")


def test_triple_slash_is_not_unc():
    assert canonical_path("///srv/data", home=None).literal == "/srv/data"


# --- non-ASCII and punycode hosts ------------------------------------------------------------------

HOSTS = [
    ("cyrillic", "docs.zq" + chr(0x0435) + "vex.test", "non_ascii_host"),
    ("encoded-cyrillic", "https://docs.zq%D0%B5vex.test/", "non_ascii_host"),
    ("latin-accent", "https://d" + chr(0xF6) + "cs.zqvex.test/", "non_ascii_host"),
    ("punycode-label", "xn--dcs-zqa.zqvex.test", "punycode_host"),
    ("punycode-url", "https://docs.xn--zqvex-9ua.test/", "punycode_host"),
    ("punycode-upper", "XN--dcs-zqa.zqvex.test", "punycode_host"),
    ("punycode-encoded", "https://%78n--dcs-zqa.zqvex.test/", "punycode_host"),
]


@pytest.mark.parametrize(
    ("raw", "code"), [(r, c) for _, r, c in HOSTS], ids=[i for i, _, _ in HOSTS]
)
def test_idn_hosts_canon_error(raw, code):
    with pytest.raises(CanonError) as exc:
        canonical_host(raw)
    assert exc.value.code == code


@pytest.mark.parametrize("raw", [r for _, r, _ in HOSTS], ids=[i for i, _, _ in HOSTS])
def test_idn_hosts_fail_closed(policy, raw):
    d = evaluate(policy, ToolCall("zqvex-web", "fetch", {"url": raw}))
    assert d == fail_closed("canon_error")


KELVIN = chr(0x212A)  # lowercases to ASCII "k"


def test_non_ascii_guard_runs_before_case_folding(policy):
    # Without the non_ascii_host guard, KELVIN SIGN would case-fold to "k" and pass the
    # allowed-character check, matching "*.zqvex.test". The guard is the only defense here.
    assert KELVIN.lower() == "k"
    with pytest.raises(CanonError) as exc:
        canonical_host("https://" + KELVIN + "it.zqvex.test/")
    assert exc.value.code == "non_ascii_host"
    d = evaluate(
        policy, ToolCall("zqvex-web", "fetch", {"url": KELVIN + "it.zqvex.test"})
    )
    assert d == fail_closed("canon_error")
    assert "non_ascii_host" in d.detail


@pytest.mark.parametrize(
    "raw", [r for _, r, _ in HOSTS[:3]], ids=[i for i, _, _ in HOSTS[:3]]
)
def test_non_ascii_guard_independent_of_allowed_chars(monkeypatch, raw):
    # Widen the allowed-character set to every decoded character: the guard must still fire.
    from mcp_toolcall_policy import canonicalize

    wide = canonicalize._HOST_CHARS | frozenset(
        "".join(chr(c) for c in range(0x80, 0x500)) + chr(0x0435)
    )
    monkeypatch.setattr(canonicalize, "_HOST_CHARS", wide)
    with pytest.raises(CanonError) as exc:
        canonical_host(raw)
    assert exc.value.code == "non_ascii_host"


def test_policy_punycode_host_rejected():
    with pytest.raises(PolicyError) as exc:
        load_policy(POLICY.replace("docs.zqvex.test,", "xn--dcs-zqa.zqvex.test,"))
    assert exc.value.code == "non_canonical_value"


# --- URL path matching -----------------------------------------------------------------------------

URL_GLOB = """\
version: 1
rules:
  - id: api
    effect: allow
    server: zqvex-web
    tool: fetch
    when: [{arg: url, glob: "https://docs.zqvex.test/api/**"}]
    reason: API only.
"""


def test_url_glob_rejected_by_validation():
    with pytest.raises(PolicyError) as exc:
        load_policy(URL_GLOB)
    assert exc.value.code == "bad_value"


def test_url_in_path_argument_fails_closed(policy):
    d = evaluate(
        policy,
        ToolCall(
            "zqvex-files", "read_file", {"path": "https://docs.zqvex.test/srv/data"}
        ),
    )
    assert d == fail_closed("canon_error")


def test_host_in_ignores_url_path(policy):
    # host_in matches the host only; the path is not a matching input in v0.1 (documented).
    d = evaluate(
        policy,
        ToolCall("zqvex-web", "fetch", {"url": "https://docs.zqvex.test/../../admin"}),
    )
    assert d.effect == "allow"


# --- through the hook ---------------------------------------------------------------------------------


def test_out_of_scope_denies_through_hook(policy):
    stdin = json.dumps(
        {
            "hook_event_name": "PreToolUse",
            "tool_name": "mcp__zqvex-files__read_file",
            "tool_input": {"path": "C:" + BS + "srv" + BS + "data"},
            "mcp_server": {"name": "zqvex-files", "source": "user"},
        }
    ).encode()
    r = run_hook(stdin, policy)
    assert r.exit_code == 2
    hso = json.loads(r.stdout)["hookSpecificOutput"]
    assert hso["permissionDecision"] == "deny"
    assert hso["permissionDecisionReason"] == "_fail_closed: canon_error"
