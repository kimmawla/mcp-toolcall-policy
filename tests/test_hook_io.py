"""Hook I/O golden tests against docs/hook-contract.md and spec-policy.md section 6."""

import json
from pathlib import Path

import pytest

from mcp_toolcall_policy.hook import MAX_REASON_CHARS, run_hook
from mcp_toolcall_policy.policy import load_policy

FIX = Path(__file__).parent / "fixtures" / "hook"
DECISIONS = {"allow", "deny", "ask"}


def policy(on_allow="passthrough"):
    text = (FIX / "policy.yaml").read_text()
    return load_policy(
        text.replace(
            "settings: {home: /home/zqvex}",
            f"settings: {{home: /home/zqvex, on_allow: {on_allow}}}",
        )
    )


def stdin(name):
    return (FIX / name).read_bytes()


def golden(name):
    return json.loads((FIX / name).read_text())


def assert_single_json_object(stdout: str):
    # Contract: exactly one JSON object, nothing around it but a trailing newline.
    assert stdout.endswith("\n")
    assert stdout.count("\n") == 1
    assert stdout.lstrip().startswith("{") and stdout.rstrip().endswith("}")
    obj = json.loads(stdout)
    assert set(obj) == {"hookSpecificOutput"}
    hso = obj["hookSpecificOutput"]
    assert set(hso) == {
        "hookEventName",
        "permissionDecision",
        "permissionDecisionReason",
    }
    assert hso["permissionDecision"] in DECISIONS
    return obj


@pytest.mark.parametrize(
    ("on_allow", "inp", "exp", "code"),
    [
        ("grant", "input_read.json", "expected_allow_grant.json", 0),
        ("passthrough", "input_write.json", "expected_ask.json", 0),
        ("grant", "input_write.json", "expected_ask.json", 0),
        ("passthrough", "input_delete.json", "expected_deny.json", 2),
        ("grant", "input_delete.json", "expected_deny.json", 2),
        ("passthrough", "input_unmatched.json", "expected_deny_default.json", 2),
    ],
)
def test_golden(on_allow, inp, exp, code):
    r = run_hook(stdin(inp), policy(on_allow))
    assert r.exit_code == code
    assert assert_single_json_object(r.stdout) == golden(exp)


def test_allow_passthrough_prints_nothing():
    r = run_hook(stdin("input_read.json"), policy("passthrough"))
    assert r.exit_code == 0
    assert r.stdout == ""


def test_deny_reason_also_on_stderr():
    r = run_hook(stdin("input_delete.json"), policy())
    assert "no-delete: Deletes are never permitted." in r.stderr


def test_allow_and_ask_write_nothing_to_stderr():
    for name, mode in (
        ("input_read.json", "grant"),
        ("input_write.json", "passthrough"),
    ):
        assert run_hook(stdin(name), policy(mode)).stderr == ""


def test_never_emits_input_rewrites_or_continue():
    for name in ("input_read.json", "input_write.json", "input_delete.json"):
        out = run_hook(stdin(name), policy("grant")).stdout
        for forbidden in (
            "updatedInput",
            "additionalContext",
            "continue",
            "defer",
            '"decision"',
        ):
            assert forbidden not in out


def test_unknown_input_fields_are_ignored():
    data = json.loads(stdin("input_read.json"))
    data["zqvex_future_field"] = {"x": [1, 2]}
    r = run_hook(json.dumps(data).encode(), policy("grant"))
    assert assert_single_json_object(r.stdout) == golden("expected_allow_grant.json")


def test_output_is_ascii_json():
    r = run_hook(stdin("input_delete.json"), policy())
    r.stdout.encode("ascii")


def test_reason_sanitized_and_capped():
    long_reason = "x" * 199
    text = (
        (FIX / "policy.yaml")
        .read_text()
        .replace("Deletes are never permitted.", long_reason)
    )
    r = run_hook(stdin("input_delete.json"), load_policy(text))
    reason = json.loads(r.stdout)["hookSpecificOutput"]["permissionDecisionReason"]
    assert reason == "no-delete: " + long_reason
    assert len(reason) <= MAX_REASON_CHARS


def test_reason_never_echoes_arguments():
    data = json.loads(stdin("input_unmatched.json"))
    data["tool_input"]["path"] = "/etc/zqvex-marker-should-not-echo"
    r = run_hook(json.dumps(data).encode(), policy())
    assert "zqvex-marker-should-not-echo" not in r.stdout
    assert "zqvex-marker-should-not-echo" not in r.stderr


def test_mcp_server_wrong_type_fails_closed():
    data = json.loads(stdin("input_read.json"))
    data["mcp_server"] = {"name": 7, "source": "project"}
    r = run_hook(json.dumps(data).encode(), policy("grant"))
    assert r.exit_code == 2
    assert (
        json.loads(r.stdout)["hookSpecificOutput"]["permissionDecisionReason"]
        == "_fail_closed: input_wrong_type"
    )


# --- reason formatting (decision: rule id first, <= 500 chars, no argument values) ---------------


def test_format_reason_caps_and_keeps_rule_id_first():
    from mcp_toolcall_policy.hook import format_reason

    out = format_reason("zqvex-rule", "x" * 1000)
    assert out.startswith("zqvex-rule: ")
    assert len(out) == MAX_REASON_CHARS


def test_format_reason_strips_control_and_format_chars():
    from mcp_toolcall_policy.hook import format_reason

    out = format_reason(
        "r", "a" + chr(0x1B) + "b" + chr(0x202E) + "c" + chr(0x0A) + "d"
    )
    assert out == "r: abcd"


def test_internal_error_exits_2_with_fixed_message(monkeypatch):
    import mcp_toolcall_policy.hook as hook_mod

    def boom(*_a, **_k):
        raise RuntimeError("zqvex-marker-internal")

    monkeypatch.setattr(hook_mod, "evaluate", boom)
    r = run_hook(stdin("input_read.json"), policy("grant"))
    assert r.exit_code == 2
    assert r.stdout == ""
    assert "zqvex-marker-internal" not in r.stderr
    assert r.stderr == hook_mod.INTERNAL_ERROR_MESSAGE


def test_structured_name_resolves_server_with_double_underscore_tool():
    # mcp_server.name splits the name; a declared-server lookup would also work here.
    data = json.loads(stdin("input_read.json"))
    data["tool_name"] = "mcp__zqvex-files__read_file"
    r = run_hook(json.dumps(data).encode(), policy("grant"))
    assert r.exit_code == 0


def test_plugin_server_resolved_by_declared_segment():
    text = (
        (FIX / "policy.yaml")
        .read_text()
        .replace(
            "server: zqvex-files\n    tool: read_file",
            "server: plugin_zqvex-kit_files\n    tool: read_file",
        )
    )
    data = json.loads(stdin("input_read.json"))
    data["tool_name"] = "mcp__plugin_zqvex-kit_files__read_file"
    data["mcp_server"] = {"name": "plugin:zqvex-kit:files", "source": "plugin"}
    r = run_hook(
        json.dumps(data).encode(),
        load_policy(
            text.replace("{home: /home/zqvex}", "{home: /home/zqvex, on_allow: grant}")
        ),
    )
    assert r.exit_code == 0
    assert json.loads(r.stdout)["hookSpecificOutput"]["permissionDecision"] == "allow"


def test_source_is_not_matched():
    # Same call, different sources: identical decision (source is log-only in v0.1).
    outs = set()
    for source in ("project", "user", "plugin", "sdk", "zqvex-unknown"):
        data = json.loads(stdin("input_read.json"))
        data["mcp_server"]["source"] = source
        outs.add(run_hook(json.dumps(data).encode(), policy("grant")).stdout)
    assert len(outs) == 1


def test_hook_logs_decision(tmp_path):
    from mcp_toolcall_policy.decision_log import verify_log

    log = tmp_path / "d.jsonl"
    for name in ("input_read.json", "input_write.json", "input_delete.json"):
        run_hook(stdin(name), policy(), log_path=log)
    assert verify_log(log.read_text()).records == 3
    first = json.loads(log.read_text().splitlines()[0])
    assert first["source"] == "project"
    assert first["arg_keys"] == ["path"]
    assert "README.md" not in log.read_text()
