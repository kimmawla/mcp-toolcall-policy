"""CLI commands (spec-policy.md section 8). Only `hook` writes to stdout."""

import io
import json
import sys
from pathlib import Path

import pytest

from mcp_toolcall_policy.cli import main
from mcp_toolcall_policy.decision_log import append_decision
from mcp_toolcall_policy.engine import Decision

FIX = Path(__file__).parent / "fixtures"
POLICY = FIX / "hook" / "policy.yaml"
SCENARIOS = FIX / "cli" / "scenarios.yaml"


@pytest.fixture
def run(monkeypatch, capsys):
    def _run(argv, stdin=b""):
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(stdin)))
        code = main([str(a) for a in argv])
        out, err = capsys.readouterr()
        return code, out, err

    return _run


def hook_input(name):
    return (FIX / "hook" / name).read_bytes()


# --- hook ----------------------------------------------------------------------------------------


def test_hook_deny(run):
    code, out, err = run(["hook", "--policy", POLICY], hook_input("input_delete.json"))
    assert code == 2
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "no-delete" in err


def test_hook_allow_passthrough(run):
    code, out, err = run(["hook", "--policy", POLICY], hook_input("input_read.json"))
    assert (code, out, err) == (0, "", "")


def test_hook_missing_policy_fails_closed(run, tmp_path):
    code, out, _ = run(
        ["hook", "--policy", tmp_path / "missing.yaml"], hook_input("input_read.json")
    )
    assert code == 2
    reason = json.loads(out)["hookSpecificOutput"]["permissionDecisionReason"]
    assert reason == "_fail_closed: policy_unavailable"


def test_hook_invalid_policy_fails_closed(run, tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("version: 1\nrules: [\n")
    code, out, err = run(["hook", "--policy", bad], hook_input("input_read.json"))
    assert code == 2
    assert "policy_unavailable" in out
    assert "yaml_syntax" in err


def test_hook_oversized_policy_fails_closed(run, tmp_path):
    big = tmp_path / "big.yaml"
    big.write_text("version: 1\nrules: []\n#" + "x" * (256 * 1024))
    code, out, _ = run(["hook", "--policy", big], hook_input("input_read.json"))
    assert code == 2 and "policy_unavailable" in out


def test_hook_writes_log(run, tmp_path):
    log = tmp_path / "d.jsonl"
    run(["hook", "--policy", POLICY, "--log", log], hook_input("input_read.json"))
    code, _, _ = run(["log-verify", log])
    assert code == 0


def test_hook_has_no_log_args_flag(run):
    # Raw argument values are never logged (CLAUDE.md hard rule); argparse rejects the flag.
    with pytest.raises(SystemExit) as exc:
        run(["hook", "--policy", POLICY, "--log-args"])
    assert exc.value.code != 0


# --- validate -----------------------------------------------------------------------------------


def test_validate_ok(run):
    code, out, err = run(["validate", POLICY])
    assert code == 0 and out == ""
    assert "ok" in err


def test_validate_error_code(run, tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("version: 1\nrules: []\nzqvex-marker: 1\n")
    code, out, err = run(["validate", bad])
    assert code == 1 and out == ""
    assert "unknown_key" in err and "zqvex-marker" not in err


WARN_POLICY = """\
version: 1
rules:
  - {id: everything, effect: allow, server: "*", tool: "*", extra_keys: allow, reason: r}
"""


def test_validate_warning_and_strict(run, tmp_path):
    p = tmp_path / "w.yaml"
    p.write_text(WARN_POLICY)
    code, _, err = run(["validate", p])
    assert code == 0 and "allow_wildcard_unconditional" in err and "everything" in err
    code, _, err = run(["validate", "--strict", p])
    assert code == 1


@pytest.mark.parametrize(
    ("server", "tool", "when"),
    [
        ('"*"', "read_file", ""),
        ("zqvex-files", '"*"', ""),
        ("zqvex-files", '"*"', ", when: []"),
    ],
    ids=["wildcard-server", "wildcard-tool", "wildcard-tool-empty-when"],
)
def test_validate_emits_wildcard_warning(run, tmp_path, server, tool, when):
    # The warning path must actually fire: one warning, reported by code and rule id.
    p = tmp_path / "w.yaml"
    p.write_text(
        "version: 1\nrules:\n"
        f"  - {{id: wide, effect: allow, server: {server}, tool: {tool}{when}, reason: r}}\n"
    )
    code, out, err = run(["validate", p])
    assert (code, out) == (0, "")
    assert "warning: allow_wildcard_unconditional rule=wide" in err
    assert "1 rules, 1 warnings" in err
    code, _, _ = run(["validate", "--strict", p])
    assert code == 1


# --- test (scenarios) -----------------------------------------------------------------------------


def test_scenarios_pass_and_coverage(run):
    code, out, err = run(["test", "--policy", POLICY, SCENARIOS])
    assert code == 0 and out == ""
    assert "4 passed, 0 failed" in err
    assert "uncovered: none" in err


def test_scenarios_failure_reported_without_values(run, tmp_path):
    s = tmp_path / "s.yaml"
    s.write_text(
        SCENARIOS.read_text()
        .replace("{decision: allow, rule_id: read-project}", "{decision: deny}")
        .replace("README.md", "zqvex-marker.md")
    )
    code, _, err = run(["test", "--policy", POLICY, s])
    assert code == 1
    assert "1 failed" in err and "read-inside" in err
    assert "zqvex-marker" not in err


def test_scenarios_require_coverage(run, tmp_path):
    s = tmp_path / "s.yaml"
    text = SCENARIOS.read_text()
    s.write_text(text[: text.index("  - id: write-prompt")])
    code, _, err = run(["test", "--policy", POLICY, "--require-coverage", s])
    assert code == 1
    assert "write-ask" in err and "no-delete" in err


def test_scenarios_bad_file_is_usage_error(run, tmp_path):
    s = tmp_path / "s.yaml"
    s.write_text("version: 1\nscenarios: [{id: x}]\n")
    code, _, err = run(["test", "--policy", POLICY, s])
    assert code == 1 and "scenario" in err


# --- explain / check -------------------------------------------------------------------------------


def test_explain_trace(run):
    code, out, err = run(
        ["explain", "--policy", POLICY], hook_input("input_write.json")
    )
    assert code == 0 and out == ""
    assert "decision: ask write-ask" in err
    assert "write-ask" in err and "path_under" in err and "holds" in err
    assert "notes.md" not in err and "hello" not in err


def test_explain_fail_closed(run):
    data = json.loads(hook_input("input_read.json"))
    data["tool_input"] = {"path": ["/home/zqvex/project/a"]}
    code, _, err = run(["explain", "--policy", POLICY], json.dumps(data).encode())
    assert code == 0
    assert "_fail_closed" in err and "type_mismatch" in err


@pytest.mark.parametrize(
    ("name", "expected"),
    [("input_read.json", 0), ("input_write.json", 3), ("input_delete.json", 2)],
)
def test_check_exit_codes(run, name, expected):
    code, out, _ = run(["check", "--policy", POLICY], hook_input(name))
    assert code == expected and out == ""


# --- log-verify ----------------------------------------------------------------------------------


def _clock():
    from datetime import UTC, datetime

    return datetime(2026, 1, 1, tzinfo=UTC)


def test_log_verify(run, tmp_path):
    log = tmp_path / "d.jsonl"
    rec = None
    for _ in range(3):
        rec = append_decision(
            log,
            decision=Decision("deny", "_default", "no_rule_matched"),
            server=None,
            tool=None,
            args=None,
            now=_clock,
        )
    code, out, err = run(["log-verify", log])
    assert code == 0 and out == "" and "records=3" in err
    code, _, _ = run(["log-verify", log, "--expected-head", rec.hash])
    assert code == 0
    code, _, err = run(["log-verify", log, "--expected-head", "0" * 64])
    assert code == 1 and "bad_hash" in err
    log.write_text(log.read_text().replace('"deny"', '"allow"', 1))
    code, _, err = run(["log-verify", log])
    assert code == 1 and "first_bad=0" in err


def test_version(run):
    code, out, err = run(["--version"])
    assert code == 0 and out == ""
    from importlib.metadata import version

    assert version("mcp-toolcall-policy") in err
