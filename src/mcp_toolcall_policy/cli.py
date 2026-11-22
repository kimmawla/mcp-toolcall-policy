"""Command line. Spec: docs/spec-policy.md section 8.

stdout is reserved for the hook's JSON decision. Every other command reports on stderr. The CLI
reads only files named on its command line. Reports never print argument values or input keys.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import NoReturn

from mcp_toolcall_policy.policy import (
    DEFAULT_MAX_INPUT_BYTES,
    MAX_POLICY_BYTES,
    Policy,
    PolicyError,
    load_policy,
    policy_warnings,
    strict_yaml_load,
)

MAX_SCENARIO_BYTES = 1024 * 1024
MAX_LOG_BYTES = 256 * 1024 * 1024
_SCENARIO_ID_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_SAFE_SOURCE_RE = re.compile(r"[a-z0-9_-]{1,32}")


def _err(text: str) -> None:
    sys.stderr.write(text + "\n")


class _Parser(argparse.ArgumentParser):
    """argparse that never writes to stdout (help and usage go to stderr)."""

    def _print_message(self, message: str, file: object = None) -> None:
        if message:
            sys.stderr.write(message)

    def exit(self, status: int = 0, message: str | None = None) -> NoReturn:
        if message:
            sys.stderr.write(message)
        raise SystemExit(status)


class _VersionAction(argparse.Action):
    def __init__(
        self, option_strings: Sequence[str], dest: str, **kwargs: object
    ) -> None:
        super().__init__(option_strings, dest, nargs=0, help="print the version")

    def __call__(
        self, parser: argparse.ArgumentParser, *_a: object, **_k: object
    ) -> None:
        from importlib.metadata import version

        _err("mcp-toolcall-policy " + version("mcp-toolcall-policy"))
        raise SystemExit(0)


def _read_capped(path: Path, limit: int) -> bytes:
    with path.open("rb") as f:
        return f.read(limit + 1)


def _load_policy_file(path: Path) -> tuple[Policy | None, str | None]:
    try:
        data = _read_capped(path, MAX_POLICY_BYTES)
    except OSError:
        return None, "unreadable"
    try:
        return load_policy(data), None
    except PolicyError as e:
        return None, e.code


def _policy_error_text(path: Path) -> tuple[Policy | None, str]:
    try:
        data = _read_capped(path, MAX_POLICY_BYTES)
    except OSError:
        return None, "unreadable"
    try:
        return load_policy(data), ""
    except PolicyError as e:
        return None, e.code + (f" at {e.where}" if e.where else "")


def _read_stdin(limit: int) -> bytes:
    return sys.stdin.buffer.read(limit + 1)


# --- hook ---------------------------------------------------------------------------------------


def _cmd_hook(args: argparse.Namespace) -> int:
    from mcp_toolcall_policy.hook import INTERNAL_ERROR_MESSAGE, run_hook

    try:
        policy, error = _load_policy_file(Path(args.policy))
        limit = policy.settings.max_input_bytes if policy else DEFAULT_MAX_INPUT_BYTES
        stdin = _read_stdin(limit)
        result = run_hook(
            stdin,
            policy,
            log_path=Path(args.log) if args.log else None,
            policy_error=error,
        )
    # Fail closed on anything, incl. KeyboardInterrupt: any exit code but 2 would not block.
    except BaseException:  # noqa: BLE001
        sys.stderr.write(INTERNAL_ERROR_MESSAGE)
        return 2
    if result.stdout:
        sys.stdout.write(result.stdout)
        sys.stdout.flush()
    if result.stderr:
        sys.stderr.write(result.stderr)
    return result.exit_code


# --- validate -----------------------------------------------------------------------------------


def _cmd_validate(args: argparse.Namespace) -> int:
    policy, error = _policy_error_text(Path(args.file))
    if policy is None:
        _err(f"invalid: {error}")
        return 1
    warnings = policy_warnings(policy)
    for w in warnings:
        _err(f"warning: {w.code} rule={w.rule_id}")
    _err(f"ok: {len(policy.rules)} rules, {len(warnings)} warnings")
    return 1 if (args.strict and warnings) else 0


# --- test (scenarios) ---------------------------------------------------------------------------


class _ScenarioError(ValueError):
    pass


_SCEN_KEYS = {"id", "tool_name", "mcp_server", "tool_input", "expect"}
_EXPECT_KEYS = {"decision", "rule_id"}


def _load_scenarios(path: Path) -> list[dict[str, object]]:
    try:
        data = strict_yaml_load(
            _read_capped(path, MAX_SCENARIO_BYTES), max_bytes=MAX_SCENARIO_BYTES
        )
    except OSError:
        raise _ScenarioError("unreadable") from None
    except PolicyError as e:
        raise _ScenarioError(e.code) from None
    if not isinstance(data, dict) or set(data) != {"version", "scenarios"}:
        raise _ScenarioError("bad_header")
    if data["version"] != 1 or type(data["version"]) is not int:
        raise _ScenarioError("bad_version")
    items = data["scenarios"]
    if not isinstance(items, list):
        raise _ScenarioError("bad_type")
    seen: set[str] = set()
    for i, s in enumerate(items):
        where = f"scenarios[{i}]"
        if not isinstance(s, dict) or not set(s) <= _SCEN_KEYS:
            raise _ScenarioError(f"unknown_key at {where}")
        if not {"id", "tool_name", "tool_input", "expect"} <= set(s):
            raise _ScenarioError(f"missing_key at {where}")
        sid = s["id"]
        if (
            not isinstance(sid, str)
            or not _SCENARIO_ID_RE.fullmatch(sid)
            or sid in seen
        ):
            raise _ScenarioError(f"bad_id at {where}")
        seen.add(sid)
        exp = s["expect"]
        if (
            not isinstance(exp, dict)
            or not set(exp) <= _EXPECT_KEYS
            or exp.get("decision") not in ("allow", "deny", "ask")
            or not isinstance(exp.get("rule_id", ""), str)
        ):
            raise _ScenarioError(f"bad_expect at {where}")
    return items


def _scenario_stdin(s: dict[str, object]) -> bytes:
    env: dict[str, object] = {
        "session_id": "scenario",
        "hook_event_name": "PreToolUse",
        "tool_name": s["tool_name"],
        "tool_input": s["tool_input"],
        "tool_use_id": "scenario",
    }
    if "mcp_server" in s:
        env["mcp_server"] = s["mcp_server"]
    try:
        return json.dumps(env, ensure_ascii=True, allow_nan=False).encode("ascii")
    except (TypeError, ValueError):
        raise _ScenarioError("not_json") from None


def _cmd_test(args: argparse.Namespace) -> int:
    from mcp_toolcall_policy.hook import decide

    policy, error = _policy_error_text(Path(args.policy))
    if policy is None:
        _err(f"invalid policy: {error}")
        return 1
    passed = failed = 0
    reported: set[str] = set()
    for file in args.scenarios:
        try:
            items = _load_scenarios(Path(file))
            for s in items:
                decision, _ = decide(_scenario_stdin(s), policy)
                reported.add(decision.rule_id)
                exp = s["expect"]
                assert isinstance(exp, dict)
                ok = decision.effect == exp["decision"] and (
                    "rule_id" not in exp or decision.rule_id == exp["rule_id"]
                )
                if ok:
                    passed += 1
                else:
                    failed += 1
                    want = f"{exp['decision']} {exp.get('rule_id', '*')}"
                    _err(
                        f"FAIL {s['id']}: expected {want}, got {decision.effect} {decision.rule_id}"
                    )
        except _ScenarioError as e:
            _err(f"scenario error: {file}: {e}")
            return 1
    uncovered = [r.id for r in policy.rules if r.id not in reported]
    _err(f"{passed} passed, {failed} failed")
    _err("uncovered: " + (", ".join(uncovered) if uncovered else "none"))
    if failed or (args.require_coverage and uncovered):
        return 1
    return 0


# --- explain / check ----------------------------------------------------------------------------


def _decide_from_stdin(args: argparse.Namespace):  # type: ignore[no-untyped-def]
    from mcp_toolcall_policy.engine import evaluate_with_trace
    from mcp_toolcall_policy.hook import prepare

    policy, error = _policy_error_text(Path(args.policy))
    if policy is None:
        return None, error, None, []
    prep = prepare(_read_stdin(policy.settings.max_input_bytes), policy)
    if prep.early is not None:
        return prep.early, "", prep, []
    assert prep.call is not None
    decision, traces = evaluate_with_trace(policy, prep.call)
    return decision, "", prep, traces


def _cmd_explain(args: argparse.Namespace) -> int:
    from mcp_toolcall_policy.hook import format_reason

    decision, error, prep, traces = _decide_from_stdin(args)
    if decision is None:
        _err(f"invalid policy: {error}")
        return 1
    _err(f"decision: {decision.effect} {decision.rule_id}")
    _err("reason: " + format_reason(decision.rule_id, decision.reason))
    _err(f"detail: {decision.detail}")
    if prep.call is not None:
        _err(f"resolved: server={prep.call.server} tool={prep.call.tool}")
    if prep.source is not None:
        src = prep.source if _SAFE_SOURCE_RE.fullmatch(prep.source) else "(not shown)"
        _err(f"source: {src} (logged only, not matched)")
    if prep.early is not None:
        _err("rules: not evaluated (decided while checking the input)")
        return 0
    if not traces:
        _err("rules: no candidate rule for this server and tool")
    for t in traces:
        state = "matched" if t.matched else "not matched"
        _err(f"rule {t.rule_id} ({t.effect}): {state}")
        for p in t.predicates:
            _err(f"  {p.arg} {p.op}: {p.result}")
        if not t.extra_keys_ok:
            _err("  extra_keys: input has keys this rule does not name")
    return 0


_CHECK_EXIT = {"allow": 0, "ask": 3, "deny": 2}


def _cmd_check(args: argparse.Namespace) -> int:
    from mcp_toolcall_policy.hook import format_reason

    decision, error, _, _ = _decide_from_stdin(args)
    if decision is None:
        _err(f"deny _fail_closed: policy_unavailable ({error})")
        return 2
    _err(f"{decision.effect} " + format_reason(decision.rule_id, decision.reason))
    return _CHECK_EXIT[decision.effect]


# --- log-verify ---------------------------------------------------------------------------------


def _cmd_log_verify(args: argparse.Namespace) -> int:
    from mcp_toolcall_policy.decision_log import verify_log

    try:
        raw = _read_capped(Path(args.file), MAX_LOG_BYTES)
    except OSError:
        _err("bad: unreadable")
        return 1
    if len(raw) > MAX_LOG_BYTES:
        _err("bad: too_large")
        return 1
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        _err("bad: first_bad=0 reason=bad_json")
        return 1
    head = args.expected_head
    if head is not None and not re.fullmatch(r"[0-9a-f]{64}", head):
        _err("bad: --expected-head must be 64 lowercase hex characters")
        return 1
    res = verify_log(text, expected_head=head)
    if not res.ok:
        _err(
            f"bad: records={res.records} first_bad={res.first_bad} reason={res.reason}"
        )
        return 1
    last = ""
    if res.records:
        last = json.loads(text.rstrip("\n").rsplit("\n", 1)[-1])["hash"]
    _err(f"ok: records={res.records} head={last or '-'}")
    return 0


# --- main ---------------------------------------------------------------------------------------


def _build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="mcp-toolcall-policy",
        description="Execution-free policy decisions for MCP tool calls.",
    )
    parser.add_argument("--version", action=_VersionAction)
    sub = parser.add_subparsers(dest="command", required=True, parser_class=_Parser)

    p = sub.add_parser("hook", help="Claude Code PreToolUse hook (stdin -> stdout)")
    p.add_argument("--policy", required=True)
    p.add_argument("--log")
    p.set_defaults(func=_cmd_hook)

    p = sub.add_parser("validate", help="validate a policy and report warnings")
    p.add_argument("file")
    p.add_argument("--strict", action="store_true", help="treat warnings as errors")
    p.set_defaults(func=_cmd_validate)

    p = sub.add_parser("test", help="run scenario files against a policy")
    p.add_argument("--policy", required=True)
    p.add_argument("--require-coverage", action="store_true")
    p.add_argument("scenarios", nargs="+")
    p.set_defaults(func=_cmd_test)

    p = sub.add_parser("explain", help="trace a decision for a hook input on stdin")
    p.add_argument("--policy", required=True)
    p.set_defaults(func=_cmd_explain)

    p = sub.add_parser(
        "check", help="decide a hook input on stdin; exit 0 allow, 3 ask, 2 deny"
    )
    p.add_argument("--policy", required=True)
    p.set_defaults(func=_cmd_check)

    p = sub.add_parser("log-verify", help="verify a decision log's hash chain")
    p.add_argument("file")
    p.add_argument("--expected-head")
    p.set_defaults(func=_cmd_log_verify)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    try:
        args = _build_parser().parse_args(argv)
    except SystemExit as e:
        if e.code == 0:  # --version and --help
            return 0
        raise
    return int(args.func(args))
