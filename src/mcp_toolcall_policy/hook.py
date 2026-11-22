"""Claude Code PreToolUse adapter. Contract: docs/hook-contract.md; mapping: docs/spec-policy.md section 6.

Every failure path denies. Unexpected internal errors exit 2 with a fixed message and no stdout.
"""

from __future__ import annotations

import json
import unicodedata
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from mcp_toolcall_policy.decision_log import append_decision
from mcp_toolcall_policy.engine import (
    Decision,
    ToolCall,
    ToolNameError,
    default_deny,
    evaluate,
    fail_closed,
    resolve_tool_name,
)
from mcp_toolcall_policy.policy import Policy
from mcp_toolcall_policy.strict_json import (
    MAX_DEPTH,
    MAX_KEYS,
    InputError,
    parse_strict_json,
)

__all__ = [
    "INTERNAL_ERROR_MESSAGE",
    "MAX_DEPTH",
    "MAX_KEYS",
    "MAX_REASON_CHARS",
    "HookResult",
    "InputError",
    "Prepared",
    "decide",
    "format_reason",
    "parse_strict_json",
    "prepare",
    "run_hook",
]

MAX_REASON_CHARS = 500
INTERNAL_ERROR_MESSAGE = "mcp-toolcall-policy: internal error; call blocked\n"


@dataclass(frozen=True)
class HookResult:
    exit_code: int
    stdout: str
    stderr: str


@dataclass(frozen=True)
class Prepared:
    """Parsed and resolved hook input. `early` is set when the decision is made before evaluation."""

    early: Decision | None
    call: ToolCall | None
    args: Mapping[str, object] | None
    source: str | None


def prepare(stdin: bytes, policy: Policy) -> Prepared:
    """Parse, type-check, and resolve the hook input (spec sections 2 and 4)."""
    try:
        data = parse_strict_json(stdin, max_bytes=policy.settings.max_input_bytes)
    except InputError as e:
        return Prepared(fail_closed(e.code), None, None, None)
    if not isinstance(data, dict):
        return Prepared(fail_closed("input_unparseable"), None, None, None)
    if data.get("hook_event_name") != "PreToolUse":
        return Prepared(fail_closed("wrong_event"), None, None, None)
    tool_name = data.get("tool_name")
    tool_input = data.get("tool_input")
    mcp_server = data.get("mcp_server")
    if not isinstance(tool_name, str) or not isinstance(tool_input, dict):
        return Prepared(fail_closed("input_wrong_type"), None, None, None)
    structured: str | None = None
    source: str | None = None
    if "mcp_server" in data:
        if (
            not isinstance(mcp_server, dict)
            or not isinstance(mcp_server.get("name"), str)
            or not isinstance(mcp_server.get("source"), str)
        ):
            return Prepared(fail_closed("input_wrong_type"), None, tool_input, None)
        structured = mcp_server["name"]
        source = mcp_server["source"]
    try:
        resolved = resolve_tool_name(
            tool_name,
            declared_servers=policy.declared_servers,
            structured_name=structured,
        )
    except ToolNameError as e:
        return Prepared(fail_closed(e.code), None, tool_input, source)
    if resolved is None:
        return Prepared(default_deny("server_unresolved"), None, tool_input, source)
    server, tool = resolved
    return Prepared(None, ToolCall(server, tool, tool_input), tool_input, source)


def decide(stdin: bytes, policy: Policy) -> tuple[Decision, Prepared]:
    prep = prepare(stdin, policy)
    if prep.early is not None:
        return prep.early, prep
    assert prep.call is not None
    return evaluate(policy, prep.call), prep


def format_reason(rule_id: str, reason: str) -> str:
    """`<rule_id>: <reason>`, control/format characters removed, at most 500 characters."""
    text = f"{rule_id}: {reason}"
    text = "".join(c for c in text if unicodedata.category(c) not in ("Cc", "Cf"))
    return text[:MAX_REASON_CHARS]


def _output(decision: Decision, on_allow: str, extra_stderr: str = "") -> HookResult:
    reason = format_reason(decision.rule_id, decision.reason)
    if decision.effect == "allow" and on_allow == "passthrough":
        return HookResult(0, "", "")
    obj = {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision.effect,
            "permissionDecisionReason": reason,
        }
    }
    stdout = json.dumps(obj, ensure_ascii=True) + "\n"
    if decision.effect == "deny":
        return HookResult(
            2, stdout, f"mcp-toolcall-policy: deny: {reason}{extra_stderr}\n"
        )
    return HookResult(0, stdout, "")


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _run(
    stdin: bytes,
    policy: Policy | None,
    log_path: Path | None,
    now: Callable[[], datetime],
    policy_error: str | None,
) -> HookResult:
    if policy is None:
        decision = fail_closed(
            "policy_unavailable", "policy_" + (policy_error or "unknown")
        )
        prep = Prepared(decision, None, None, None)
        on_allow = "passthrough"
    else:
        decision, prep = decide(stdin, policy)
        on_allow = policy.settings.on_allow
    if log_path is not None:
        try:
            append_decision(
                log_path,
                decision=decision,
                server=prep.call.server if prep.call else None,
                tool=prep.call.tool if prep.call else None,
                args=prep.args,
                source=prep.source,
                now=now,
            )
        except (OSError, ValueError):
            decision = fail_closed("log_unavailable")
    extra = (
        f" (policy error: {policy_error})" if policy is None and policy_error else ""
    )
    return _output(decision, on_allow, extra)


def run_hook(
    stdin: bytes,
    policy: Policy | None,
    *,
    log_path: Path | None = None,
    now: Callable[[], datetime] | None = None,
    policy_error: str | None = None,
) -> HookResult:
    """Decide one PreToolUse call. `policy=None` means the policy failed to load (deny)."""
    try:
        return _run(stdin, policy, log_path, now or _utc_now, policy_error)
    except Exception:  # noqa: BLE001 - fail closed: an internal error must still block
        return HookResult(2, "", INTERNAL_ERROR_MESSAGE)
