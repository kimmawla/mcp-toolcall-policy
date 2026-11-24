"""Authoring MCP server: three paste-only tools over the mcp-toolcall-policy engine.

The tools take pasted text, never file paths. They read no files, open no network connections,
write nothing, and run nothing. They report what the engine would decide; they enforce nothing.
Responses never contain argument values or input keys (spec-policy.md sections 3 and 8).
"""

from __future__ import annotations

import logging
import sys
from importlib.metadata import PackageNotFoundError, version
from typing import TYPE_CHECKING, Any, Final

from mcp_toolcall_policy.engine import (
    Decision,
    RuleTrace,
    evaluate_with_trace,
    fail_closed,
)
from mcp_toolcall_policy.hook import Prepared, prepare
from mcp_toolcall_policy.policy import (
    MAX_MAX_INPUT_BYTES,
    MAX_POLICY_BYTES,
    Policy,
    PolicyError,
    load_policy,
    policy_warnings,
)

if TYPE_CHECKING:
    from fastmcp import FastMCP

logger = logging.getLogger(__name__)

# Same caps as the CLI. A str longer than the byte cap in characters is over it in bytes too, so
# these are checked before any encoding; the engine then checks the exact byte size.
MAX_POLICY_CHARS: Final = MAX_POLICY_BYTES
MAX_HOOK_INPUT_CHARS: Final = MAX_MAX_INPUT_BYTES

NOT_A_VERDICT: Final = (
    "'allow' means a rule in this policy permits the call. It is not a safety verdict."
)
NOT_ENFORCING: Final = (
    "This server only evaluates pasted text. It does not enforce anything on other tools; "
    "enforcement is the Claude Code PreToolUse hook in the mcp-toolcall-policy package."
)
NOTES: Final = (NOT_A_VERDICT, NOT_ENFORCING)

INSTRUCTIONS: Final = (
    "mcp-toolcall-policy-mcp helps write and test mcp-toolcall-policy policies. Paste a policy "
    "(YAML) and, for evaluate_policy or explain_decision, a Claude Code PreToolUse hook input "
    "(JSON). Use lint_policy first when writing a policy, evaluate_policy to check one call, and "
    "explain_decision to see why a rule did or did not match.\n"
    + "\n".join(NOTES)
    + "\nResponses never repeat argument values or input keys. Any input that cannot be parsed "
    "or checked is reported as deny with rule id _fail_closed and a fixed code."
)

_INVALID_ARGUMENTS: Final = "Invalid arguments: every parameter is a string of pasted text. See the tool's input schema."

_READ_ONLY_LOCAL: Final = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}


def package_version() -> str:
    """This package's version from its metadata. FastMCP would report its own instead."""
    try:
        return version("mcp-toolcall-policy-mcp")
    except PackageNotFoundError:
        return "0+unknown"


# --- shared steps -----------------------------------------------------------------------------------


def _load(policy_yaml: object) -> tuple[Policy | None, PolicyError | None]:
    if not isinstance(policy_yaml, str):
        return None, PolicyError("bad_type")
    if len(policy_yaml) > MAX_POLICY_CHARS:
        return None, PolicyError("too_large")
    try:
        return load_policy(policy_yaml), None
    except PolicyError as e:
        return None, e


def _prepare(policy: Policy, hook_input_json: object) -> Prepared:
    if not isinstance(hook_input_json, str):
        return Prepared(fail_closed("input_wrong_type"), None, None, None)
    if len(hook_input_json) > MAX_HOOK_INPUT_CHARS:
        return Prepared(fail_closed("input_too_large"), None, None, None)
    try:
        data = hook_input_json.encode("utf-8")
    except UnicodeEncodeError:
        return Prepared(fail_closed("input_bad_string"), None, None, None)
    return prepare(data, policy)


def _decide(
    policy_yaml: object, hook_input_json: object
) -> tuple[Decision, str | None, Prepared | None, list[RuleTrace]]:
    """Decision, policy error code, prepared input, and rule traces. Never raises."""
    try:
        policy, err = _load(policy_yaml)
        if policy is None:
            code = err.code if err is not None else "unknown"
            return fail_closed("policy_unavailable", "policy_" + code), code, None, []
        prep = _prepare(policy, hook_input_json)
        if prep.early is not None:
            return prep.early, None, prep, []
        if prep.call is None:
            return fail_closed("internal_error"), None, None, []
        decision, traces = evaluate_with_trace(policy, prep.call)
        return decision, None, prep, traces
    except Exception:  # noqa: BLE001 - fail closed; never echo exception text
        logger.warning("internal error while deciding (details withheld)")
        return fail_closed("internal_error"), None, None, []


def _summary(decision: Decision, policy_error: str | None) -> dict[str, Any]:
    return {
        "decision": decision.effect,
        "rule_id": decision.rule_id,
        "reason": decision.reason,
        "hook_exit_code": 2 if decision.effect == "deny" else 0,
        "policy_error": policy_error,
    }


# --- tools -------------------------------------------------------------------------------------------


def evaluate_policy(policy_yaml: str, hook_input_json: str) -> dict[str, Any]:
    """Decide one tool call against a pasted policy, as the PreToolUse hook would.

    Use this to check what a policy decides for a sample call while writing or testing it.
    Paste the policy YAML and a Claude Code PreToolUse hook input as JSON text. Returns the
    decision (allow, deny, or ask), the rule id, the reason, and the hook's exit code. Use
    explain_decision instead to see why each rule did or did not match, and lint_policy to check
    a policy without a call. This tool does not enforce anything on other tools, and "allow" is
    not a safety verdict. Responses never contain argument values or input keys.
    """
    decision, policy_error, _, _ = _decide(policy_yaml, hook_input_json)
    return {**_summary(decision, policy_error), "notes": list(NOTES)}


def explain_decision(policy_yaml: str, hook_input_json: str) -> dict[str, Any]:
    """Explain a decision: the result of every candidate rule and predicate for one call.

    Use this when a pasted policy decides a sample call differently than expected. Paste the
    policy YAML and a Claude Code PreToolUse hook input as JSON text. Returns the decision plus a
    trace per candidate rule (matched or not, each predicate's result, whether extra input keys
    blocked an allow/ask rule). Use evaluate_policy when only the decision is needed. This tool
    does not enforce anything on other tools, and "allow" is not a safety verdict. The trace
    names policy args and operators only, never argument values or input keys.
    """
    decision, policy_error, prep, traces = _decide(policy_yaml, hook_input_json)
    resolved = None
    if prep is not None and prep.call is not None:
        resolved = {"server": prep.call.server, "tool": prep.call.tool}
    rules = [
        {
            "rule_id": t.rule_id,
            "effect": t.effect,
            "matched": t.matched,
            "extra_keys_ok": t.extra_keys_ok,
            "predicates": [
                {"arg": p.arg, "op": p.op, "result": p.result} for p in t.predicates
            ],
        }
        for t in traces
    ]
    return {
        **_summary(decision, policy_error),
        "detail": decision.detail,
        "resolved": resolved,
        "rules_evaluated": prep is not None
        and prep.early is None
        and resolved is not None,
        "rules": rules,
        "notes": list(NOTES),
    }


def lint_policy(policy_yaml: str) -> dict[str, Any]:
    """Validate a pasted policy and list its warnings, like `mcp-toolcall-policy validate`.

    Use this first when writing or changing a policy. Paste the policy YAML. Returns whether it
    is valid, its rule count, errors (a fixed code and a structural location such as
    rules[2].when[0]), and warnings (a fixed code and the rule id): wildcard allow rules with no
    conditions, and shadowed or unreachable rules. Use evaluate_policy or explain_decision to
    test a policy against a sample call. This tool does not enforce anything on other tools.
    Responses never repeat policy text other than rule ids.
    """
    try:
        policy, err = _load(policy_yaml)
        if policy is None:
            code = err.code if err is not None else "unknown"
            where = err.where if err is not None else None
            errors = [{"code": code, "where": where}]
            return _lint(False, None, errors, [])
        warnings = [
            {"code": w.code, "rule_id": w.rule_id} for w in policy_warnings(policy)
        ]
        return _lint(True, len(policy.rules), [], warnings)
    except Exception:  # noqa: BLE001 - fail closed; never echo exception text
        logger.warning("internal error while linting (details withheld)")
        return _lint(False, None, [{"code": "internal_error", "where": None}], [])


def _lint(
    valid: bool,
    rule_count: int | None,
    errors: list[dict[str, Any]],
    warnings: list[dict[str, Any]],
) -> dict[str, Any]:
    return {
        "valid": valid,
        "rule_count": rule_count,
        "errors": errors,
        "warnings": warnings,
        "notes": list(NOTES),
    }


# --- server -------------------------------------------------------------------------------------------


def build_server() -> FastMCP:
    """The FastMCP server with the three tools. fastmcp is imported only here and in main()."""
    from fastmcp import FastMCP
    from fastmcp.exceptions import ToolError, ValidationError
    from fastmcp.server.middleware import Middleware

    class _ShortValidationErrors(Middleware):
        """Schema failures carry pydantic's text, which quotes the input. Replace it."""

        async def on_call_tool(self, context, call_next):  # type: ignore[no-untyped-def]
            try:
                return await call_next(context)
            except ValidationError:
                raise ToolError(_INVALID_ARGUMENTS) from None

    mcp = FastMCP(
        "mcp-toolcall-policy-mcp",
        instructions=INSTRUCTIONS,
        version=package_version(),
        middleware=[_ShortValidationErrors()],
        mask_error_details=True,
    )
    for fn in (evaluate_policy, explain_decision, lint_policy):
        mcp.tool(fn, annotations=_READ_ONLY_LOCAL)
    return mcp


def main() -> None:
    """Run the server over stdio. Logs go to stderr; stdout is the protocol."""
    logging.basicConfig(
        level=logging.WARNING,
        stream=sys.stderr,
        format="%(levelname)s %(name)s: %(message)s",
    )
    build_server().run(transport="stdio", show_banner=False)
