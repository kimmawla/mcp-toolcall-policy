"""Decision engine: default deny, deny-overrides, ask. Spec: docs/spec-policy.md sections 2-3.

Deterministic and pure: no I/O, no network, no regular expressions built from policy text.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass, field
from functools import lru_cache
from typing import cast

from mcp_toolcall_policy.canonicalize import (
    CanonError,
    canonical_host,
    canonical_path,
    canonical_text,
)
from mcp_toolcall_policy.policy import Effect, Policy, Predicate, Rule

FAIL_CLOSED_RULE_ID = "_fail_closed"
DEFAULT_RULE_ID = "_default"
NO_RULE_MATCHED = "no_rule_matched"

_REMAINDER_RE = re.compile(r"[A-Za-z0-9_.-]{1,300}")
_SERVER_RE = re.compile(r"[A-Za-z0-9_-]{1,128}")
_TOOL_RE = re.compile(r"[A-Za-z0-9_.-]{1,128}")


class ToolNameError(ValueError):
    """tool_name cannot be resolved safely. `code`: not_mcp_tool, bad_name, ambiguous_name."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class ToolCall:
    server: str
    tool: str
    args: Mapping[str, object]


@dataclass(frozen=True)
class Decision:
    effect: Effect
    rule_id: str
    reason: str
    # Log-only context: fixed codes, rule ids, policy arg names. Never argument values.
    detail: str = field(default="", compare=False)


def fail_closed(code: str, detail: str = "") -> Decision:
    return Decision("deny", FAIL_CLOSED_RULE_ID, code, detail or code)


def default_deny(detail: str = "") -> Decision:
    return Decision("deny", DEFAULT_RULE_ID, NO_RULE_MATCHED, detail or NO_RULE_MATCHED)


# --- tool names (spec 2) -------------------------------------------------------------------------


def resolve_tool_name(
    name: str,
    *,
    declared_servers: Collection[str],
    structured_name: str | None = None,
) -> tuple[str, str] | None:
    """Resolve `mcp__<server>__<tool>` without splitting on "__" (spec 2.2).

    Returns (server, tool), or None when no server can be resolved (default deny).
    Raises ToolNameError for names that must fail closed.
    """
    if not name.startswith("mcp__"):
        raise ToolNameError("not_mcp_tool")
    rest = name[5:]
    if not _REMAINDER_RE.fullmatch(rest):
        raise ToolNameError("bad_name")
    if structured_name is not None and _SERVER_RE.fullmatch(structured_name):
        prefix = structured_name + "__"
        tool = rest[len(prefix) :]
        if not rest.startswith(prefix) or not _TOOL_RE.fullmatch(tool):
            raise ToolNameError("bad_name")
        return structured_name, tool
    matches = []
    for server in sorted(declared_servers):
        prefix = server + "__"
        if rest.startswith(prefix) and _TOOL_RE.fullmatch(rest[len(prefix) :]):
            matches.append((server, rest[len(prefix) :]))
    if len(matches) > 1:
        raise ToolNameError("ambiguous_name")
    return matches[0] if matches else None


# --- glob (spec 5.4): bitset state machine, linear in the subject ---------------------------------


@dataclass(frozen=True)
class _Glob:
    n: int
    lit: Mapping[str, int]
    q: int
    star: int
    dstar: int

    def match(self, s: str) -> bool:
        any_star = self.star | self.dstar

        def closure(x: int) -> int:
            while True:
                y = x | ((x & any_star) << 1)
                if y == x:
                    return x
                x = y

        state = closure(1)
        for c in s:
            if c == "/":
                step = state & self.lit.get(c, 0)
                stay = state & self.dstar
            else:
                step = state & (self.lit.get(c, 0) | self.q)
                stay = state & any_star
            state = closure((step << 1) | stay)
            if not state:
                return False
        return bool(state & (1 << self.n))


@lru_cache(maxsize=1024)
def compile_glob(pattern: str) -> _Glob:
    lit: dict[str, int] = {}
    q = star = dstar = 0
    i = pos = 0
    while i < len(pattern):
        c = pattern[i]
        bit = 1 << pos
        if c == "*":
            if i + 1 < len(pattern) and pattern[i + 1] == "*":
                dstar |= bit
                i += 2
            else:
                star |= bit
                i += 1
        elif c == "?":
            q |= bit
            i += 1
        else:
            lit[c] = lit.get(c, 0) | bit
            i += 1
        pos += 1
    return _Glob(n=pos, lit=lit, q=q, star=star, dstar=dstar)


# --- predicates ------------------------------------------------------------------------------------


class _PredicateError(Exception):
    def __init__(self, code: str, sub: str) -> None:
        super().__init__(code)
        self.code = code
        self.sub = sub


def json_type(v: object) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "boolean"
    if isinstance(v, int):
        return "integer"
    if isinstance(v, float):
        return "float"
    if isinstance(v, str):
        return "string"
    if isinstance(v, (list, tuple)):
        return "array"
    if isinstance(v, Mapping):
        return "object"
    return "other"


def _require_str(v: object) -> str:
    if isinstance(v, str):
        return v
    if isinstance(v, (Mapping, list, tuple)):
        raise _PredicateError("type_mismatch", "nested_unsupported")
    raise _PredicateError("type_mismatch", "type=" + json_type(v))


def _forms(v: str, canon: str, home: str | None) -> tuple[str, ...]:
    try:
        if canon == "path":
            pf = canonical_path(v, home=home)
            return (
                (pf.literal,) if pf.literal == pf.decoded else (pf.literal, pf.decoded)
            )
        if canon == "host":
            return (canonical_host(v),)
        return (canonical_text(v),)
    except CanonError as e:
        raise _PredicateError("canon_error", e.code) from None


def _under(path: str, roots: tuple[str, ...]) -> bool:
    return any(r == "/" or path == r or path.startswith(r + "/") for r in roots)


def _host_in(host: str, entries: tuple[str, ...]) -> bool:
    for e in entries:
        if e.startswith("*."):
            if host.endswith(e[1:]) and host != e[2:]:
                return True
        elif host == e:
            return True
    return False


def _eval_predicate(
    p: Predicate, args: Mapping[str, object], effect: Effect, home: str | None
) -> bool | None:
    """True/False, or None if the argument is missing (false). Raises _PredicateError."""
    if p.arg not in args:
        return None
    v = args[p.arg]
    test: Callable[[str], bool]
    if p.op in ("equals", "in"):
        # Validation guarantees: equals -> one str/int/bool; in -> non-empty tuple of one type.
        allowed: tuple[object, ...] = (
            (p.value,) if p.op == "equals" else cast(tuple[object, ...], p.value)
        )
        sample = allowed[0]
        if isinstance(sample, bool) or type(sample) is int:
            if isinstance(v, (Mapping, list, tuple)):
                raise _PredicateError("type_mismatch", "nested_unsupported")
            if type(v) is not type(sample):
                raise _PredicateError("type_mismatch", "type=" + json_type(v))
            return v in allowed
        forms = _forms(_require_str(v), p.canon, home)
        test = allowed.__contains__
    elif p.op == "glob":
        forms = _forms(_require_str(v), p.canon, home)
        test = compile_glob(cast(str, p.value)).match
    elif p.op == "path_under":
        forms = _forms(_require_str(v), "path", home)
        roots = cast(tuple[str, ...], p.value)
        test = lambda x: _under(x, roots)
    elif p.op == "host_in":
        forms = _forms(_require_str(v), "host", home)
        entries = cast(tuple[str, ...], p.value)
        test = lambda x: _host_in(x, entries)
    else:  # max_len
        forms = _forms(_require_str(v), "text", home)
        limit = cast(int, p.value)
        test = lambda x: len(x) <= limit
    results = [bool(test(f)) for f in forms]
    # Two path interpretations: allow/ask need both, deny needs either (spec 5.2 step 7).
    return any(results) if effect == "deny" else all(results)


# --- evaluation ------------------------------------------------------------------------------------


@dataclass(frozen=True)
class PredicateTrace:
    arg: str
    op: str
    result: str  # holds | false | missing | error:<code>:<sub>


@dataclass(frozen=True)
class RuleTrace:
    rule_id: str
    effect: Effect
    predicates: tuple[PredicateTrace, ...]
    extra_keys_ok: bool
    matched: bool


def _fold(s: str) -> str:
    return unicodedata.normalize("NFKC", unicodedata.normalize("NFKC", s).casefold())


def _candidates(policy: Policy, call: ToolCall) -> list[Rule]:
    return [
        r
        for r in policy.rules
        if (r.server == "*" or r.server == call.server)
        and (r.tool == "*" or r.tool == call.tool)
    ]


def evaluate_with_trace(
    policy: Policy, call: ToolCall
) -> tuple[Decision, list[RuleTrace]]:
    """Decide a call and return the per-rule trace (used by `explain`)."""
    args = call.args
    if not isinstance(args, Mapping) or any(not isinstance(k, str) for k in args):
        return fail_closed("input_wrong_type"), []
    candidates = _candidates(policy, call)

    # Confusable keys (spec 3 step 4).
    conditioned = {p.arg for r in candidates for p in r.when}
    if conditioned:
        folded = {_fold(a): a for a in sorted(conditioned)}
        for k in args:
            if k not in conditioned and _fold(k) in folded:
                return fail_closed(
                    "ambiguous_key", "arg=" + folded[_fold(k)] + " ambiguous_key"
                ), []

    traces: list[RuleTrace] = []
    first_error: tuple[str, str] | None = None
    matched: list[Rule] = []
    home = policy.settings.home
    keys = set(args)
    for r in candidates:
        ok = True
        ptraces = []
        for p in r.when:
            try:
                res = _eval_predicate(p, args, r.effect, home)
            except _PredicateError as e:
                ok = False
                ptraces.append(PredicateTrace(p.arg, p.op, f"error:{e.code}:{e.sub}"))
                if first_error is None:
                    first_error = (
                        e.code,
                        f"rule={r.id} arg={p.arg} op={p.op} {e.code}:{e.sub}",
                    )
                continue
            if res is None:
                ok = False
                ptraces.append(PredicateTrace(p.arg, p.op, "missing"))
            else:
                ok = ok and res
                ptraces.append(PredicateTrace(p.arg, p.op, "holds" if res else "false"))
        extra_ok = (
            r.effect == "deny"
            or r.extra_keys == "allow"
            or keys <= {p.arg for p in r.when}
        )
        is_match = ok and extra_ok and first_error is None
        if ok and extra_ok:
            matched.append(r)
        traces.append(RuleTrace(r.id, r.effect, tuple(ptraces), extra_ok, is_match))

    if first_error is not None:
        return fail_closed(*first_error), traces
    for effect in ("deny", "ask", "allow"):
        for r in matched:
            if r.effect == effect:
                return Decision(r.effect, r.id, r.reason, f"rule={r.id}"), traces
    return default_deny(f"candidates={len(candidates)}"), traces


def evaluate(policy: Policy, call: ToolCall) -> Decision:
    """Decide a call. Never raises for bad arguments: fails closed with a Decision."""
    return evaluate_with_trace(policy, call)[0]
