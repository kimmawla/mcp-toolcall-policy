"""Policy model, strict YAML loading, validation, and warnings. Spec: docs/spec-policy.md section 1.

Policy text is hostile input. Errors carry a fixed `code` and an optional structural location
(`where`, e.g. "rules[2].when[0]"); they never echo policy text.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from functools import cached_property
from typing import Literal, cast

import yaml
from yaml.nodes import MappingNode, Node

from mcp_toolcall_policy.canonicalize import is_canonical_host, is_canonical_path

Effect = Literal["allow", "deny", "ask"]
Canon = Literal["text", "path", "host"]
Operator = Literal["equals", "in", "glob", "path_under", "host_in", "max_len"]
ExtraKeys = Literal["deny", "allow"]
OnAllow = Literal["passthrough", "grant"]

MAX_POLICY_BYTES = 256 * 1024
DEFAULT_MAX_INPUT_BYTES = 1024 * 1024
MAX_MAX_INPUT_BYTES = 8 * 1024 * 1024
MAX_SAFE_INT = 2**53 - 1

OPERATORS: tuple[Operator, ...] = (
    "equals",
    "in",
    "glob",
    "path_under",
    "host_in",
    "max_len",
)
_CANON_OPS = frozenset({"equals", "in", "glob"})

_ID_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_SERVER_RE = re.compile(r"[A-Za-z0-9_-]{1,128}")
_TOOL_RE = re.compile(r"[A-Za-z0-9_.-]{1,128}")
_TOP_KEYS = frozenset({"version", "settings", "rules"})
_RULE_KEYS = frozenset(
    {"id", "effect", "server", "tool", "when", "extra_keys", "reason"}
)
_RULE_REQUIRED = ("id", "effect", "server", "tool", "reason")
_SETTING_KEYS = frozenset({"on_allow", "home", "max_input_bytes"})


class PolicyError(ValueError):
    """Policy failed to load. `code` is one of the fixed codes in spec section 1.4."""

    def __init__(self, code: str, where: str | None = None) -> None:
        super().__init__(code if where is None else f"{code} at {where}")
        self.code = code
        self.where = where


@dataclass(frozen=True)
class Predicate:
    arg: str
    op: Operator
    value: object
    canon: Canon = "text"


@dataclass(frozen=True)
class Rule:
    id: str
    effect: Effect
    server: str
    tool: str
    reason: str
    when: tuple[Predicate, ...] = ()
    extra_keys: ExtraKeys = "deny"


@dataclass(frozen=True)
class Settings:
    on_allow: OnAllow = "passthrough"
    home: str | None = None
    max_input_bytes: int = DEFAULT_MAX_INPUT_BYTES


@dataclass(frozen=True)
class Policy:
    version: int
    settings: Settings
    rules: tuple[Rule, ...]

    @cached_property
    def declared_servers(self) -> frozenset[str]:
        """Distinct non-wildcard server names, used for tool-name resolution (spec 2.2)."""
        return frozenset(r.server for r in self.rules if r.server != "*")


@dataclass(frozen=True)
class PolicyWarning:
    code: str
    rule_id: str


# --- strict YAML -----------------------------------------------------------------------------------

_MERGE_TAG = "tag:yaml.org,2002:merge"


class _StrictLoader(yaml.SafeLoader):
    """SafeLoader with YAML 1.1 surprises removed (spec 1.4) and duplicate-key detection."""

    def construct_mapping(self, node: Node, deep: bool = False) -> dict[object, object]:
        if not isinstance(node, MappingNode):
            raise PolicyError("yaml_syntax")
        seen: set[object] = set()
        for key_node, _ in node.value:
            if key_node.tag == _MERGE_TAG:
                raise PolicyError("yaml_alias")
            key = self.construct_object(key_node, deep=True)
            try:
                marker = (type(key), key)
                if marker in seen:
                    raise PolicyError("duplicate_key")
                seen.add(marker)
            except TypeError:
                raise PolicyError("bad_type") from None
        return cast("dict[object, object]", super().construct_mapping(node, deep=deep))


def _install_resolvers() -> None:
    dropped = {
        "tag:yaml.org,2002:bool",
        "tag:yaml.org,2002:int",
        "tag:yaml.org,2002:timestamp",
    }
    base = yaml.SafeLoader.yaml_implicit_resolvers
    _StrictLoader.yaml_implicit_resolvers = {
        first: [(tag, rx) for tag, rx in entries if tag not in dropped]
        for first, entries in base.items()
    }
    _StrictLoader.add_implicit_resolver(
        "tag:yaml.org,2002:bool",
        re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$"),
        list("tTfF"),
    )
    _StrictLoader.add_implicit_resolver(
        "tag:yaml.org,2002:int",
        re.compile(r"^-?(?:0|[1-9][0-9]*)$"),
        list("-0123456789"),
    )


_install_resolvers()


def _scan_events(text: str) -> None:
    """Reject anchors, aliases, tags, %TAG directives, and multiple documents before construction."""
    loader = yaml.SafeLoader(text)
    try:
        docs = 0
        while loader.check_event():
            ev = loader.get_event()  # type: ignore[no-untyped-call]
            if isinstance(ev, yaml.AliasEvent):
                raise PolicyError("yaml_alias")
            if isinstance(ev, yaml.DocumentStartEvent):
                docs += 1
                if docs > 1:
                    raise PolicyError("multi_document")
                tags = ev.tags or {}
                if any(h not in ("!", "!!") for h in tags):
                    raise PolicyError("yaml_tag")
            if isinstance(
                ev, (yaml.ScalarEvent, yaml.SequenceStartEvent, yaml.MappingStartEvent)
            ):
                if ev.anchor is not None:
                    raise PolicyError("yaml_alias")
                if ev.tag is not None:
                    raise PolicyError("yaml_tag")
    finally:
        loader.dispose()


def strict_yaml_load(text: str | bytes, *, max_bytes: int = MAX_POLICY_BYTES) -> object:
    """Size cap, UTF-8, then strict YAML. Raises PolicyError. Shared by policy and scenario files."""
    if isinstance(text, bytes):
        if len(text) > max_bytes:
            raise PolicyError("too_large")
        try:
            text = text.decode("utf-8")
        except UnicodeDecodeError:
            raise PolicyError("yaml_syntax") from None
    else:
        try:
            size = len(text.encode("utf-8"))
        except UnicodeEncodeError:
            raise PolicyError("yaml_syntax") from None
        if size > max_bytes:
            raise PolicyError("too_large")
    try:
        _scan_events(text)
        loader = _StrictLoader(text)
        try:
            return loader.get_single_data()
        finally:
            loader.dispose()
    except yaml.YAMLError:
        raise PolicyError("yaml_syntax") from None
    except RecursionError:
        raise PolicyError("yaml_syntax") from None


# --- schema ------------------------------------------------------------------------------------------


def _is_int(v: object) -> bool:
    return type(v) is int


def _clean_text(v: str) -> bool:
    return all(unicodedata.category(c) not in ("Cc", "Cf") for c in v)


def _check_keys(
    obj: Mapping[object, object], allowed: frozenset[str], where: str
) -> None:
    for k in obj:
        if not isinstance(k, str) or k not in allowed:
            raise PolicyError("unknown_key", where)


def _parse_settings(raw: object) -> Settings:
    if not isinstance(raw, dict):
        raise PolicyError("bad_type", "settings")
    _check_keys(raw, _SETTING_KEYS, "settings")
    on_allow = raw.get("on_allow", "passthrough")
    if on_allow not in ("passthrough", "grant") or not isinstance(on_allow, str):
        raise PolicyError("bad_setting", "settings.on_allow")
    home = raw.get("home")
    if home is not None and (not isinstance(home, str) or not is_canonical_path(home)):
        raise PolicyError("bad_setting", "settings.home")
    mib = raw.get("max_input_bytes", DEFAULT_MAX_INPUT_BYTES)
    if not _is_int(mib) or not 1 <= mib <= MAX_MAX_INPUT_BYTES:
        raise PolicyError("bad_setting", "settings.max_input_bytes")
    return Settings(on_allow=cast(OnAllow, on_allow), home=home, max_input_bytes=mib)


def _check_glob(value: object, where: str) -> None:
    if not isinstance(value, str) or not value or len(value) > 256:
        raise PolicyError("bad_value", where)
    if any(c in value for c in "[]\\") or "\x00" in value or not _clean_text(value):
        raise PolicyError("bad_value", where)
    if value.count("*") > 8 or "***" in value:
        raise PolicyError("bad_value", where)
    if "://" in value:
        # URL path matching is out of scope (spec 4.1): refuse rather than match raw URL text.
        raise PolicyError("bad_value", where)
    if unicodedata.normalize("NFC", value) != value:
        raise PolicyError("non_canonical_value", where)


def _check_scalar(value: object, canon: Canon, where: str) -> None:
    """A single equals/in value."""
    if isinstance(value, bool):
        if canon != "text":
            raise PolicyError("bad_value", where)
        return
    if _is_int(value):
        assert isinstance(value, int)
        if canon != "text" or not -MAX_SAFE_INT <= value <= MAX_SAFE_INT:
            raise PolicyError("bad_value", where)
        return
    if not isinstance(value, str):
        raise PolicyError("bad_value", where)
    if canon == "text":
        if "\x00" in value or unicodedata.normalize("NFC", value) != value:
            raise PolicyError("non_canonical_value", where)
    elif canon == "path":
        if not is_canonical_path(value):
            raise PolicyError("non_canonical_value", where)
    elif value.startswith("*.") or not is_canonical_host(value):
        raise PolicyError("non_canonical_value", where)


def _parse_predicate(raw: object, where: str) -> Predicate:
    if not isinstance(raw, dict):
        raise PolicyError("bad_type", where)
    ops = []
    for k in raw:
        if k in ("arg", "canon"):
            continue
        if k not in OPERATORS:
            raise PolicyError("unsupported_op", where)
        ops.append(k)
    if not ops:
        raise PolicyError("unsupported_op", where)
    if len(ops) > 1:
        raise PolicyError("multiple_ops", where)
    op = cast(Operator, ops[0])
    if "arg" not in raw:
        raise PolicyError("missing_key", where)
    arg = raw["arg"]
    if not isinstance(arg, str):
        raise PolicyError("bad_type", where)
    if not 1 <= len(arg) <= 128 or not _clean_text(arg):
        raise PolicyError("bad_value", where)
    if unicodedata.normalize("NFC", arg) != arg:
        raise PolicyError("non_canonical_value", where)

    canon: Canon
    if "canon" in raw:
        c = raw["canon"]
        if (
            op not in _CANON_OPS
            or c not in ("text", "path", "host")
            or not isinstance(c, str)
        ):
            raise PolicyError("bad_value", where)
        canon = cast(Canon, c)
    else:
        canon = "path" if op == "path_under" else "host" if op == "host_in" else "text"

    value = raw[op]
    if "canon" in raw and op in ("equals", "in"):
        items = value if isinstance(value, list) else [value]
        if any(not isinstance(v, str) for v in items):
            raise PolicyError("bad_value", where)
    out: object
    if op == "equals":
        if isinstance(value, (list, dict)) or value is None or isinstance(value, float):
            raise PolicyError("bad_value", where)
        _check_scalar(value, canon, where)
        out = value
    elif op == "in":
        if not isinstance(value, list) or not 1 <= len(value) <= 256:
            raise PolicyError("bad_value", where)
        if not (
            all(isinstance(v, str) for v in value) or all(_is_int(v) for v in value)
        ):
            raise PolicyError("bad_value", where)
        for v in value:
            _check_scalar(v, canon, where)
        out = tuple(value)
    elif op == "glob":
        _check_glob(value, where)
        out = value
    elif op == "path_under":
        if not isinstance(value, list) or not 1 <= len(value) <= 64:
            raise PolicyError("bad_value", where)
        for v in value:
            if not isinstance(v, str):
                raise PolicyError("bad_value", where)
            if not is_canonical_path(v):
                raise PolicyError("non_canonical_value", where)
        out = tuple(value)
    elif op == "host_in":
        if not isinstance(value, list) or not 1 <= len(value) <= 256:
            raise PolicyError("bad_value", where)
        for v in value:
            if not isinstance(v, str):
                raise PolicyError("bad_value", where)
            if not is_canonical_host(v):
                raise PolicyError("non_canonical_value", where)
        out = tuple(value)
    else:  # max_len
        if not _is_int(value) or not 1 <= value <= MAX_SAFE_INT:
            raise PolicyError("bad_value", where)
        out = value
    return Predicate(arg=arg, op=op, value=out, canon=canon)


def _parse_rule(raw: object, where: str) -> Rule:
    if not isinstance(raw, dict):
        raise PolicyError("bad_type", where)
    _check_keys(raw, _RULE_KEYS, where)
    for k in _RULE_REQUIRED:
        if k not in raw:
            raise PolicyError("missing_key", where)
    rid = raw["id"]
    if not isinstance(rid, str):
        raise PolicyError("bad_id", where)
    if rid.startswith("_"):
        raise PolicyError("reserved_rule_id", where)
    if not _ID_RE.fullmatch(rid):
        raise PolicyError("bad_id", where)
    effect = raw["effect"]
    if not isinstance(effect, str) or effect not in ("allow", "deny", "ask"):
        raise PolicyError("bad_effect", where)
    server = raw["server"]
    if not isinstance(server, str) or not (
        server == "*" or (_SERVER_RE.fullmatch(server) and "__" not in server)
    ):
        raise PolicyError("bad_name", where)
    tool = raw["tool"]
    if not isinstance(tool, str) or not (tool == "*" or _TOOL_RE.fullmatch(tool)):
        raise PolicyError("bad_name", where)
    when_raw = raw.get("when", [])
    if when_raw is None:
        when_raw = []
    if not isinstance(when_raw, list):
        raise PolicyError("bad_type", where)
    when = tuple(
        _parse_predicate(p, f"{where}.when[{i}]") for i, p in enumerate(when_raw)
    )
    if "extra_keys" in raw:
        if effect == "deny":
            raise PolicyError("extra_keys_on_deny", where)
        extra = raw["extra_keys"]
        if not isinstance(extra, str) or extra not in ("deny", "allow"):
            raise PolicyError("bad_value", where)
    else:
        extra = "deny"
    reason = raw["reason"]
    if (
        not isinstance(reason, str)
        or not 1 <= len(reason) <= 200
        or not _clean_text(reason)
    ):
        raise PolicyError("bad_value", where)
    return Rule(
        id=rid,
        effect=cast(Effect, effect),
        server=server,
        tool=tool,
        reason=reason,
        when=when,
        extra_keys=cast(ExtraKeys, extra),
    )


def load_policy(text: str | bytes) -> Policy:
    """Parse and validate policy text. Raises PolicyError with a fixed code."""
    data = strict_yaml_load(text)
    if not isinstance(data, dict):
        raise PolicyError("not_mapping")
    _check_keys(data, _TOP_KEYS, "top")
    for k in ("version", "rules"):
        if k not in data:
            raise PolicyError("missing_key", "top")
    version = data["version"]
    if not _is_int(version) or version != 1:
        raise PolicyError("bad_version", "version")
    settings = _parse_settings(data["settings"]) if "settings" in data else Settings()
    rules_raw = data["rules"]
    if not isinstance(rules_raw, list):
        raise PolicyError("bad_type", "rules")
    rules = tuple(_parse_rule(r, f"rules[{i}]") for i, r in enumerate(rules_raw))
    seen: set[str] = set()
    for i, r in enumerate(rules):
        if r.id in seen:
            raise PolicyError("duplicate_rule_id", f"rules[{i}]")
        seen.add(r.id)
    return Policy(version=1, settings=settings, rules=rules)


# --- warnings (spec 1.5) -----------------------------------------------------------------------------

_RANK = {"allow": 0, "ask": 1, "deny": 2}


def _typed(value: object) -> object:
    """Make True and 1 distinct when comparing predicate values."""
    if isinstance(value, tuple):
        return tuple(_typed(v) for v in value)
    return (type(value).__name__, value)


def _pred_key(p: Predicate) -> tuple[object, ...]:
    return (p.arg, p.op, p.canon, _typed(p.value))


def _covers(a: Rule, b: Rule) -> bool:
    """True if `a` matches every call `b` matches (conservative, syntactic)."""
    if a.server != "*" and a.server != b.server:
        return False
    if a.tool != "*" and a.tool != b.tool:
        return False
    if not {_pred_key(p) for p in a.when} <= {_pred_key(p) for p in b.when}:
        return False
    if a.effect == "deny" or a.extra_keys == "allow":
        return True
    return b.extra_keys == "deny" and {p.arg for p in a.when} >= {p.arg for p in b.when}


def policy_warnings(policy: Policy) -> list[PolicyWarning]:
    """Warnings for `validate`, in rule order. Never reports a rule that can decide."""
    out: list[PolicyWarning] = []
    rules = policy.rules
    for j, b in enumerate(rules):
        if b.effect == "allow" and (b.server == "*" or b.tool == "*") and not b.when:
            out.append(PolicyWarning("allow_wildcard_unconditional", b.id))
        if any(a.effect == b.effect and _covers(a, b) for a in rules[:j]):
            out.append(PolicyWarning("shadowed_rule", b.id))
        if b.effect != "deny" and any(
            _RANK[a.effect] > _RANK[b.effect] and _covers(a, b) for a in rules
        ):
            out.append(PolicyWarning("unreachable_rule", b.id))
    return out
