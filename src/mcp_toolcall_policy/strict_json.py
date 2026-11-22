"""Strict JSON for hostile input. Spec: docs/spec-policy.md section 4.

Size cap first, then UTF-8, then a non-recursive depth pre-scan, then parsing with duplicate-key,
number, and key checks, then a walk for lone surrogates and string length.
"""

from __future__ import annotations

import json
import math
import re
import unicodedata
from typing import NoReturn

MAX_DEPTH = 32
MAX_KEYS = 1024
MAX_STRING_CHARS = 131072
MAX_KEY_CHARS = 1024
MAX_SAFE_INT = 2**53 - 1
_MAX_INT_DIGITS = len(str(MAX_SAFE_INT))

# Strings (with escapes) or a single bracket. Used only to count nesting outside strings.
_TOKEN_RE = re.compile(r'"(?:[^"\\]|\\.)*"|[\[\]{}]', re.DOTALL)


class InputError(ValueError):
    """Input rejected before evaluation. `code` is an input_* code from spec section 4."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _fail(code: str) -> NoReturn:
    raise InputError(code)


def _check_depth(text: str, max_depth: int) -> None:
    if text.count("[") + text.count("{") <= max_depth:
        return
    depth = 0
    for m in _TOKEN_RE.finditer(text):
        tok = m.group()
        if tok in ("[", "{"):
            depth += 1
            if depth > max_depth:
                _fail("input_too_complex")
        elif tok in ("]", "}"):
            depth -= 1


def _has_lone_surrogate(s: str) -> bool:
    try:
        s.encode("utf-8")
    except UnicodeEncodeError:
        return True
    return False


def _parse_int(s: str) -> int:
    if len(s.lstrip("-")) > _MAX_INT_DIGITS:
        _fail("input_bad_number")
    v = int(s)
    if not -MAX_SAFE_INT <= v <= MAX_SAFE_INT:
        _fail("input_bad_number")
    return v


def _parse_float(s: str) -> float:
    v = float(s)
    if not math.isfinite(v):
        _fail("input_bad_number")
    return v


def _parse_constant(_s: str) -> NoReturn:
    _fail("input_bad_number")


def _make_pairs_hook(max_keys: int):  # type: ignore[no-untyped-def]
    def hook(pairs: list[tuple[str, object]]) -> dict[str, object]:
        if len(pairs) > max_keys:
            _fail("input_too_complex")
        out: dict[str, object] = {}
        nfc_seen: set[str] = set()
        for k, v in pairs:
            if len(k) > MAX_KEY_CHARS:
                _fail("input_too_complex")
            if _has_lone_surrogate(k):
                _fail("input_bad_string")
            if k in out:
                _fail("input_duplicate_key")
            nk = unicodedata.normalize("NFC", k)
            if nk in nfc_seen:
                _fail("input_duplicate_key")
            nfc_seen.add(nk)
            out[k] = v
        return out

    return hook


def _walk_strings(root: object) -> None:
    stack = [root]
    while stack:
        v = stack.pop()
        if isinstance(v, str):
            if len(v) > MAX_STRING_CHARS:
                _fail("input_too_complex")
            if _has_lone_surrogate(v):
                _fail("input_bad_string")
        elif isinstance(v, dict):
            stack.extend(v.values())
        elif isinstance(v, list):
            stack.extend(v)


def parse_strict_json(
    data: bytes, *, max_bytes: int, max_depth: int = MAX_DEPTH, max_keys: int = MAX_KEYS
) -> object:
    """Strict JSON: size cap first, then duplicate keys, bad numbers, lone surrogates, depth.

    Raises InputError. Does not require an object at the top level (callers check).
    """
    if len(data) > max_bytes:
        _fail("input_too_large")
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        _fail("input_unparseable")
    _check_depth(text, max_depth)
    try:
        value = json.loads(
            text,
            object_pairs_hook=_make_pairs_hook(max_keys),
            parse_int=_parse_int,
            parse_float=_parse_float,
            parse_constant=_parse_constant,
        )
    except InputError:
        raise
    except RecursionError:
        _fail("input_too_complex")
    except (ValueError, TypeError):
        _fail("input_unparseable")
    _walk_strings(value)
    return value
