"""Hash-chained JSONL decision log. Tamper-evident, not tamper-proof. Spec: docs/spec-policy.md section 7.

Raw argument values are never written. There is no option to write them.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

from mcp_toolcall_policy.strict_json import InputError, parse_strict_json

if TYPE_CHECKING:
    from mcp_toolcall_policy.engine import Decision

GENESIS_PREV = "0" * 64
MAX_DETAIL_CHARS = 300
MAX_LOGGED_KEYS = 64
_MAX_LINE_BYTES = 1 << 20

_SAFE_KEY_RE = re.compile(r"[A-Za-z0-9_.-]{1,64}")
_SAFE_SOURCE_RE = re.compile(r"[a-z0-9_-]{1,32}")
_HEX64_RE = re.compile(r"[0-9a-f]{64}")
_TS_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z")
FIELDS = frozenset(
    {
        "v",
        "seq",
        "ts",
        "server",
        "tool",
        "source",
        "decision",
        "rule_id",
        "reason",
        "detail",
        "arg_keys",
        "arg_keys_omitted",
        "args_sha256",
        "prev",
        "hash",
    }
)


class LogCorruptError(OSError):
    """The existing log's last line is not a valid record, so the chain cannot be continued."""


@dataclass(frozen=True)
class LogRecord:
    v: int
    seq: int
    ts: str
    server: str | None
    tool: str | None
    decision: str
    rule_id: str
    reason: str
    args_sha256: str | None
    prev: str
    hash: str
    source: str | None = None
    detail: str | None = None
    arg_keys: tuple[str, ...] | None = None
    arg_keys_omitted: int = 0


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    records: int
    first_bad: int | None = None
    reason: str | None = None


def _canon(obj: object) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def args_digest(args: Mapping[str, object] | None) -> str | None:
    """SHA-256 hex of canonical JSON (sorted keys, compact, ASCII), or None."""
    if args is None:
        return None
    return hashlib.sha256(_canon(dict(args))).hexdigest()


def _arg_keys(args: Mapping[str, object] | None) -> tuple[tuple[str, ...] | None, int]:
    if args is None:
        return None, 0
    safe = sorted(k for k in args if isinstance(k, str) and _SAFE_KEY_RE.fullmatch(k))
    kept = tuple(safe[:MAX_LOGGED_KEYS])
    return kept, len(args) - len(kept)


def _format_ts(dt: datetime) -> str:
    dt = dt.astimezone(UTC)
    base = dt.strftime("%Y-%m-%dT%H:%M:%S")
    return base + (f".{dt.microsecond:06d}Z" if dt.microsecond else "Z")


def _schema_ok(obj: object) -> bool:
    if not isinstance(obj, dict) or set(obj) != FIELDS:
        return False

    def is_int(v: object) -> bool:
        return type(v) is int

    def opt_str(v: object) -> bool:
        return v is None or isinstance(v, str)

    keys = obj["arg_keys"]
    return (
        obj["v"] == 1
        and is_int(obj["v"])
        and is_int(obj["seq"])
        and obj["seq"] >= 0
        and isinstance(obj["ts"], str)
        and bool(_TS_RE.fullmatch(obj["ts"]))
        and opt_str(obj["server"])
        and opt_str(obj["tool"])
        and opt_str(obj["source"])
        and obj["decision"] in ("allow", "deny", "ask")
        and isinstance(obj["rule_id"], str)
        and isinstance(obj["reason"], str)
        and opt_str(obj["detail"])
        and (
            keys is None
            or (isinstance(keys, list) and all(isinstance(k, str) for k in keys))
        )
        and is_int(obj["arg_keys_omitted"])
        and obj["arg_keys_omitted"] >= 0
        and (
            obj["args_sha256"] is None
            or bool(_HEX64_RE.fullmatch(str(obj["args_sha256"])))
        )
        and isinstance(obj["prev"], str)
        and bool(_HEX64_RE.fullmatch(obj["prev"]))
        and isinstance(obj["hash"], str)
        and bool(_HEX64_RE.fullmatch(obj["hash"]))
    )


def _record_hash(obj: Mapping[str, object]) -> str:
    return hashlib.sha256(
        _canon({k: v for k, v in obj.items() if k != "hash"})
    ).hexdigest()


def _read_last_line(fd: int) -> bytes | None:
    size = os.lseek(fd, 0, os.SEEK_END)
    if size == 0:
        return None
    os.lseek(fd, size - 1, os.SEEK_SET)
    if os.read(fd, 1) != b"\n":
        raise LogCorruptError("log_no_trailing_newline")
    # buf always holds bytes [start, size - 1): everything before the final newline.
    buf = b""
    start = size - 1
    while start > 0:
        step = min(65536, start)
        start -= step
        os.lseek(fd, start, os.SEEK_SET)
        buf = os.read(fd, step) + buf
        nl = buf.rfind(b"\n")
        if nl != -1:
            return buf[nl + 1 :]
        if len(buf) > _MAX_LINE_BYTES:
            raise LogCorruptError("log_line_too_long")
    return buf


def append_decision(
    path: Path,
    *,
    decision: Decision,
    server: str | None,
    tool: str | None,
    args: Mapping[str, object] | None,
    now: Callable[[], datetime],
    source: str | None = None,
) -> LogRecord:
    """Append one record under an exclusive lock. Raises OSError on failure."""
    flags = os.O_RDWR | os.O_CREAT | os.O_APPEND | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            last = _read_last_line(fd)
            if last is None:
                seq, prev = 0, GENESIS_PREV
            else:
                try:
                    obj = parse_strict_json(last, max_bytes=_MAX_LINE_BYTES)
                except InputError:
                    raise LogCorruptError("log_tail_unparseable") from None
                if not _schema_ok(obj):
                    raise LogCorruptError("log_tail_bad_schema")
                assert isinstance(obj, dict)
                seq, prev = obj["seq"] + 1, obj["hash"]
            keys, omitted = _arg_keys(args)
            detail = decision.detail[:MAX_DETAIL_CHARS] if decision.detail else None
            safe_source = (
                source if source and _SAFE_SOURCE_RE.fullmatch(source) else None
            )
            body: dict[str, object] = {
                "v": 1,
                "seq": seq,
                "ts": _format_ts(now()),
                "server": server,
                "tool": tool,
                "source": safe_source,
                "decision": decision.effect,
                "rule_id": decision.rule_id,
                "reason": decision.reason,
                "detail": detail,
                "arg_keys": list(keys) if keys is not None else None,
                "arg_keys_omitted": omitted,
                "args_sha256": args_digest(args),
                "prev": prev,
            }
            digest = _record_hash(body)
            line = _canon({**body, "hash": digest}) + b"\n"
            written = os.write(fd, line)
            if written != len(line):
                raise OSError("short write")
            os.fsync(fd)
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)
    return LogRecord(
        v=1,
        seq=seq,
        ts=str(body["ts"]),
        server=server,
        tool=tool,
        decision=decision.effect,
        rule_id=decision.rule_id,
        reason=decision.reason,
        args_sha256=body["args_sha256"],  # type: ignore[arg-type]
        prev=prev,
        hash=digest,
        source=safe_source,
        detail=detail,
        arg_keys=keys,
        arg_keys_omitted=omitted,
    )


def verify_log(text: str, *, expected_head: str | None = None) -> VerifyResult:
    """Re-parse strictly and recompute the chain."""
    if text == "":
        if expected_head is not None:
            return VerifyResult(ok=False, records=0, first_bad=0, reason="bad_hash")
        return VerifyResult(ok=True, records=0)
    parts = text.split("\n")
    complete, partial = parts[:-1], parts[-1]
    prev = GENESIS_PREV
    for i, line in enumerate(complete):
        try:
            obj = parse_strict_json(line.encode("utf-8"), max_bytes=_MAX_LINE_BYTES)
        except (InputError, UnicodeEncodeError):
            return VerifyResult(ok=False, records=i, first_bad=i, reason="bad_json")
        if not _schema_ok(obj):
            return VerifyResult(ok=False, records=i, first_bad=i, reason="bad_schema")
        assert isinstance(obj, dict)
        if obj["seq"] != i:
            return VerifyResult(ok=False, records=i, first_bad=i, reason="bad_seq")
        if obj["prev"] != prev:
            return VerifyResult(ok=False, records=i, first_bad=i, reason="bad_prev")
        if _record_hash(obj) != obj["hash"]:
            return VerifyResult(ok=False, records=i, first_bad=i, reason="bad_hash")
        prev = obj["hash"]
    n = len(complete)
    if partial != "":
        return VerifyResult(ok=False, records=n, first_bad=n, reason="bad_json")
    if expected_head is not None and prev != expected_head:
        return VerifyResult(ok=False, records=n, first_bad=n, reason="bad_hash")
    return VerifyResult(ok=True, records=n)
