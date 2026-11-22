"""Argument canonicalization applied before matching. Spec: docs/spec-policy.md section 5.

Lexical only: never touches the filesystem or the network. Error codes are fixed strings that go to
the decision log's `detail`; they never contain the input.
"""

from __future__ import annotations

import ipaddress
import unicodedata
from dataclasses import dataclass

_PATH_SPECIALS = frozenset("/.%\\~")
_HEX = frozenset("0123456789abcdefABCDEF")
_HOST_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-_.")
_SCHEME_FIRST = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
_SCHEME_REST = _SCHEME_FIRST | frozenset("0123456789+.-")
# IPv6 ranges that embed an IPv4 address (spec 5.3 step 7): mapped, compatible, NAT64, 6to4.
_IPV4_EMBEDDED_NETS = tuple(
    ipaddress.IPv6Network(n)
    for n in ("::ffff:0:0/96", "::/96", "64:ff9b::/96", "2002::/16")
)


class CanonError(ValueError):
    """A value cannot be canonicalized. The engine turns this into deny / canon_error."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class PathForms:
    """The literal and the percent-decoded interpretation, each lexically normalized."""

    literal: str
    decoded: str


# --- text -------------------------------------------------------------------------------------------


def canonical_text(value: str) -> str:
    """NFC. U+0000 is an error."""
    if "\x00" in value:
        raise CanonError("nul")
    return unicodedata.normalize("NFC", value)


# --- paths -------------------------------------------------------------------------------------------


def _check_path_chars(value: str) -> None:
    for ch in value:
        if ch == "\x00":
            raise CanonError("nul")
        if ch == "\\":
            raise CanonError("backslash")
        if unicodedata.category(ch) in ("Cc", "Cf"):
            raise CanonError("control_or_format")
        if ord(ch) > 0x7F:
            folded = unicodedata.normalize("NFKC", ch)
            if any(c in _PATH_SPECIALS for c in folded):
                raise CanonError("lookalike")


def _percent_decode(value: str, *, error_prefix: str) -> str:
    """Decode %XX once, strict UTF-8. Raises CanonError on malformed escapes or bad UTF-8."""
    if "%" not in value:
        return value
    out = bytearray()
    i = 0
    n = len(value)
    while i < n:
        ch = value[i]
        if ch == "%":
            pair = value[i + 1 : i + 3]
            if len(pair) != 2 or pair[0] not in _HEX or pair[1] not in _HEX:
                raise CanonError(error_prefix + "bad_percent")
            out.append(int(pair, 16))
            i += 3
        else:
            out.extend(ch.encode("utf-8"))
            i += 1
    try:
        decoded = bytes(out).decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise CanonError(error_prefix + "bad_utf8") from None
    if _has_percent_escape(decoded):
        raise CanonError(error_prefix + "double_encoded")
    return decoded


def _has_percent_escape(value: str) -> bool:
    i = value.find("%")
    while i != -1:
        pair = value[i + 1 : i + 3]
        if len(pair) == 2 and pair[0] in _HEX and pair[1] in _HEX:
            return True
        i = value.find("%", i + 1)
    return False


def _is_unc(value: str) -> bool:
    return value.startswith("//") and not value.startswith("///")


def _normalize_segments(value: str) -> str:
    stack: list[str] = []
    for seg in value.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if stack:
                stack.pop()
            continue
        stack.append(seg)
    return "/" + "/".join(stack)


def canonical_path(value: str, *, home: str | None) -> PathForms:
    """Lexical path canonicalization (spec 5.2). Raises CanonError."""
    if value == "":
        raise CanonError("empty")
    _check_path_chars(value)
    s = unicodedata.normalize("NFC", value)
    if s == "~" or s.startswith("~/"):
        if home is None:
            raise CanonError("home_unset")
        s = home + s[1:]
    elif s.startswith("~"):
        raise CanonError("tilde_user")
    if not s.startswith("/"):
        raise CanonError("relative")
    if _is_unc(s):
        raise CanonError("unc_prefix")
    decoded = s
    if "%" in s:
        decoded = _percent_decode(s, error_prefix="")
        if "\x00" in decoded:
            raise CanonError("decoded_nul")
        if "\\" in decoded:
            raise CanonError("decoded_backslash")
        _check_path_chars(decoded)
        decoded = unicodedata.normalize("NFC", decoded)
        if _is_unc(decoded):
            raise CanonError("unc_prefix")
    return PathForms(
        literal=_normalize_segments(s), decoded=_normalize_segments(decoded)
    )


def is_canonical_path(value: str) -> bool:
    """True if a policy root is already canonical (used by the validator)."""
    if not value.startswith("/") or "%" in value or _is_unc(value):
        return False
    try:
        _check_path_chars(value)
    except CanonError:
        return False
    if unicodedata.normalize("NFC", value) != value:
        return False
    return _normalize_segments(value) == value


# --- hosts -------------------------------------------------------------------------------------------


def _split_scheme(value: str) -> str | None:
    """Return the text after `scheme://`, or None if the value is not an absolute URL."""
    i = value.find("://")
    if i <= 0:
        return None
    scheme = value[:i]
    if scheme[0] not in _SCHEME_FIRST or any(c not in _SCHEME_REST for c in scheme):
        return None
    return value[i + 3 :]


def _check_port(port: str) -> None:
    if not port or len(port) > 5 or not port.isascii() or not port.isdigit():
        raise CanonError("bad_port")
    if int(port) > 65535:
        raise CanonError("bad_port")


def _canonical_ipv4_or_error(labels: list[str]) -> str:
    if len(labels) != 4:
        raise CanonError("bad_ipv4")
    for label in labels:
        if not label.isascii() or not label.isdigit():
            raise CanonError("bad_ipv4")
        if len(label) > 1 and label[0] == "0":
            raise CanonError("bad_ipv4")
        if int(label) > 255:
            raise CanonError("bad_ipv4")
    return ".".join(labels)


def _looks_numeric(label: str) -> bool:
    return (label.isascii() and label.isdigit()) or label.startswith("0x")


def _canonical_hostname(host: str) -> str:
    """Decoded, ASCII host text without port. Returns canonical form or raises."""
    if not host.isascii():
        raise CanonError("non_ascii_host")
    host = host.lower()
    if any(c not in _HOST_CHARS for c in host):
        raise CanonError("bad_host_char")
    host = host.removesuffix(".")
    if not host:
        raise CanonError("empty_host")
    if len(host) > 253:
        raise CanonError("host_too_long")
    labels = host.split(".")
    for label in labels:
        if not label:
            raise CanonError("empty_label")
        if len(label) > 63:
            raise CanonError("label_too_long")
        if label.startswith("xn--"):
            raise CanonError("punycode_host")
    if _looks_numeric(labels[-1]):
        return _canonical_ipv4_or_error(labels)
    return host


def canonical_host(value: str) -> str:
    """Host canonicalization from a bare host or absolute URL (spec 5.3). Raises CanonError."""
    if "\\" in value:
        raise CanonError("backslash")
    for ch in value:
        if ch.isspace() or unicodedata.category(ch) in ("Cc", "Cf", "Zs", "Zl", "Zp"):
            raise CanonError("whitespace_or_control")
    rest = _split_scheme(value)
    if rest is None:
        if any(c in value for c in "/?#@"):
            raise CanonError("bare_host_path")
        authority = value
    else:
        end = len(rest)
        for sep in "/?#":
            j = rest.find(sep)
            if j != -1 and j < end:
                end = j
        authority = rest[:end]
        if "@" in authority:
            raise CanonError("userinfo")
    if not authority:
        raise CanonError("empty_host")

    if authority.startswith("["):
        close = authority.find("]")
        if close == -1:
            raise CanonError("bad_ipv6")
        inner = authority[1:close]
        after = authority[close + 1 :]
        if after:
            if not after.startswith(":"):
                raise CanonError("bad_ipv6")
            _check_port(after[1:])
        if "%" in inner or not inner.isascii():
            raise CanonError("bad_ipv6")
        try:
            addr = ipaddress.IPv6Address(inner)
        except ValueError:
            raise CanonError("bad_ipv6") from None
        if any(addr in net for net in _IPV4_EMBEDDED_NETS):
            raise CanonError("ipv4_embedded_ipv6")
        return addr.compressed

    host = authority
    if ":" in host:
        host, port = host.rsplit(":", 1)
        _check_port(port)
        if ":" in host:
            raise CanonError("bad_host_char")
    if not host:
        raise CanonError("empty_host")
    decoded = _percent_decode(host, error_prefix="host_")
    if "%" in decoded:
        raise CanonError("host_residual_percent")
    for ch in decoded:
        if ch.isspace() or unicodedata.category(ch) in ("Cc", "Cf"):
            raise CanonError("whitespace_or_control")
    if any(c in decoded for c in "/?#@:\\[]"):
        raise CanonError("bad_host_char")
    return _canonical_hostname(decoded)


def is_canonical_host(value: str) -> bool:
    """True if a policy host entry (optionally `*.`-prefixed) is already canonical."""
    if value.startswith("*."):
        rest = value[2:]
        if "*" in rest or not rest:
            return False
        try:
            canon = canonical_host(rest)
        except CanonError:
            return False
        return canon == rest and not _looks_numeric(rest.split(".")[-1])
    if ":" in value and "/" not in value and "[" not in value:
        try:
            addr = ipaddress.IPv6Address(value)
        except ValueError:
            return False
        return addr.compressed == value and not any(
            addr in net for net in _IPV4_EMBEDDED_NETS
        )
    try:
        return canonical_host(value) == value
    except CanonError:
        return False
