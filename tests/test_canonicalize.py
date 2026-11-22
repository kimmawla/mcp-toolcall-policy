"""Table-driven canonicalization cases (spec-policy.md section 5). Hidden characters are built with chr()."""

import pytest

from mcp_toolcall_policy.canonicalize import (
    CanonError,
    PathForms,
    canonical_host,
    canonical_path,
    canonical_text,
    is_canonical_host,
    is_canonical_path,
)

HOME = "/home/zqvex"
E_ACUTE_NFD = "e" + chr(0x301)
E_ACUTE_NFC = chr(0xE9)

# --- text --------------------------------------------------------------------------------------

TEXT_CASES = [
    ("plain", "plain"),
    (E_ACUTE_NFD, E_ACUTE_NFC),
    ("A" + chr(0x30A), chr(0xC5)),  # A + combining ring -> A-ring
    (chr(0xFF0F), chr(0xFF0F)),  # NFC does not fold fullwidth (NFKC would)
]


@pytest.mark.parametrize(("raw", "expected"), TEXT_CASES)
def test_canonical_text(raw, expected):
    assert canonical_text(raw) == expected


def test_text_rejects_nul():
    with pytest.raises(CanonError):
        canonical_text("a" + chr(0) + "b")


# --- paths: same literal and decoded form ------------------------------------------------------

PATH_SAME = [
    ("/srv/data/a.txt", "/srv/data/a.txt"),
    ("/srv/data/", "/srv/data"),
    ("/srv//data///a", "/srv/data/a"),
    ("/srv/./data/./a", "/srv/data/a"),
    ("/srv/data/../other", "/srv/other"),
    ("/srv/data/a/../../..", "/"),
    ("/../../etc/x", "/etc/x"),
    ("/", "/"),
    ("~", HOME),
    ("~/notes", HOME + "/notes"),
    ("~/../zqvex2", "/home/zqvex2"),
    ("/srv/" + E_ACUTE_NFD, "/srv/" + E_ACUTE_NFC),
    ("/srv/a~b", "/srv/a~b"),  # ~ not at the start is literal
    ("/srv/...", "/srv/..."),  # three dots is a filename
    ("/srv/..a", "/srv/..a"),
]


@pytest.mark.parametrize(("raw", "expected"), PATH_SAME)
def test_path_without_encoding(raw, expected):
    assert canonical_path(raw, home=HOME) == PathForms(
        literal=expected, decoded=expected
    )


# --- paths: percent-decoding gives a second interpretation -------------------------------------

PATH_TWO_FORMS = [
    ("/srv/data/%2e%2e/x", "/srv/data/%2e%2e/x", "/srv/x"),
    ("/srv/data/%2E%2E/x", "/srv/data/%2E%2E/x", "/srv/x"),
    ("/srv/a%2fb", "/srv/a%2fb", "/srv/a/b"),
    ("/srv/other/%2F..%2Fdata/f", "/srv/other/%2F..%2Fdata/f", "/srv/data/f"),
    ("/srv/%C3%A9", "/srv/%C3%A9", "/srv/" + E_ACUTE_NFC),
    ("/srv/e%CC%81", "/srv/e%CC%81", "/srv/" + E_ACUTE_NFC),  # decoded then NFC
    ("/srv/a%20b", "/srv/a%20b", "/srv/a b"),
]


@pytest.mark.parametrize(("raw", "literal", "decoded"), PATH_TWO_FORMS)
def test_path_with_encoding(raw, literal, decoded):
    assert canonical_path(raw, home=HOME) == PathForms(literal=literal, decoded=decoded)


# --- paths: errors ----------------------------------------------------------------------------

PATH_ERRORS = [
    ("empty", ""),
    ("relative", "srv/data"),
    ("dot-relative", "./srv"),
    ("dotdot-relative", "../srv"),
    ("tilde-user", "~zqvex/x"),
    ("nul", "/srv/a" + chr(0) + "b"),
    ("backslash", "/srv\\data"),
    ("backslash-dotdot", "/srv/data/..\\x"),
    ("control", "/srv/a" + chr(0x1B) + "b"),
    ("zero-width", "/srv/da" + chr(0x200B) + "ta"),
    ("bidi-override", "/srv/" + chr(0x202E) + "txt.exe"),
    ("bom", chr(0xFEFF) + "/srv"),
    ("fullwidth-solidus", "/srv" + chr(0xFF0F) + "data"),
    ("fullwidth-full-stop", "/srv/" + chr(0xFF0E) * 2 + "/x"),
    ("one-dot-leader", "/srv/" + chr(0x2024) * 2 + "/x"),
    ("two-dot-leader", "/srv/" + chr(0x2025) + "/x"),
    ("fullwidth-percent", "/srv/" + chr(0xFF05) + "2e"),
    ("fullwidth-reverse-solidus", "/srv" + chr(0xFF3C) + "x"),
    ("small-tilde", chr(0xFF5E) + "/x"),
    ("double-encoded", "/srv/%252e%252e/x"),
    ("bad-percent-hex", "/srv/%zz"),
    ("truncated-percent", "/srv/a%2"),
    ("invalid-utf8", "/srv/%ff%fe"),
    ("overlong-utf8-dot", "/srv/%c0%ae%c0%ae/x"),
    ("decoded-nul", "/srv/a%00b"),
    ("decoded-backslash", "/srv/a%5cb"),
    ("decoded-control", "/srv/a%1bb"),
    ("decoded-fullwidth-solidus", "/srv%EF%BC%8Fdata"),
    ("decoded-zero-width", "/srv/da%E2%80%8Bta"),
]


@pytest.mark.parametrize(
    "raw", [r for _, r in PATH_ERRORS], ids=[i for i, _ in PATH_ERRORS]
)
def test_path_errors(raw):
    with pytest.raises(CanonError):
        canonical_path(raw, home=HOME)


def test_tilde_without_home_is_error():
    with pytest.raises(CanonError):
        canonical_path("~/x", home=None)


def test_path_never_touches_filesystem(tmp_path):
    # A symlink inside the root pointing outside is NOT resolved: lexical only (documented non-goal).
    root = tmp_path / "root"
    root.mkdir()
    (root / "link").symlink_to("/")
    raw = str(root / "link" / "etc")
    assert canonical_path(raw, home=HOME).literal == raw


# --- hosts ------------------------------------------------------------------------------------

HOST_OK = [
    ("zqvex.test", "zqvex.test"),
    ("ZQVEX.Test", "zqvex.test"),
    ("zqvex.test.", "zqvex.test"),
    ("https://zqvex.test", "zqvex.test"),
    ("https://ZQVEX.test:8443/a/b?q=1#f", "zqvex.test"),
    ("http://zqvex.test./", "zqvex.test"),
    ("https://%7Aqvex.test/", "zqvex.test"),
    ("https://zqvex%2Etest/", "zqvex.test"),
    ("10.0.0.1", "10.0.0.1"),
    ("https://10.0.0.1:80/", "10.0.0.1"),
    ("https://[2001:DB8:0:0::1]:443/", "2001:db8::1"),
    ("[FE80::1]", "fe80::1"),
]


@pytest.mark.parametrize(("raw", "expected"), HOST_OK)
def test_host(raw, expected):
    assert canonical_host(raw) == expected


HOST_ERRORS = [
    ("empty", ""),
    ("url-no-host", "https:///a"),
    ("userinfo", "https://zqvex.test@evil.test/"),
    ("userinfo-pass", "https://u:p@zqvex.test/"),
    ("backslash", "https://evil.test\\@zqvex.test/"),
    ("backslash-host", "zqvex.test\\x"),
    ("space", "zqvex .test"),
    ("control", "zqvex.test" + chr(0x0A)),
    ("double-encoded", "https://zqvex%252etest/"),
    ("bad-percent", "zqvex%zz.test"),
    ("non-ascii", "zq" + chr(0x0435) + "vex.test"),  # Cyrillic ie
    ("non-ascii-encoded", "https://zq%D0%B5vex.test/"),
    ("fullwidth-dot", "zqvex" + chr(0xFF0E) + "test"),
    ("empty-label", "zqvex..test"),
    ("leading-dot", ".zqvex.test"),
    ("two-trailing-dots", "zqvex.test.."),
    ("short-ipv4", "127.1"),
    ("hex-ipv4", "0x7f.0.0.1"),
    ("octal-ipv4", "017.0.0.1"),
    ("decimal-ipv4", "2130706433"),
    ("ipv4-out-of-range", "256.0.0.1"),
    ("bad-ipv6", "[2001:db8::g]"),
]


@pytest.mark.parametrize(
    "raw", [r for _, r in HOST_ERRORS], ids=[i for i, _ in HOST_ERRORS]
)
def test_host_errors(raw):
    with pytest.raises(CanonError):
        canonical_host(raw)


# IPv6 forms that embed an IPv4 address fail closed (spec 5.3 step 7).
IPV4_EMBEDDED = [
    ("mapped-dotted", "http://[::ffff:169.254.169.254]/"),
    ("mapped-hex", "[::ffff:a9fe:a9fe]"),
    ("mapped-expanded-upper", "[0:0:0:0:0:FFFF:A9FE:A9FE]:80"),
    ("compat-dotted", "[::169.254.169.254]"),
    ("compat-hex", "[::a9fe:a9fe]"),
    ("compat-loopback", "[::1]"),  # ::/96 includes :: and ::1
    ("compat-unspecified", "[::]"),
    ("nat64", "[64:ff9b::a9fe:a9fe]"),
    ("nat64-dotted", "https://[64:ff9b::169.254.169.254]/"),
    ("6to4", "[2002:a9fe:a9fe::1]"),
    ("6to4-upper", "[2002:FFFF::]"),
]


@pytest.mark.parametrize(
    "raw", [r for _, r in IPV4_EMBEDDED], ids=[i for i, _ in IPV4_EMBEDDED]
)
def test_ipv4_embedded_ipv6_fails_closed(raw):
    with pytest.raises(CanonError) as exc:
        canonical_host(raw)
    assert exc.value.code == "ipv4_embedded_ipv6"


# Neighbours of the blocked ranges stay ordinary IPv6.
IPV6_ORDINARY = [
    ("[2001:db8::1]", "2001:db8::1"),
    ("[::1:0:0:0]", "::1:0:0:0"),  # outside ::/96
    ("[::fffe:a9fe:a9fe]", "::fffe:a9fe:a9fe"),  # outside ::ffff:0:0/96
    ("[64:ff9b:1::a9fe:a9fe]", "64:ff9b:1::a9fe:a9fe"),  # outside 64:ff9b::/96
    ("[2003::1]", "2003::1"),  # outside 2002::/16
]


@pytest.mark.parametrize(("raw", "expected"), IPV6_ORDINARY)
def test_ordinary_ipv6_unchanged(raw, expected):
    assert canonical_host(raw) == expected


@pytest.mark.parametrize(
    "value",
    ["::ffff:a9fe:a9fe", "::a9fe:a9fe", "64:ff9b::a9fe:a9fe", "2002:a9fe:a9fe::1"],
)
def test_ipv4_embedded_ipv6_is_not_a_canonical_policy_host(value):
    assert is_canonical_host(value) is False


# --- validator helpers ------------------------------------------------------------------------

CANONICAL_PATH_VALUES = [
    ("/srv/data", True),
    ("/", True),
    ("/srv/data/", False),
    ("/srv/../data", False),
    ("/srv/./data", False),
    ("srv", False),
    ("~/srv", False),
    ("/srv/%2e", False),
    ("/srv/" + E_ACUTE_NFD, False),
]


@pytest.mark.parametrize(("value", "ok"), CANONICAL_PATH_VALUES)
def test_is_canonical_path(value, ok):
    assert is_canonical_path(value) is ok


CANONICAL_HOST_VALUES = [
    ("zqvex.test", True),
    ("*.zqvex.test", True),
    ("10.0.0.1", True),
    ("ZQVEX.test", False),
    ("zqvex.test.", False),
    ("*zqvex.test", False),
    ("a.*.zqvex.test", False),
    ("*", False),
    ("https://zqvex.test", False),
    ("127.1", False),
]


@pytest.mark.parametrize(("value", "ok"), CANONICAL_HOST_VALUES)
def test_is_canonical_host(value, ok):
    assert is_canonical_host(value) is ok
