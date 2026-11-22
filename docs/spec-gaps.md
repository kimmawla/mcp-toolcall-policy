# Spec gaps (v0.1)

Known gaps in `spec-policy.md`. They are not scored and are not part of the bypass corpus.

| Gap | Status |
|---|---|
| 1. Case-insensitive filesystems | Documented limitation (spec section 9, README) |
| 2. IPv4-embedded IPv6 hosts | Fixed: fail closed (spec 5.3 step 7) |
| 3. Ports not restricted | Documented limitation (spec section 9, README) |

## 1. Case-insensitive filesystems

The spec is silent on filesystem case sensitivity, and `path_under` compares case-sensitively. With
an allow rule on `/Users/kim` and a deny rule on `/Users/kim/.ssh`, the input `/Users/kim/.SSH/id_rsa`
matches no deny rule, although a case-insensitive filesystem (default macOS, Windows) opens the
denied file.

The same gap covers characters that change under case folding or compatibility normalization. The
spec decides them exactly (section 5.2): KELVIN SIGN (U+212A) becomes ASCII `K` under NFC and is
matched as `K`; long s (U+017F), dotted capital I (U+0130), and fullwidth Latin letters survive NFC
and are matched as themselves, so `/srv/data/` + long s + `ecret` misses a deny root on
`/srv/data/secret`. A filesystem that applies Unicode case folding or compatibility normalization
to names could resolve such a path to the denied name. The in-sample `fold-path-*` cases record the
spec's decisions.

**Recommendation:** document this as a v0.1 limitation. A `path_case` setting is an option for v0.2.

**Status: resolved as a documented limitation.** Spec section 9 and the README state that path
matching is case-sensitive and lexical, and recommend deny roots in every plausible case form or
allow-listing. No engine change.

## 2. IPv4-mapped IPv6 hosts

`http://[::ffff:169.254.169.254]/` is only compressed as IPv6 (spec 5.3 step 7). It does not match a
`169.254.169.254` entry in a deny rule, although it reaches the same address.

**Recommendation:** in v0.1, fail closed on any IPv6 form that embeds an IPv4 address.

**Status: fixed.** Addresses in `::ffff:0:0/96`, `::/96`, `64:ff9b::/96`, and `2002::/16` are a
`canon_error` (`ipv4_embedded_ipv6`) and are not accepted as policy hosts (spec 5.3 step 7).
In-sample cases `v6-*` cover them. `::/96` includes `::1` and `::`, which now also fail closed.
Other ranges that carry an IPv4 address (for example local-use NAT64 `64:ff9b:1::/48`, Teredo
`2001::/32`) are not in this list and are matched as ordinary IPv6.

## 3. Ports are not restricted

`host` canonicalization strips the port (spec 5.3 step 3), and `host_in` does not restrict it. An
allow rule for `api.example.com` permits every port on that host.

**Status: resolved as a documented limitation.** Spec section 9 and the README state that
`host_in` ignores ports. No engine change.
