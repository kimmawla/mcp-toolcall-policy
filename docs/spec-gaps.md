# Spec gaps (v0.1)

Known gaps in `spec-policy.md`. They are not scored and are not part of the bypass corpus.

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

## 2. IPv4-mapped IPv6 hosts

`http://[::ffff:169.254.169.254]/` is only compressed as IPv6 (spec 5.3 step 7). It does not match a
`169.254.169.254` entry in a deny rule, although it reaches the same address.

**Recommendation:** in v0.1, fail closed on any IPv6 form that embeds an IPv4 address.

## 3. Ports are not restricted

`host` canonicalization strips the port (spec 5.3 step 3), and `host_in` does not restrict it. An
allow rule for `api.example.com` permits every port on that host.

**Status:** recorded as a design observation; no change proposed.
