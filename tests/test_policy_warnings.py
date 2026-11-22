"""validate warnings (spec-policy.md section 1.5)."""

import pytest
from conftest import policy_from

from mcp_toolcall_policy.policy import PolicyWarning, policy_warnings


def warnings_of(text):
    return [(w.code, w.rule_id) for w in policy_warnings(policy_from(text))]


def test_clean_policy_has_no_warnings():
    assert (
        warnings_of(
            """\
            version: 1
            rules:
              - {id: a, effect: allow, server: s, tool: t, when: [{arg: p, path_under: [/x]}], reason: r}
              - {id: b, effect: deny, server: s, tool: t, when: [{arg: p, path_under: [/x/y]}], reason: r}
              - {id: c, effect: ask, server: s, tool: u, when: [{arg: p, max_len: 3}], reason: r}
            """
        )
        == []
    )


@pytest.mark.parametrize(
    ("server", "tool"), [("'*'", "t"), ("s", "'*'"), ("'*'", "'*'")]
)
def test_allow_wildcard_unconditional(server, tool):
    w = warnings_of(
        f"""\
        version: 1
        rules:
          - {{id: a, effect: allow, server: {server}, tool: {tool}, reason: r}}
        """
    )
    assert ("allow_wildcard_unconditional", "a") in w


def test_wildcard_with_condition_or_non_allow_not_warned():
    w = warnings_of(
        """\
        version: 1
        rules:
          - {id: a, effect: allow, server: "*", tool: t, when: [{arg: p, path_under: [/x]}], reason: r}
          - {id: b, effect: ask, server: "*", tool: "*", reason: r}
          - {id: c, effect: deny, server: "*", tool: u, reason: r}
        """
    )
    assert [c for c, _ in w if c == "allow_wildcard_unconditional"] == []


def test_shadowed_same_effect():
    w = warnings_of(
        """\
        version: 1
        rules:
          - {id: broad, effect: deny, server: "*", tool: delete, reason: r}
          - {id: narrow, effect: deny, server: s, tool: delete, when: [{arg: p, path_under: [/x]}], reason: r}
        """
    )
    assert w == [("shadowed_rule", "narrow")]


def test_later_broad_rule_does_not_shadow_earlier():
    w = warnings_of(
        """\
        version: 1
        rules:
          - {id: narrow, effect: deny, server: s, tool: delete, when: [{arg: p, path_under: [/x]}], reason: r}
          - {id: broad, effect: deny, server: "*", tool: delete, reason: r}
        """
    )
    assert ("shadowed_rule", "narrow") not in w and ("shadowed_rule", "broad") not in w


def test_unreachable_allow_under_unconditional_deny():
    w = warnings_of(
        """\
        version: 1
        rules:
          - {id: ok, effect: allow, server: s, tool: t, when: [{arg: p, path_under: [/x]}], reason: r}
          - {id: block, effect: deny, server: s, tool: "*", reason: r}
        """
    )
    assert w == [("unreachable_rule", "ok")]


def test_unreachable_allow_under_ask():
    w = warnings_of(
        """\
        version: 1
        rules:
          - {id: ok, effect: allow, server: s, tool: t, when: [{arg: p, path_under: [/x]}], reason: r}
          - {id: prompt, effect: ask, server: s, tool: t, when: [{arg: p, path_under: [/x]}], reason: r}
        """
    )
    assert w == [("unreachable_rule", "ok")]


def test_extra_keys_deny_rule_does_not_cover_rule_with_more_args():
    # "ask" with extra_keys deny and only arg p does not match calls that also carry q,
    # but the allow rule does (it names p and q). Not unreachable.
    w = warnings_of(
        """\
        version: 1
        rules:
          - {id: prompt, effect: ask, server: s, tool: t, when: [{arg: p, max_len: 9}], reason: r}
          - {id: ok, effect: allow, server: s, tool: t, when: [{arg: p, max_len: 9}, {arg: q, max_len: 9}], reason: r}
        """
    )
    assert w == []


def test_ask_with_extra_keys_allow_covers():
    w = warnings_of(
        """\
        version: 1
        rules:
          - {id: prompt, effect: ask, server: s, tool: t, extra_keys: allow, reason: r}
          - {id: ok, effect: allow, server: s, tool: t, when: [{arg: p, max_len: 9}], reason: r}
        """
    )
    assert w == [("unreachable_rule", "ok")]


def test_different_predicate_values_do_not_cover():
    w = warnings_of(
        """\
        version: 1
        rules:
          - {id: a, effect: deny, server: s, tool: t, when: [{arg: p, path_under: [/x]}], reason: r}
          - {id: b, effect: allow, server: s, tool: t, when: [{arg: p, path_under: [/y]}], reason: r}
        """
    )
    assert w == []


def test_warning_type():
    (w,) = policy_warnings(
        policy_from(
            """\
            version: 1
            rules:
              - {id: a, effect: allow, server: "*", tool: "*", extra_keys: allow, reason: r}
            """
        )
    )
    assert isinstance(w, PolicyWarning)
    assert (w.code, w.rule_id) == ("allow_wildcard_unconditional", "a")
