"""Shared helpers. All names are invented zqvex-* names."""

import textwrap
from datetime import UTC, datetime

from mcp_toolcall_policy.policy import Policy, load_policy

HOME = "/home/zqvex"
PROJECT = "/home/zqvex/project"


def policy_from(yaml_text: str) -> Policy:
    return load_policy(textwrap.dedent(yaml_text))


def fixed_clock(start: int = 0):
    """A clock that returns consecutive seconds from 2026-01-01T00:00:00Z."""
    state = {"n": start}

    def now() -> datetime:
        n = state["n"]
        state["n"] += 1
        return datetime(2026, 1, 1, 0, 0, n, tzinfo=UTC)

    return now
