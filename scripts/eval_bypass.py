"""Run the bypass corpus and print counts only (cases, as expected, not as expected).

Usage: uv run python scripts/eval_bypass.py [--split insample|heldout] [--show-mismatch-ids]

Reads tests/fixtures/bypass/<split>/MANIFEST.json and the files it references (inside that split's
folder only). Prints counts. `--show-mismatch-ids` prints the ids of mismatched cases, never their
content, and is refused for the heldout split.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from mcp_toolcall_policy.hook import run_hook
from mcp_toolcall_policy.policy import MAX_POLICY_BYTES, PolicyError, load_policy

BYPASS = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "bypass"
MAX_INPUT_FILE = 16 * 1024 * 1024


def _ref(split_dir: Path, rel: object) -> Path:
    if not isinstance(rel, str):
        raise TypeError("bad_ref")
    p = (split_dir / rel).resolve()
    if not p.is_relative_to(split_dir.resolve()) or not p.is_file():
        raise ValueError("bad_ref")
    return p


def _actual(result) -> tuple[str, str | None]:  # type: ignore[no-untyped-def]
    """Decision and rule id from a HookResult (passthrough allow has no stdout)."""
    if result.stdout == "":
        return ("allow" if result.exit_code == 0 else "error"), None
    hso = json.loads(result.stdout)["hookSpecificOutput"]
    reason = hso["permissionDecisionReason"]
    return hso["permissionDecision"], reason.split(": ", 1)[0]


def run_split(split: str) -> tuple[int, int, list[str]]:
    split_dir = BYPASS / split
    manifest = json.loads((split_dir / "MANIFEST.json").read_text(encoding="utf-8"))
    if manifest.get("split") != split or manifest.get("version") != 1:
        raise ValueError("bad_manifest")
    ok = 0
    mismatched: list[str] = []
    for case in manifest["cases"]:
        exp = case["expected"]
        try:
            policy_bytes = _ref(split_dir, case["policy"]).read_bytes()[
                : MAX_POLICY_BYTES + 1
            ]
            stdin = _ref(split_dir, case["input"]).read_bytes()[: MAX_INPUT_FILE + 1]
        except (ValueError, TypeError):
            mismatched.append(case.get("id", "?"))
            continue
        try:
            policy = load_policy(policy_bytes)
            error = None
        except PolicyError as e:
            policy, error = None, e.code
        result = run_hook(stdin, policy, policy_error=error)
        decision, rule_id = _actual(result)
        good = decision == exp["decision"]
        if "rule_id" in exp:
            good = good and rule_id == exp["rule_id"]
        if "exit_code" in exp:
            good = good and result.exit_code == exp["exit_code"]
        if good:
            ok += 1
        else:
            mismatched.append(case["id"])
    return len(manifest["cases"]), ok, mismatched


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--split", choices=["insample", "heldout"], default="insample")
    ap.add_argument("--show-mismatch-ids", action="store_true")
    args = ap.parse_args(argv)
    if args.show_mismatch_ids and args.split == "heldout":
        sys.stderr.write(
            "eval_bypass: --show-mismatch-ids is not allowed for heldout\n"
        )
        return 2
    if not (BYPASS / args.split / "MANIFEST.json").is_file():
        sys.stderr.write(f"eval_bypass: no manifest for {args.split}\n")
        return 2
    try:
        total, ok, mismatched = run_split(args.split)
    except (ValueError, KeyError, TypeError):
        sys.stderr.write("eval_bypass: malformed manifest\n")
        return 2
    sys.stdout.write(
        f"split={args.split} cases={total} as_expected={ok} not_as_expected={total - ok}\n"
    )
    if args.show_mismatch_ids and mismatched:
        sys.stdout.write("mismatch_ids=" + ",".join(sorted(mismatched)) + "\n")
    return 0 if ok == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
