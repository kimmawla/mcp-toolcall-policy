"""scripts/eval_bypass.py prints counts only. Runs on the in-sample split only."""

import re
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "eval_bypass.py"


def run(*args):
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def test_insample_counts_only():
    r = run("--split", "insample")
    assert r.returncode in (0, 1)
    assert re.fullmatch(
        r"split=insample cases=\d+ as_expected=\d+ not_as_expected=\d+\n", r.stdout
    )


def test_heldout_refuses_case_ids():
    # Refused before any held-out file is opened.
    r = run("--split", "heldout", "--show-mismatch-ids")
    assert r.returncode == 2 and r.stdout == ""
