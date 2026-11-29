"""The release workflow's "Split dist and check wheel contents" step.

The step's run script is taken from .github/workflows/release.yml and executed the way GitHub
Actions runs a step with no `shell:` (`bash -e`), in a temp dir holding a fake dist/ built with
zipfile. Only the script text from the repo's own workflow is executed.

`uv build` also writes dist/.gitignore; the step must accept that file and nothing else.
"""

import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"
STEP_NAME = "Split dist and check wheel contents"
VERSION = "0.1.0"
ENGINE = f"mcp_toolcall_policy-{VERSION}"
SERVER = f"mcp_toolcall_policy_mcp-{VERSION}"


def _step_script() -> str:
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    steps = [
        s for s in workflow["jobs"]["build"]["steps"] if s.get("name") == STEP_NAME
    ]
    assert len(steps) == 1, "split step not found exactly once"
    assert "shell" not in steps[0], "test assumes the default shell (bash -e)"
    return steps[0]["run"]


def _wheel(path: Path, names: list[str]) -> None:
    with zipfile.ZipFile(path, "w") as z:
        for name in names:
            z.writestr(name, "")


def _dist(work: Path, engine_extra: tuple[str, ...] = ()) -> Path:
    dist = work / "dist"
    dist.mkdir(parents=True)
    _wheel(
        dist / f"{ENGINE}-py3-none-any.whl",
        ["mcp_toolcall_policy/__init__.py", *engine_extra],
    )
    _wheel(dist / f"{SERVER}-py3-none-any.whl", ["mcp_toolcall_policy_mcp/__init__.py"])
    (dist / f"{ENGINE}.tar.gz").write_bytes(b"sdist")
    (dist / f"{SERVER}.tar.gz").write_bytes(b"sdist")
    # Written by `uv build`.
    (dist / ".gitignore").write_text("*\n", encoding="utf-8")
    return dist


def _run(work: Path) -> subprocess.CompletedProcess[str]:
    script = work.parent / "step.sh"
    script.write_text(_step_script(), encoding="utf-8")
    # python3 for the wheel check: put this interpreter's directory first.
    path = os.pathsep.join(
        [str(Path(sys.executable).parent), os.environ.get("PATH", "")]
    )
    env = {"PATH": path, "HOME": str(work.parent), "VERSION": VERSION}
    return subprocess.run(
        ["bash", "-e", str(script)],
        cwd=work,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


@pytest.fixture(autouse=True)
def _needs_bash():
    if shutil.which("bash") is None:
        pytest.skip("bash not on PATH")


@pytest.fixture
def work(tmp_path: Path) -> Path:
    w = tmp_path / "work"
    w.mkdir()
    return w


def _listing(d: Path) -> set[str]:
    return {p.name for p in d.iterdir()}


def test_expected_files_plus_gitignore_split_cleanly(work):
    dist = _dist(work)
    proc = _run(work)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert _listing(dist) == set()
    assert _listing(work / "dist-engine") == {
        f"{ENGINE}-py3-none-any.whl",
        f"{ENGINE}.tar.gz",
    }
    assert _listing(work / "dist-server") == {
        f"{SERVER}-py3-none-any.whl",
        f"{SERVER}.tar.gz",
    }


def test_unexpected_file_left_in_dist_fails(work):
    dist = _dist(work)
    (dist / "zqvex-extra-0.1.0.tar.gz").write_bytes(b"stray")
    proc = _run(work)
    assert proc.returncode != 0, proc.stdout + proc.stderr
    assert "zqvex-extra-0.1.0.tar.gz" in _listing(dist)


def test_wheel_with_tests_path_fails(work):
    dist = _dist(work, engine_extra=("tests/test_zqvex.py",))
    proc = _run(work)
    assert proc.returncode != 0, proc.stdout + proc.stderr
    # dist/ was emptied, so the failure came from the wheel-content check, not the dist check.
    assert _listing(dist) == set()
