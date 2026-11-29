"""The release workflow's version-agreement step fails on any mismatch.

The step's run script is taken from .github/workflows/release.yml and executed the way GitHub
Actions runs a step with no `shell:` (`bash -e`), in a temp copy of the files it reads, with one
of the five versions changed. Only the script text from the repo's own workflow is executed.
"""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"
STEP_PREFIX = "Tag (on tag pushes)"
VERSION = "0.1.0"
OTHER = "9.9.9"


def _step_script() -> str:
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    steps = [
        s
        for s in workflow["jobs"]["build"]["steps"]
        if s.get("name", "").startswith(STEP_PREFIX)
    ]
    assert len(steps) == 1, "version-agreement step not found exactly once"
    assert "shell" not in steps[0], "test assumes the default shell (bash -e)"
    return steps[0]["run"]


def _layout(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "server").mkdir(parents=True)
    shutil.copy(ROOT / "pyproject.toml", repo / "pyproject.toml")
    shutil.copy(ROOT / "server" / "pyproject.toml", repo / "server" / "pyproject.toml")
    shutil.copy(ROOT / "server" / "server.json", repo / "server" / "server.json")
    return repo


def _replace_once(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    assert text.count(old) == 1, f"{old!r} not found exactly once in {path.name}"
    path.write_text(text.replace(old, new), encoding="utf-8")


def _set_engine(repo: Path) -> None:
    _replace_once(
        repo / "pyproject.toml",
        f'\nversion = "{VERSION}"\n',
        f'\nversion = "{OTHER}"\n',
    )


def _set_server(repo: Path) -> None:
    _replace_once(
        repo / "server" / "pyproject.toml",
        f'\nversion = "{VERSION}"\n',
        f'\nversion = "{OTHER}"\n',
    )


def _set_pin(repo: Path) -> None:
    _replace_once(
        repo / "server" / "pyproject.toml",
        f'"mcp-toolcall-policy=={VERSION}"',
        f'"mcp-toolcall-policy=={OTHER}"',
    )


def _set_server_json(repo: Path, package: bool) -> None:
    path = repo / "server" / "server.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    target = data["packages"][0] if package else data
    assert target["version"] == VERSION
    target["version"] = OTHER
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def _run(repo: Path, **extra_env: str) -> tuple[subprocess.CompletedProcess[str], Path]:
    script = repo.parent / "step.sh"
    script.write_text(_step_script(), encoding="utf-8")
    github_env = repo.parent / "github_env"
    github_env.write_text("", encoding="utf-8")
    # python3 must have tomllib (3.11+): put this interpreter's directory first.
    path = os.pathsep.join(
        [str(Path(sys.executable).parent), os.environ.get("PATH", "")]
    )
    env = {"PATH": path, "HOME": str(repo.parent), "GITHUB_ENV": str(github_env)}
    env.update(extra_env)
    proc = subprocess.run(
        ["bash", "-e", str(script)],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    return proc, github_env


@pytest.fixture(autouse=True)
def _needs_tools():
    for tool in ("bash", "jq"):
        if shutil.which(tool) is None:
            pytest.skip(f"{tool} not on PATH")


def test_all_agree_exits_zero_and_exports_version(tmp_path):
    proc, github_env = _run(_layout(tmp_path))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert github_env.read_text(encoding="utf-8") == f"VERSION={VERSION}\n"


MISMATCHES = {
    "engine-ne-server": _set_engine,
    "server-ne-engine": _set_server,
    "pin-ne-server": _set_pin,
    "serverjson-ne-pin": lambda repo: _set_server_json(repo, package=False),
    "serverjson-pkg-ne-serverjson": lambda repo: _set_server_json(repo, package=True),
}


@pytest.mark.parametrize("mutate", MISMATCHES.values(), ids=MISMATCHES.keys())
def test_any_mismatch_fails_with_message(tmp_path, mutate):
    repo = _layout(tmp_path)
    mutate(repo)
    proc, github_env = _run(repo)
    assert proc.returncode != 0, proc.stdout + proc.stderr
    output = proc.stdout + proc.stderr
    assert "version mismatch" in output
    assert OTHER in output and VERSION in output
    assert github_env.read_text(encoding="utf-8") == ""


TAG_ENV = {"GITHUB_EVENT_NAME": "push", "GITHUB_REF_TYPE": "tag"}


def test_tag_push_matching_tag_exits_zero(tmp_path):
    proc, github_env = _run(_layout(tmp_path), **TAG_ENV, GITHUB_REF_NAME=f"v{VERSION}")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert github_env.read_text(encoding="utf-8") == f"VERSION={VERSION}\n"


def test_tag_push_other_tag_fails_with_message(tmp_path):
    proc, github_env = _run(_layout(tmp_path), **TAG_ENV, GITHUB_REF_NAME=f"v{OTHER}")
    assert proc.returncode != 0, proc.stdout + proc.stderr
    assert "version mismatch" in proc.stdout + proc.stderr
    assert github_env.read_text(encoding="utf-8") == ""
