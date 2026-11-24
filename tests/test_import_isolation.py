"""The hook path imports only the standard library and PyYAML; fastmcp stays out (decision 7)."""

import json
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

PROBE = """
import json, sys
before = set(sys.modules)
import mcp_toolcall_policy.cli
import mcp_toolcall_policy.hook
from mcp_toolcall_policy.cli import main
# Exercise the hook path end to end, not just the imports.
import io
sys.stdin = io.TextIOWrapper(io.BytesIO(b"{}"))
sys.stdout = io.StringIO()
sys.stderr = io.StringIO()
code = main(["hook", "--policy", sys.argv[1]])
sys.stdout = sys.__stdout__
loaded = sorted(set(sys.modules) - before)
sys.__stdout__.write(json.dumps({"code": code, "loaded": loaded}))
"""


def _loaded_modules(tmp_path):
    policy = tmp_path / "p.yaml"
    policy.write_text("version: 1\nrules: []\n")
    out = subprocess.run(
        [sys.executable, "-I", "-c", PROBE, str(policy)],
        capture_output=True,
        text=True,
        check=True,
        cwd=tmp_path,
    )
    return json.loads(out.stdout)


def test_hook_path_does_not_import_fastmcp_or_mcp(tmp_path):
    res = _loaded_modules(tmp_path)
    assert res["code"] == 2  # "{}" is not a PreToolUse input: fail closed
    tops = {m.split(".")[0] for m in res["loaded"]}
    assert "fastmcp" not in tops
    assert "mcp" not in tops


def test_hook_path_imports_only_stdlib_and_pyyaml(tmp_path):
    tops = {m.split(".")[0] for m in _loaded_modules(tmp_path)["loaded"]}
    allowed = set(sys.stdlib_module_names) | {"yaml", "_yaml", "mcp_toolcall_policy"}
    # PyYAML's libyaml extension is Cython-built and registers its runtime modules.
    extra = {
        m for m in tops - allowed if m.startswith("_cython_") or m == "cython_runtime"
    }
    assert sorted(tops - allowed - extra) == []


def test_base_dependencies_are_pyyaml_only():
    meta = tomllib.loads((ROOT / "pyproject.toml").read_text())
    deps = meta["project"]["dependencies"]
    assert [d.split(">")[0].split("=")[0].strip().lower() for d in deps] == ["pyyaml"]
    # No extras: the authoring server is a separate distribution (server/).
    assert "optional-dependencies" not in meta["project"]
    assert "fastmcp" not in json.dumps(meta["project"]).lower()
    # fastmcp may appear only in the dev group, never in what the engine package ships.
    outside_dev = {k: v for k, v in meta.items() if k != "dependency-groups"}
    outside_dev["dependency-groups"] = {
        k: v for k, v in meta.get("dependency-groups", {}).items() if k != "dev"
    }
    assert "fastmcp" not in json.dumps(outside_dev).lower()


def test_engine_package_has_no_server_module():
    pkg = ROOT / "src" / "mcp_toolcall_policy"
    assert not (pkg / "server.py").exists()
    for py in pkg.rglob("*.py"):
        assert "fastmcp" not in py.read_text(), py.name


def test_installed_engine_metadata_has_no_fastmcp():
    from importlib import metadata

    requires = metadata.distribution("mcp-toolcall-policy").requires or []
    assert [r.split(">")[0].split("=")[0].strip().lower() for r in requires] == [
        "pyyaml"
    ]
