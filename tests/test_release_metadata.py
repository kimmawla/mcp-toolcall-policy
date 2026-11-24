"""Release metadata for the two distributions agrees across tag, pyproject files, server.json, and
READMEs, so a PyPI or MCP Registry publish cannot drift.

- mcp-toolcall-policy (repo root): the engine and hook. No server, no registry entry.
- mcp-toolcall-policy-mcp (server/): the authoring MCP server. Owns server.json and the
  `mcp-name` marker, and pins the engine to the same version exactly.

server.json follows the registry's 2025-12-11 schema; the limits checked here are copied from it.
On a tag push (GITHUB_REF_TYPE=tag), the tag must match the version as well.
"""

import json
import os
import re
import tomllib
from importlib import metadata
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SERVER_DIR = ROOT / "server"


def _toml(p: Path) -> dict:
    return tomllib.loads(p.read_text(encoding="utf-8"))


ENGINE = _toml(ROOT / "pyproject.toml")["project"]
SERVER = _toml(SERVER_DIR / "pyproject.toml")["project"]
SERVER_JSON = json.loads((SERVER_DIR / "server.json").read_text(encoding="utf-8"))
ENGINE_README = (ROOT / "README.md").read_text(encoding="utf-8")
SERVER_README = (SERVER_DIR / "README.md").read_text(encoding="utf-8")

ENGINE_PACKAGE = "mcp-toolcall-policy"
SERVER_PACKAGE = "mcp-toolcall-policy-mcp"
REGISTRY_NAME = "io.github.kimmawla/mcp-toolcall-policy-mcp"
REPOSITORY = "https://github.com/kimmawla/mcp-toolcall-policy"
SCHEMA = "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json"
NAME_RE = re.compile(r"^[a-zA-Z0-9.-]+/[a-zA-Z0-9._-]+$")
MAX_DESCRIPTION = 100
# The registry's PyPI ownership check: `mcp-name: <server name>` followed by a boundary.
MCP_NAME_RE = re.compile(r"mcp-name:\s*([^\s<]+?)(?=\s|<|-->|$)")


def test_versions_agree():
    v = ENGINE["version"]
    assert SERVER["version"] == v
    assert SERVER_JSON["version"] == v
    assert SERVER_JSON["packages"][0]["version"] == v
    assert metadata.version(ENGINE_PACKAGE) == v
    assert metadata.version(SERVER_PACKAGE) == v


def test_server_pins_engine_exactly():
    deps = SERVER["dependencies"]
    assert f"{ENGINE_PACKAGE}=={ENGINE['version']}" in deps
    fastmcp = [d for d in deps if d.startswith("fastmcp")]
    assert len(fastmcp) == 1 and re.fullmatch(r"fastmcp==\d+\.\d+\.\d+", fastmcp[0])


@pytest.mark.skipif(os.environ.get("GITHUB_REF_TYPE") != "tag", reason="not a tag push")
def test_tag_matches_version():
    assert os.environ["GITHUB_REF_NAME"] == f"v{ENGINE['version']}"


def test_server_json_fields():
    assert SERVER_JSON["$schema"] == SCHEMA
    assert SERVER_JSON["name"] == REGISTRY_NAME
    assert NAME_RE.match(REGISTRY_NAME) and 3 <= len(REGISTRY_NAME) <= 200
    assert 1 <= len(SERVER_JSON["description"]) <= MAX_DESCRIPTION
    assert SERVER_JSON["repository"] == {
        "url": REPOSITORY,
        "source": "github",
        "subfolder": "server",
    }
    assert "remotes" not in SERVER_JSON
    assert len(SERVER_JSON["packages"]) == 1
    package = SERVER_JSON["packages"][0]
    assert package["registryType"] == "pypi"
    assert package["identifier"] == SERVER["name"] == SERVER_PACKAGE
    assert package["transport"] == {"type": "stdio"}


def test_registry_description_says_authoring_and_not_enforcing():
    d = SERVER_JSON["description"].lower()
    assert "author" in d and "test" in d
    assert "enforces nothing" in d


def test_only_the_server_carries_the_registry_marker():
    assert MCP_NAME_RE.findall(SERVER_README) == [REGISTRY_NAME]
    assert f"<!-- mcp-name: {REGISTRY_NAME} -->" in SERVER_README
    assert SERVER["readme"] == "README.md"  # the marker reaches PyPI's description
    assert MCP_NAME_RE.findall(ENGINE_README) == []
    assert not (ROOT / "server.json").exists()


def test_registry_description_is_the_server_readme_tagline():
    tagline = re.search(r"^> (.+)$", SERVER_README, re.MULTILINE)
    assert tagline, "server README has no '> ' tagline"
    assert SERVER_JSON["description"] == tagline.group(1)


def test_console_scripts():
    assert ENGINE["scripts"] == {ENGINE_PACKAGE: "mcp_toolcall_policy.cli:main"}
    assert SERVER["scripts"] == {SERVER_PACKAGE: "mcp_toolcall_policy_mcp.server:main"}
    for package in (ENGINE_PACKAGE, SERVER_PACKAGE):
        installed = {
            ep.name
            for ep in metadata.distribution(package).entry_points
            if ep.group == "console_scripts"
        }
        assert installed == {package}


@pytest.mark.parametrize("project", [ENGINE, SERVER], ids=["engine", "server"])
def test_urls_license_classifiers(project):
    assert project["urls"]["Repository"] == REPOSITORY
    assert project["urls"]["Issues"] == REPOSITORY + "/issues"
    assert project["license"] == "MIT"
    assert project["license-files"] == ["LICENSE"]
    assert "Development Status :: 3 - Alpha" in project["classifiers"]
    assert project["requires-python"] == ">=3.12"


def test_license_files_identical():
    engine = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert engine.startswith("MIT License")
    assert (SERVER_DIR / "LICENSE").read_text(encoding="utf-8") == engine


def test_changelog_has_undated_entry_for_this_version():
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert re.search(rf"^## {re.escape(ENGINE['version'])}$", text, re.MULTILINE)
