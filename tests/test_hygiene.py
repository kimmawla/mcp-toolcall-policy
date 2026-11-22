"""Repo hygiene guards: no hidden characters, no print(), no execution or network imports in src."""

import ast
import unicodedata
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "mcp_toolcall_policy"
TEXT_SUFFIXES = {".py", ".md", ".yaml", ".yml", ".json", ".toml", ".txt"}
SKIP_DIRS = {
    ".git",
    ".venv",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    "local_fixtures",
}

BANNED_MODULES = {
    "subprocess",
    "socket",
    "ssl",
    "http",
    "urllib.request",
    "ftplib",
    "smtplib",
    "asyncio",
    "multiprocessing",
    "ctypes",
    "pty",
    "runpy",
    "code",
    "codeop",
    "pickle",
    "marshal",
    "shelve",
    "importlib.import_module",
    "webbrowser",
}
BANNED_CALLS = {"eval", "exec", "compile", "__import__", "breakpoint", "print", "input"}
BANNED_OS_ATTRS = {
    "system",
    "popen",
    "execv",
    "execve",
    "execvp",
    "spawnv",
    "posix_spawn",
    "fork",
    "startfile",
}


def repo_text_files():
    for p in ROOT.rglob("*"):
        if (
            p.is_file()
            and p.suffix in TEXT_SUFFIXES
            and not SKIP_DIRS & set(p.relative_to(ROOT).parts)
        ):
            yield p


def test_no_hidden_characters():
    bad = []
    for p in repo_text_files():
        for ch in p.read_text(encoding="utf-8"):
            if ch in "\n\t":
                continue
            if unicodedata.category(ch) in {"Cc", "Cf", "Co", "Cs", "Zl", "Zp"} or (
                unicodedata.category(ch) == "Zs" and ch != " "
            ):
                bad.append(str(p.relative_to(ROOT)))
                break
    assert bad == []


def src_modules():
    return sorted(SRC.rglob("*.py"))


@pytest.mark.parametrize("path", src_modules(), ids=lambda p: p.name)
def test_src_has_no_execution_or_network(path):
    tree = ast.parse(path.read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                assert a.name not in BANNED_MODULES and a.name.split(".")[0] not in {
                    "subprocess",
                    "socket",
                    "http",
                }
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert node.module not in BANNED_MODULES and node.module.split(".")[
                0
            ] not in {"subprocess", "socket", "http"}
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in BANNED_CALLS
        elif (
            isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.value.id == "os"
        ):
            assert node.attr not in BANNED_OS_ATTRS
        elif (
            isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.value.id == "yaml"
        ):
            # Only the project's strict safe loader may be built; yaml.load/unsafe_load/full_load are banned.
            assert node.attr not in {
                "load",
                "unsafe_load",
                "full_load",
                "load_all",
                "unsafe_load_all",
                "full_load_all",
            }
