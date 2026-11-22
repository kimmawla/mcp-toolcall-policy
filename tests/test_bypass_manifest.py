"""Bypass corpus layout and MANIFEST schema. Cases themselves are not evaluated here.

Validates only structure (no jsonschema dependency). Never prints case contents.
"""

import json
import re
from pathlib import Path

import pytest

BYPASS = Path(__file__).parent / "fixtures" / "bypass"
SCHEMA = BYPASS / "MANIFEST.schema.json"
SPLITS = ("insample", "heldout")


def test_layout_exists():
    assert SCHEMA.is_file()
    for split in SPLITS:
        assert (BYPASS / split).is_dir()


def test_schema_shape():
    schema = json.loads(SCHEMA.read_text())
    assert schema["required"] == ["version", "split", "cases"]
    assert schema["properties"]["split"]["enum"] == list(SPLITS)
    case = schema["properties"]["cases"]["items"]
    assert set(case["required"]) == {"id", "class", "policy", "input", "expected"}
    assert case["properties"]["expected"]["properties"]["decision"]["enum"] == [
        "allow",
        "deny",
        "ask",
    ]


def _check_manifest(split: str, data: dict) -> list[str]:
    """Return fixed-string problems only (no case contents)."""
    schema = json.loads(SCHEMA.read_text())
    item = schema["properties"]["cases"]["items"]
    classes = set(item["properties"]["class"]["enum"])
    id_re = re.compile(item["properties"]["id"]["pattern"])
    problems = []
    if (
        set(data) - set(schema["properties"])
        or data.get("version") != 1
        or data.get("split") != split
    ):
        problems.append("bad_header")
    ids = set()
    for case in data.get("cases", []):
        if set(case) - set(item["properties"]) or not set(item["required"]) <= set(
            case
        ):
            problems.append("bad_case_keys")
            continue
        if not id_re.match(case["id"]) or case["id"] in ids:
            problems.append("bad_case_id")
        ids.add(case["id"])
        if case["class"] not in classes:
            problems.append("bad_case_class")
        if case["expected"].get("decision") not in ("allow", "deny", "ask"):
            problems.append("bad_case_expected")
        for key in ("policy", "input"):
            ref = (BYPASS / split / case[key]).resolve()
            if not ref.is_relative_to((BYPASS / split).resolve()) or not ref.is_file():
                problems.append("bad_case_ref")
    return problems


@pytest.mark.parametrize("split", SPLITS)
def test_manifest_valid_if_present(split):
    manifest = BYPASS / split / "MANIFEST.json"
    if not manifest.exists():
        pytest.skip("no manifest yet")
    problems = _check_manifest(split, json.loads(manifest.read_text()))
    assert problems == [], f"{len(problems)} problem(s)"
