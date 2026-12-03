"""Tests for the bundled agent skill under skill/agent-manifest-lint."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from agent_manifest_lint import format_text, lint

SKILL_DIR = Path(__file__).resolve().parents[1] / "skill" / "agent-manifest-lint"
SCRIPT = SKILL_DIR / "scripts" / "lint_manifest.py"

GOOD: dict[str, Any] = {
    "name": "triage-bot",
    "version": "1.2.0",
    "description": "Triage support tickets.",
    "permissions": ["net:api.example.com"],
    "tools": [
        {
            "name": "search",
            "description": "Search tickets.",
            "permissions": ["net:api.example.com"],
        }
    ],
    "env": ["API_TOKEN"],
}
BAD: dict[str, Any] = {
    "name": "Bad Name",
    "version": "1",
    "description": "d",
    "permissions": ["net:*", "fs:write:/etc/x", "fs:read:/", "shell:*", "oops", "fs:write:/a/../b"],
    "tools": [
        {"name": "a", "description": "short", "permissions": ["net:evil.com"]},
        {"name": "a", "description": "A long enough text.", "permissions": ["shell:*"]},
    ],
    "env": ["TOKEN=abc", "lower"],
}


def _run(path: Path, *extra: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), str(path), *extra],
        capture_output=True,
        text=True,
        check=False,
    )


def test_skill_frontmatter_is_valid() -> None:
    text = (SKILL_DIR / "SKILL.md").read_text(encoding="utf-8")
    match = re.match(r"---\n(.*?)\n---\n", text, re.DOTALL)
    assert match is not None
    fields = dict(line.split(": ", 1) for line in match.group(1).splitlines())
    assert fields["name"] == SKILL_DIR.name
    assert 0 < len(fields["description"]) <= 250


@pytest.mark.parametrize("manifest", [GOOD, BAD])
def test_skill_script_matches_the_package(tmp_path: Path, manifest: dict[str, Any]) -> None:
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    findings = lint(manifest)
    text = _run(path)
    assert text.stdout.rstrip("\n") == format_text(findings)
    as_json = json.loads(_run(path, "--format", "json").stdout)
    assert [(f["rule"], f["severity"], f["pointer"]) for f in as_json] == [
        (f.rule, f.severity, f.pointer) for f in findings
    ]
    expected_code = 1 if any(f.severity == "error" for f in findings) else 0
    assert text.returncode == expected_code


def test_skill_script_covers_every_rule(tmp_path: Path) -> None:
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(BAD), encoding="utf-8")
    rules = {f["rule"] for f in json.loads(_run(path, "--format", "json").stdout)}
    assert rules == {f"AM00{n}" for n in range(1, 10)}


def test_skill_script_usage_errors(tmp_path: Path) -> None:
    assert _run(tmp_path / "missing.json").returncode == 2
    broken = tmp_path / "broken.json"
    broken.write_text("{", encoding="utf-8")
    assert _run(broken).returncode == 2
