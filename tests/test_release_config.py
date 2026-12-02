"""The version lives in three places; a release PR must move all of them together."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
VERSION = re.compile(r'^version\s*=\s*"([^"]+)"', re.MULTILINE)


def _manifest_version() -> str:
    manifest = json.loads((ROOT / ".release-please-manifest.json").read_text(encoding="utf8"))
    return manifest["."]


def _pyproject_version() -> str:
    match = VERSION.search((ROOT / "pyproject.toml").read_text(encoding="utf8"))
    assert match is not None, "pyproject.toml has no version"
    return match.group(1)


def _lock_version() -> str:
    text = (ROOT / "uv.lock").read_text(encoding="utf8")
    entry = re.search(r'^name = "crew-auth"\n(version = "[^"]+")', text, re.MULTILINE)
    assert entry is not None, "uv.lock has no crew-auth entry"
    match = VERSION.search(entry.group(1))
    assert match is not None
    return match.group(1)


@pytest.mark.unit
def test_manifest_pyproject_and_lock_agree():
    versions = {
        "manifest": _manifest_version(),
        "pyproject.toml": _pyproject_version(),
        "uv.lock": _lock_version(),
    }
    assert len(set(versions.values())) == 1, versions


@pytest.mark.unit
def test_release_config_updates_every_version_file():
    config = json.loads((ROOT / "release-please-config.json").read_text(encoding="utf8"))
    package = config["packages"]["."]
    assert package["package-name"] == "crew-auth"
    assert config["bump-minor-pre-major"] is True
    assert any(isinstance(e, dict) and e["path"] == "uv.lock" for e in package["extra-files"])


def _release_workflow() -> str:
    return (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf8")


@pytest.mark.unit
def test_release_workflow_has_only_the_release_job():
    jobs = _release_workflow().split("\njobs:\n", 1)[1]
    assert re.findall(r"^  ([\w-]+):$", jobs, re.MULTILINE) == ["release"]
    assert "pypi" not in jobs.lower()
    assert "twine" not in jobs.lower()


@pytest.mark.unit
def test_release_job_is_skipped_while_the_runner_variable_is_unset():
    assert "if: ${{ vars.CI_RUNS_ON != '' }}" in _release_workflow()
