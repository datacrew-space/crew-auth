"""The release-wheel workflow publishes only to the gated private package index."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "release-wheel.yml"


@pytest.mark.unit
def test_workflow_exists_and_runs_on_version_tags():
    text = WORKFLOW.read_text(encoding="utf8")
    assert re.search(r'tags:\s*\n\s*- "v\*\.\*\.\*"', text)


@pytest.mark.unit
def test_workflow_publishes_under_the_private_prefix_only():
    text = WORKFLOW.read_text(encoding="utf8")
    assert 'r2-publish.sh "private/crew-auth/${WHEEL_NAME}"' in text
    # A public key would put the wheel on the deprecated anonymous index (ADR-033 addendum, 2026-10-15).
    assert not re.search(r'r2-publish\.sh "(?!private/)', text)


@pytest.mark.unit
def test_workflow_scans_the_wheel_and_checks_the_index_is_gated():
    text = WORKFLOW.read_text(encoding="utf8")
    assert "scan-artifact-secrets.py" in text
    assert "packages/private/crew-auth" in text
    assert "!= \"401\"" in text


@pytest.mark.unit
def test_vendored_publish_scripts_are_present():
    assert (ROOT / ".github" / "scripts" / "r2-publish.sh").is_file()
    assert (ROOT / ".github" / "scripts" / "scan-artifact-secrets.py").is_file()
