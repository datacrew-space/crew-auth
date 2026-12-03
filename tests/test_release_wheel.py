"""The release-wheel workflow publishes only to the gated private package index.

The assertions parse the workflow, so they check structure (triggers, where secrets appear, step order)
rather than text that a harmless reformat would break.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "release-wheel.yml"
PRIVATE_PREFIX = "private/crew-auth/"


def _load() -> dict[str, Any]:
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf8"))


def _steps() -> list[dict[str, Any]]:
    return _load()["jobs"]["build-and-publish"]["steps"]


def _step_index(steps: list[dict[str, Any]], needle: str) -> int:
    matches = [i for i, s in enumerate(steps) if needle in s.get("run", "")]
    assert matches, f"no step runs {needle!r}"
    return matches[0]


def _publish_index(steps: list[dict[str, Any]]) -> int:
    return _step_index(steps, "r2-publish.sh")


def _walk(node: Any):
    yield node
    if isinstance(node, dict):
        for value in node.values():
            yield from _walk(value)
    elif isinstance(node, list):
        for value in node:
            yield from _walk(value)


@pytest.mark.unit
def test_trigger_is_exactly_version_tag_pushes():
    doc = _load()
    # PyYAML (YAML 1.1) reads the bare key `on` as True.
    triggers = doc.get("on", doc.get(True))
    assert triggers == {"push": {"tags": ["v*.*.*"]}}


@pytest.mark.unit
def test_no_pull_request_trigger_anywhere_in_the_workflow():
    text = WORKFLOW.read_text(encoding="utf8")
    assert not re.search(r"pull_request", text)


def _reads_secret(node: Any) -> bool:
    return re.search(r"\$\{\{[^}]*(?<![A-Za-z0-9_-])secrets\.", yaml.safe_dump(node)) is not None


@pytest.mark.unit
def test_secrets_appear_only_in_the_publish_step_env():
    doc = _load()
    steps = _steps()
    publish_index = _publish_index(steps)
    env = steps[publish_index]["env"]
    assert env["R2_ACCOUNT_ID"] == "${{ secrets.PACKAGES_R2_ACCOUNT_ID }}"
    assert env["R2_ACCESS_KEY_ID"] == "${{ secrets.PACKAGES_R2_ACCESS_KEY_ID }}"
    assert env["R2_SECRET_ACCESS_KEY"] == "${{ secrets.PACKAGES_R2_SECRET_ACCESS_KEY }}"
    assert not _reads_secret(steps[publish_index].get("run", ""))
    for index, step in enumerate(steps):
        if index != publish_index:
            assert not _reads_secret(step), f"step {index} reads a secret"
    for name, job in doc["jobs"].items():
        other = job if name != "build-and-publish" else {k: v for k, v in job.items() if k != "steps"}
        assert not _reads_secret(other), f"job {name} reads a secret"
    assert not _reads_secret({k: v for k, v in doc.items() if k != "jobs"})


@pytest.mark.unit
def test_every_publish_call_targets_the_private_prefix():
    calls = []
    for step in _steps():
        run = step.get("run", "")
        for match in re.finditer(r"r2-publish\.sh\s+\"?([^\s\"]+)", run):
            calls.append(match.group(1))
    assert calls, "no r2-publish.sh call found"
    for first_argument in calls:
        assert first_argument.startswith(PRIVATE_PREFIX), first_argument


@pytest.mark.unit
def test_scan_and_version_guard_run_before_publish():
    steps = _steps()
    publish = _publish_index(steps)
    assert _step_index(steps, "scan-artifact-secrets.py") < publish
    assert _step_index(steps, "wheel is ${WHEEL_VERSION}") < publish


@pytest.mark.unit
def test_the_index_is_checked_as_gated_before_and_after_publish():
    steps = _steps()
    publish = _publish_index(steps)
    gates = [i for i, s in enumerate(steps) if "packages/private/crew-auth" in s.get("run", "")]
    assert any(i < publish for i in gates)
    assert any(i > publish for i in gates)
    for i in gates:
        assert '!= "401"' in steps[i]["run"]


@pytest.mark.unit
def test_no_step_or_job_continues_on_error():
    doc = _load()
    for node in _walk(doc):
        if isinstance(node, dict):
            assert "continue-on-error" not in node


@pytest.mark.unit
def test_actions_are_pinned_by_commit_sha():
    for step in _steps():
        uses = step.get("uses")
        if uses:
            assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", uses), uses


@pytest.mark.unit
def test_vendored_publish_scripts_are_present():
    assert (ROOT / ".github" / "scripts" / "r2-publish.sh").is_file()
    assert (ROOT / ".github" / "scripts" / "scan-artifact-secrets.py").is_file()
