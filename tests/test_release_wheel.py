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


_SECRET_REFERENCE = re.compile(r"\$\{\{(?:(?!\}\}).)*(?<![A-Za-z0-9_-])secrets(?![A-Za-z0-9_-])", re.DOTALL)


def _reads_secret(node: Any) -> bool:
    """True when any expression names `secrets` (secrets.X, secrets['X'], toJSON(secrets)) or a `secrets:` key."""
    if any(isinstance(n, dict) and "secrets" in n for n in _walk(node)):
        return True
    return _SECRET_REFERENCE.search(yaml.safe_dump(node)) is not None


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
    secret_names = re.findall(r"secrets\.(\w+)", yaml.safe_dump(steps[publish_index]))
    assert sorted(secret_names) == [
        "PACKAGES_R2_ACCESS_KEY_ID",
        "PACKAGES_R2_ACCOUNT_ID",
        "PACKAGES_R2_SECRET_ACCESS_KEY",
    ]
    assert len(re.findall(r"(?<![A-Za-z0-9_-])secrets(?![A-Za-z0-9_-])", yaml.safe_dump(steps[publish_index]))) == 3
    for index, step in enumerate(steps):
        if index != publish_index:
            assert not _reads_secret(step), f"step {index} reads a secret"
    for name, job in doc["jobs"].items():
        other = job if name != "build-and-publish" else {k: v for k, v in job.items() if k != "steps"}
        assert not _reads_secret(other), f"job {name} reads a secret"
    assert not _reads_secret({k: v for k, v in doc.items() if k != "jobs"})


@pytest.mark.unit
@pytest.mark.parametrize(
    "expression",
    ["${{ secrets.X }}", "${{ secrets['X'] }}", "${{ toJSON(secrets) }}", "${{ format('{0}', secrets) }}"],
)
def test_reads_secret_catches_every_expression_form(expression):
    assert _reads_secret({"run": "echo", "env": {"A": expression}})


@pytest.mark.unit
def test_reads_secret_catches_a_secrets_key_and_ignores_lookalikes():
    assert _reads_secret({"uses": "x/y/.github/workflows/z.yml@abc", "secrets": "inherit"})  # pragma: allowlist secret
    assert not _reads_secret({"env": {"A": "${{ github.sha }}", "B": "${{ vars.no_secrets_here }}"}})


@pytest.mark.unit
@pytest.mark.parametrize("injection", ["${{ toJSON(secrets) }}", "${{ secrets['PACKAGES_R2_ACCOUNT_ID'] }}"])
def test_the_secret_check_rejects_a_workflow_that_leaks_into_another_step(injection):
    steps = _steps()
    publish = _publish_index(steps)
    mutated = [dict(step) for step in steps]
    other = 0 if publish != 0 else 1
    mutated[other]["env"] = {"LEAK": injection}
    assert any(_reads_secret(step) for i, step in enumerate(mutated) if i != publish)


@pytest.mark.unit
def test_the_secret_check_rejects_inherited_secrets_on_a_job():
    job = dict(_load()["jobs"]["runner"])
    job["secrets"] = "inherit"  # pragma: allowlist secret
    assert _reads_secret(job)


@pytest.mark.unit
def test_no_job_passes_secrets_down():
    for name, job in _load()["jobs"].items():
        assert "secrets" not in job, f"job {name} has a secrets key"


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


def _checkout_with(steps: list[dict[str, Any]]) -> dict[str, Any]:
    checkouts = [s for s in steps if s.get("uses", "").startswith("actions/checkout@")]
    assert len(checkouts) == 1
    return checkouts[0].get("with", {})


@pytest.mark.unit
def test_tag_commit_must_be_on_main_before_build_or_publish():
    steps = _steps()
    guard = _step_index(steps, "merge-base --is-ancestor")
    run = steps[guard]["run"]
    assert "origin/main" in run
    assert "GITHUB_SHA" in run
    assert "exit 1" in run
    assert guard < _step_index(steps, "python -m build")
    assert guard < _publish_index(steps)
    assert not _reads_secret(steps[guard])
    assert "env" not in steps[guard] or not steps[guard]["env"]
    assert _checkout_with(steps).get("fetch-depth") == 0


@pytest.mark.unit
def test_the_branch_guard_runs_right_after_checkout():
    steps = _steps()
    checkout = next(i for i, s in enumerate(steps) if s.get("uses", "").startswith("actions/checkout@"))
    assert _step_index(steps, "merge-base --is-ancestor") == checkout + 1


@pytest.mark.unit
def test_build_toolchain_is_pinned_exactly():
    steps = _steps()
    runs = "\n".join(s.get("run", "") for s in steps)
    assert "uv sync --frozen" in runs
    for tool in ("uv", "build", "hatchling"):
        assert re.search(rf"(?<![\w-]){tool}==\d+(\.\d+)+(?![\w.])", runs), f"{tool} is not pinned with =="
    assert "--no-build-isolation" in runs or "--no-isolation" in runs
    assert not re.search(r"pip install[^\n]*\.\[dev\]", runs)
    assert not re.search(r"pip install build(?!=)", runs)


@pytest.mark.unit
def test_wheel_version_is_read_with_an_anchored_pattern_not_cut():
    steps = _steps()
    run = steps[_step_index(steps, "wheel is ${WHEEL_VERSION}")]["run"]
    assert "cut -d-" not in run
    assert "crew_auth-" in run
