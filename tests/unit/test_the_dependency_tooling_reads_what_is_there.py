"""Dependabot, the advisory audit and the nightly fuzzing are pointed at what is there.

Dependabot runs on a file it was never meant to read, or on an image no
registry holds, end without an update and say so only in their own log; a base
image or an extra nobody names raises no alert at all. These hold the files
that name them against the tree.
"""

from __future__ import annotations

import fnmatch
import importlib.util
import re
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"


def _workflow(name: str) -> dict[Any, Any]:
    return yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))


def _runs(job: dict[str, Any]) -> list[str]:
    return [step["run"] for step in job["steps"] if "run" in step]


def _dependabot(ecosystem: str) -> list[dict[str, Any]]:
    config = yaml.safe_load((ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8"))
    return [entry for entry in config["updates"] if entry["package-ecosystem"] == ecosystem]


def _tracked(*patterns: str) -> list[str]:
    listed = subprocess.run(
        ["git", "ls-files", *patterns], cwd=ROOT, check=True, capture_output=True, text=True
    )
    return listed.stdout.splitlines()


# ---------------------------------------------------------------- Dependabot


def test_no_tracked_text_file_reads_as_requirements_unless_it_is_one() -> None:
    """Dependabot takes a ``.txt`` whose every line is a bare name for a requirements file."""
    name = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*(\[.*\])?\s*([=<>!~;].*)?")
    files = _tracked("*.txt")
    assert files
    for path in files:
        if "requirements" in path:
            continue
        lines = (ROOT / path).read_text(encoding="utf-8").splitlines()
        stated = [line.strip() for line in lines if line.strip() and not line.startswith("#")]
        assert not all(name.fullmatch(line) for line in stated), path


def test_dependabot_watches_the_base_image_of_every_dockerfile() -> None:
    (entry,) = _dependabot("docker")
    dockerfiles = _tracked("*Dockerfile", "*Dockerfile.*")
    assert len(dockerfiles) > 8
    for path in dockerfiles:
        directory = f"/{Path(path).parent.as_posix()}"
        assert any(fnmatch.fnmatch(directory, d) for d in entry["directories"]), path


def test_dependabot_looks_up_no_image_that_is_built_here() -> None:
    (entry,) = _dependabot("docker-compose")
    whole = [i["dependency-name"] for i in entry["ignore"] if set(i) == {"dependency-name"}]
    seen = 0
    for path in (ROOT / "docker").glob("docker-compose*.yml"):
        for image in re.findall(r"^\s+image: (\S+)", path.read_text(encoding="utf-8"), re.M):
            seen += 1
            name = image.split("@")[0].split(":")[0]
            ignored = any(fnmatch.fnmatch(name, pattern) for pattern in whole)
            # What compose pulls is pinned by digest; what it builds cannot be.
            assert ignored == ("@sha256:" not in image), image
    assert seen > 8


def test_the_sidecars_shared_pins_move_in_one_pull_request() -> None:
    """A test holds the sidecars' requirements to each other, majors included."""
    (entry,) = _dependabot("pip")
    pinned = {f"/{Path(path).parent.as_posix()}" for path in _tracked("services/*requirements.txt")}
    assert set(entry["directories"]) == pinned and len(pinned) > 2
    grouped = [kind for group in entry["groups"].values() for kind in group["update-types"]]
    assert sorted(grouped) == ["major", "minor", "patch"]
    assert not any("patterns" in group for group in entry["groups"].values())


def test_dependabot_opens_at_most_three_pull_requests_an_ecosystem() -> None:
    config = yaml.safe_load((ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8"))
    ecosystems = {entry["package-ecosystem"] for entry in config["updates"]}
    for ecosystem in ecosystems:
        # An entry that names no limit has Dependabot's own, five.
        limits = [entry.get("open-pull-requests-limit", 5) for entry in _dependabot(ecosystem)]
        assert sum(limits) <= 3, ecosystem


# ---------------------------------------------------------------- advisories and fuzzing


def test_the_dependency_submission_exports_every_extra(monkeypatch: pytest.MonkeyPatch) -> None:
    script = ROOT / "scripts" / "ci" / "submit_dependency_snapshot.py"
    spec = importlib.util.spec_from_file_location("submit_dependency_snapshot", script)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    ran: list[list[str]] = []

    def run(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        ran.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout="py7zr==1.0.0\n", stderr="")

    monkeypatch.setattr(module.subprocess, "run", run)
    monkeypatch.setattr(module.sys, "argv", ["submit", "--dry-run"])
    assert module.main() == 0
    assert len(ran) == 2
    assert all("--all-extras" in cmd for cmd in ran)


def test_the_scheduled_audit_reads_dev_s_lockfiles() -> None:
    workflow = _workflow("dependency-audit.yml")
    assert workflow[True]["schedule"]
    assert "pull_request" not in workflow[True] and "push" not in workflow[True]
    for job in workflow["jobs"].values():
        checkout = job["steps"][0]
        assert checkout["with"]["ref"] == "${{ github.event_name == 'schedule' && 'dev' || '' }}"
    runs = [run for job in workflow["jobs"].values() for run in _runs(job)]
    # The scanner reads the osv-scanner.toml beside the lockfile it is given.
    assert any("scan source --lockfile uv.lock" in run for run in runs)
    assert (ROOT / "osv-scanner.toml").is_file() and (ROOT / "uv.lock").is_file()
    assert any("npm audit" in run for run in runs)


def test_the_nightly_fuzzing_is_started_on_dev_by_a_job_that_can_do_nothing_else() -> None:
    workflow = _workflow("cflite.yml")
    assert "workflow_dispatch" in workflow[True]
    job = workflow["jobs"]["batch-on-dev"]
    # Only the schedule dispatches: a dispatched run that did would never end.
    assert job["if"] == "github.event_name == 'schedule'"
    assert job["permissions"] == {"actions": "write"}
    (step,) = job["steps"]
    assert "gh workflow run cflite.yml" in step["run"] and "--ref dev" in step["run"]
    batch = workflow["jobs"]["batch"]
    assert "github.ref" in batch["concurrency"]["group"]


def test_the_readme_lists_every_harness() -> None:
    readme = (ROOT / "fuzz" / "README.md").read_text(encoding="utf-8")
    harnesses = sorted(path.name for path in (ROOT / "fuzz").glob("fuzz_*.py"))
    assert harnesses == sorted(re.findall(r"^\| `(fuzz_\w+\.py)`", readme, re.MULTILINE))
