"""CI tests what the images ship, on the servers compose runs, for every commit.

These hold the workflow files themselves: the extras of the Linux test jobs
against the backend image's, the PostgreSQL job against compose, and which runs
a newer push may cancel.
"""

from __future__ import annotations

import re
import subprocess
import tomllib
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


def _tracked(*patterns: str) -> list[str]:
    listed = subprocess.run(
        ["git", "ls-files", *patterns], cwd=ROOT, check=True, capture_output=True, text=True
    )
    return listed.stdout.splitlines()


# ---------------------------------------------------------------- the extras


def _extras(command: str) -> set[str]:
    return set(re.findall(r"--extra (\S+)", command))


def _image_extras() -> set[str]:
    text = (ROOT / "docker" / "Dockerfile.backend").read_text(encoding="utf-8")
    syncs = re.findall(r"^RUN uv sync .*$", text, re.MULTILINE)
    assert syncs
    (extras,) = {frozenset(_extras(sync)) for sync in syncs}
    return set(extras)


@pytest.mark.parametrize("job", ["test-shard", "test-shard-map"])
def test_the_linux_shards_install_the_extras_the_image_ships(job: str) -> None:
    (sync,) = [run for run in _runs(_workflow("ci.yml")["jobs"][job]) if "uv sync" in run]
    assert _extras(sync) == _image_extras() != set()


def test_a_shard_proves_the_optional_libraries_import_before_it_runs() -> None:
    runs = _runs(_workflow("ci.yml")["jobs"]["test-shard"])
    (proof,) = [index for index, run in enumerate(runs) if "import androguard" in run]
    (tests,) = [index for index, run in enumerate(runs) if "uv run pytest" in run]
    assert proof < tests
    with (ROOT / "pyproject.toml").open("rb") as handle:
        extras = tomllib.load(handle)["project"]["optional-dependencies"]
    assert set(extras) == _image_extras()
    # The module a distribution installs, where it is not named like it.
    modules = {"yara-python": "yara", "flare-capa": "capa"}
    for extra in extras.values():
        for requirement in extra:
            name = re.split(r"[<>=\[]", requirement, maxsplit=1)[0]
            assert re.search(rf"\b{modules.get(name, name)}\b", runs[proof]), name


@pytest.mark.parametrize(
    ("workflow", "job"),
    [
        ("macos.yml", "test-macos-shard"),
        ("platforms.yml", "windows-tests"),
        ("windows-nightly.yml", "windows-tests"),
    ],
)
def test_the_other_systems_run_without_the_extras(workflow: str, job: str) -> None:
    (sync,) = [run for run in _runs(_workflow(workflow)["jobs"][job]) if "uv sync" in run]
    assert "extra" not in sync


# ---------------------------------------------------------------- PostgreSQL


def test_the_postgres_job_runs_the_server_compose_pins_and_refuses_a_skip() -> None:
    compose = yaml.safe_load((ROOT / "docker" / "docker-compose.yml").read_text(encoding="utf-8"))
    job = _workflow("ci.yml")["jobs"]["test-postgres"]
    assert job["services"]["postgres"]["image"] == compose["services"]["postgres"]["image"]
    (step,) = [step for step in job["steps"] if "pytest" in step.get("run", "")]
    env = step["env"]
    assert env["MALSPARK_REQUIRE_POSTGRES"] == "1"
    assert "MALSPARK_TEST_POSTGRES_URL" in env
    # The tests name their own server; the platform's variable would be read by none of them.
    assert "DATABASE_URL" not in env
    assert "tests/postgres" in step["run"].split()
    # Every test file that takes a database on a real server is in the job.
    named = step["run"].split()
    taking = {
        path
        for path in _tracked("tests/*.py")
        if Path(path).name.startswith("test_")
        and path != Path(__file__).relative_to(ROOT).as_posix()
        and "tests.postgres_database import" in (ROOT / path).read_text(encoding="utf-8")
    }
    outside = {path for path in taking if not path.startswith("tests/postgres/")}
    assert outside and taking - outside, "the tests are no longer found by what they import"
    assert outside <= set(named)


# ---------------------------------------------------------------- macOS


def test_the_macos_suite_runs_on_what_was_merged_and_before_a_promotion() -> None:
    assert _workflow("macos.yml")[True] == {
        "push": {"branches": ["main", "dev"]},
        "pull_request": {"branches": ["main"]},
    }
    # A pull request against dev still installs on macOS.
    platforms = _workflow("platforms.yml")
    assert "dev" in platforms[True]["pull_request"]["branches"]
    assert "macos-latest" in platforms["jobs"]["install"]["strategy"]["matrix"]["os"]


# ---------------------------------------------------------------- cancelled runs


def _pushes_to_branches(workflow: dict[Any, Any]) -> bool:
    # YAML reads the key ``on`` as true.
    return bool((workflow[True].get("push") or {}).get("branches"))


def test_a_push_to_a_branch_is_never_cancelled_by_the_next() -> None:
    seen = 0
    for path in sorted(WORKFLOWS.glob("*.yml")):
        workflow = _workflow(path.name)
        concurrency = workflow.get("concurrency")
        if not _pushes_to_branches(workflow) or concurrency is None:
            continue
        seen += 1
        # A group of its own per run: a run waiting in a shared group is
        # cancelled by the next one even where nothing in progress is.
        assert concurrency == {
            "group": "${{ github.workflow }}-${{ github.event_name == 'pull_request' "
            "&& github.ref || github.run_id }}",
            "cancel-in-progress": "${{ github.event_name == 'pull_request' }}",
        }, path.name
    assert seen >= 4
