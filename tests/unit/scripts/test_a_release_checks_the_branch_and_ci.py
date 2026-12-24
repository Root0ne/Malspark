"""A release is built from a commit on main whose required checks succeeded, and replaces none.

``scripts/ci/release_gate.py`` holds the rules and ``release.yml`` runs them:
the gate job before anything is built, the tag rules before an image is named.
Nothing here reads the network.
"""

from __future__ import annotations

import importlib.util
import itertools
import json
import re
import subprocess
import tomllib
import urllib.error
import urllib.parse
from email.message import Message
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[3]
WORKFLOWS = ROOT / ".github" / "workflows"
SCRIPT = ROOT / "scripts" / "ci" / "release_gate.py"


def _module() -> Any:
    spec = importlib.util.spec_from_file_location("release_gate", SCRIPT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


gate = _module()


def _workflow(name: str) -> dict[str, Any]:
    return yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))


def _release_jobs() -> dict[str, dict[str, Any]]:
    return _workflow("release.yml")["jobs"]


# ---------------------------------------------------------------- the commit


def _git(cwd: Path, *args: str) -> str:
    identity = ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]
    done = subprocess.run(
        ["git", *identity, *args], cwd=cwd, check=True, capture_output=True, text=True
    )
    return done.stdout.strip()


def test_only_a_commit_main_holds_is_on_main(tmp_path: Path) -> None:
    _git(tmp_path, "init", "-q", "-b", "main")
    _git(tmp_path, "commit", "-q", "--allow-empty", "-m", "one")
    older = _git(tmp_path, "rev-parse", "HEAD")
    _git(tmp_path, "commit", "-q", "--allow-empty", "-m", "two")
    head = _git(tmp_path, "rev-parse", "HEAD")
    _git(tmp_path, "switch", "-q", "-c", "dev")
    _git(tmp_path, "commit", "-q", "--allow-empty", "-m", "three")
    ahead = _git(tmp_path, "rev-parse", "HEAD")

    assert gate.on_main(older, "main", tmp_path)
    assert gate.on_main(head, "main", tmp_path)
    assert not gate.on_main(ahead, "main", tmp_path)
    with pytest.raises(gate.Refused, match="could not compare"):
        gate.on_main(head, "origin/main", tmp_path)


def _run(name: str, conclusion: str | None = "success", **fields: Any) -> dict[str, Any]:
    return {
        "id": 1,
        "name": name,
        "status": "completed" if conclusion else "in_progress",
        "conclusion": conclusion,
        "app": {"slug": "github-actions"},
        **fields,
    }


def _all_but(name: str) -> list[dict[str, Any]]:
    return [_run(check) for check in gate.REQUIRED_CHECKS if check != name]


def test_a_check_is_read_by_its_newest_run_and_only_from_github_actions() -> None:
    lint = "Lint & Format"
    others = _all_but(lint)
    assert gate.read_checks([*others, _run(lint)]) == ({}, [])
    assert gate.read_checks(others) == ({}, [lint])
    assert gate.read_checks([*others, _run(lint, None)]) == ({}, [lint])
    again = [_run(lint, id=7), _run(lint, "failure", id=5)]
    assert gate.read_checks([*others, *again]) == ({}, [])
    assert gate.read_checks([*others, _run(lint, id=5), _run(lint, None, id=7)]) == ({}, [lint])
    foreign = _run(lint, app={"slug": "someone-else"})
    assert gate.read_checks([*others, foreign]) == ({}, [lint])


@pytest.mark.parametrize("conclusion", ["failure", "cancelled", "skipped", "timed_out", "neutral"])
def test_a_check_that_did_not_succeed_ends_the_wait_at_once(conclusion: str) -> None:
    runs = [*_all_but("Semgrep"), _run("Semgrep", conclusion)]
    with pytest.raises(gate.Refused, match=rf"Semgrep \({conclusion}\).*rerun this workflow"):
        gate.wait_for_checks(lambda: runs, wait_seconds=600, sleep=_never)


def _never(_seconds: float) -> None:
    raise AssertionError("it waited")


def test_running_checks_are_waited_for_and_then_pass() -> None:
    answers = iter([_all_but("Semgrep"), [*_all_but("Semgrep"), _run("Semgrep")]])
    slept: list[float] = []
    gate.wait_for_checks(
        lambda: next(answers), wait_seconds=600, clock=lambda: 0.0, sleep=slept.append
    )
    assert slept == [gate.POLL_SECONDS]


def test_the_wait_is_bounded_and_says_to_rerun() -> None:
    ticks = itertools.count(0, 60)
    slept: list[float] = []
    with pytest.raises(gate.Refused) as refused:
        gate.wait_for_checks(
            lambda: _all_but("Semgrep"),
            wait_seconds=300,
            clock=lambda: float(next(ticks)),
            sleep=slept.append,
        )
    assert str(refused.value) == (
        "after 5 minutes, not finished: Semgrep. Wait until they have succeeded on main, "
        "then rerun this workflow's failed jobs"
    )
    assert len(slept) == 4


def _http_error(code: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError("https://api.example", code, "said no", Message(), None)


def test_an_outage_is_waited_out_and_never_read_as_an_answer() -> None:
    answers: list[Any] = [urllib.error.URLError("unreachable"), _http_error(502), "all"]

    def fetch() -> list[dict[str, Any]]:
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return [_run(check) for check in gate.REQUIRED_CHECKS]

    gate.wait_for_checks(fetch, wait_seconds=600, clock=lambda: 0.0, sleep=lambda _s: None)
    assert answers == []

    def refused() -> list[dict[str, Any]]:
        raise _http_error(403)

    with pytest.raises(gate.Refused, match="could not be read"):
        gate.wait_for_checks(refused, wait_seconds=600, sleep=_never)


def _github(
    monkeypatch: pytest.MonkeyPatch,
    pushes: list[dict[str, Any]],
    checks: list[dict[str, Any]],
) -> list[str]:
    """Answer the gate's requests from two lists, a page at a time; returns the URLs asked."""
    asked: list[str] = []

    def opened(request: Any) -> tuple[bytes, dict[str, str]]:
        asked.append(request.full_url)
        url = urllib.parse.urlsplit(request.full_url)
        query = dict(urllib.parse.parse_qsl(url.query))
        page = slice((int(query["page"]) - 1) * 100, int(query["page"]) * 100)
        if url.path == "/repos/o/r/actions/runs":
            wanted = (query["head_sha"], query["event"], query["branch"])
            assert wanted == ("abc", "push", "main")
            return json.dumps({"workflow_runs": pushes[page]}).encode(), {}
        assert url.path == "/repos/o/r/commits/abc/check-runs"
        return json.dumps({"check_runs": checks[page]}).encode(), {}

    monkeypatch.setattr(gate, "_open", opened)
    return asked


def _read() -> Any:
    return gate.read_checks(gate.check_runs("o/r", "abc", "", "https://api.example"))


PUSH, PULL_REQUEST = {"id": 10}, {"id": 20}


def test_only_the_push_runs_on_main_answer_for_the_commit(monkeypatch: pytest.MonkeyPatch) -> None:
    pushed = [_run(check, check_suite=PUSH) for check in gate.REQUIRED_CHECKS]
    lint = "Lint & Format"
    failed = [_run(lint, "failure", check_suite=PUSH), *pushed[1:]]

    passed_later = _run(lint, id=9, check_suite=PULL_REQUEST)
    _github(monkeypatch, [{"check_suite_id": 10}], [*failed, passed_later])
    assert _read() == ({lint: "failure"}, [])

    cancelled_later = _run(lint, "cancelled", id=9, check_suite=PULL_REQUEST)
    _github(monkeypatch, [{"check_suite_id": 10}], [*pushed, cancelled_later])
    assert _read() == ({}, [])


def test_a_commit_with_no_push_run_yet_is_waited_for(monkeypatch: pytest.MonkeyPatch) -> None:
    passed = [_run(check, check_suite=PULL_REQUEST) for check in gate.REQUIRED_CHECKS]
    _github(monkeypatch, [], passed)
    assert _read() == ({}, list(gate.REQUIRED_CHECKS))


def test_every_page_of_both_lists_is_read(monkeypatch: pytest.MonkeyPatch) -> None:
    pushes = [{"check_suite_id": n} for n in range(101)]
    checks = [{"n": n, "check_suite": {"id": n}} for n in range(101)]
    asked = _github(monkeypatch, pushes, checks)
    runs = gate.check_runs("o/r", "abc", "", "https://api.example")
    assert [run["n"] for run in runs] == list(range(101))
    assert [url.rsplit("&page=", 1)[1] for url in asked] == ["1", "2", "1", "2"]


def _job_names(workflow: str) -> set[str]:
    """The names a workflow's jobs report under, a matrix written out."""
    names: set[str] = set()
    for key, job in _workflow(workflow)["jobs"].items():
        name = job.get("name", key)
        fields = re.findall(r"\$\{\{ matrix\.(\w+) \}\}", name)
        rows = (job.get("strategy") or {}).get("matrix", {}).get("include", [{}])
        for row in rows if fields else [{}]:
            written = name
            for field in fields:
                written = written.replace(f"${{{{ matrix.{field} }}}}", str(row.get(field)))
            names.add(written)
    return names


def test_each_required_check_is_a_job_a_push_to_main_runs() -> None:
    ran: set[str] = set()
    for path in WORKFLOWS.glob("*.yml"):
        # YAML reads the key ``on`` as true.
        push = _workflow(path.name)[True].get("push") or {}
        if "main" in push.get("branches", []) and "paths" not in push:
            ran |= _job_names(path.name)
    assert set(gate.REQUIRED_CHECKS) <= ran
    assert len(set(gate.REQUIRED_CHECKS)) == len(gate.REQUIRED_CHECKS)
    assert "Dependency review" not in ran


# ---------------------------------------------------------------- the tags


@pytest.mark.parametrize(
    ("tag", "tags", "line", "latest"),
    [
        ("v1.2.4", ["v1.2.3", "v1.2.4"], True, True),
        ("v1.2.3", ["v1.2.3", "v1.2.4"], False, False),
        ("v1.2.10", ["v1.2.9", "v1.2.10"], True, True),
        ("v1.2.4", ["v1.2.4", "v1.3.0"], True, False),
        ("v1.2.4", ["v1.2.4", "v1.2.5-rc1", "v1.2", "nightly"], True, True),
        ("v1.2.4-rc1", ["v1.2.4-rc1"], False, False),
    ],
)
def test_a_moving_tag_moves_only_for_the_highest_release(
    tag: str, tags: list[str], line: bool, latest: bool
) -> None:
    assert gate.moving_tags(tag, tags) == {"line": line, "latest": latest}


def test_the_tags_are_the_remote_s(tmp_path: Path) -> None:
    origin, clone = tmp_path / "origin", tmp_path / "clone"
    origin.mkdir()
    _git(origin, "init", "-q", "-b", "main")
    _git(origin, "commit", "-q", "--allow-empty", "-m", "one")
    _git(origin, "tag", "v1.0.0")
    _git(tmp_path, "clone", "-q", str(origin), str(clone))
    _git(origin, "tag", "-a", "v1.0.1", "-m", "v1.0.1")
    assert gate.remote_tags(clone) == ["v1.0.0", "v1.0.1"]


def test_a_published_version_is_kept_and_never_overwritten() -> None:
    image, built = "ghcr.io/o/n", {"sha256:a", "sha256:b"}
    assert gate.digest_to_keep(image, "1.2.3", None, built) == ""
    same = gate.Published("sha256:list", frozenset(built))
    assert gate.digest_to_keep(image, "1.2.3", same, built) == "sha256:list"
    for other in ({"sha256:a"}, {"sha256:a", "sha256:c"}, set()):
        found = gate.Published("sha256:list", frozenset(other))
        with pytest.raises(gate.Refused, match="is not overwritten"):
            gate.digest_to_keep(image, "1.2.3", found, built)
    with pytest.raises(gate.Refused, match="no digest"):
        gate.digest_to_keep(image, "1.2.3", None, set())


def test_only_the_registry_s_not_found_is_an_absent_version(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    answers: list[Any] = []

    def opened(request: Any) -> tuple[bytes, dict[str, str]]:
        if "/token?" in request.full_url:
            assert "scope=repository%3Ao%2Fn%3Apull&service=ghcr.io" in request.full_url
            return b'{"token": "t"}', {}
        assert request.full_url == "https://ghcr.io/v2/o/n/manifests/1.2.3"
        answer = answers.pop()
        if isinstance(answer, Exception):
            raise answer
        return answer, {"docker-content-digest": "sha256:list"}

    monkeypatch.setattr(gate, "_open", opened)
    answers.append(b'{"manifests": [{"digest": "sha256:a"}]}')
    found = gate.published("ghcr.io/o/n", "1.2.3", "u", "")
    assert found == ("sha256:list", frozenset({"sha256:a"}))
    answers.append(_http_error(404))
    assert gate.published("ghcr.io/o/n", "1.2.3", "u", "") is None
    answers.append(_http_error(403))
    with pytest.raises(urllib.error.HTTPError):
        gate.published("ghcr.io/o/n", "1.2.3", "u", "")


# ---------------------------------------------------------------- the workflow


def _needs(job: dict[str, Any]) -> list[str]:
    needs = job.get("needs", [])
    return [needs] if isinstance(needs, str) else needs


def _runs(job: dict[str, Any]) -> list[str]:
    return [step["run"] for step in job["steps"] if "run" in step]


def test_every_release_job_waits_for_the_gate() -> None:
    jobs = _release_jobs()

    def gated(name: str) -> bool:
        return name == "gate" or any(gated(needed) for needed in _needs(jobs[name]))

    assert _needs(jobs["gate"]) == []
    assert [name for name in jobs if not gated(name)] == []
    # ``if: always()`` would run a job whatever the gate said.
    assert [name for name, job in jobs.items() if "if" in job] == []


def test_the_gate_reads_the_whole_history_and_can_write_nothing() -> None:
    job = _release_jobs()["gate"]
    checkout = job["steps"][0]
    assert checkout["with"]["fetch-depth"] == 0
    assert job["permissions"] == {"contents": "read", "checks": "read", "actions": "read"}
    (run,) = [run for run in _runs(job) if "release_gate.py commit" in run]
    waited = int(run.rsplit("--wait-minutes ", 1)[1])
    assert waited < job["timeout-minutes"], "the job would be cut before it says why"


def test_no_job_that_builds_the_package_can_sign_it() -> None:
    jobs = _release_jobs()
    builds = [name for name, job in jobs.items() if any("uv build" in r for r in _runs(job))]
    assert builds == ["python-build"]
    assert jobs["python-build"]["permissions"] == {"contents": "read"}
    (build,) = [run for run in _runs(jobs["python-build"]) if "uv build" in run]
    assert "--build-constraints scripts/ci/build-requirements.txt --require-hashes" in build
    signer = jobs["python"]
    assert _needs(signer) == ["python-build"]
    assert not any("checkout" in step.get("uses", "") for step in signer["steps"])


def test_the_build_requirements_pin_the_build_backend_by_hash() -> None:
    with (ROOT / "pyproject.toml").open("rb") as handle:
        wanted = tomllib.load(handle)["build-system"]["requires"]
    text = (ROOT / "scripts" / "ci" / "build-requirements.txt").read_text(encoding="utf-8")
    entries = re.split(r"\n(?=\S)", re.sub(r"(?m)^#.*\n", "", text).strip())
    pinned = {}
    for entry in entries:
        name, _, rest = entry.partition("==")
        assert re.search(r"--hash=sha256:[0-9a-f]{64}", rest), name
        pinned[name] = rest
    assert set(wanted) <= set(pinned)


def test_an_image_is_named_only_after_its_tags_were_checked() -> None:
    steps = _release_jobs()["manifests"]["steps"]
    at = {step["id"]: index for index, step in enumerate(steps) if "id" in step}
    assert at["moving"] < at["meta"] < at["published"] < at["manifest"]
    meta = steps[at["meta"]]["with"]
    assert "pattern={{major}}.{{minor}},enable=${{ steps.moving.outputs.line }}" in meta["tags"]
    assert meta["flavor"].strip() == "latest=${{ steps.moving.outputs.latest }}"
    create = steps[at["manifest"]]
    assert create["env"]["PUBLISHED"] == "${{ steps.published.outputs.digest }}"
    kept = create["run"].split('if [ -n "${PUBLISHED}" ]; then', 1)[1].split("\nfi\n", 1)[0]
    assert kept.rstrip().endswith("exit 0")
    assert '[ "$tag" = "${IMAGE}:${VERSION}" ] ||' in kept


def test_each_image_states_the_licences_of_this_repository_s_own_files() -> None:
    jobs = _release_jobs()
    files = {row["name"]: row["file"] for row in jobs["images"]["strategy"]["matrix"]["include"]}
    texts = {name: (ROOT / file).read_text("utf-8") for name, file in files.items()}
    (build,) = [step for step in jobs["images"]["steps"] if step.get("id") == "build"]
    (labels,) = [step for step in jobs["images"]["steps"] if step.get("id") == "meta"]
    (lists,) = [step for step in jobs["manifests"]["steps"] if step.get("id") == "meta"]
    key = "org.opencontainers.image.licenses="

    # Another project's program keeps the labels its own Dockerfile states.
    stated = {
        name: found.group(1)
        for name, text in texts.items()
        if (found := re.search(r'image\.licenses="([^"]+)"', text))
    }
    assert stated == {"minio": "AGPL-3.0-or-later"}
    assert build["with"]["labels"] == (
        "${{ matrix.name != 'minio' && steps.meta.outputs.labels || '' }}"
    )
    assert labels["with"]["labels"].strip() == f"{key}${{{{ env.LICENSES }}}}"
    assert lists["with"]["annotations"].strip() == (
        f"{key}${{{{ matrix.name == 'minio' && '{stated['minio']}' || env.LICENSES }}}}"
    )

    # The images that hold the one program under the GPL say so.
    program = re.compile(r"(?m)^COPY (?:.* )?(?:services/|oletools-mcp/ole_report\.py)(?: |$)")
    holding = sorted(name for name, text in texts.items() if program.search(text))
    ours = "LicenseRef-Malspark-1.0"
    for job in (jobs["images"], jobs["manifests"]):
        assert job["env"]["LICENSES"] == (
            f"${{{{ contains(fromJSON('{json.dumps(holding)}'), matrix.name)"
            f" && '{ours} AND GPL-3.0-or-later' || '{ours}' }}}}"
        )
