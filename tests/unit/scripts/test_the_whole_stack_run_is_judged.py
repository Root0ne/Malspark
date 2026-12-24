"""The whole-stack job fails on a stack that is not well and on a run without its report.

Docker runs in CI alone. What is held here is what the script decides from the
answers it is given, that the logs it prints carry no secret, and that the
workflow starts the stack the documented way and closes it afterwards.
"""

from __future__ import annotations

import base64
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
import yaml
from scripts.ci import whole_stack
from scripts.rehearsal.checklist import RunRecord
from scripts.rehearsal.run import StackClient, build_parser

ROOT = Path(__file__).resolve().parents[3]
WORKFLOW = ROOT / ".github" / "workflows" / "whole-stack.yml"


def _summary(**over: Any) -> dict[str, Any]:
    stage = {"key": "analysis", "kind": "analysis", "ran": True, "failure": False}
    return {"stages": [stage], "failed_analysts": [], "verdict_reading": "stated", **over}


def _record(**over: Any) -> RunRecord:
    held: dict[str, Any] = {
        "scenario": "normal",
        "job_status": "completed",
        "verdict": "Suspicious",
        "malware_report": {"title": "x"},
        "markdown": "# x",
        "stub_log": [{"status": 200, "refused": ""}],
        "required_stages": {"analysis": ["static"]},
        "run_summary": _summary(),
        "events": [{"type": f"stage_{at}", "stage": "analysis"} for at in ("started", "finished")],
        "claims_in_force": {"static": ["a claim"]},
    }
    return RunRecord(**{**held, **over})


def test_a_finished_run_has_no_problem() -> None:
    assert whole_stack.problems(_record()) == []


@pytest.mark.parametrize(
    ("over", "said"),
    [
        ({"job_status": "failed", "job_error": "the worker stopped"}, "the worker stopped"),
        ({"verdict": ""}, "no verdict"),
        ({"malware_report": {}}, "no report"),
        ({"markdown": ""}, "Markdown"),
        ({"stub_log": []}, "no request reached the model"),
        ({"stub_log": [{"status": 400, "refused": "max_tokens: too large"}]}, "too large"),
        (
            {"run_summary": _summary(stages=[{"key": "analysis", "ran": True, "failure": True}])},
            "every stage of the profile ran: analysis: failed",
        ),
        (
            {"run_summary": _summary(failed_analysts=["static"])},
            "every analyst answered: static: failed",
        ),
        ({"run_summary": _summary(verdict_reading="")}, "verdict stated by the judge"),
    ],
)
def test_what_a_run_lacks_is_said(over: dict[str, Any], said: str) -> None:
    (found,) = whole_stack.problems(_record(**over))
    assert said in found


def _client(stix: dict[str, Any], jobs: int = 1) -> StackClient:
    def answer(request: httpx.Request) -> httpx.Response:
        path = request.url.path.removeprefix("/api/v1")
        if path == "/jobs":
            assert request.url.params["status"] == "completed"
            return httpx.Response(200, json={"items": [{"id": f"job{n}"} for n in range(jobs)]})
        if path == "/reports/job/job0":
            return httpx.Response(200, json={"id": "report0"})
        assert path == "/reports/report0/stix"
        return httpx.Response(200, json=stix)

    return StackClient("http://stack", transport=httpx.MockTransport(answer))


def test_the_report_is_read_as_json_and_as_stix() -> None:
    assert whole_stack.exported(_client({"type": "bundle", "objects": [{"type": "malware"}]})) == []


@pytest.mark.parametrize(
    ("stix", "said"),
    [
        ({"type": "bundle", "objects": []}, "no object"),
        ({"published": False, "notice": "a draft", "bundle": {"type": "bundle"}}, "a draft"),
    ],
)
def test_an_empty_or_unpublished_export_is_a_problem(stix: dict[str, Any], said: str) -> None:
    (found,) = whole_stack.exported(_client(stix))
    assert said in found


def test_a_job_the_api_does_not_list_is_a_problem() -> None:
    assert "0 finished jobs" in whole_stack.exported(_client({}, jobs=0))[0]


# ----------------------------------------------------------------- the stack


def test_every_component_has_to_be_well() -> None:
    health = {
        "components": {
            "database": {"ok": True, "error": None},
            "minio": {"ok": False, "error": "timeout"},
            "memory": {"ok": None, "error": None},
        }
    }
    assert whole_stack.unhealthy(health) == ["memory: not configured", "minio: timeout"]
    assert whole_stack.unhealthy(health, optional=("memory",)) == ["minio: timeout"]
    assert whole_stack.unhealthy({"status": "healthy"}) == ["no component was probed"]


def test_a_stack_that_stays_down_is_given_up_on_with_the_reason(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def refused(*_args: Any, **_kwargs: Any) -> Any:
        raise httpx.ConnectError("nothing listens")

    monkeypatch.setattr(httpx, "get", refused)
    with pytest.raises(SystemExit, match="nothing listens"):
        whole_stack.wait_for_health("http://stack", -1.0)


def test_the_first_password_goes_in_on_standard_input(monkeypatch: pytest.MonkeyPatch) -> None:
    ran: list[tuple[list[str], dict[str, Any]]] = []
    monkeypatch.setattr(
        whole_stack.subprocess, "run", lambda argv, **kwargs: ran.append((argv, kwargs))
    )
    word = "w" * 12
    whole_stack.create_admin(word)
    ((argv, kwargs),) = ran
    assert "create-admin" in argv and argv[-1] == "--password-stdin"
    assert word not in " ".join(argv) and kwargs["input"] == word + "\n"


def test_the_connections_are_settings_the_platform_takes() -> None:
    from malspark.core.settings_overrides import build_settings

    entered = whole_stack.connections({"QDRANT_API_KEY": "k" * 12})
    settings = build_settings({k.removeprefix("core."): v for k, v in entered.items()})
    assert settings.memory.backend == "qdrant"
    assert settings.memory.qdrant.url == "http://qdrant:6333"


# ------------------------------------------------------------------ the logs


def test_the_logs_carry_no_secret(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    word, plain = "p/" + "w" * 12, "malspark-user"
    jwt = "eyJ" + "a" * 20 + "." + "b" * 20 + "." + "c" * 20
    monkeypatch.setattr(
        whole_stack,
        "read_env",
        lambda _path: {"POSTGRES_PASSWORD": word, "POSTGRES_USER": plain, "DIE_TOKEN": ""},
    )
    said = f"{plain} signed in with {word} at redis://:p%2F{'w' * 12}@redis, bearer {jwt}\n"
    monkeypatch.setattr(
        whole_stack.subprocess, "run", lambda *_a, **_k: SimpleNamespace(stdout=said)
    )
    assert whole_stack.main(["logs"]) == 0
    out = capsys.readouterr().out
    assert plain in out and out.count("[secret]") == 4 and "[signed token]" in out
    assert "w" * 12 not in out and jwt not in out


@pytest.mark.parametrize("before", ["", "u:", "ab:", "abc:"])
@pytest.mark.parametrize("encode", [base64.b64encode, base64.urlsafe_b64encode])
def test_a_secret_in_base64_is_taken_out(before: str, encode: Any) -> None:
    word = "w?~" * 8
    text = encode(f"{before}{word}, and more".encode()).decode()
    left = whole_stack.masked(f"said {text} here", [word])
    assert left.startswith("said ") and left.endswith(" here") and "[secret]" in left
    # At most the characters the value shares with its neighbours are left of it.
    assert len(left) < len("said [secret] here") + len(text) - len(word)
    assert not any(part in left for part in (text[8:16], text[16:24]))


def test_a_basic_credential_is_taken_out_whoever_s_it_is() -> None:
    said = base64.b64encode(b"someone:else").decode()
    assert whole_stack.masked(f"authorization: Basic {said}\n", []) == (
        "authorization: Basic [secret]\n"
    )


# -------------------------------------------------------------- the workflow


def _job() -> dict[str, Any]:
    (job,) = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"].values()
    return dict(job)


def test_the_stack_is_started_the_documented_way_and_always_removed() -> None:
    steps = _job()["steps"]
    runs = [step.get("run", "") for step in steps]
    order = [
        next(i for i, run in enumerate(runs) if text in run)
        for text in ("env init", "docker-build", "docker-up", "iptables", "whole_stack.py run")
    ]
    assert order == sorted(order)
    (removed,) = [step for step in steps if "down -v" in step.get("run", "")]
    assert removed["if"] == "always()"
    (logs,) = [step for step in steps if "whole_stack.py logs" in step.get("run", "")]
    assert logs["if"] == "failure()"


def test_the_steps_limits_leave_the_job_time_for_its_logs_and_its_removal() -> None:
    job = _job()
    assert sum(step.get("timeout-minutes", 0) for step in job["steps"]) < job["timeout-minutes"]


def test_a_container_shown_to_answer_is_the_one_that_must_not_get_out() -> None:
    (closed,) = [step["run"] for step in _job()["steps"] if "iptables" in step.get("run", "")]
    inside, outside = (closed.index(url) for url in ("http://localhost:8000", "https://github.com"))
    assert inside < closed.index("iptables") < outside


def test_the_workflow_watches_every_file_it_runs() -> None:
    # YAML reads the key ``on`` as true.
    watched = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))[True]["pull_request"]["paths"]
    assert {"docker/**", "services/**", "uv.lock", "apps/web/package-lock.json"} <= set(watched)
    assert ".github/workflows/whole-stack.yml" in watched
    listed = subprocess.run(
        ["git", "ls-files", *(path for path in watched if "*" not in path)],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.splitlines()
    assert {"uv.lock", "scripts/dev/malspark_dev.py"} <= set(listed)


def test_the_rehearsal_takes_the_options_the_run_gives_it() -> None:
    options = ["--email", "a@example.com", "--configure", "harness", "--stub-host", "172.17.0.1"]
    args = build_parser().parse_args(options)
    assert args.configure == "harness" and args.scenario == "normal" and args.repeat == 1
