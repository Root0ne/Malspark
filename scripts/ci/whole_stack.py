"""Run one analysis through the whole compose stack, from its first start to its report.

    python scripts/ci/whole_stack.py run --stub-host 172.17.0.1
    python scripts/ci/whole_stack.py logs

``run`` takes a stack that ``docker-up`` has just started on a fresh checkout
through what the documentation has an operator do: wait for the API, make the
first account with ``malspark create-admin``, connect Qdrant, read
``/health?deep=true``, connect a model, upload a file, analyse it and read the
report. The model is the rehearsal's scripted one (``scripts/rehearsal``),
which this process serves on the Docker host's address; the sandbox is the
mock, and no key of a provider exists here. It fails when a step does, and
when the finished run carries no verdict, no report or no STIX objects, sent
the model a request the real API would refuse, or fails one of the rehearsal
checks :data:`HELD` names: a stage that did not run, an analyst that did not
answer, a verdict the judge did not state. The checklist's other checks and
the run's degradation reasons are printed and fail nothing: a fresh checkout
holds no rule corpora, so a run there is degraded by design.

``logs`` prints the services' logs with every value of ``docker/.env`` that is
a secret taken out, as written, URL-quoted or in Base64, and with it every
Basic credential and every signed token.
"""

from __future__ import annotations

import argparse
import base64
import os
import re
import secrets
import subprocess
import sys
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.dev.malspark_dev import read_env  # noqa: E402

COMPOSE = ["docker", "compose", "-f", "docker-compose.yml"]
DOCKER_ENV = ROOT / "docker" / ".env"
EMAIL = "operator@example.com"
SIGN_IN = "WHOLE_STACK_SIGN_IN"
_SECRET_NAME = re.compile(r"PASSWORD|SECRET|TOKEN|KEY")
_SIGNED_TOKEN = re.compile(r"eyJ[\w-]{5,}\.[\w-]+\.[\w-]+")
_BASIC = re.compile(r"\b(Basic\s+)[\w+/=-]{8,}", re.IGNORECASE)
# The rehearsal checks a run fails this job by; none of them needs a rule corpus.
HELD = ("every stage of the profile ran", "every analyst answered", "verdict stated by the judge")


# ------------------------------------------------------------------ the logs


def _in_base64(value: str) -> set[str]:
    """What Base64 of any text around ``value`` holds of it, in both alphabets.

    Three bytes make four characters, so what stands before the value shifts
    it to one of three places; the characters it shares with its neighbours
    are left off. A part under eight characters is too common to look for.
    """
    raw = value.encode()
    found = set()
    for before in range(3):
        text = base64.b64encode(bytes(before) + raw).decode()
        part = text[-(-before * 4 // 3) : (before + len(raw)) * 4 // 3]
        if len(part) >= 8:
            found |= {part, part.translate(str.maketrans("+/", "-_"))}
    return found


def masked(text: str, held: Iterable[str]) -> str:
    """``text`` with the held values out, plain, URL-quoted or in Base64, and every credential."""
    forms: set[str] = set()
    for value in filter(None, held):
        forms |= {value, quote(value, safe=""), *_in_base64(value)}
    for form in sorted(forms, key=len, reverse=True):
        text = text.replace(form, "[secret]")
    text = _BASIC.sub(r"\1[secret]", text)
    return _SIGNED_TOKEN.sub("[signed token]", text)


def values_to_mask(env: dict[str, str]) -> list[str]:
    return [value for name, value in env.items() if _SECRET_NAME.search(name) and value]


def print_logs() -> int:
    """The services' states and last lines, for a job that failed."""
    held = values_to_mask(read_env(DOCKER_ENV))
    for command in (["ps", "--all"], ["logs", "--no-color", "--timestamps", "--tail", "600"]):
        done = subprocess.run(
            [*COMPOSE, *command],
            cwd=ROOT / "docker",
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
        )
        print(masked(done.stdout, held), flush=True)
    return 0


# ------------------------------------------------------------------- the run


def unhealthy(health: dict[str, Any], optional: Iterable[str] = ()) -> list[str]:
    """What ``/health?deep=true`` says is not well, but for the components named ``optional``."""
    skipped = set(optional)
    components = health.get("components")
    if not isinstance(components, dict) or not components:
        return ["no component was probed"]
    return [
        f"{name}: {row.get('error') or 'not configured'}"
        for name, row in sorted(components.items())
        if name not in skipped and row.get("ok") is not True
    ]


def wait_for_health(api: str, seconds: float, optional: Iterable[str] = ()) -> None:
    """Return once the API answers and every component is well; else stop with what is not."""
    import httpx

    deadline = time.monotonic() + seconds
    while True:
        try:
            answer = httpx.get(f"{api}/health", params={"deep": "true"}, timeout=30)
            answer.raise_for_status()
            wrong = unhealthy(answer.json(), optional)
        except (httpx.HTTPError, ValueError) as exc:
            wrong = [f"{type(exc).__name__}: {exc}"]
        if not wrong:
            return
        if time.monotonic() > deadline:
            raise SystemExit(f"the stack is not healthy: {'; '.join(wrong)}")
        time.sleep(3)


def create_admin(password: str) -> None:
    """The first account, as the command line's page has a script make it."""
    subprocess.run(
        [*COMPOSE, "exec", "-T", "backend-api", "malspark", "create-admin", EMAIL]
        + ["--password-stdin"],
        cwd=ROOT / "docker",
        input=password + "\n",
        text=True,
        check=True,
        timeout=180,
    )


def connections(env: dict[str, str]) -> dict[str, Any]:
    """The settings the setup guides have an operator enter for this stack."""
    from scripts.rehearsal.inprocess import API_KEY

    return {
        "core.memory.backend": "qdrant",
        "core.memory.qdrant.url": "http://qdrant:6333",
        "core.memory.qdrant.api_key": env["QDRANT_API_KEY"],
        # Ghidra has no container here.
        "core.static.provider": "none",
        # The scripted model takes any key; the console asks for one.
        "core.llm.openai.api_key": API_KEY,
    }


def problems(record: Any) -> list[str]:
    """What the finished run lacks that every finished run has."""
    from scripts.rehearsal.checklist import check_run

    found = [f"{c.name}: {c.detail}" for c in check_run(record) if c.name in HELD and not c.ok]
    if record.job_status != "completed":
        found.append(f"the job ended {record.job_status}: {record.job_error}")
    if not record.verdict:
        found.append("the report carries no verdict")
    if not record.malware_report:
        found.append("no report was stored")
    if not record.markdown:
        found.append("the report has no Markdown rendering")
    if not record.stub_log:
        found.append("no request reached the model")
    refused = sorted({str(c["refused"]) for c in record.stub_log if c.get("refused")})
    found += [f"the model refused a request: {said}" for said in refused]
    return found


def stix_problems(bundle: dict[str, Any]) -> list[str]:
    """What the exported STIX bundle (``GET /reports/{id}/stix``) lacks."""
    if bundle.get("type") != "bundle":
        return [f"the STIX export is no bundle: {bundle.get('notice') or 'no notice'}"]
    if not bundle.get("objects"):
        return ["the STIX export holds no object"]
    return []


def exported(client: Any) -> list[str]:
    """The one finished job's report read as JSON and as STIX: what is wrong with either."""
    jobs = client.jobs_that_are(["completed"])
    if len(jobs) != 1:
        return [f"the API lists {len(jobs)} finished jobs, not one"]
    report = client.report(jobs[0])
    if not report:
        return ["the API serves no report of the job"]
    return stix_problems(client.stix(str(report["id"])))


def run(api: str, console: str, stub_host: str, out: Path) -> int:
    import httpx
    from scripts.rehearsal.checklist import check_run, degradations
    from scripts.rehearsal.run import StackClient, build_parser, run_against_stack

    # The memory is the one component that has to be connected first.
    wait_for_health(api, 300, optional=("memory",))
    password = secrets.token_urlsafe(24)
    create_admin(password)
    client = StackClient(api)
    client.login(EMAIL, password)
    client.save(connections(read_env(DOCKER_ENV)))
    wait_for_health(api, 120)
    print("the stack is healthy", flush=True)
    httpx.get(console, timeout=60, follow_redirects=True).raise_for_status()
    print("the console answers", flush=True)

    os.environ[SIGN_IN] = password
    options = ["--api", api, "--email", EMAIL, "--login-env", SIGN_IN, "--out", str(out)]
    options += ["--configure", "harness", "--stub-host", stub_host, "--timeout", "1500"]
    (record,) = run_against_stack(build_parser().parse_args(options))
    for check in check_run(record):
        if not check.ok and check.name not in HELD:
            print(f"checklist, not held against this run: {check.name}: {check.detail}")
    for reason in degradations(record):
        print(f"degraded: {reason}")
    found = problems(record)
    if record.job_status == "completed":
        found += exported(client)
    client.close()
    for line in found:
        print(f"FAIL {line}")
    if not found:
        print(f"one analysis ran to its report (verdict {record.verdict})")
    return 1 if found else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("logs", help="print the services' logs without a secret")
    runs = commands.add_parser("run", help="take a started stack through one analysis")
    runs.add_argument("--api", default="http://127.0.0.1:8000")
    runs.add_argument("--console", default="http://127.0.0.1:3000")
    runs.add_argument("--stub-host", required=True, help="the Docker bridge's gateway address")
    runs.add_argument("--out", type=Path, default=Path("whole-stack-results"))
    args = parser.parse_args(argv)
    if args.command == "logs":
        return print_logs()
    return run(args.api, args.console, args.stub_host, args.out)


if __name__ == "__main__":
    sys.exit(main())
