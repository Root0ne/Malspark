"""Another user's report, job, sample, sandbox report or API key is not found, and is in no list.

Two analysts and an administrator with rows of their own in one database, over
the app ``create_app()`` builds: its own routes, services, dependencies and
tokens, none of them replaced. Every route that takes an id is asked by the
other analyst for the first one's record and must answer as it answers for an
id nobody has, and is asked by the owner to show that the refusal is the
owner's filter and nothing else. Every list and count holds the caller's rows
alone. An administrator is an ordinary caller there too; what an administrator
sees more of is held at the end.
"""

from __future__ import annotations

import hashlib
import io
import re
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app.main import create_app
from app.models.audit import APIKey, AuditLog
from app.models.evidence import EvidenceEntry
from app.models.follow_up import JobFollowUp
from app.models.job import AnalysisJob
from app.models.report import AnalysisReport
from app.models.sample import Sample
from app.models.sandbox_report import SandboxReportRow
from app.models.settings import RuntimeSetting
from app.models.user import User
from app.services import object_store
from malspark.reporting.builder import MalwareReportBuilder
from tests.app_database import (
    WEBSOCKET,
    bearer,
    point_the_app_at,
    served_routes,
    sqlite_factory,
)

NOW = datetime(2026, 1, 1, tzinfo=UTC)
DECLARATION = {
    "name": "acme",
    "reader": "generic",
    "detect": [[{"path": "/acme", "types": ["object"]}]],
}
KEPT = b'{"kept": "whole"}'


class _Stored(io.BytesIO):
    """An object as the store's client answers it."""

    def stream(self, size: int) -> Iterator[bytes]:
        while chunk := self.read(size):
            yield chunk

    def release_conn(self) -> None:
        return None


class _Store:
    """The object store's client: every object holds the same bytes."""

    def bucket_exists(self, _bucket: str) -> bool:
        return True

    def get_object(self, _bucket: str, _path: str) -> _Stored:
        return _Stored(KEPT)

    def list_objects(self, _bucket: str, **_kw: Any) -> list[Any]:
        return []

    def remove_object(self, _bucket: str, _path: str) -> None:
        return None


class _Queue:
    """The worker's queue, which takes every job."""

    async def enqueue_job(self, *_args: Any, **_kw: Any) -> None:
        return None


def _document(name: str) -> dict[str, Any]:
    return (
        MalwareReportBuilder(
            file_hash=hashlib.sha256(name.encode()).hexdigest(),
            file_name=f"{name}.exe",
            sample_path=None,
            sandbox_report=None,
            reports={},
            isr_reports={},
            stix_output={"objects": []},
            run_summary={},
            discussion_history=[],
            final_decision="Malware",
        )
        .build_deterministic()
        .model_dump(mode="json")
    )


def _user(name: str, role: str = "analyst") -> User:
    return User(
        id=uuid.uuid4(),
        email=f"{name}@example.test",
        hashed_password="x",
        full_name=name,
        role=role,
        is_active=True,
        token_generation=0,
    )


def _record(owner: User, name: str, verdict: str, seconds: int) -> SimpleNamespace:
    """One of everything a user can own; ``rows`` in the order their references need."""
    ids = SimpleNamespace(
        **{
            kind: uuid.uuid4()
            for kind in ("sample", "sandbox_report", "job", "waiting_job", "report", "key", "log")
        },
        entry="ev_0001",
        name=name,
        tool=f"tool_{name}",
        verdict=verdict,
        seconds=seconds,
    )
    spilled = {
        "part": "answer",
        "key": f"{object_store.evidence_prefix(ids.job)}whole",
        "bytes": len(KEPT),
        "sha256": hashlib.sha256(KEPT).hexdigest(),
    }
    ids.rows = [
        [
            Sample(
                id=ids.sample,
                sha256=hashlib.sha256(name.encode()).hexdigest(),
                original_filename=f"{name}.exe",
                file_size_bytes=1,
                storage_path=f"samples/{name}",
                uploaded_by=owner.id,
            )
        ],
        [
            SandboxReportRow(
                id=ids.sandbox_report,
                sample_id=ids.sample,
                storage_path=f"sandbox/{name}",
                format="cape2",
                size_bytes=1,
                sha256_of_blob="0" * 64,
                sample_sha256_match=True,
                uploaded_by=owner.id,
            ),
            AnalysisJob(
                id=ids.job,
                sample_id=ids.sample,
                created_by=owner.id,
                status="completed",
                duration_seconds=seconds,
                config={},
            ),
            AnalysisJob(
                id=ids.waiting_job,
                sample_id=ids.sample,
                created_by=owner.id,
                status="pending",
                config={},
            ),
            APIKey(
                id=ids.key,
                user_id=owner.id,
                key_hash=hashlib.sha256(f"key of {name}".encode()).hexdigest(),
                key_prefix="mk_",
                name=f"key of {name}",
                is_active=True,
                token_generation=0,
            ),
            AuditLog(id=ids.log, user_id=owner.id, action="sample.upload", resource_id=name),
        ],
        [
            AnalysisReport(
                id=ids.report,
                job_id=ids.job,
                verdict=verdict,
                malware_report=_document(name),
                stix_bundle={"type": "bundle", "objects": []},
                mitre_techniques=[],
                run_summary={"evidence": {"by_tool": {ids.tool: 1}}},
            ),
            EvidenceEntry(
                job_id=ids.job,
                entry_id=ids.entry,
                agent="static",
                tool=ids.tool,
                seq=1,
                output=f"seen by {name}",
                spilled=[spilled],
            ),
        ],
        [
            JobFollowUp(
                job_id=ids.job,
                report_id=ids.report,
                asked_by=owner.id,
                question=f"asked by {name}",
                outcome="answered",
                answer={"question": f"asked by {name}", "outcome": "answered"},
                report_sha256="0" * 64,
                answered_at=NOW,
            )
        ],
    ]
    return ids


@pytest.fixture
def platform(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    factory = sqlite_factory()
    point_the_app_at(monkeypatch, factory)
    monkeypatch.setattr(object_store, "client", lambda *_a, **_kw: _Store())

    async def _queue(*_args: Any, **_kw: Any) -> _Queue:
        return _Queue()

    monkeypatch.setattr("arq.connections.create_pool", _queue)

    owner, other, admin = _user("owner"), _user("other"), _user("admin", role="admin")
    held = SimpleNamespace(
        owner=owner,
        other=other,
        admin=admin,
        theirs=_record(owner, "one", "Malware", 10),
        # Two of each, so that no count of one user's rows equals the other's.
        others=[_record(other, "two", "Benign", 30), _record(other, "three", "Benign", 50)],
    )
    session = factory().sync_session
    # Every model counts as reached: the probe gate reads a job before its sample.
    gate = RuntimeSetting(key="core.llm.require_probe", value=False, is_secret=False)
    session.add_all([owner, other, admin, gate])
    session.commit()
    for record in (held.theirs, *held.others):
        for rows in record.rows:
            session.add_all(rows)
            session.commit()
    session.close()
    held.client = TestClient(create_app())
    return held


def _ask(platform: SimpleNamespace, user: User, method: str, path: str, **kwargs: Any) -> Any:
    return platform.client.request(method, f"/api/v1{path}", headers=bearer(user), **kwargs)


# ``(method, path, what the owner is answered)`` of every route that names one
# record in its path. The path's ``{...}`` are the fields of ``_record``; the
# owner's answer is past the owner's filter, whether it serves the record or
# refuses it for another reason (a run still waiting, no reader for the body).
REPORT_ROUTES = [
    ("GET", "/reports/{report}", {200}),
    ("GET", "/reports/job/{job}", {200}),
    ("GET", "/reports/{report}/stix", {200}),
    ("GET", "/reports/{report}/stix?source=judge", {200}),
    ("GET", "/reports/{report}/attack-layer", {200}),
    ("GET", "/reports/{report}/misp-event", {200}),
    ("GET", "/reports/{report}/mitre", {200}),
    ("GET", "/reports/{report}/full", {200}),
    ("GET", "/reports/{report}/markdown", {200}),
    ("GET", "/reports/{report}/html", {200}),
    # 503 where the host has no PDF toolchain.
    ("GET", "/reports/{report}/pdf", {200, 503}),
    ("GET", "/reports/{report}/evidence-bundle.html", {200}),
    ("GET", "/reports/{report}/evidence-bundle.json", {200}),
    ("GET", "/reports/{report}/iocs", {200}),
    ("GET", "/reports/{report}/signatures/yara", {200}),
    ("GET", "/reports/{report}/timeline", {200}),
    ("POST", "/reports/{report}/enrich", {202}),
    ("DELETE", "/reports/{report}", {204}),
]
JOB_ROUTES = [
    ("GET", "/jobs/{job}", {200}),
    ("GET", "/jobs/{job}/events", {200}),
    ("GET", "/jobs/{job}/usage", {200}),
    ("GET", "/jobs/{job}/evidence", {200}),
    ("GET", "/jobs/{job}/evidence/call-map", {200}),
    ("GET", "/jobs/{job}/evidence/verify", {200}),
    ("GET", "/jobs/{job}/evidence/{entry}/objects/answer", {200}),
    ("GET", "/jobs/{job}/package", {200}),
    ("GET", "/jobs/{job}/follow-ups", {200}),
    # A run still waiting has nothing to answer from.
    ("POST", "/jobs/{waiting_job}/follow-ups", {409}),
    ("DELETE", "/jobs/{waiting_job}", {204}),
]
SAMPLE_ROUTES = [
    ("GET", "/samples/{sample}", {200}),
    # Its own run is still waiting.
    ("DELETE", "/samples/{sample}", {409}),
    ("GET", "/samples/{sample}/sandbox-reports", {200}),
    # The body is a report of no format the platform reads.
    ("POST", "/samples/{sample}/sandbox-reports", {415}),
    ("GET", "/samples/{sample}/sandbox-reports/{sandbox_report}/proposal", {200}),
    ("DELETE", "/samples/{sample}/sandbox-reports/{sandbox_report}", {204}),
]
KEY_ROUTES = [("DELETE", "/audit/api-keys/{key}", {204})]
ID_ROUTES = [*REPORT_ROUTES, *JOB_ROUTES, *SAMPLE_ROUTES, *KEY_ROUTES]

BODIES: dict[tuple[str, str], dict[str, Any]] = {
    ("POST", "/jobs/{waiting_job}/follow-ups"): {"json": {"question": "What did it write?"}},
    ("POST", "/samples/{sample}/sandbox-reports"): {
        "files": {"file": ("report.json", b"{}", "application/json")}
    },
}

# The other routes of the same resources: a list or a count (held below), a
# route that makes a record of the caller's own, or an administrator's.
OTHER_ROUTES = {
    ("GET", "/api/v1/reports"),
    ("GET", "/api/v1/reports/diff"),
    ("GET", "/api/v1/jobs"),
    ("POST", "/api/v1/jobs"),
    ("GET", "/api/v1/samples"),
    ("POST", "/api/v1/samples/upload"),
    ("GET", "/api/v1/dashboard/stats"),
    ("GET", "/api/v1/dashboard/tools"),
    ("GET", "/api/v1/audit/api-keys"),
    ("POST", "/api/v1/audit/api-keys"),
    ("GET", "/api/v1/audit/logs"),
    ("GET", "/api/v1/audit/logs/{log_id}"),
    ("GET", "/api/v1/sandbox-report-formats"),
    ("POST", "/api/v1/sandbox-report-formats/accept"),
    (WEBSOCKET, "/ws/analysis/{job_id}"),
}


def _shape(path: str) -> str:
    """A path with its parameters unnamed, a fixed value given for one included."""
    path = path.split("?", 1)[0].replace("/signatures/yara", "/signatures/{}")
    return re.sub(r"\{[^}]*\}", "{}", path.replace("/objects/answer", "/objects/{}"))


def test_every_route_of_these_resources_is_held_here(platform: SimpleNamespace) -> None:
    resources = re.compile(
        r"(/api/v1/(reports|jobs|samples|audit|dashboard|sandbox-report-formats)|/ws)(/|$)"
    )
    served = {
        (method, _shape(path))
        for method, path in served_routes(platform.client.app)
        if resources.match(path)
    }
    held = {(method, _shape(f"/api/v1{path}")) for method, path, _ in ID_ROUTES}
    held |= {(method, _shape(path)) for method, path in OTHER_ROUTES}
    assert served == held


@pytest.mark.parametrize(("method", "path", "served"), ID_ROUTES)
def test_another_user_s_record_is_not_found(
    platform: SimpleNamespace, method: str, path: str, served: set[int]
) -> None:
    url = path.format(**vars(platform.theirs))
    body = BODIES.get((method, path), {})
    nobody_s = path.format(
        **{
            kind: value if isinstance(value, str) else uuid.uuid4()
            for kind, value in vars(platform.theirs).items()
        }
    )

    absent = _ask(platform, platform.other, method, nobody_s, **body)
    refused = _ask(platform, platform.other, method, url, **body)
    refused_admin = None
    if not path.endswith("/proposal"):
        refused_admin = _ask(platform, platform.admin, method, url, **body)
    answered = _ask(platform, platform.owner, method, url, **body)

    assert refused.status_code == 404, refused.text[:300]
    assert _said(refused, url) == _said(absent, nobody_s), "the refusal says that the record exists"
    if refused_admin is not None:
        assert refused_admin.status_code == 404
    # Asked last, and of the same rows: nothing the others asked changed them.
    assert answered.status_code in served, answered.text[:300]


def _said(answer: Any, url: str) -> str:
    """The refusal, without the ids the caller itself sent."""
    text = str(answer.json())
    for sent in re.findall(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", url):
        text = text.replace(sent, "<id>")
    return text


@pytest.mark.parametrize("by", ["report", "job"])
def test_a_run_is_not_compared_with_another_user_s(platform: SimpleNamespace, by: str) -> None:
    mine, also_mine = (str(getattr(r, by)) for r in platform.others)
    theirs = str(getattr(platform.theirs, by))

    def _diff(a: str, b: str) -> int:
        return _ask(
            platform, platform.other, "GET", f"/reports/diff?by={by}&a={a}&b={b}"
        ).status_code

    assert _diff(mine, also_mine) == 200
    assert _diff(mine, theirs) == _diff(theirs, mine) == 404


def test_a_run_is_not_started_on_another_user_s_sample(platform: SimpleNamespace) -> None:
    def _start(user: User, sample: uuid.UUID, **config: Any) -> Any:
        body = {"sample_id": str(sample), "config": {k: str(v) for k, v in config.items()}}
        return _ask(platform, user, "POST", "/jobs", json=body)

    theirs, mine = platform.theirs, platform.others[0]
    assert _start(platform.other, theirs.sample).status_code == 404
    assert _start(platform.admin, theirs.sample).status_code == 404
    crossed = _start(platform.other, mine.sample, sandbox_report_id=theirs.sandbox_report)
    assert crossed.status_code == 404
    started = _start(platform.other, mine.sample, sandbox_report_id=mine.sandbox_report)
    assert started.status_code == 201, started.text


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/samples/{sample}/sandbox-reports/{sandbox_report}/proposal"),
        ("DELETE", "/samples/{sample}/sandbox-reports/{sandbox_report}"),
    ],
)
def test_another_user_s_sandbox_report_is_not_found_under_a_sample_of_one_s_own(
    platform: SimpleNamespace, method: str, path: str
) -> None:
    url = path.format(
        sample=platform.others[0].sample, sandbox_report=platform.theirs.sandbox_report
    )
    assert _ask(platform, platform.other, method, url).status_code == 404


def test_the_live_feed_of_another_user_s_run_is_closed_as_no_run(
    platform: SimpleNamespace,
) -> None:
    def _closed(user: User, job: uuid.UUID) -> tuple[int, str]:
        token = bearer(user)["Authorization"].removeprefix("Bearer ")
        with (
            pytest.raises(WebSocketDisconnect) as closed,
            platform.client.websocket_connect(
                f"/ws/analysis/{job}", subprotocols=["malspark.v1", f"malspark.v1.{token}"]
            ) as socket,
        ):
            socket.receive_text()
        return closed.value.code, closed.value.reason

    nobody_s = _closed(platform.other, uuid.uuid4())
    assert nobody_s[0] == 4404
    assert _closed(platform.other, platform.theirs.job) == nobody_s
    assert _closed(platform.admin, platform.theirs.job) == nobody_s


# Every list: its path and the ids of ``_record`` a record puts in it.
LISTS: list[tuple[str, Callable[[SimpleNamespace], set[uuid.UUID]]]] = [
    ("/reports", lambda r: {r.report}),
    ("/jobs", lambda r: {r.job, r.waiting_job}),
    ("/samples", lambda r: {r.sample}),
    ("/audit/api-keys", lambda r: {r.key}),
]


@pytest.mark.parametrize(("path", "listed"), LISTS)
def test_a_list_and_its_total_hold_the_caller_s_records_alone(
    platform: SimpleNamespace, path: str, listed: Callable[[SimpleNamespace], set[uuid.UUID]]
) -> None:
    for user, records in (
        (platform.owner, [platform.theirs]),
        (platform.other, platform.others),
        (platform.admin, []),
    ):
        body = _ask(platform, user, "GET", path).json()
        expected = {str(i) for record in records for i in listed(record)}
        assert {item["id"] for item in body["items"]} == expected
        assert body["total"] == len(expected)


def test_the_runs_of_another_user_s_sample_are_an_empty_list(platform: SimpleNamespace) -> None:
    url = f"/jobs?sample_id={platform.theirs.sample}"
    assert _ask(platform, platform.owner, "GET", url).json()["total"] == 2
    body = _ask(platform, platform.other, "GET", url).json()
    assert (body["items"], body["total"]) == ([], 0)


def test_the_dashboard_counts_the_caller_s_runs_alone(platform: SimpleNamespace) -> None:
    def _stats(user: User) -> dict[str, Any]:
        return _ask(platform, user, "GET", "/dashboard/stats").json()

    def _tools(user: User) -> dict[str, int]:
        body = _ask(platform, user, "GET", "/dashboard/tools").json()
        return {row["tool"]: row["calls"] for row in body["tools"]}

    assert _stats(platform.owner) == {
        "total_jobs": 2,
        "total_samples": 1,
        "jobs_by_status": {"completed": 1, "pending": 1},
        "verdict_distribution": {"Malware": 1},
        "verdicts_not_given": 0,
        "avg_duration_seconds": 10.0,
    }
    assert _stats(platform.other) == {
        "total_jobs": 4,
        "total_samples": 2,
        "jobs_by_status": {"completed": 2, "pending": 2},
        "verdict_distribution": {"Benign": 2},
        "verdicts_not_given": 0,
        "avg_duration_seconds": 40.0,
    }
    assert _stats(platform.admin)["total_jobs"] == 0
    assert _tools(platform.owner) == {platform.theirs.tool: 1}
    assert _tools(platform.other) == {record.tool: 1 for record in platform.others}
    assert _tools(platform.admin) == {}


# -- what an administrator sees more of ---------------------------------------


def test_the_audit_log_is_an_administrator_s_and_holds_every_user_s_rows(
    platform: SimpleNamespace,
) -> None:
    records = [platform.theirs, *platform.others]
    one = f"/audit/logs/{platform.theirs.log}"

    listed = _ask(platform, platform.admin, "GET", "/audit/logs").json()
    assert {row["id"] for row in listed["items"]} == {str(record.log) for record in records}
    assert listed["total"] == len(records)
    assert _ask(platform, platform.admin, "GET", one).json()["resource_id"] == "one"
    # The row's own user is no exception: the log is not the user's to read.
    for user in (platform.owner, platform.other):
        for path in ("/audit/logs", one):
            assert _ask(platform, user, "GET", path).status_code == 403


def test_an_administrator_reads_and_accepts_the_proposal_of_any_sandbox_report(
    platform: SimpleNamespace,
) -> None:
    theirs = platform.theirs
    url = f"/samples/{theirs.sample}/sandbox-reports/{theirs.sandbox_report}/proposal"
    assert _ask(platform, platform.admin, "GET", url).json()["id"] == str(theirs.sandbox_report)

    def _accept(user: User, sample: uuid.UUID) -> int:
        body = {
            "declaration": DECLARATION,
            "sample_id": str(sample),
            "report_id": str(theirs.sandbox_report),
        }
        return _ask(platform, user, "POST", "/sandbox-report-formats/accept", json=body).status_code

    # The report is read already, which is said only to who may accept it.
    assert _accept(platform.admin, theirs.sample) == 409
    assert _accept(platform.admin, uuid.uuid4()) == 404
    assert _accept(platform.owner, theirs.sample) == _accept(platform.other, theirs.sample) == 403
