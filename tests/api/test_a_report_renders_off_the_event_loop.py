"""Every export renders in a slot of its own thread pool, never on the event loop.

* The loop goes on answering while a report is read into its model or rendered,
  whatever the format; the report page and its document are served from a thread.
* At most ``RENDER_SLOTS`` renders run at once; the next one waits its turn, and
  no report is read into its model before its turn.
* A request that is cancelled, or whose client leaves, while it waits is never
  rendered, and one that ends while it renders gives its slot back when the
  render returns.
* Reports rendered side by side are, byte for byte, the ones rendered alone.
"""

from __future__ import annotations

import asyncio
import gc
import threading
import uuid
import weakref
from collections.abc import Awaitable, Callable
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.api.v1 import reports as reports_module
from app.database import get_db
from app.deps import get_current_user
from app.main import create_app
from app.runtime_config import API_DEFAULTS, runtime_config
from app.services.report_service import ReportService
from malspark.reporting import misp
from malspark.reporting.models import MalwareReport, key_ordered
from malspark.reporting.renderers import HtmlRenderer, MarkdownRenderer, PdfRenderer, bundle
from malspark.reporting.renderers.layout import ANALYST, BUNDLE
from tests.api.test_report_service_malware_report import _build_malware_report_dict

Export = Callable[[ReportService], Awaitable[Any]]
USER = MagicMock()
EXPORTS: dict[str, Export] = {
    "markdown": lambda s: s.get_malware_report_markdown(uuid.uuid4(), USER),
    "html": lambda s: s.get_malware_report_html(uuid.uuid4(), USER),
    "pdf": lambda s: s.get_malware_report_pdf(uuid.uuid4(), USER),
    "bundle_html": lambda s: s.get_evidence_bundle_html(uuid.uuid4(), USER),
    "bundle_json": lambda s: s.get_evidence_bundle_json(uuid.uuid4(), USER),
    "misp": lambda s: s.get_malware_report_misp_event(uuid.uuid4(), USER),
    "iocs": lambda s: s.get_malware_report_iocs(uuid.uuid4(), USER, include="all"),
}
# The routes that serve the document itself, over the same service.
PAGES: dict[str, Export] = {
    "full": lambda s: reports_module.get_full_malware_report(uuid.uuid4(), user=USER, svc=s),
    "detail": lambda s: reports_module.get_report(uuid.uuid4(), user=USER, svc=s),
}


def _service() -> ReportService:
    svc = ReportService(db=AsyncMock())
    report = SimpleNamespace(
        id=uuid.uuid4(),
        job_id=uuid.uuid4(),
        verdict="Malware",
        overall_confidence=0.9,
        malware_category=None,
        stix_bundle=None,
        mitre_techniques=None,
        agent_reports=None,
        negotiation_log=None,
        run_summary=None,
        agent_findings=[],
        transcript=[],
        created_at="2026-09-19T00:00:00+00:00",
        malware_report=_build_malware_report_dict(),
    )
    svc.get_report = AsyncMock(return_value=report)  # type: ignore[method-assign]
    svc.report_layout = AsyncMock(return_value=ANALYST)  # type: ignore[method-assign]
    return svc


@pytest.fixture
def rendered_in(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """The name of the thread each renderer's work ran in."""
    threads: list[str] = []

    def _spied(owner: Any, name: str, *, static: bool = False, answer: Any = None) -> None:
        real = getattr(owner, name)

        def _spy(*args: Any, **kwargs: Any) -> Any:
            threads.append(threading.current_thread().name)
            return real(*args, **kwargs) if answer is None else answer

        monkeypatch.setattr(owner, name, staticmethod(_spy) if static else _spy)

    _spied(MarkdownRenderer, "render")
    _spied(HtmlRenderer, "render")
    _spied(PdfRenderer, "render_html", static=True, answer=b"%PDF-")
    _spied(bundle, "bundle_json")
    _spied(misp, "build_misp_event")
    return threads


@pytest.fixture
def modelled_in(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """The name of the thread each stored report was read into its model in."""
    threads: list[str] = []
    real = MalwareReport.model_validate

    def _spy(*args: Any, **kwargs: Any) -> MalwareReport:
        threads.append(threading.current_thread().name)
        return real(*args, **kwargs)

    monkeypatch.setattr(MalwareReport, "model_validate", _spy)
    return threads


@pytest.mark.asyncio
@pytest.mark.parametrize("name", [*EXPORTS, *PAGES])
async def test_no_format_is_made_on_the_event_loop(
    name: str, rendered_in: list[str], modelled_in: list[str]
) -> None:
    assert await {**EXPORTS, **PAGES}[name](_service())
    assert modelled_in and (rendered_in or name in ("iocs", *PAGES))
    assert threading.current_thread().name not in rendered_in + modelled_in
    if name in EXPORTS:
        # Read and rendered in the same slot, one after the other.
        assert {thread.rpartition("_")[0] for thread in modelled_in} == {"report-render"}
        assert len({*rendered_in, *modelled_in}) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("name", ["markdown", *PAGES])
async def test_the_database_connection_is_given_back_before_the_work(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    svc = _service()
    held: list[int] = []
    real = MalwareReport.model_validate

    def _spy(*args: Any, **kwargs: Any) -> MalwareReport:
        held.append(svc.db.commit.await_count)
        return real(*args, **kwargs)

    monkeypatch.setattr(MalwareReport, "model_validate", _spy)
    await {**EXPORTS, **PAGES}[name](svc)
    assert held and held[0] >= 1


@pytest.mark.asyncio
async def test_exports_asked_for_at_once_are_the_ones_rendered_alone() -> None:
    model = MalwareReport.model_validate(key_ordered(_build_malware_report_dict()))
    alone = {
        "markdown": MarkdownRenderer(layout=ANALYST).render(model),
        "html": HtmlRenderer(layout=ANALYST).render(model).encode(),
        "bundle_html": HtmlRenderer(layout=BUNDLE).render(model).encode(),
        "bundle_json": bundle.bundle_json(model).encode(),
    }
    asked = [name for name in alone for _ in range(3)]
    served = await asyncio.gather(*(EXPORTS[name](_service()) for name in asked))
    for name, export in zip(asked, served, strict=True):
        assert getattr(export, "content", export) == alone[name], name


class _Gate:
    """Renders that stay in their slot until they are let go."""

    def __init__(self) -> None:
        self.go = threading.Event()
        self.started: list[str] = []
        self._lock = threading.Lock()

    def render(self, name: str) -> Callable[[], str]:
        def _run() -> str:
            with self._lock:
                self.started.append(name)
            assert self.go.wait(20)
            return name

        return _run

    async def until_started(self, count: int) -> None:
        for _ in range(2000):
            if len(self.started) >= count:
                return
            await asyncio.sleep(0.005)
        raise AssertionError(f"only {self.started} started")


@pytest.mark.asyncio
async def test_the_third_render_waits_for_a_slot() -> None:
    from app.services import render_pool

    gate = _Gate()
    asked = [asyncio.create_task(render_pool.run_render(gate.render(n))) for n in ("a", "b", "c")]
    await gate.until_started(render_pool.RENDER_SLOTS)
    await asyncio.sleep(0.05)
    assert sorted(gate.started) == ["a", "b"]
    assert not any(task.done() for task in asked)
    gate.go.set()
    assert await asyncio.gather(*asked) == ["a", "b", "c"]


@pytest.mark.asyncio
async def test_a_cancelled_request_keeps_no_slot() -> None:
    from app.services import render_pool

    gate = _Gate()
    running = [asyncio.create_task(render_pool.run_render(gate.render(n))) for n in ("a", "b")]
    await gate.until_started(2)
    waiting = asyncio.create_task(render_pool.run_render(gate.render("gone")))
    await asyncio.sleep(0)
    for task in (*running, waiting):
        task.cancel()
    await asyncio.gather(*running, waiting, return_exceptions=True)
    # The two threads are still at work, so nothing else starts beside them.
    later = asyncio.create_task(render_pool.run_render(gate.render("later")))
    await asyncio.sleep(0.05)
    assert sorted(gate.started) == ["a", "b"]
    gate.go.set()
    assert await asyncio.wait_for(later, 20) == "later"
    assert "gone" not in gate.started


@pytest.mark.asyncio
@pytest.mark.parametrize("name", EXPORTS)
async def test_an_export_waiting_its_turn_holds_no_model_of_its_report(
    name: str, rendered_in: list[str], modelled_in: list[str]
) -> None:
    from app.services import render_pool

    gate = _Gate()
    running = [asyncio.create_task(render_pool.run_render(gate.render(n))) for n in ("a", "b")]
    await gate.until_started(2)
    waiting = [asyncio.create_task(EXPORTS[name](_service())) for _ in range(3)]
    await asyncio.sleep(0.05)
    assert modelled_in == [] and rendered_in == []
    gate.go.set()
    await asyncio.gather(*running)
    assert all(await asyncio.gather(*waiting))
    assert modelled_in


@pytest.mark.asyncio
async def test_a_request_whose_client_leaves_while_it_waits_is_never_rendered() -> None:
    from app.services import render_pool

    gate = _Gate()
    running = [asyncio.create_task(render_pool.run_render(gate.render(n))) for n in ("a", "b")]
    await gate.until_started(2)
    left = asyncio.Event()
    document = type("Document", (dict,), {})()
    held = weakref.ref(document)

    def _gone(document: Any = document) -> str:
        return gate.render("gone")()

    waiting = asyncio.create_task(render_pool.run_render(_gone, left.wait))
    later = asyncio.create_task(render_pool.run_render(gate.render("later"), asyncio.Event().wait))
    await asyncio.sleep(0)
    left.set()
    with pytest.raises(render_pool.ClientLeft):
        await waiting
    # What it asked for is let go of at once, not when its turn would have come: with
    # the loop's next step, since this one still holds the task it woke up for.
    del document, _gone, waiting
    await asyncio.sleep(0)
    gc.collect()
    assert held() is None
    gate.go.set()
    assert await asyncio.gather(*running, later) == ["a", "b", "later"]
    assert "gone" not in gate.started


@pytest.mark.asyncio
async def test_the_waiting_exports_keep_their_order_when_one_between_them_leaves() -> None:
    from app.services import render_pool

    left = asyncio.Event()
    gates = {name: _Gate() for name in ("a", "b", "first", "gone", "last")}
    asked = {
        name: asyncio.create_task(
            render_pool.run_render(gate.render(name), left.wait if name == "gone" else None)
        )
        for name, gate in gates.items()
    }
    await gates["a"].until_started(1)
    await gates["b"].until_started(1)
    left.set()
    with pytest.raises(render_pool.ClientLeft):
        await asked.pop("gone")
    # One slot is free: it is the first one's, and the last one's only after it.
    gates["a"].go.set()
    await gates["first"].until_started(1)
    await asyncio.sleep(0.05)
    assert not gates["last"].started
    gates["first"].go.set()
    await gates["last"].until_started(1)
    for gate in gates.values():
        gate.go.set()
    assert await asyncio.gather(*asked.values()) == ["a", "b", "first", "last"]
    assert not gates["gone"].started


@pytest.mark.asyncio
async def test_a_client_that_leaves_while_its_render_runs_frees_no_slot_early() -> None:
    from app.services import render_pool

    gate = _Gate()
    left = asyncio.Event()
    running = [
        asyncio.create_task(render_pool.run_render(gate.render(n), left.wait)) for n in ("a", "b")
    ]
    await gate.until_started(2)
    left.set()
    ended = await asyncio.gather(*running, return_exceptions=True)
    assert [type(end) for end in ended] == [render_pool.ClientLeft] * 2
    later = asyncio.create_task(render_pool.run_render(gate.render("later")))
    await asyncio.sleep(0.05)
    assert sorted(gate.started) == ["a", "b"]
    gate.go.set()
    assert await asyncio.wait_for(later, 20) == "later"


@pytest.mark.asyncio
async def test_a_watch_that_fails_does_not_end_a_render() -> None:
    from app.services import render_pool

    async def _broken() -> None:
        raise RuntimeError("no messages")

    assert await render_pool.run_render(lambda: "made", _broken) == "made"


@pytest.mark.asyncio
async def test_a_closed_connection_reaches_the_queue_through_the_assembled_app(
    monkeypatch: pytest.MonkeyPatch, modelled_in: list[str]
) -> None:
    """The server says ``http.disconnect``; a route waiting for a slot hears it past every layer."""
    from app.services import render_pool

    gate = _Gate()
    running = [asyncio.create_task(render_pool.run_render(gate.render(n))) for n in ("a", "b")]
    await gate.until_started(2)

    stored = _service()
    for method in ("get_report", "report_layout"):
        monkeypatch.setattr(ReportService, method, getattr(stored, method))
    values = {**API_DEFAULTS, "rate_limit_enabled": False}
    monkeypatch.setattr(runtime_config, "get", AsyncMock(side_effect=values.__getitem__))
    app = create_app()
    app.dependency_overrides[get_db] = lambda: AsyncMock()
    app.dependency_overrides[get_current_user] = lambda: USER

    closed = asyncio.Event()
    messages = iter([{"type": "http.request", "body": b"", "more_body": False}])

    async def _receive() -> Any:
        for message in messages:
            return message
        await closed.wait()
        return {"type": "http.disconnect"}

    path = f"/api/v1/reports/{uuid.uuid4()}/markdown"
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "headers": [],
        "client": ("198.51.100.1", 1),
        "server": ("testserver", 80),
    }
    sent: list[Any] = []
    asked = asyncio.create_task(app(scope, _receive, AsyncMock(side_effect=sent.append)))
    await asyncio.sleep(0.1)
    assert not asked.done()
    closed.set()
    # Answered while both slots are still taken: it left the queue.
    await asyncio.wait_for(asked, 5)
    assert sent[0]["status"] == 499
    gate.go.set()
    await asyncio.gather(*running)
    assert modelled_in == []


def test_two_threads_never_share_a_markdown_reader() -> None:
    """A reader compiles its rules on its first use; a second thread would read half of them."""
    from malspark.reporting.renderers import markdown

    pairs: list[Any] = [markdown._link_readers()]
    other = threading.Thread(target=lambda: pairs.append(markdown._link_readers()))
    other.start()
    other.join()
    assert pairs[0] is markdown._link_readers()
    assert not set(map(id, pairs[0])) & set(map(id, pairs[1]))
