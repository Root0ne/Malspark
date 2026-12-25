"""A sample's function hashes stand for its newest verdict, not for every earlier one."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from malspark.memory import store_factory
from malspark.memory.function_hash_store import FunctionHashStore
from malspark.memory.long_term_memory import match_functions
from malspark.pipeline import nodes
from malspark.pipeline.outcome import decide_from_bundle, verdict_for_run
from malspark.schemas.evidence import LedgerEntry
from malspark.schemas.judgement import FamilyVerdict, JudgeAssessment
from malspark.schemas.stix_models import Bundle, FallbackVerdict

HASHES = ["h1", "h2", "h3"]
# A tool call an analyst made and was answered: the run examined something.
ANSWERED = LedgerEntry(
    id="ev_0001", server="static_r2", tool="strings", agent="static", ok=True, output="a string"
)
STATE = {"static_sample_path": "/mirror/s.bin", "file_hash": "s1"}


@pytest.fixture
def index(monkeypatch: pytest.MonkeyPatch) -> FunctionHashStore:
    from qdrant_client import QdrantClient

    store = FunctionHashStore(
        url="http://qdrant.test:6333", collection="fh", client=QdrantClient(location=":memory:")
    )
    monkeypatch.setattr(store_factory, "acquire_function_hash_store", lambda _cfg: store)
    monkeypatch.setattr(store_factory, "release_function_hash_store", lambda _store: None)
    return store


def _filed(index: FunctionHashStore, owner: str | None = None) -> list[tuple[str, str, str]]:
    return sorted(
        (m.sample_id, m.func_hash, m.family) for m in match_functions(index, HASHES, owner=owner)
    )


def _container(job_id: str = "job-2", owner: str | None = None) -> Any:
    from malspark.core.config import Settings
    from malspark.core.container import ServiceContainer

    container = ServiceContainer(Settings(_env_file=None), mock=True, memory_owner=owner)
    container.job_id = job_id
    return container


def _bundle(stated: Any, family: str = "FamilyB") -> Bundle:
    """The judge's bundle, stating the verdict ``stated``."""
    return Bundle(
        objects=[],
        x_malspark_assessment=JudgeAssessment(
            verdict=stated, family=FamilyVerdict(name=family, evidence_ids=["ev_static_0001"])
        ),
    )


def _judged(container: Any, bundle: Any, *, analysed: bool = True, hashes: Any = None) -> None:
    """What the judge node decides and holds of a run that ended with ``bundle``."""
    decision = decide_from_bundle(bundle) if isinstance(bundle, Bundle) else "Suspicious"
    decision, _why = verdict_for_run(
        decision,
        evidence_entries=[ANSWERED] if analysed else [],
        isr_reports={},
        bundle=bundle,
        sandbox_report=None,
    )
    read = [("f1", "h1")] if hashes is None else hashes
    provider = SimpleNamespace(
        id="static",
        capabilities=SimpleNamespace(provides_function_hashes=True),
        function_hashes=lambda _ctx: read,
    )
    container.get_static_provider = lambda: provider
    container.function_hashes_read = None
    nodes._function_hash_attribution(container, STATE, bundle, decision)  # type: ignore[arg-type]


@pytest.fixture(autouse=True)
def _attribution_is_on(monkeypatch: pytest.MonkeyPatch) -> None:
    import malspark.providers.base as base

    monkeypatch.setattr(
        base,
        "preprocessing_of",
        lambda _provider: SimpleNamespace(
            use_function_hash_attribution=True, function_hash_max_matches=8
        ),
    )


def _report(verdict: str, family: str | None, source: str | None = "judge") -> Any:
    return SimpleNamespace(
        verdict=verdict, attribution=SimpleNamespace(family=family, family_source=source)
    )


# ── the store ─────────────────────────────────────────────────────────────


def test_another_family_leaves_no_point_of_the_first(index: FunctionHashStore) -> None:
    index.upsert_sample("s1", "FamilyA", [(h, h) for h in HASHES], filed_by="job-1")
    # The second read hashed fewer functions than the first.
    index.upsert_sample("s1", "FamilyB", [("h1", "h1")], filed_by="job-2")
    assert _filed(index) == [("s1", "h1", "FamilyB")]


def test_the_same_family_written_another_way_keeps_every_point(index: FunctionHashStore) -> None:
    index.upsert_sample("s1", "Agent Tesla", [(h, h) for h in HASHES], filed_by="job-1")
    index.upsert_sample("s1", "AgentTesla", [("h1", "h1")], filed_by="job-2")
    assert [row[1] for row in _filed(index)] == HASHES


def test_who_filed_the_first_family_does_not_vouch_for_the_second(
    index: FunctionHashStore,
) -> None:
    index.upsert_sample("s1", "FamilyA", [("h1", "f1")], filed_by="job-1")
    index.upsert_sample("s1", "FamilyB", [("h1", "f1")], filed_by="job-2")
    assert index.unfile("job-1") == 0
    assert index.unfile("job-2") == 1
    assert _filed(index) == []


def test_only_the_owner_s_points_of_that_sample_are_removed(index: FunctionHashStore) -> None:
    index.upsert_sample("s1", "FamilyA", [("h1", "f1")], owner="alice")
    index.upsert_sample("s1", "FamilyA", [("h1", "f1")], owner="bob")
    index.upsert_sample("s1", "FamilyA", [("h1", "f1")])
    index.upsert_sample("s2", "FamilyA", [("h2", "f2")], owner="alice")
    assert index.withdraw_sample("s1", owner="alice") == 1
    assert _filed(index, "alice") == [("s2", "h2", "FamilyA")]
    assert _filed(index, "bob") == [("s1", "h1", "FamilyA")]
    assert _filed(index) == [("s1", "h1", "FamilyA")]
    assert index.withdraw_sample("", owner="alice") == 0


def test_a_placeholder_family_takes_nothing_back(index: FunctionHashStore) -> None:
    index.upsert_sample("s1", "FamilyA", [("h1", "f1")])
    assert index.upsert_sample("s1", "Generic", [("h1", "f1")]) == 0
    assert _filed(index) == [("s1", "h1", "FamilyA")]


# ── a run ─────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("stated", ["Benign", "Suspicious"])
def test_a_stated_verdict_other_than_malware_removes_what_an_earlier_run_filed(
    index: FunctionHashStore, stated: str
) -> None:
    index.upsert_sample("s1", "FamilyA", [(h, h) for h in HASHES], filed_by="job-1")
    container = _container()
    _judged(container, _bundle(stated))
    assert len(_filed(index)) == 3, "nothing is removed before the job has completed"
    assert container.remember_the_run() is True
    assert _filed(index) == []
    assert container.remember_the_run() is False


def test_the_owner_s_run_removes_its_own_points_alone(index: FunctionHashStore) -> None:
    index.upsert_sample("s1", "FamilyA", [("h1", "f1")], owner="alice")
    index.upsert_sample("s1", "FamilyA", [("h1", "f1")])
    container = _container(owner="alice")
    _judged(container, _bundle("Benign"))
    container.remember_the_run()
    assert _filed(index, "alice") == []
    assert _filed(index) == [("s1", "h1", "FamilyA")]


def _fallback() -> Bundle:
    fallback = FallbackVerdict(decision="Suspicious", source="pipeline")
    return _bundle("Suspicious").model_copy(update={"x_malspark_fallback_verdict": fallback})


@pytest.mark.parametrize("reported", [False, True])
@pytest.mark.parametrize(
    ("bundle", "analysed"),
    [
        pytest.param(None, True, id="no bundle"),
        pytest.param(_bundle("looks odd to me"), True, id="a word nobody can read"),
        pytest.param(_bundle(None), True, id="no word at all"),
        pytest.param(_bundle("Benign"), False, id="nothing analysed"),
        pytest.param(_fallback(), True, id="a fallback"),
    ],
)
def test_a_verdict_the_pipeline_made_up_removes_nothing(
    index: FunctionHashStore, bundle: Any, analysed: bool, reported: bool
) -> None:
    index.upsert_sample("s1", "FamilyA", [("h1", "f1")])
    container = _container()
    _judged(container, bundle, analysed=analysed)
    if reported:
        nodes._file_only_the_published_family(container, _report("Suspicious", None), STATE)
    assert container.remember_the_run() is False
    assert _filed(index) == [("s1", "h1", "FamilyA")]


@pytest.mark.parametrize(
    ("report", "left"),
    [
        # Not the verdict the judge stated: nothing earlier is taken back.
        (_report("Suspicious", "FamilyB"), [("s1", "h2", "FamilyA")]),
        # A family another source named is not the judge's.
        (_report("Malware", "FamilyC", "sandbox"), [("s1", "h2", "FamilyA")]),
        (_report("Malware", "FamilyC"), []),
        # No family, or a word that names none, contradicts no earlier one.
        (_report("Malware", None), [("s1", "h2", "FamilyA")]),
        (_report("Malware", "Unknown"), [("s1", "h2", "FamilyA")]),
        (_report("Malware", "FamilyA"), [("s1", "h2", "FamilyA")]),
        (_report("Malware", "FamilyB"), [("s1", "h1", "FamilyB")]),
    ],
)
def test_the_published_verdict_and_family_decide(
    index: FunctionHashStore, report: Any, left: list[tuple[str, str, str]]
) -> None:
    index.upsert_sample("s1", "FamilyA", [("h2", "f2")], filed_by="job-1")
    container = _container()
    _judged(container, _bundle("Malware"))
    nodes._file_only_the_published_family(container, report, STATE)
    container.remember_the_run()
    assert _filed(index) == left


@pytest.mark.parametrize(
    ("stated", "report", "left"),
    [
        ("Malware", _report("Malware", "FamilyB"), []),
        ("Malware", _report("Malware", "FamilyA"), [("s1", "h2", "FamilyA")]),
        ("Suspicious", _report("Suspicious", None), []),
        ("Suspicious", _report("Malware", None), [("s1", "h2", "FamilyA")]),
    ],
)
def test_a_run_that_holds_no_write_of_its_own_is_decided_by_its_report(
    index: FunctionHashStore, stated: str, report: Any, left: list[tuple[str, str, str]]
) -> None:
    index.upsert_sample("s1", "FamilyA", [("h2", "f2")], filed_by="job-1")
    container = _container()
    _judged(container, _bundle(stated), hashes=[])  # no hash could be read this time
    assert container.pending_function_hashes is None
    nodes._file_only_the_published_family(container, report, STATE)
    container.remember_the_run()
    assert _filed(index) == left


def _between(index: FunctionHashStore, call: str, act: Any) -> None:
    """Run ``act`` once, right before the store's next ``call`` of its client."""
    real = getattr(index._client, call)

    def first(**kwargs: Any) -> Any:
        setattr(index._client, call, real)
        act()
        return real(**kwargs)

    setattr(index._client, call, first)


def test_two_runs_filing_one_sample_at_once_leave_the_later_one_s_points(
    index: FunctionHashStore,
) -> None:
    """A files, B files, A withdraws, B withdraws."""
    index.upsert_sample("s1", "FamilyC", [("h3", "f3")], filed_by="job-0")
    withdraw = index._remove_unchanged
    waiting: list[Any] = []

    def _wait(sample_id: str, held: Any) -> int:
        waiting.append((sample_id, held))
        return 0

    index._remove_unchanged = _wait  # type: ignore[method-assign]
    index.upsert_sample("s1", "FamilyA", [("h1", "f1")], filed_by="job-a")
    index.upsert_sample("s1", "FamilyB", [("h1", "f1"), ("h2", "f2")], filed_by="job-b")
    assert [withdraw(*held) for held in waiting] == [1, 0], "A takes back the oldest filing alone"
    assert _filed(index) == [("s1", "h1", "FamilyB"), ("s1", "h2", "FamilyB")]


def test_a_point_filed_between_the_read_and_the_delete_stays(index: FunctionHashStore) -> None:
    index.upsert_sample("s1", "FamilyA", [("h1", "f1"), ("h2", "f2")], filed_by="job-1")
    _between(
        index,
        "retrieve",
        lambda: index.upsert_sample("s1", "FamilyA", [("h1", "f1")], filed_by="job-2"),
    )
    assert index.withdraw_sample("s1") == 1
    assert _filed(index) == [("s1", "h1", "FamilyA")]


def test_a_store_that_cannot_be_opened_costs_the_job_nothing(
    index: FunctionHashStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    container = _container()
    container.withdraw_function_hashes("s1")

    def _refuse(_cfg: Any) -> Any:
        raise ConnectionError("refused")

    monkeypatch.setattr(store_factory, "acquire_function_hash_store", _refuse)
    assert container.remember_the_run() is False
