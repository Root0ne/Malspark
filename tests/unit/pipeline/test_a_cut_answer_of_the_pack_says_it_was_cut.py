"""An answer the output guardrail cut reaches the pack's readers as a cut one.

The pack's reputation lookup and its server steps file what the guardrail did
to the answer as an agent's own call does: how much was cut, that none of it
was handed over, and the answer whole for the job's store. The pack's line then
says so before the answer, in the words an agent reads under its own.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest

from malspark.agents.evidence_recorder import EvidenceRecorder, completeness_notice
from malspark.core.config import Settings
from malspark.core.pack_steps import PackStep
from malspark.llm.context_window import (
    Beside,
    note_answer_beside,
    note_answer_cut,
    note_answer_not_shown,
    note_answer_whole,
)
from malspark.pipeline import nodes, triage_pack
from malspark.pipeline.triage_pack import PIPELINE, render_pack
from malspark.schemas.evidence import EvidenceCounter, LedgerEntry, answer_not_shown

HASH = "a" * 64
CUT = "the platform left out 1,234 characters of this answer to fit the room for a tool answer"
UNKNOWN = "Anything not shown here is unknown, not absent"


class _Tool:
    """A server's tool whose answer the guardrail handles as ``note`` says."""

    name = "list_parts"
    metadata: dict[str, Any] = {}

    def __init__(self, answer: str, *notes: Any) -> None:
        self.answer, self.notes = answer, notes

    async def ainvoke(self, _args: dict[str, Any]) -> str:
        for note in self.notes:
            note()
        return self.answer


def _container(tool: Any) -> Any:
    settings = Settings(
        _env_file=None,
        mcp={"servers": {"mine": {"enabled": True, "url": "http://127.0.0.1:1/mcp"}}},
    )
    return SimpleNamespace(
        config=settings,
        active_profile=lambda: SimpleNamespace(exclude_servers=[]),
        job_key=lambda: "job",
        get_truncation_ledger=lambda: None,
        get_server_registry=lambda: SimpleNamespace(tools_for_ref=lambda *_a, **_k: ([tool], [])),
    )


def _recorder() -> EvidenceRecorder:
    return EvidenceRecorder(PIPELINE, counter=EvidenceCounter(), stage="triage_pack")


def _step(tool: _Tool, monkeypatch: pytest.MonkeyPatch) -> LedgerEntry:
    """The entry the pack writes for a server step ``tool`` answers."""
    import malspark.agents.composition as composition

    monkeypatch.setattr(composition, "_stage", lambda *_a, **_k: ({}, []))
    monkeypatch.setattr(composition, "_mounted", lambda _c, _t, staged: staged)
    step = PackStep(id="parts", tool="list_parts", server="mine")
    inputs = SimpleNamespace(
        steps=(step,),
        budget_s=0,
        sample_path="/s",
        sha256=HASH,
        file_type="pe",
        servers={"mine": SimpleNamespace(enabled=True)},
    )
    recorder = _recorder()
    pack = triage_pack._Pack(
        recorder,
        inputs,  # type: ignore[arg-type]
        reputation=None,
        function_matches=None,
        server_step=nodes._server_step_call(_container(tool)),
    )
    pack._server(step)
    (entry,) = recorder.entries
    return entry


def _lookup(tool: _Tool, monkeypatch: pytest.MonkeyPatch) -> LedgerEntry:
    """The entry the reputation lookup writes for the answer ``tool`` gives."""
    import malspark.core.reputation as reputation

    found = SimpleNamespace(server="mine", tool="list_parts", hash_argument="hash", enabled=True)
    monkeypatch.setattr(reputation, "pack_lookups", lambda *_a, **_k: [found])
    return nodes._reputation_lookup(_container(tool), HASH)(_recorder())


_BOTH = pytest.mark.parametrize("ask", [_step, _lookup], ids=["a server step", "the lookup"])


@_BOTH
class TestWhatTheGuardrailDid:
    def test_a_cut_is_filed_and_said_before_the_answer(
        self, ask: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        tool = _Tool("first part, second", lambda: note_answer_cut(1234))
        entry = ask(tool, monkeypatch)

        assert entry.ok and entry.truncated and entry.chars_dropped == 1234
        line = render_pack([entry], 5_000)
        assert f"(Completeness: {CUT}. {UNKNOWN}.) first part, second" in line

    def test_the_words_are_the_ones_an_agent_reads(
        self, ask: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        entry = ask(_Tool("first part", lambda: note_answer_cut(1234)), monkeypatch)
        own = completeness_notice("first part", cut=1234)

        assert CUT in own and UNKNOWN in own
        assert CUT in render_pack([entry], 5_000)

    def test_an_answer_none_of_which_was_shown_is_filed_as_that(
        self, ask: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        tool = _Tool("no room was left for it", lambda: note_answer_not_shown(9_000))
        entry = ask(tool, monkeypatch)

        assert answer_not_shown(entry)
        assert "9,000 characters" in render_pack([entry], 5_000)

    def test_the_part_beside_the_answer_that_was_left_out_is_said(
        self, ask: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        beside = Beside(documents="a file", whole="a file and more", dropped=1234)
        entry = ask(_Tool("two parts", lambda: note_answer_beside(beside)), monkeypatch)
        assert CUT in render_pack([entry], 5_000)

    def test_the_whole_answer_is_handed_to_the_recorder(
        self, ask: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        kept: list[Any] = []
        real = EvidenceRecorder.record

        def _spy(self: EvidenceRecorder, **given: Any) -> LedgerEntry:
            kept.append(given.get("whole"))
            return real(self, **given)

        monkeypatch.setattr(EvidenceRecorder, "record", _spy)
        notes = (lambda: note_answer_cut(1234), lambda: note_answer_whole("all of it"))
        ask(_Tool("all", *notes), monkeypatch)
        assert kept == ["all of it"]

    def test_an_answer_handed_over_whole_reads_as_it_did(
        self, ask: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        entry = ask(_Tool(json.dumps({"parts": ["a"]})), monkeypatch)

        assert not entry.truncated and not entry.chars_dropped
        assert "Completeness" not in render_pack([entry], 5_000)
