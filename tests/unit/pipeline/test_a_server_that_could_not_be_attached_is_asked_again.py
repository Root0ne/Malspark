"""A step whose tool server could not be attached is asked once more at the pack's end.

No request went out, so its entry says ``not run``; the run was to have the
answer, so the step failed. Both tries stay in the ledger, an answer takes the
failure away, and one rule holds for every server step and the lookup.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from malspark.agents.evidence_recorder import EvidenceRecorder
from malspark.core import declared_reading
from malspark.core.config import Settings, get_settings, install_settings
from malspark.core.pack_steps import PackStep
from malspark.pipeline import nodes, triage_pack
from malspark.pipeline.nodes import tool_failures
from malspark.pipeline.run_state import render_run_state
from malspark.pipeline.triage_pack import (
    LOOKUP_NOT_MADE_NOTE,
    NO_TOOL_TO_CALL,
    PIPELINE,
    render_pack,
    standing_reasons,
)
from malspark.providers.servers import UNAVAILABLE_REASON, ServerRegistry
from malspark.schemas.evidence import NOT_RUN, EvidenceCounter, build_entry, call_state

HASH = "a" * 64
GONE = UNAVAILABLE_REASON.format(name="mine")
UNMADE = NO_TOOL_TO_CALL.format(why=GONE)


@pytest.fixture(autouse=True)
def _the_process_s_settings_back() -> Iterator[None]:
    """``_run`` installs its settings for the entries' writer; the process's come back."""
    previous = get_settings()
    yield
    install_settings(previous)
    declared_reading.forget()


class _Tool:
    metadata: dict[str, Any] = {}

    def __init__(self, name: str) -> None:
        self.name = name

    async def ainvoke(self, _args: dict[str, Any]) -> str:
        return json.dumps({"verdict": {"flagged": 9, "scanners": 40}, "parts": ["one"]})


def _container(misses: int, asked: list[str], reason: str = GONE) -> Any:
    """A container whose one server is not there for the first ``misses`` attaches."""
    facts = {
        "lookup": {
            "kind": "reputation",
            "arguments": {"hash": "digest"},
            "reputation": {
                "malicious": "/verdict/flagged",
                "total": "/verdict/scanners",
                "rank": 1,
            },
        }
    }
    settings = Settings(
        _env_file=None,
        mcp={
            "servers": {
                "mine": {"enabled": True, "url": "http://127.0.0.1:1/mcp", "tool_facts": facts}
            }
        },
    )

    def tools_for_ref(ref: Any, *_a: Any, **_k: Any) -> tuple[list[Any], list[str]]:
        asked.append(str(ref.name))
        return ([], [reason]) if len(asked) <= misses else ([_Tool(str(ref.name))], [])

    return SimpleNamespace(
        config=settings,
        active_profile=lambda: SimpleNamespace(exclude_servers=[]),
        job_key=lambda: "job",
        get_truncation_ledger=lambda: None,
        get_server_registry=lambda: SimpleNamespace(tools_for_ref=tools_for_ref),
    )


def _run(
    monkeypatch: pytest.MonkeyPatch,
    misses: int,
    *,
    steps: tuple[PackStep, ...],
    reason: str = GONE,
    budget_s: float = 0.0,
) -> tuple[Any, list[str]]:
    import malspark.agents.composition as composition

    monkeypatch.setattr(composition, "_stage", lambda *_a, **_k: ({}, []))
    monkeypatch.setattr(composition, "_mounted", lambda _c, _t, staged: staged)
    asked: list[str] = []
    container = _container(misses, asked, reason)
    install_settings(container.config)
    declared_reading.forget()
    recorder = EvidenceRecorder(PIPELINE, counter=EvidenceCounter(), stage="triage_pack")
    inputs = SimpleNamespace(
        steps=steps,
        budget_s=budget_s,
        sample_path="/s",
        sha256=HASH,
        file_type="pe",
        servers={"mine": SimpleNamespace(enabled=True)},
    )
    pack = triage_pack._Pack(
        recorder,
        inputs,  # type: ignore[arg-type]
        reputation=nodes._reputation_lookup(container, HASH),
        function_matches=None,
        server_step=nodes._server_step_call(container),
    )
    return pack.run(), asked


PARTS = PackStep(id="parts", tool="list_parts", server="mine")
LOOKUP = next(step for step in triage_pack.effective_steps() if step.id == "reputation")


@pytest.mark.parametrize("step", [PARTS, LOOKUP], ids=["a server step", "the lookup"])
class TestTheSecondTry:
    def test_an_answer_takes_the_failure_away(
        self, monkeypatch: pytest.MonkeyPatch, step: PackStep
    ) -> None:
        result, asked = _run(monkeypatch, 1, steps=(step,))
        first, second = result.entries

        assert len(asked) == 2
        assert (first.ok, first.error, first.server) == (False, UNMADE, "mine")
        assert call_state(first) == NOT_RUN
        assert second.ok and second.tool == first.tool
        assert result.failed == [] and result.degradation_reasons == []

    def test_a_server_still_gone_is_one_failure_and_two_entries(
        self, monkeypatch: pytest.MonkeyPatch, step: PackStep
    ) -> None:
        result, asked = _run(monkeypatch, 9, steps=(step,))

        assert len(asked) == 2 and [entry.error for entry in result.entries] == [UNMADE, UNMADE]
        assert len(result.failed) == 1
        # An operator's to fix, so it is still listed among the failures.
        (row,) = tool_failures(result.entries)
        assert (row["error"], row["count"]) == (UNMADE, 2)

    def test_a_tool_the_server_does_not_offer_is_not_asked_again(
        self, monkeypatch: pytest.MonkeyPatch, step: PackStep
    ) -> None:
        why = "agent tool 'mine.x' unavailable"
        result, asked = _run(monkeypatch, 9, steps=(step,), reason=why)

        assert len(asked) == 1 and len(result.failed) == 1
        assert result.entries[0].error == NO_TOOL_TO_CALL.format(why=why)


class TestThePackAroundIt:
    def test_the_lookup_s_count_is_the_pack_s_after_the_second_try(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        assert _run(monkeypatch, 1, steps=(LOOKUP,))[0].facts.reputation_malicious == 9
        assert _run(monkeypatch, 9, steps=(LOOKUP,))[0].facts.reputation_malicious is None

    def test_the_second_try_comes_after_every_other_step(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        other = PackStep(id="other", tool="list_others", server="mine")
        result, asked = _run(monkeypatch, 1, steps=(PARTS, other))

        assert asked == ["list_parts", "list_others", "list_parts"]
        assert [entry.ok for entry in result.entries] == [False, True, True]
        assert all((entry.pack_step or {}).get("id") for entry in result.entries)

    def test_a_spent_budget_asks_nobody_again(self, monkeypatch: pytest.MonkeyPatch) -> None:
        result, asked = _run(monkeypatch, 9, steps=(PARTS,), budget_s=1e-9)
        assert len(asked) == 1 and len(result.failed) == 1


def _filed(seq: int, *, agent: str = PIPELINE, ok: bool = True, server: str = "mine") -> Any:
    return build_entry(
        entry_id=f"ev_{seq:04d}",
        seq=seq,
        agent=agent,
        tool="get_file_report",
        args={"hash": HASH},
        server=server,
        output='{"data": {"attributes": {"last_analysis_stats": {"malicious": 1}}}}'
        if ok
        else GONE,
        ok=ok,
        error=None if ok else GONE,
        source="mcp:virustotal",
    )


class TestTheServerSReason:
    LOOKUP = "triage.reputation_failed"

    def test_it_goes_with_the_step_s_when_an_agent_s_call_answered(self) -> None:
        """An entry stored without the ``not run`` words is read as the same failure."""
        ledger = [_filed(1, ok=False), _filed(2, agent="triage")]
        assert standing_reasons([self.LOOKUP, GONE], ledger) == []
        assert standing_reasons([self.LOOKUP, GONE], ledger, {"mine": 1}) == []

    def test_it_stays_where_an_agent_met_it_too(self) -> None:
        ledger = [_filed(1, ok=False), _filed(2, agent="triage")]
        assert standing_reasons([self.LOOKUP, GONE], ledger, {"mine": 2}) == [GONE]

    def test_it_stays_where_nothing_answered_or_no_pack_call_met_it(self) -> None:
        assert standing_reasons([self.LOOKUP, GONE], [_filed(1, ok=False)]) == [self.LOOKUP, GONE]
        assert standing_reasons([GONE], [_filed(2, agent="triage")]) == [GONE]
        other = UNAVAILABLE_REASON.format(name="other")
        assert standing_reasons([other], [_filed(1, ok=False), _filed(2)]) == [other]

    def test_the_registry_counts_each_failed_attach(self) -> None:
        registry = ServerRegistry(Settings(_env_file=None))
        assert [registry._unattached("mine"), registry._unattached("mine")] == [GONE, GONE]
        assert registry.attach_failures == {"mine": 2}
        assert registry.degradation_reasons == [GONE]


def test_the_run_state_line_keeps_the_words_it_closes_on() -> None:
    message = "not run: " + "a reason " * 60
    entry = build_entry(
        entry_id="ev_0001",
        seq=1,
        agent=PIPELINE,
        tool="reputation",
        args={"sha256": HASH},
        server=PIPELINE,
        output=message,
        ok=False,
        error=message,
        source="pack",
    )
    whole = render_pack([entry], 0)
    assert whole.endswith(LOOKUP_NOT_MADE_NOTE)
    line = next(
        line
        for line in render_run_state({"evidence_ledger": [entry]}).splitlines()
        if line.startswith("[ev_0001]")
    )
    assert len(line) <= 240 and line.endswith(f"…){LOOKUP_NOT_MADE_NOTE}")


def test_a_step_that_waited_on_the_answer_runs_then(monkeypatch: pytest.MonkeyPatch) -> None:
    from malspark.core.pack_steps import StepCondition

    waits = PackStep(
        id="waits",
        tool="list_others",
        server="mine",
        when=(StepCondition(step="parts", value="part", equals=("one",)),),
    )
    monkeypatch.setattr(
        triage_pack._Pack,
        "_condition_unmet",
        lambda self, c: (
            "" if any(e.ok for e in self._entries_of.get(c.step, ())) else "it gave no answer"
        ),
    )
    result, asked = _run(monkeypatch, 1, steps=(PARTS, waits))

    assert asked == ["list_parts", "list_parts", "list_others"]
    assert [entry.ok for entry in result.entries] == [False, False, True, True]
    assert result.failed == []


def test_a_pack_with_the_steps_as_shipped_asks_nothing_twice(tmp_path: Path) -> None:
    from tests.unit.pipeline.test_triage_pack import _pack, _pe, _write

    result = _pack(_write(tmp_path, "s.exe", _pe()), "pe")
    ran = [entry.tool for entry in result.entries if entry.ok]
    assert len(ran) == len(set(ran))
