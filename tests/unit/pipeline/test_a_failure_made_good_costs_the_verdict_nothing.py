"""A failed pack step that a later equal call made good is no loss for the verdict.

The step's reason leaves the run's degradation reasons, the judge is not told
to weigh its confidence for it, and the run summary keeps the failed call among
the redone ones. A failure nothing redid, one redone only in part and one whose
later answer asked another question, came from another server's tool of no
declared kind or said nothing stay what they were.
"""

from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import AsyncMock

import pytest

from malspark.agents.judge_agent import JudgeVerdict
from malspark.pipeline.nodes import evidence_summary, make_judge_node
from malspark.pipeline.triage_pack import NOT_RUN_PREFIX, STOPPED_BY_BUDGET, standing_reasons
from malspark.schemas.evidence import EvidenceCounter, LedgerEntry
from tests.stated_bundle import stated_bundle
from tests.unit.pipeline.test_degraded_mode_at_the_judge_node import _Container, _state

_HASH = "c" * 64
_LOOKUP = "triage.reputation_failed"


def _entry(
    seq: int, tool: str, *, agent: str = "pipeline", ok: bool = True, **more: Any
) -> LedgerEntry:
    said = {"output": '{"found": true}'} if ok else {"output": "timed out", "error": "timed out"}
    return LedgerEntry(
        id=f"ev_{seq:04d}", seq=seq, agent=agent, tool=tool, ok=ok, **{**said, **more}
    )


def _lookup(seq: int, *, sha256: str = _HASH, **more: Any) -> LedgerEntry:
    if more.get("agent", "pipeline") == "pipeline":
        more["pack_step"] = {"v": 1, "id": "reputation"}
    return _entry(seq, "ask_the_vendor", args={"hash": sha256}, **{"server": "vendor", **more})


def _of_kind(seq: int, kind: str, **more: Any) -> LedgerEntry:
    """A call of a tool declared of ``kind``; the pack's own is filed under ``pipeline``."""
    tool = kind if more.get("agent", "pipeline") == "pipeline" else f"their_{kind}"
    facts = {"v": 1, "kind": kind}
    return _entry(seq, tool, facts=facts, **{"server": "pipeline", **more})


class TestAnAnswerOfTheSameKind:
    """The kind both tools declare decides, never the server, the name or who asked."""

    REASON = "triage.signature_failed"

    def _stands(self, *later: LedgerEntry, **failed: Any) -> bool:
        ledger = [_of_kind(10, "signature", ok=False, **failed), *later]
        return standing_reasons([self.REASON], ledger) == [self.REASON]

    def test_it_makes_the_step_good(self) -> None:
        assert self._stands()
        assert not self._stands(_of_kind(11, "signature", agent="static", server="analysis"))

    def test_another_kind_or_an_earlier_answer_does_not(self) -> None:
        assert self._stands(_of_kind(11, "hashes", agent="static", server="analysis"))
        assert self._stands(_of_kind(9, "signature", agent="static", server="analysis"))

    @pytest.mark.parametrize(
        "said",
        [
            {"output": "{}"},
            {"chars_dropped": 50, "truncated": True},
            {"output": '{"rows": [1], "next_offset": 1}', "structured": {"next_offset": 1}},
            {"args": {"filter": "a part"}},
            {"args": {"path": "/elsewhere/dropped.bin"}},
        ],
        ids=["empty", "cut", "a page", "a part", "another file"],
    )
    def test_an_answer_that_says_less_does_not(self, said: dict[str, Any]) -> None:
        assert self._stands(_of_kind(11, "signature", agent="static", server="analysis", **said))

    def test_the_sample_under_its_declared_argument_is_the_same_subject(self) -> None:
        def later(path: str) -> LedgerEntry:
            entry = _of_kind(11, "signature", agent="static", server="analysis")
            facts = {"v": 1, "kind": "signature", "arguments": {"path": "file"}}
            return entry.model_copy(update={"facts": facts, "args": {"file": path}})

        identity = _of_kind(5, "identity", args={"path": "/s/a.exe"})
        identity.facts["arguments"] = {"path": "path"}  # type: ignore[index]
        assert not self._stands(identity, later("/mnt/a.exe"))
        assert self._stands(identity, later("/elsewhere/dropped.bin"))

    def test_a_bound_it_left_out_is_no_other_question(self) -> None:
        later = _of_kind(11, "signature", agent="static", server="analysis")
        assert not self._stands(later, args={"limit": 200})
        assert self._stands(later, args={"member": "first"})


class TestTheReasonsThatStand:
    def test_a_lookup_a_later_equal_call_answered_is_gone(self) -> None:
        ledger = [_lookup(10, ok=False), _lookup(11, agent="static")]
        assert standing_reasons([_LOOKUP, "triage.capa_failed"], ledger) == ["triage.capa_failed"]

    def test_a_step_a_later_equal_call_answered_is_gone(self) -> None:
        ledger = [
            _entry(10, "unpack", ok=False, args={"depth": 2}),
            _entry(11, "unpack", agent="static", args={"depth": 2}),
        ]
        assert standing_reasons(["triage.unpack_failed"], ledger) == []

    def test_the_order_is_the_run_s_and_not_the_list_s(self) -> None:
        ledger = [_lookup(11, ok=False), _lookup(10, agent="static")]
        assert standing_reasons([_LOOKUP], ledger) == [_LOOKUP]
        assert standing_reasons([_LOOKUP], [ledger[0], _lookup(12, agent="static")]) == []

    def test_another_question_makes_nothing_good(self) -> None:
        ledger = [_lookup(10, ok=False), _lookup(11, agent="static", sha256="d" * 64)]
        assert standing_reasons([_LOOKUP], ledger) == [_LOOKUP]

    def test_a_second_failure_or_a_cut_answer_makes_nothing_good(self) -> None:
        failed = _lookup(10, ok=False)
        assert standing_reasons([_LOOKUP], [failed, _lookup(11, ok=False)]) == [_LOOKUP]
        cut = _lookup(11, agent="static", chars_dropped=50, truncated=True)
        assert standing_reasons([_LOOKUP], [failed, cut]) == [_LOOKUP]

    def test_another_server_s_answer_makes_nothing_good(self) -> None:
        failed, other = _lookup(10, ok=False), _lookup(11, agent="static", server="other")
        assert standing_reasons([_LOOKUP], [failed, other]) == [_LOOKUP]
        own = _lookup(12, agent="static")
        assert standing_reasons([_LOOKUP], [failed, other, own]) == []

    @pytest.mark.parametrize("said", ["{}", "[]", "null", " { } ", '""', ""])
    def test_an_empty_answer_makes_nothing_good(self, said: str) -> None:
        failed, empty = _lookup(10, ok=False), _lookup(11, agent="static", output=said)
        assert standing_reasons([_LOOKUP], [failed, empty]) == [_LOOKUP]
        assert standing_reasons([_LOOKUP], [failed, empty, _lookup(12, agent="static")]) == []

    def test_a_step_redone_for_one_of_its_two_calls_still_stands(self) -> None:
        ledger = [
            _entry(10, "unpack", ok=False, args={"member": "first"}),
            _entry(11, "unpack", ok=False, args={"member": "second"}),
            _entry(12, "unpack", agent="static", args={"member": "first"}),
        ]
        assert standing_reasons(["triage.unpack_failed"], ledger) == ["triage.unpack_failed"]

    def test_an_agent_s_own_failure_or_a_call_never_made_decides_nothing(self) -> None:
        ledger = [
            _entry(10, "unpack", ok=False, args={"depth": 2}, error=f"{NOT_RUN_PREFIX} no server"),
            _entry(11, "unpack", ok=False, agent="static", args={"depth": 2}),
            _entry(12, "unpack", agent="static", args={"depth": 2}),
        ]
        assert standing_reasons(["triage.unpack_failed"], ledger) == ["triage.unpack_failed"]

    def test_a_call_the_budget_stopped_is_made_good_like_one_that_failed(self) -> None:
        stopped = _of_kind(10, "strings", ok=False, error=f"{STOPPED_BY_BUDGET}5 s was spent")
        assert standing_reasons(["triage.strings_failed"], [stopped]) == ["triage.strings_failed"]
        later = _of_kind(11, "strings", agent="static", server="analysis")
        assert standing_reasons(["triage.strings_failed"], [stopped, later]) == []

    def test_every_other_reason_is_kept_as_it_is(self) -> None:
        ledger = [_lookup(10, ok=False), _lookup(11, agent="static")]
        others = ["triage.pack_failed", "triage.apk_info_degraded", "analyst failures: static"]
        assert standing_reasons([*others, _LOOKUP], ledger) == others
        assert standing_reasons(None, ledger) == []

    def test_a_ledger_that_cannot_be_read_takes_no_reason_away(self) -> None:
        assert standing_reasons([_LOOKUP], [object()]) == [_LOOKUP]


def _judged(later: list[LedgerEntry]) -> tuple[dict[str, Any], str, list[LedgerEntry]]:
    state = _state([_LOOKUP])
    state["evidence_ledger"] = [*state["evidence_ledger"], _lookup(10, ok=False), *later]
    container = _Container(EvidenceCounter())
    judge = container.get_judge_agent(role="judge")
    judge.give_verdict = AsyncMock(
        return_value=JudgeVerdict(bundle=stated_bundle(), violations=[], retries=0, fed_back={})
    )
    update = asyncio.run(make_judge_node(container)(state))
    note = str(judge.give_verdict.call_args.kwargs.get("degradation_note") or "")
    return update, note, state["evidence_ledger"]


class TestTheJudgeNode:
    def test_a_lookup_made_good_neither_marks_the_run_nor_reaches_the_judge(self) -> None:
        update, note, ledger = _judged([_lookup(11, agent="static")])

        assert update["degraded_mode"] is False
        assert update["degradation_reasons"] == []
        assert update["run_summary"]["degraded_mode"] is False
        assert "Weigh your confidence" not in note and "reputation" not in note
        assert evidence_summary(ledger)["redone"] == [
            {"entry_id": "ev_0010", "tool": "ask_the_vendor", "answered_by": ["ev_0011"]}
        ]

    def test_a_lookup_nothing_redid_does_both(self) -> None:
        update, note, _ledger = _judged([])

        assert update["degraded_mode"] is True
        assert update["degradation_reasons"] == [_LOOKUP]
        assert "Weigh your confidence" in note
