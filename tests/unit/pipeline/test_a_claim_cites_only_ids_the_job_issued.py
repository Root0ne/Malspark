"""Every id a claim writes, on its EVIDENCE line or in its sentence, is one the job issued.

The job's evidence counter issues ``ev_0001`` up to its count, to every agent
of the job; an id past that count names no entry at all. A claim citing one is
asked once (``isr.unissued_evidence``), whether or not it names a technique and
whatever else its line cites. The check reads the job's issued ids, never the
analyst's own citable list: an analyst citing another analyst's real entry is
citing the run's evidence, for a technique as for any claim. An id in the
sentence is read the same way, and is a citation where it stands in brackets. A
sandbox item id (``proc:9``) is asked about where the sandbox report it names an
item of is known.

The findings, the open questions and the disputes are read the same way.

Every sentence and id here is made up for the test.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from langchain_core.messages import AIMessage

from malspark.agents.base_agent import BaseAnalyst
from malspark.analysis.sandbox_sections import ItemIndex
from malspark.pipeline.validation import (
    UNGROUNDED_TECHNIQUE_CODE,
    UNISSUED_EVIDENCE_CODE,
    Violation,
    _items_meant,
    validate_isr,
)
from malspark.schemas.evidence import EvidenceCounter, LedgerEntry, unissued_ids
from malspark.schemas.isr_models import (
    AgentISR,
    Artifact,
    ClaimEvidence,
    Finding,
    OpenQuestion,
)
from tests.linear_cost import assert_scales_grown


def _claim(evidence: str, technique: str | None = None, text: str = "it reads a file") -> Any:
    return ClaimEvidence(claim=text, evidence_ref=evidence, confidence=0.6, technique_id=technique)


def _isr(*claims: Any) -> AgentISR:
    return AgentISR(agent_id="static", domain="static", claims=list(claims))


def _found(*claims: Any, issued: int | None = 10, own: tuple[str, ...] = ("ev_0002",)) -> list:
    return validate_isr(_isr(*claims), ledger_ids=list(own), issued=issued)


def _unissued(found: list[Violation]) -> list[Violation]:
    return [v for v in found if v.code == UNISSUED_EVIDENCE_CODE]


class TestTheSharedDecision:
    def test_an_id_past_the_count_is_unissued_and_one_inside_it_is_not(self) -> None:
        assert unissued_ids(["ev_0001", "ev_0010", "ev_0011", "EV_0012"], 10) == [
            "ev_0011",
            "EV_0012",
        ]

    def test_nothing_is_issued_by_a_counter_that_issued_none(self) -> None:
        assert unissued_ids(["ev_0001"], 0) == ["ev_0001"]

    def test_a_value_that_is_no_entry_id_is_not_read(self) -> None:
        assert unissued_ids(["ev_12", "proc:9", "d2/proc:84", "ev_0005x", ""], 1) == []


class TestTheMessage:
    def test_it_names_at_most_six_ids(self) -> None:
        cited = ", ".join(f"[ev_{n:04d}]" for n in range(11, 19))

        (found,) = _unissued(_found(_claim(cited)))

        assert "ev_0011, ev_0012, ev_0013, ev_0014, ev_0015, ev_0016 and 2 more" in found.message
        assert "ev_0017" not in found.message


class TestTheClaimCheck:
    def test_a_claim_with_no_technique_citing_an_unissued_id_is_asked(self) -> None:
        (found,) = _unissued(_found(_claim("[ev_9999]")))

        assert found.path == "static.claims[0]"
        assert found.subject == "ev_9999"
        assert "ev_9999" in found.message
        assert "ev_0001 to ev_0010" in found.message

    def test_an_issued_id_beside_it_is_not_named(self) -> None:
        (found,) = _unissued(_found(_claim("[ev_0002], [ev_9999]")))

        assert found.subject == "ev_9999"
        assert "ev_0002" not in found.message

    def test_another_agent_s_issued_entry_is_not_asked(self) -> None:
        # ev_0007 is not among this analyst's citable ids, and the job issued it.
        assert _found(_claim("[ev_0007]")) == []

    def test_item_ids_are_not_read_without_a_report(self) -> None:
        assert _unissued(_found(_claim("[proc:9], [d2/proc:84], [ev_0002]"))) == []

    def test_an_id_in_the_claim_sentence_is_asked_as_one_on_the_line_is(self) -> None:
        claim = _claim("[ev_0002]", text="it reads a file, as EV_9999 shows")

        (found,) = _found(claim)

        assert found.code == UNISSUED_EVIDENCE_CODE
        assert found.path == "static.claims[0]"
        assert found.subject == "ev_9999"
        assert "The claim sentence names ev_9999, which this run never issued" in found.message
        assert "EVIDENCE names" not in found.message
        assert found.message.endswith("if it is a value of the sample, leave it and say so.")

    def test_an_issued_id_in_the_claim_sentence_is_not_asked(self) -> None:
        assert _found(_claim("[ev_0002]", text="unlike ev_0007, it reads a file")) == []

    def test_an_id_on_the_line_and_in_the_sentence_is_named_once(self) -> None:
        (found,) = _found(_claim("[ev_0002], [ev_9999]", text="ev_9999 shows it reads a file"))

        assert found.message.count("ev_9999") == 1
        assert "The claim sentence" not in found.message

    def test_different_ids_on_the_line_and_in_the_sentence_are_one_question(self) -> None:
        (found,) = _found(_claim("[ev_0002], [ev_9998]", text="ev_9999 shows it reads a file"))

        assert "EVIDENCE names ev_9998, " in found.message
        assert "The claim sentence names ev_9999, " in found.message

    def test_each_end_of_a_range_is_read(self) -> None:
        (found,) = _unissued(_found(_claim("ev_0005-ev_0012"), issued=10))

        assert found.subject == "ev_0012"
        assert "ev_0005" not in found.message.split("which")[0]

    def test_an_id_too_short_to_be_issued_is_asked(self) -> None:
        (found,) = _unissued(_found(_claim("[ev_7], [ev_0002]", text="EV_12 shows it")))

        assert "EVIDENCE names ev_7, which this run never issued" in found.message
        assert "The claim sentence names ev_12, " in found.message

    def test_a_malformed_id_is_not_read(self) -> None:
        assert _unissued(_found(_claim("ev_0005x, dev_7, ev_, [ev_0002]"))) == []

    def test_an_id_in_a_code_span_on_the_evidence_line_is_read(self) -> None:
        # The EVIDENCE line is the claim's citation, quoted or not.
        (found,) = _unissued(_found(_claim("`ev_9999`")))

        assert found.subject == "ev_9999"

    def test_a_job_that_issued_nothing_names_every_id(self) -> None:
        (found,) = _unissued(_found(_claim("[ev_0001]"), issued=0, own=()))

        assert found.subject == "ev_0001"
        assert "issued none" in found.message

    def test_no_count_asks_nothing(self) -> None:
        assert _unissued(_found(_claim("[ev_9999]"), issued=None)) == []

    def test_one_block_is_asked_once(self) -> None:
        claims = [
            ClaimEvidence(
                claim="it injects code",
                evidence_ref="[ev_0002], [ev_9999]",
                confidence=0.6,
                technique_id=tid,
            )
            for tid in ("T1055", "T1055.012")
        ]

        assert len(_unissued(_found(*claims))) == 1


class TestOutsideTheClaims:
    def _found(self, issued: int | None = 10, **parts: Any) -> list[Violation]:
        isr = AgentISR(agent_id="static", domain="static", claims=[], **parts)
        return _unissued(validate_isr(isr, ledger_ids=["ev_0002"], issued=issued))

    def test_a_finding_is_asked_once_with_every_id_it_names(self) -> None:
        held = Artifact(kind="iocs", value="a.example", evidence_ids=["ev_0044"])
        finding = Finding(
            title="It reads a file",
            detail="as ev_0033 shows",
            evidence_ids=["ev_0002", "ev_0011"],
            artifacts=[held],
        )

        (found,) = self._found(findings=[Finding(title="Fine"), finding])

        assert found.path == "static.findings[1]"
        assert "The finding 'It reads a file' names ev_0033, ev_0011, ev_0044" in found.message
        assert "ev_0002" not in found.message and "under the same title" in found.message

    def test_an_open_question_is_asked_in_its_own_words(self) -> None:
        question = OpenQuestion(
            question="Is the key fixed?", why_open="other", detail="ev_5 is cut", evidence_ids=[]
        )

        (found,) = self._found(open_questions=[question])

        assert found.path == "static.open_questions[0]" and found.subject == "ev_5"
        assert "The open question 'Is the key fixed?' names ev_5" in found.message

    def test_the_disputes_are_one_question(self) -> None:
        (found,) = self._found(dissent_items=["ev_0050 shows no beacon", "nor does ev_0051"])

        assert found.path == "static.dissent_items"
        assert "Your DISPUTES section names ev_0050, ev_0051, " in found.message
        assert "Write each dispute that names one again under DISPUTES in the same" in found.message

    def test_issued_ids_and_a_missing_count_ask_nothing(self) -> None:
        parts = {
            "findings": [Finding(title="It reads", evidence_ids=["ev_0007"])],
            "dissent_items": ["ev_0003 shows no beacon"],
        }

        assert self._found(**parts) == []
        assert self._found(issued=None, dissent_items=["ev_0050"]) == []


class TestATechniqueClaimCitingOnlyUnissuedIds:
    def test_it_is_one_question_and_says_the_ids_were_never_issued(self) -> None:
        found = _found(_claim("[ev_9999]", technique="T1055"))

        assert [v.code for v in found] == [UNGROUNDED_TECHNIQUE_CODE]
        assert "ev_9999" in found[0].message
        assert "never issued" in found[0].message

    def test_an_issued_id_of_another_agent_is_a_citation(self) -> None:
        # ev_0007 is another agent's entry: the job issued it, so it is the run's.
        assert _found(_claim("[ev_0007]", technique="T1055")) == []

        (found,) = _found(_claim("[ev_0007], [ev_9999]", technique="T1055"))

        assert found.code == UNISSUED_EVIDENCE_CODE
        assert found.subject == "ev_9999"

    def test_a_findings_row_may_cite_another_agent_s_entry(self) -> None:
        isr = _isr(_claim("an import", technique="T1055"))
        isr.findings = [Finding(title="injects", technique_ids=["T1055"], evidence_ids=["ev_0007"])]

        assert validate_isr(isr, ledger_ids=["ev_0002"], issued=10) == []
        # Never issued: the claim holds no citation, and the finding is asked about its own.
        found = validate_isr(isr, ledger_ids=["ev_0002"], issued=6)
        assert [v.code for v in found] == [UNGROUNDED_TECHNIQUE_CODE, UNISSUED_EVIDENCE_CODE]

    def test_without_a_count_only_the_ids_given_are_citations(self) -> None:
        (found,) = _found(_claim("[ev_0007]", technique="T1055"), issued=None)

        assert found.code == UNGROUNDED_TECHNIQUE_CODE

    def test_an_unissued_id_in_the_sentence_joins_that_question(self) -> None:
        (found,) = _found(_claim("[ev_9998]", technique="T1055", text="ev_9999 shows it"))

        assert found.code == UNGROUNDED_TECHNIQUE_CODE
        assert "EVIDENCE names ev_9998, " in found.message
        assert "The claim sentence names ev_9999, " in found.message

    @pytest.mark.parametrize("cited", ["[ev_0002]", "(ev_0007)", "[ev_0002, ev_0007]"])
    def test_an_id_the_sentence_cites_in_brackets_is_a_citation(self, cited: str) -> None:
        claim = _claim("as listed.", technique="T1055", text=f"it injects code {cited}")

        assert _found(claim) == []

    def test_an_id_named_in_the_prose_is_no_citation(self) -> None:
        (issued,) = _found(_claim("an import", technique="T1055", text="ev_0002 shows it"))
        (never,) = _found(_claim("an import", technique="T1055", text="ev_9999 shows it"))

        assert issued.code == never.code == UNGROUNDED_TECHNIQUE_CODE
        assert "The claim sentence" not in issued.message
        assert "The claim sentence names ev_9999, " in never.message


class TestSandboxItemIds:
    ITEMS = ItemIndex({"files": 3}, later={"d2": ItemIndex({"files": 1})})

    def _asked(self, claim: Any, items: ItemIndex | None = ITEMS) -> list[Violation]:
        return validate_isr(_isr(claim), ledger_ids=["ev_0002"], issued=10, items=items)

    @pytest.mark.parametrize(
        ("evidence", "text"),
        [
            ("[ev_0002], [file:9]", "it reads a file"),
            ("[ev_0002]", "it reads a file [file:9]"),
            ("[ev_0002], [file:9]", "it reads a file [file:9]"),
        ],
    )
    def test_an_item_the_report_does_not_hold_is_asked_once(self, evidence: str, text: str) -> None:
        (found,) = self._asked(_claim(evidence, text=text))

        assert found.code == UNISSUED_EVIDENCE_CODE
        assert found.subject == "file:9"
        assert found.message.count("file:9") == 1
        assert "sandbox report" in found.message

    # file:7 is an item of d2 and d3, file:9 of d3 alone, file:12 of none.
    SEVERAL = ItemIndex(
        {"files": 3}, later={"d2": ItemIndex({"files": 8}), "d3": ItemIndex({"files": 9})}
    )

    def test_an_item_only_a_later_detonation_holds_is_asked_as_written(self) -> None:
        # What can be settled is written in as the answer is read
        # (test_a_sandbox_item_is_written_with_the_one_detonation_it_can_mean.py).
        (found,) = self._asked(_claim("[ev_0002], [file:9]"), self.SEVERAL)

        assert "written with its name: d3/file:9." in found.message
        assert self._asked(_claim("[ev_0002], [d3/file:9]"), self.SEVERAL) == []
        assert self._asked(_claim("[d3/file:9]", technique="T1055"), self.SEVERAL) == []

    @pytest.mark.parametrize(
        ("evidence", "text"),
        [
            ("[ev_0002], [file:7]", "it reads a file"),
            ("[ev_0002], [file:7]", "in d2 and in d3 it reads a file"),
        ],
    )
    def test_an_item_two_detonations_may_be_meant_by_is_asked(
        self, evidence: str, text: str
    ) -> None:
        (found,) = self._asked(_claim(evidence, text=text), self.SEVERAL)

        assert found.subject == "file:7"
        assert "written with its name: d2/file:7, d3/file:7." in found.message

    def test_an_item_no_detonation_holds_is_asked(self) -> None:
        (found,) = self._asked(_claim("[ev_0002], [file:12]"), self.SEVERAL)

        assert "detonation" not in found.message

    def test_many_items_cost_their_length(self) -> None:
        def cited(size: int) -> Any:
            written = " ".join(f"d2 [file:{n}]" for n in range(20, 20 + size))
            return _claim(f"[ev_0002] {written}", text="in d3 it reads a file")

        assert_scales_grown(cited, 200, lambda claim: self._asked(claim, self.SEVERAL))
        assert_scales_grown(cited, 200, lambda claim: _items_meant(claim, self.SEVERAL))

    @pytest.mark.parametrize("item", ["file:3", "d2/file:1"])
    def test_an_item_the_report_holds_is_not_asked(self, item: str) -> None:
        assert self._asked(_claim(f"[ev_0002], [{item}]", text=f"it reads a file [{item}]")) == []

    def test_an_item_of_a_report_not_known_here_is_not_asked(self) -> None:
        claim = _claim("[ev_0002], [d3/file:9]")

        assert self._asked(claim) == []
        assert self._asked(_claim("[ev_0002], [file:9]"), None) == []
        only_later = ItemIndex(later={"d2": ItemIndex({"files": 1})})
        assert self._asked(_claim("[ev_0002], [file:9]"), only_later) == []

    def test_a_value_shaped_like_an_item_in_prose_is_not_read(self) -> None:
        assert self._asked(_claim("[ev_0002]", text="it opens file:9 in a loop")) == []

    def test_an_ungrounded_technique_names_the_item_in_its_own_question(self) -> None:
        (found,) = self._asked(_claim("[file:9]", technique="T1055", text="it injects [file:8]"))

        assert found.code == UNGROUNDED_TECHNIQUE_CODE
        assert "[file:9] is not an item" in found.message
        assert "[file:8] is not an item" in found.message


# ---------------------------------------------------------------------------
# Through the analyst's validation turn
# ---------------------------------------------------------------------------

UNISSUED = (
    "CLAIM 1: The sample reads a file.\nEVIDENCE: [ev_0050]\nCONFIDENCE: 0.8\n"
    "TECHNIQUE: NONE\n---\n"
)
FIXED = (
    "CLAIM 1: The sample reads a file.\nEVIDENCE: [ev_0003]\nCONFIDENCE: 0.8\n"
    "TECHNIQUE: NONE\n---\n"
)


def _settings(mode: str) -> Any:
    from malspark.core.settings_overrides import build_settings

    return build_settings({"validation": {"feedback": mode}})


@pytest.fixture(params=["feed_back", "record_only"])
def mode(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> str:
    built = _settings(request.param)
    monkeypatch.setattr("malspark.core.config.get_settings", lambda: built)
    return str(request.param)


class _Analyst(BaseAnalyst):
    def __init__(self, replies: list[str], counted: bool = True) -> None:
        super().__init__(llm=MagicMock(), name="reverser")
        self._evidence_entries = [LedgerEntry(id="ev_0003", tool="any_reader", output="file")]
        self._replies: list[str] = list(replies)
        self.seen_turns: list[list[Any]] = []
        self._budget_records: list[dict[str, Any]] = [{"agent": "reverser"}]
        if counted:
            self.evidence_counter = EvidenceCounter()
            for _ in range(3):
                self.evidence_counter.next_id()

    def analyze(self, data: str) -> str:  # pragma: no cover - unused
        return ""

    def revise(self, *args: Any, **kwargs: Any) -> str:  # pragma: no cover - unused
        return ""

    def _invoke_llm_with_timeout(self, messages: list, timeout: float, **_: Any) -> str:
        self.seen_turns.append(list(messages))
        text = self._replies.pop(0)
        self._record_usage(AIMessage(content=text))
        return text


def _check(analyst: _Analyst, first: str) -> AgentISR:
    return _checked(analyst, analyst._text_to_isr(first, 0))


def _checked(analyst: _Analyst, isr: AgentISR) -> AgentISR:
    analyst._container = SimpleNamespace(event_sink=object())
    with (
        patch("malspark.agents.base_agent.validity_check_available", return_value=True),
        patch.object(BaseAnalyst, "_fits_the_window", lambda *_a: True),
        patch.object(BaseAnalyst, "_seconds_the_last_loop_left", return_value=None),
        patch.object(BaseAnalyst, "_callees_to_ask", return_value=None),
        patch("malspark.pipeline.validation.emit_validation_feedback", lambda _sink, **kw: None),
    ):
        return analyst._validate_isr(isr, "evidence")


def test_the_turn_asks_about_an_id_the_job_s_counter_never_issued(mode: str) -> None:
    analyst = _Analyst([FIXED])

    result = _check(analyst, UNISSUED)

    if mode == "feed_back":
        assert len(analyst.seen_turns) == 1
        assert f"[{UNISSUED_EVIDENCE_CODE}]" in str(analyst.seen_turns[0][-1].content)
        assert [c.evidence_ref for c in result.claims] == ["[ev_0003]"]
        return
    assert analyst.seen_turns == []
    (found,) = [v for v in analyst.validation_findings if v.code == UNISSUED_EVIDENCE_CODE]
    assert found.asked is False
    assert [c.evidence_ref for c in result.claims] == ["[ev_0050]"]


@pytest.fixture
def asks(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("malspark.core.config.get_settings", lambda: _settings("feed_back"))


@pytest.mark.usefixtures("asks")
def test_the_disputes_the_retry_writes_again_take_their_place() -> None:
    analyst = _Analyst(["DISPUTES:\n- [ev_0002] shows no beacon.\n"])
    first = analyst._text_to_isr(FIXED, 1)
    first.dissent_items = ["[ev_0050] shows no beacon."]

    result = _checked(analyst, first)

    assert len(analyst.seen_turns) == 1
    assert result.dissent_items == ["[ev_0002] shows no beacon."]
    assert [c.evidence_ref for c in result.claims] == ["[ev_0003]"]


@pytest.mark.usefixtures("asks")
def test_an_open_question_written_again_replaces_the_one_asked_about() -> None:
    block = (
        '```malspark-findings\n{"open_questions": [{"question": "Is the key fixed?", '
        '"why_open": "other", "evidence_ids": ["ev_0002"]}]}\n```'
    )
    analyst = _Analyst([block])
    first = analyst._text_to_isr(FIXED, 0)
    first.open_questions = [
        OpenQuestion(
            question="Is the key fixed [ev_0050]?", why_open="other", evidence_ids=["ev_0050"]
        )
    ]

    result = _checked(analyst, first)

    assert [(q.question, q.evidence_ids) for q in result.open_questions] == [
        ("Is the key fixed?", ["ev_0002"])
    ]
    assert [c.evidence_ref for c in result.claims] == ["[ev_0003]"]


@pytest.mark.usefixtures("asks")
@pytest.mark.parametrize(
    "again", ["[ev_0002] shows no beacon.", "The capture holds no beacon ([ev_0002])."]
)
def test_the_disputes_not_written_again_stay(again: str) -> None:
    analyst = _Analyst([f"DISPUTES:\n- {again}\n"])
    first = analyst._text_to_isr(FIXED, 1)
    first.dissent_items = [
        "The peer's key is no key.",
        "[ev_0050] shows no beacon.",
        "The mutex is the packer's ([ev_0001]).",
    ]

    result = _checked(analyst, first)

    assert result.dissent_items == [
        "The peer's key is no key.",
        again,
        "The mutex is the packer's ([ev_0001]).",
    ]


@pytest.mark.usefixtures("asks")
def test_a_dispute_asked_about_and_left_unwritten_stays() -> None:
    analyst = _Analyst(["DISPUTES:\n- [ev_0002] shows no beacon.\n"])
    first = analyst._text_to_isr(FIXED, 1)
    first.dissent_items = ["[ev_0051] names no key.", "[ev_0050] shows no beacon."]

    result = _checked(analyst, first)

    assert result.dissent_items == ["[ev_0051] names no key.", "[ev_0002] shows no beacon."]


@pytest.mark.usefixtures("asks")
def test_one_new_wording_for_two_disputes_asked_about_replaces_neither() -> None:
    analyst = _Analyst(["DISPUTES:\n- The capture holds no beacon ([ev_0002]).\n"])
    first = analyst._text_to_isr(FIXED, 1)
    first.dissent_items = ["[ev_0050] names no key.", "[ev_0051] shows no beacon."]

    result = _checked(analyst, first)

    assert result.dissent_items == [
        "[ev_0050] names no key.",
        "[ev_0051] shows no beacon.",
        "The capture holds no beacon ([ev_0002]).",
    ]


@pytest.mark.usefixtures("asks")
@pytest.mark.parametrize("corrected", ["ev_0002", "ev_0003"])
@pytest.mark.parametrize("asked_at", [0, 1])
def test_of_two_questions_in_the_same_words_the_one_asked_about_is_replaced(
    asked_at: int, corrected: str
) -> None:
    def _question(entry: str) -> OpenQuestion:
        return OpenQuestion(question="Is the key fixed?", why_open="other", evidence_ids=[entry])

    block = (
        '```malspark-findings\n{"open_questions": [{"question": "Is the key fixed?", '
        f'"why_open": "other", "evidence_ids": ["{corrected}"]}}]}}\n```'
    )
    analyst = _Analyst([block])
    first = analyst._text_to_isr(FIXED, 0)
    first.open_questions = [_question("ev_0003")]
    first.open_questions.insert(asked_at, _question("ev_0050"))

    result = _checked(analyst, first)

    # Written with the id of the other, the two are one question.
    assert sorted(q.evidence_ids[0] for q in result.open_questions) == sorted(
        {corrected, "ev_0003"}
    )


@pytest.mark.usefixtures("asks")
@pytest.mark.parametrize(
    "titles", [("Ключ в файле", "Имя мьютекса"), ("It reads a key", "It reads a key")]
)
def test_the_finding_asked_about_is_the_one_replaced(titles: tuple[str, str]) -> None:
    block = (
        f'```malspark-findings\n{{"findings": [{{"title": "{titles[1]}", '
        '"detail": "corrected", "evidence_ids": ["ev_0002"]}]}\n```'
    )
    analyst = _Analyst([block])
    first = analyst._text_to_isr(FIXED, 0)
    first.findings = [
        Finding(title=titles[0], detail="kept", evidence_ids=["ev_0001"]),
        Finding(title=titles[1], detail="asked", evidence_ids=["ev_0050"]),
    ]

    result = _checked(analyst, first)

    assert [(f.title, f.detail) for f in result.findings] == [
        (titles[0], "kept"),
        (titles[1], "corrected"),
    ]


def test_an_analyst_without_a_counter_is_not_asked() -> None:
    analyst = _Analyst([], counted=False)

    _check(analyst, UNISSUED)

    assert analyst.seen_turns == []
    assert not [v for v in analyst.validation_findings if v.code == UNISSUED_EVIDENCE_CODE]


def test_a_claim_is_held_to_what_was_issued_when_its_answer_arrived(mode: str) -> None:
    """Another agent of the job takes ids while the answer is checked: none is the claim's."""
    analyst = _Analyst([FIXED])
    arrived = analyst._text_to_isr(UNISSUED.replace("ev_0050", "ev_0004"), 0)
    analyst.evidence_counter.next_id()

    with patch.object(analyst, "_text_to_isr", side_effect=[arrived]):
        _check(analyst, "")

    assert arrived.claims[0].issued == 3
    if mode == "feed_back":
        assert "ev_0004, which this run never issued" in str(analyst.seen_turns[0][-1].content)
        return
    (found,) = [v for v in analyst.validation_findings if v.code == UNISSUED_EVIDENCE_CODE]
    assert "ev_0001 to ev_0003" in found.message


def test_the_count_holds_for_a_technique_claim_and_is_not_stored() -> None:
    late, early = _claim("[ev_0004]", technique="T1055"), _claim("[ev_0004]", technique="T1055")
    late.note_issued(3)
    early.note_issued(4)

    assert [v.code for v in _found(late)] == [UNGROUNDED_TECHNIQUE_CODE]
    assert _found(early) == []
    assert late.model_dump() == early.model_dump()
