"""Every claim in force stands in the bundle, and every section's writer sees what they state.

The bundle lists each claim whole under its analyst; an earlier wording beside its later one
is counted. Every section's prompt opens with one list of the claims in force, which gives way
first in a small window. A section shown claims of its own subject that answers with nothing is
asked once.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any
from unittest.mock import patch

import pytest
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage

from malspark.llm.anthropic_history import SHARED_HEAD
from malspark.reporting.claim_coverage import earlier_wordings, record_claims
from malspark.reporting.claims_head import (
    CLAIMS_LIST_HEADING,
    OPENING_CHARS,
    claims_list_lines,
    claims_list_text,
    opening,
)
from malspark.reporting.composer import (
    ReportComposer,
    _bundle_text,
    _CliFlagsOut,
    _ProseOut,
    section_bundle,
)
from malspark.reporting.models import (
    CapabilityCell,
    FileHashes,
    MalwareReport,
    SampleIdentity,
)
from malspark.reporting.renderers.layout import ANALYST, BUNDLE
from malspark.reporting.renderers.markdown import CLAIMS_IN_FORCE_TITLE, MarkdownRenderer
from malspark.schemas.isr_models import AgentISR, ClaimEvidence, carried_beside_marker
from tests.linear_cost import assert_scales

FLAGS = "The --path argument names the folder and --wait delays the start."


def _claim(text: str, evidence: str = "[ev_0001]", **marks: Any) -> ClaimEvidence:
    return ClaimEvidence(claim=text, evidence_ref=evidence, confidence=0.8, **marks)


def _isrs(*claims: ClaimEvidence, agent: str = "static") -> dict[str, AgentISR]:
    return {agent: AgentISR(agent_id=agent, domain=agent, claims=list(claims))}


def _report(isrs: dict[str, AgentISR] | None = None, **fields: Any) -> MalwareReport:
    report = MalwareReport(identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64)), **fields)
    if isrs is not None:
        record_claims(report, isrs)
    return report


def _section(report: MalwareReport) -> str:
    text = MarkdownRenderer(layout=BUNDLE).render(report)
    return text.split(CLAIMS_IN_FORCE_TITLE)[1].split("\n## ")[0]


def _reworded() -> dict[str, AgentISR]:
    return _isrs(
        _claim("The start-up key is written at 0x1030.", carried_since_round=1),
        _claim("The start-up key is written by the installer."),
        _claim(
            "The start-up key is written.",
            carried_since_round=1,
            carried_beside=carried_beside_marker(1, 2, ["0x1030"]),
            carried_contested_by=["L3"],
        ),
    )


class TestTheBundleListsEveryClaimInForce:
    def test_a_claim_the_body_discusses_is_printed_whole_too(self) -> None:
        isrs = _isrs(_claim("ReadTable fills the list."), _claim("OpenTable is never called."))
        report = _report(isrs, executive_summary="ReadTable fills the list at start.")

        section = _section(report)

        assert "2 claims are in force, and the body does not discuss 1 of them." in section
        assert "**static claim 1** (confidence 0.80): ReadTable fills the list." in section
        assert "the body never names OpenTable): OpenTable is never called." in section

    def test_a_carried_claim_is_printed_with_a_short_mark(self) -> None:
        section = _section(_report(_reworded()))

        assert "**static claim 1** (carried forward unwritten since round 1; " in section
        assert "The start-up key is written at 0x1030." in section

    def test_an_earlier_wording_is_counted_with_where_it_stands(self) -> None:
        section = _section(_report(_reworded()))

        assert "The start-up key is written. " not in section
        assert (
            "**static**: 1 claim not printed here, an earlier wording of a claim listed above "
            "(3 of 2); 1 of them contested and not answered; the JSON report holds it whole."
        ) in section
        held = _report(_reworded()).model_dump(mode="json")["claims_in_force"]
        assert [row["claim_number"] for row in held] == [1, 2, 3]

    def test_a_contested_claim_and_a_ruled_one_keep_their_mark(self) -> None:
        contested = _claim("It waits.", carried_since_round=1, carried_contested_by=["L3"])
        ruled = _claim("It sleeps.", limit_rulings=["the mediator ruled it NOT UPHELD"])

        section = _section(_report(_isrs(contested, ruled)))

        assert (
            "carried forward unwritten since round 1, contested by L3 and not answered" in section
        )
        assert "Evidence: [ev_0001] (the mediator ruled it NOT UPHELD)" in section

    def test_words_the_technique_table_prints_whole_are_not_printed_again(self) -> None:
        said = "Lists the drives."
        cell = CapabilityCell(
            technique_id="T1083",
            technique_name="File and Directory Discovery",
            tactic="TA0007",
            tactic_name="Discovery",
            evidence=[said],
        )
        report = _report(_isrs(_claim(said)), capability_matrix=[cell])

        text = MarkdownRenderer(layout=BUNDLE).render(report)

        assert text.count(said) == 1
        assert "printed whole in the ATT&CK section, at T1083." in _section(report)

    def test_section_11_says_what_the_bundle_does(self) -> None:
        report = _report(_isrs(_claim("OpenTable is called.", carried_since_round=1)))
        said = "1 analyst claim in force is not discussed in this report and is printed whole"
        assert said in MarkdownRenderer(layout=ANALYST).render(report)

        report = _report(_reworded())
        assert len(report.claims_not_discussed) == 3
        said = "the bundle prints 2 of them whole, the JSON report all."
        assert said in MarkdownRenderer(layout=ANALYST).render(report)

    def test_a_report_without_claims_is_what_it_was(self) -> None:
        report = _report({})

        assert "claims_in_force" not in report.model_dump(mode="json")
        assert CLAIMS_IN_FORCE_TITLE not in MarkdownRenderer().render(report)


class TestTheEarlierWordings:
    def _found(self, *later: int | None) -> dict[tuple[str, int], int]:
        claims = [
            _claim(f"c{n}", carried_beside=carried_beside_marker(1, at, []) if at else "")
            for n, at in enumerate(later)
        ]
        report = _report(_isrs(*claims))
        return earlier_wordings(report.claims_in_force)

    def test_a_chain_leads_to_its_last_wording(self) -> None:
        assert self._found(2, 3, None) == {("static", 1): 3, ("static", 2): 3}

    @pytest.mark.parametrize("later", [(2, 1), (1,), (9,), (2, 3, 2)])
    def test_a_mark_that_leads_to_no_wording_leaves_none_out(self, later: tuple[int, ...]) -> None:
        assert self._found(*later) == {}


class TestTheListInTheHead:
    def test_each_claim_by_label_opening_and_entries_without_earlier_wordings(self) -> None:
        long = "The loader " + "reads the next block and " * 20
        isrs = _isrs(_claim(long, "[ev_0002; proc:84] and ev_0002"), *_reworded()["static"].claims)
        isrs["static"].claims[-1].carried_beside = carried_beside_marker(1, 3, [])

        lines = claims_list_lines(isrs)

        assert len(lines) == 3
        assert lines[0].startswith("- [static claim 1] ")
        assert lines[0].endswith("[ev_0002, proc:84]")
        assert opening(long) in lines[0] and long not in lines[0]

    def test_the_opening_is_cut_at_a_word(self) -> None:
        cut = opening("word " * 100)
        assert cut.endswith("word…") and len(cut) <= OPENING_CHARS + 1
        assert opening("x" * 500) == "x" * OPENING_CHARS + "…"
        assert opening("short\nclaim") == "short claim"

    def test_a_small_room_lists_the_first_and_counts_the_rest(self) -> None:
        lines = claims_list_lines(_isrs(*(_claim(f"Claim {n} is made.") for n in range(50))))
        whole, listed = claims_list_text(lines)
        assert listed == 50 and "not listed" not in whole

        text, listed = claims_list_text(lines, len(whole) - 1)
        assert 0 < listed < 50 and len(text) <= len(whole) - 1
        assert f"- {50 - listed} of the 50 claims" in text

        text, listed = claims_list_text(lines, -100)
        assert listed == 0 and text.startswith("- 50 of the 50 claims")
        assert claims_list_text([], None) == ("", 0)

    def test_linear_in_the_claims(self) -> None:
        def _of(count: int) -> Any:
            return _isrs(
                *(
                    _claim(
                        f"Routine {n} reads a path.",
                        carried_beside=carried_beside_marker(1, n + 2, []) if n + 1 < count else "",
                    )
                    for n in range(count)
                )
            )

        assert_scales(_of, 625, claims_list_lines)


class _Model:
    """Answers each request in turn and keeps what it was sent."""

    def __init__(self, *answers: Any) -> None:
        self.answers = [json.dumps(a) for a in answers]
        self.sent: list[list[BaseMessage]] = []

    async def ainvoke(self, turns: list[BaseMessage], **_: Any) -> AIMessage:
        self.sent.append(list(turns))
        return AIMessage(content=self.answers.pop(0) if self.answers else "{}")


class _StructuredModel(_Model):
    def with_structured_output(self, schema: Any, **_: Any) -> Any:
        outer = self

        class _Bound:
            async def ainvoke(self, turns: list[BaseMessage], **_: Any) -> dict[str, Any]:
                raw = await outer.ainvoke(turns)
                parsed = schema.model_validate(json.loads(str(raw.content)))
                return {"raw": raw, "parsed": parsed, "parsing_error": None}

        return _Bound()


def _author(
    llm: Any, isrs: dict[str, AgentISR], section: str = "cli_flags", **options: Any
) -> tuple[Any, ReportComposer]:
    composer = ReportComposer(llm=llm, per_section_timeout=5, **options)
    structured = isinstance(llm, _StructuredModel)
    with patch(
        "malspark.reporting.composer.structured_output_supported_for_llm", return_value=structured
    ):
        schema = _CliFlagsOut if section == "cli_flags" else _ProseOut
        answer = asyncio.run(composer._author(section, _report(), isrs, schema, "Write it."))
    return answer, composer


FLAG = {"flags": [{"flag": "--path", "description": "The folder.", "evidence_ref": "ev_0001"}]}


class TestAWriterSeesWhatItsSectionIsNotShown:
    def _prompt(self, isrs: dict[str, AgentISR], **options: Any) -> str:
        llm = _Model(FLAG)
        _author(llm, isrs, **options)
        return str(llm.sent[0][1].content)

    def test_a_claim_no_keyword_selects_stands_in_the_head(self) -> None:
        prompt = self._prompt(_isrs(_claim(FLAGS), _claim("It writes Software\\Example.")))

        head, _, bundle = prompt.partition("The evidence for the cli_flags section follows.")
        assert CLAIMS_LIST_HEADING in head and "[static claim 2]" in head
        assert "[static claim 2]" not in bundle and FLAGS in bundle

    def test_a_small_window_shows_the_section_s_own_claims_first(self) -> None:
        isrs = _isrs(_claim(FLAGS), *(_claim(f"It writes value {n}.") for n in range(400)))
        whole = self._prompt(isrs, window_tokens=1_000_000, output_cap=1000)
        assert "are not listed here" not in whole

        small = self._prompt(isrs, window_tokens=8_000, output_cap=1000)
        assert "of the 401 claims the analysts state in this run are not listed here" in small
        assert FLAGS in small.partition("section follows.")[2]

    def test_without_claims_the_head_holds_no_list(self) -> None:
        assert claims_list_lines({}) == [] and claims_list_lines(None) == []

    def test_sections_whose_windows_list_different_numbers_share_no_head(self) -> None:
        from tests.unit.reporting.test_the_composer_writes_its_sections_at_once import (
            _isr,
            _Recorder,
            _report,
        )

        class _Caching(_Recorder):
            _llm_type = "anthropic-chat"
            seen: list[BaseMessage] = []

            async def ainvoke(self, messages: list[BaseMessage], **kwargs: Any) -> AIMessage:
                self.seen.append(messages[1])
                return await super().ainvoke(messages, **kwargs)

        isrs = _isr()
        extra = [
            _claim(f"The --opt{n} argument is a flag. " + "It is read. " * 40) for n in range(60)
        ]
        next(iter(isrs.values())).claims.extend(extra)
        sizes = set()
        for window in (12_000, 14_000, 16_000, 1_000_000):
            llm = _Caching()
            llm.seen = []
            composer = ReportComposer(llm=llm, window_tokens=window, output_cap=1000)  # type: ignore[arg-type]
            with patch(
                "malspark.reporting.composer.structured_output_supported_for_llm",
                return_value=False,
            ):
                asyncio.run(composer.compose(_report(), isrs, facts_block="FACTS"))
            heads: dict[str, int] = {}
            for message in llm.seen:
                noted = message.response_metadata.get(SHARED_HEAD)
                if noted:
                    head = str(message.content)[:noted]
                    assert head.endswith("\n\n")
                    heads[head] = heads.get(head, 0) + 1
            # A head is noted only where another section repeats it.
            assert all(count > 1 for count in heads.values())
            sizes.add(len(set(composer._claims_listed.values())))
        assert max(sizes) > 1


def test_an_earlier_wording_is_left_out_where_its_later_one_is_shown() -> None:
    isrs = _reworded()
    text = _bundle_text("persistence_detail", section_bundle("execution_flow", _report(), isrs))

    assert "[static claim 1]" in text and "[static claim 2]" in text
    assert "[static claim 3]" not in text
    assert "- 1 more analyst claim is not shown: an earlier wording of a claim shown above" in text


def test_an_earlier_wording_whose_later_one_is_not_shown_stays() -> None:
    isrs = _isrs(
        _claim("The --path argument is read.", carried_beside=carried_beside_marker(1, 2, [])),
        _claim("It reads a folder."),
    )
    bundle = section_bundle("cli_flags", _report(), isrs)

    assert [c["label"] for c in bundle["claims"]] == ["static claim 1"]
    assert "earlier wording of a claim shown" not in _bundle_text("cli_flags", bundle)


class TestAnEmptySectionIsAskedOnce:
    @pytest.mark.parametrize("model", [_Model, _StructuredModel])
    def test_it_is_asked_with_the_claims_and_its_second_answer_stands(self, model: Any) -> None:
        llm = model({"flags": []}, FLAG)
        answer, composer = _author(llm, _isrs(_claim(FLAGS), _claim("One flag is hidden.")))

        assert len(llm.sent) == 2
        asked = str(llm.sent[1][-1].content)
        assert "static claims 1, 2" in asked and "empty is an answer" in asked
        assert answer is not None and answer.flags[0].flag == "--path"
        assert composer.validation_tally.unresolved == []

    @pytest.mark.parametrize("empty", [{"flags": []}, {"cli_flags": None}])
    def test_empty_again_is_recorded_as_answered(self, empty: Any) -> None:
        llm = _Model(empty, empty)
        answer, composer = _author(llm, _isrs(_claim(FLAGS)))

        assert len(llm.sent) == 2
        assert answer is None or answer.flags == []
        (row,) = composer.validation_tally.unresolved
        assert row["code"] == "section.empty_beside_claims" and row["answered"] == "true"
        assert composer.degradations == []

    def test_a_section_with_an_answer_or_shown_no_claim_of_its_own_is_not_asked(self) -> None:
        llm = _Model(FLAG)
        _author(llm, _isrs(_claim(FLAGS)))
        assert len(llm.sent) == 1

        llm = _Model({"flags": []})
        composer = ReportComposer(llm=llm, per_section_timeout=5)  # type: ignore[arg-type]
        with patch(
            "malspark.reporting.composer.structured_output_supported_for_llm", return_value=False
        ):
            asyncio.run(composer._invoke([HumanMessage(content="x")], _CliFlagsOut))
        assert len(llm.sent) == 1
