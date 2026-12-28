"""The entry a sentence cites decides it, not the section it is read against.

The agreement round shows its question a section 5 passage as the source for every passage
written without the code. Where that passage denies an act whose rows an entry holds, a
rewrite on it turns a true sentence into a false one. A rewrite denying a named value its
sentence affirms and its cited entry holds, or dropping it beside a denial about it, is
refused with the rows; so is a rewrite making the same denial on the same source. A sentence
giving the judge's family is not turned into a denial of it on a debate round. Refused twice,
the sentence stands as written, in a closing section as in the body. An open question grounds
no rewrite. Every name, value and id here is made up.
"""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime
from typing import Any

import pytest

from malspark.pipeline.validation import EntryTexts
from malspark.reporting.entry_denials import (
    HeldValues,
    affirmed_values,
    held_rows,
    new_denials,
    rows_text,
)
from malspark.reporting.models import (
    FileHashes,
    FlowStep,
    KeyFinding,
    MalwareReport,
    SampleIdentity,
    TechnicalAnalysis,
    TechnicalSubsection,
)
from malspark.reporting.section_agreement import (
    CLAIM_LED,
    DEBATE,
    DROPPED_CODE,
    FACT,
    JUDGE,
    REWRITE_DENIES_ENTRY_CODE,
    REWRITE_DENIES_JUDGE_CODE,
    REWRITTEN_CODE,
    SECTION_5,
    UNKNOWN_SOURCE_CODE,
    Passage,
    agreement_violations,
    apply_rows,
    ask_section_agreement,
)
from malspark.schemas.evidence import LedgerEntry
from tests.linear_cost import assert_scales_grown

# What the section 5 writer says of an act it was not shown the rows of.
DENIAL = "No execution of an indexing change appears in the records read [ev_0002]."
SAID = (
    "The sample turns the indexer off with Set-IndexOption -DisableScan, and adds entries with "
    "Add-IndexSkip -SkipFolder [ev_0001]."
)
DENYING = (
    "The sample turns the indexer off with Set-IndexOption -DisableScan [ev_0001]; the "
    "Add-IndexSkip token is stored text, but no execution of an indexing change appears in the "
    "records read [ev_0002]."
)
KEY = "The sample turned the indexer off and added skip entries [ev_0001]."
KEY_DENYING = (
    "The sample turned the indexer off [ev_0001], but no execution of an indexing change "
    "appears in the records read [ev_0002]."
)
CLOSING = "In all, it adds a skip entry with Add-IndexSkip -SkipFolder [ev_0001]."
CLOSING_DENYING = "In all, it was not seen to run Add-IndexSkip -SkipFolder [ev_0001] [ev_0002]."


def _rows_answer(*commands: str) -> dict[str, Any]:
    return {
        "items": [
            {"id": f"proc:{at}", "fields": {"pid": 5100 + at, "command_line": command}}
            for at, command in enumerate(commands)
        ]
    }


def _entry(number: int, answer: Any, tool: str = "some_list") -> LedgerEntry:
    text = answer if isinstance(answer, str) else json.dumps(answer)
    return LedgerEntry(
        id=f"ev_{number:04d}",
        tool=tool,
        output=text,
        structured=None if isinstance(answer, str) else answer,
    )


HELD = _rows_answer(
    "shell -c Set-IndexOption -DisableScan 1",
    "shell -c Add-IndexSkip -SkipFolder D:\\ -Now",
)


def _entries(held: Any = HELD) -> EntryTexts:
    return EntryTexts.from_ledger(
        [
            _entry(1, held),
            _entry(2, {"strings": ["Add-IndexSkip", "quiet"]}),
            _entry(3, "a plain listing\nof two lines"),
            _entry(4, {"packets": 12}),
        ]
    )


def _passage(pid: str, text: str, kind: str = CLAIM_LED, **more: Any) -> Passage:
    from malspark.schemas.evidence import entry_ids_in

    written: list[str] = []
    passage = Passage(
        id=pid,
        label=pid,
        text=text,
        kind=kind,
        cites=more.pop("cites", frozenset(entry_ids_in(text))),
        write=written.append if kind in (CLAIM_LED, SECTION_5) else None,
        **more,
    )
    passage.__dict__["written"] = written
    return passage


def _row(passage: str, sentence: str, rewrite: str, *sources: str) -> dict[str, Any]:
    return {
        "passage": passage,
        "sentence": sentence,
        "decision": "rewrite",
        "rewrite": rewrite,
        "sources": list(sources),
    }


def _refused(rows: list[dict[str, Any]], passages: list[Passage], entries: Any = None) -> list[Any]:
    ids = ["ev_0001", "ev_0002", "ev_0003", "ev_0004"]
    found = agreement_violations(
        {"sentences": rows}, passages, ids, None, entries if entries is not None else _entries()
    )
    codes = (REWRITE_DENIES_ENTRY_CODE, REWRITE_DENIES_JUDGE_CODE)
    return [v for v in found if v.code in codes]


SECTION = _passage("evasion", DENIAL, SECTION_5)


def test_a_rewrite_dropping_a_held_value_beside_a_denial_is_refused_with_its_rows() -> None:
    step = _passage("execution_flow.1", SAID)
    (found,) = _refused([_row(step.id, SAID, DENYING, "evasion")], [SECTION, step])
    assert found.code == REWRITE_DENIES_ENTRY_CODE
    for said in ("execution_flow.1", "'-SkipFolder'", "ev_0001", "evasion"):
        assert said in found.message
    # The rows stand in the question alone, the finding recorded holds none.
    assert "Add-IndexSkip -SkipFolder D:" in found.shown and "proc" not in found.message
    # Nothing is asked for that the round's own checks refuse.
    assert "Keep the sentence" in found.shown and "evasion" not in found.shown


def test_a_rewrite_denying_a_held_value_it_still_names_is_refused() -> None:
    said = "The host list shows the write into its child (5101 to 5100) [ev_0001]."
    denying = "The host list shows a write, not into its child (5101 to 5100) [ev_0001] [ev_0002]."
    step = _passage("execution_flow.1", said)
    row = _row(step.id, said, denying, "evasion")
    writes = {"items": [{"what": "PID 5101 wrote to memory of 5100"}]}
    (found,) = _refused([row], [SECTION, step], _entries(writes))
    assert "'5101'" in found.message
    # A row holding the two ids and no write shows none.
    assert not _refused([row], [SECTION, step])


def test_a_sibling_making_the_same_denial_on_the_same_source_is_refused_with_it() -> None:
    step, key = _passage("execution_flow.1", SAID), _passage("key_findings.1", KEY)
    rows = [
        _row(key.id, KEY, KEY_DENYING, "evasion"),
        _row(step.id, SAID, DENYING, "evasion"),
    ]
    assert len(_refused(rows, [SECTION, step, key])) == 2
    # Alone, it names no value an entry decides; on another source, it is another's word.
    assert not _refused(rows[:1], [SECTION, step, key])
    other = _passage("payloads", DENIAL, SECTION_5)
    rows[0]["sources"] = ["payloads"]
    assert len(_refused(rows, [SECTION, other, step, key])) == 1


@pytest.mark.parametrize(
    ("sentence", "rewrite", "why"),
    [
        (
            SAID.replace("-SkipFolder", "-SkipVolume"),
            DENYING,
            "the entry holds no such value",
        ),
        (
            "The sample adds entries with Add-IndexSkip -SkipFolder, which was not seen "
            "running [ev_0001].",
            "Add-IndexSkip is stored text and was not seen running [ev_0001] [ev_0002].",
            "the sentence denies the act itself",
        ),
        (SAID, SAID.replace("turns", "switches"), "the rewrite denies nothing"),
        (
            SAID,
            "The sample turns the indexer off with Set-IndexOption -DisableScan [ev_0001]; "
            "no packet left the host [ev_0002].",
            "the denial is about something else",
        ),
        (
            "The sample.exe file starts shell [ev_0001].",
            "The file is not shown to start shell [ev_0001] [ev_0002].",
            "a name the platform gave",
        ),
        (
            "The sample starts powershell.exe from C:\\ at once [ev_0001].",
            "The sample was not seen to start anything at once [ev_0001] [ev_0002].",
            "a program every host carries, and a drive",
        ),
    ],
)
def test_a_rewrite_no_entry_speaks_against_is_not_refused(
    sentence: str, rewrite: str, why: str
) -> None:
    held = _rows_answer(
        "sample.exe", "powershell.exe C:\\ now", "shell Set-IndexOption -DisableScan"
    )
    step = _passage("execution_flow.1", sentence)
    entries = _entries(held)
    report = MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="c" * 64), file_name="sample.exe"),
        generated_at=datetime(2026, 1, 1, tzinfo=UTC),
    )
    from malspark.reporting.section_agreement import Refuted

    found = agreement_violations(
        {"sentences": [_row(step.id, sentence, rewrite, "evasion")]},
        [SECTION, step],
        ["ev_0001", "ev_0002"],
        None,
        entries,
        refuted=Refuted.of(entries, report),
    )
    assert REWRITE_DENIES_ENTRY_CODE not in {v.code for v in found}, why


def test_a_rewrite_on_a_platform_fact_alone_is_not_held_to_the_entry() -> None:
    step = _passage("execution_flow.1", SAID)
    fact = _passage("ledger.1", "no routine calls it", FACT, cites=frozenset({"ev_0002"}))
    row = _row(step.id, SAID, DENYING, "ledger.1")
    assert not _refused([row], [SECTION, fact, step])
    row["sources"].append("evasion")
    assert _refused([row], [SECTION, fact, step])


def test_a_value_in_most_entries_decides_nothing() -> None:
    same = _rows_answer("Add-IndexSkip -SkipFolder")
    entries = EntryTexts.from_ledger([_entry(n, same) for n in range(1, 6)])
    values = HeldValues(entries)
    assert values.common("-SkipFolder") and not values.common("-DisableScan")


def test_a_value_an_entry_writes_only_as_joined_bytes_is_held() -> None:
    data = b"GreenKeyABlueKeyB"
    entries = _entries({"address": "5356dc", "hex": data.hex(), "length": len(data)})
    said = "It writes the start values GreenKeyA and BlueKeyB [ev_0001]."
    denying = "It writes start values; the start value names are not shown [ev_0001] [ev_0002]."
    step = _passage("execution_flow.1", said)
    (found,) = _refused([_row(step.id, said, denying, "evasion")], [SECTION, step], entries)
    assert "'GreenKeyA', 'BlueKeyB'" in found.message and "bytes ev_0001 records" in found.shown


def test_the_record_stands_for_a_sentence_citing_none_only_where_it_cites_few() -> None:
    bare = SAID.replace(" [ev_0001]", "")
    row = _row("execution_flow.1", bare, DENYING, "evasion")
    few = _passage("execution_flow.1", bare, cites=frozenset({"ev_0001"}))
    many = _passage(
        "execution_flow.1", bare, cites=frozenset({"ev_0001", *(f"ev_{n:04d}" for n in range(9))})
    )
    assert _refused([row], [SECTION, few]) and not _refused([row], [SECTION, many])


FAMILY = "We assess the family label Greywren at moderate confidence [ev_0001]."
FAMILY_LOWERED = "The Greywren family label is not established [ev_0001] [ev_0002]."


def _judged(family: str = "Greywren") -> Passage:
    return _passage("judge.family", family or "no family named", JUDGE, family=family)


def test_the_judge_s_family_is_not_lowered_on_a_debate_round() -> None:
    debate = _passage("debate.2", "The label rests on one rule [ev_0002].", DEBATE)
    ending = _passage("conclusion", FAMILY, closing=True)
    row = _row("conclusion", FAMILY, FAMILY_LOWERED, "debate.2")
    (found,) = _refused([row], [_judged(), debate, ending])
    assert found.code == REWRITE_DENIES_JUDGE_CODE
    assert "Greywren" in found.message and "debate.2 is an earlier step" in found.message
    # No family decided, a fact beside the round, or a sentence denying it already: not read.
    assert not _refused([row], [_judged(""), debate, ending])
    fact = _passage("ledger.1", "one rule names it", FACT, cites=frozenset({"ev_0002"}))
    beside = {**row, "sources": ["debate.2", "ledger.1"]}
    assert not _refused([beside], [_judged(), debate, fact, ending])
    denied = _passage("conclusion", FAMILY_LOWERED, closing=True)
    again = _row("conclusion", FAMILY_LOWERED, "No family is established [ev_0002].", "debate.2")
    assert not _refused([again], [_judged(), debate, denied])


@pytest.mark.parametrize("closing", [False, True])
@pytest.mark.parametrize("whole", ["", "a table cell, every sentence of which is answered"])
def test_a_sentence_so_refused_stands_as_written_in_every_passage(
    closing: bool, whole: str
) -> None:
    place = _passage("conclusion", CLOSING, closing=closing, whole=whole)
    row = _row(place.id, CLOSING, CLOSING_DENYING, "evasion")
    counts, records = apply_rows(
        {"sentences": [row]},
        [SECTION, place],
        citable=["ev_0001", "ev_0002"],
        entries=_entries(),
    )
    assert (counts["not_applied"], counts["dropped"], counts["rewritten"]) == (1, 0, 0)
    assert place.__dict__["written"] in ([], [CLOSING])
    assert not {DROPPED_CODE, REWRITTEN_CODE} & {r.code for r in records}


def _report() -> MalwareReport:
    return MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="c" * 64), file_name="sample.exe"),
        verdict="Malware",
        generated_at=datetime(2026, 1, 1, tzinfo=UTC),
        key_findings=[KeyFinding(text=KEY, evidence_ids=["ev_0001"])],
        technical_analysis=TechnicalAnalysis(
            execution_flow=[FlowStep(order=1, action=SAID, evidence_refs=["ev_0001"])],
            evasion_antiforensics=TechnicalSubsection(
                title="Evasion", body=DENIAL, evidence_refs=["ev_0002"]
            ),
            analyst_conclusion=TechnicalSubsection(title="Conclusion", body=CLOSING),
        ),
    )


class _Reporter:
    def __init__(self, *answers: Any) -> None:
        self.answers = list(answers)
        self.degradations: list[str] = []
        self.turns: list[Any] = []

    async def ask(self, turns: Any, *, call: str, what: str) -> Any:
        from langchain_core.messages import AIMessage

        self.turns.append(turns)
        return AIMessage(content=json.dumps(self.answers.pop(0)))


def _round(*answers: Any) -> tuple[MalwareReport, _Reporter, Any]:
    report, reporter, entries = _report(), _Reporter(*answers), _entries()
    done = asyncio.run(
        ask_section_agreement(
            reporter, report, citable_ids=list(entries.texts), evidence_texts=entries
        )
    )
    return report, reporter, done


ON = "evasion_antiforensics"
FIRST = {
    "sentences": [
        _row("key_findings.1", KEY, KEY_DENYING, ON),
        _row("execution_flow.1", SAID, DENYING, ON),
        _row("conclusion", CLOSING, CLOSING_DENYING, ON),
    ]
}


def _texts(report: MalwareReport) -> tuple[str, str, str]:
    ta = report.technical_analysis
    assert ta is not None and ta.analyst_conclusion is not None
    return (
        report.key_findings[0].text,
        ta.execution_flow[0].action,
        ta.analyst_conclusion.body,
    )


def test_refused_in_both_answers_the_originals_stand() -> None:
    report, reporter, done = _round(FIRST, FIRST)
    assert _texts(report) == (KEY, SAID, CLOSING)
    question = str(reporter.turns[1][-1].content)
    assert question.count(f"[{REWRITE_DENIES_ENTRY_CODE}]") == 3
    assert "Add-IndexSkip -SkipFolder D:" in question
    assert "it is left out of the report" not in question
    kept = [r for r in done.tally.unresolved if r["code"] == REWRITE_DENIES_ENTRY_CODE]
    assert len(kept) == 3


def test_a_sibling_the_retry_repeats_alone_stays_refused() -> None:
    """The first answer's refused denial is remembered, so the row that rode on it does not
    pass once the row the entry speaks against is mended."""
    last = {
        "sentences": [
            _row("key_findings.1", KEY, KEY_DENYING, ON),
            {**_row("execution_flow.1", SAID, "", ON), "decision": "keep"},
        ]
    }
    report, _reporter, _done = _round(FIRST, last)
    assert _texts(report) == (KEY, SAID, CLOSING)


def test_a_keep_the_refusal_offered_needs_no_quote() -> None:
    keep = {**_row("conclusion", CLOSING, ""), "decision": "keep", "reason": "the rows show it"}
    report, _reporter, done = _round(FIRST, {"sentences": [keep]})
    assert _texts(report) == (KEY, SAID, CLOSING)
    assert done.summary["dropped"] == 0


@pytest.mark.parametrize("closing", [False, True])
def test_no_sentence_is_rewritten_on_an_open_question_alone(closing: bool) -> None:
    said = "The unpacked image was not recovered [ev_0001]."
    place = _passage("limitations", said, closing=closing)
    question = _passage(
        "open.1",
        "'What is in the image?', filed as tool_failed",
        FACT,
        cites=frozenset({"ev_0002"}),
    )
    question.label = "open question an analyst filed on a failed call or a missing tool"
    row = _row(place.id, said, "The image was filed for later [ev_0001] [ev_0002].", "open.1")
    ids = ["ev_0001", "ev_0002"]
    found = agreement_violations({"sentences": [row]}, [SECTION, question, place], ids)
    assert UNKNOWN_SOURCE_CODE in {v.code for v in found}
    counts, _records = apply_rows({"sentences": [row]}, [SECTION, question, place], citable=ids)
    assert (counts["rewritten"], counts["dropped"]) == (0, 0)
    # Beside a source that states something, the question lends its ids as any fact does.
    row["sources"] = ["evasion", "open.1"]
    counts, _records = apply_rows({"sentences": [row]}, [SECTION, question, place], citable=ids)
    assert counts["rewritten"] == 1


@pytest.mark.parametrize("closing", [False, True])
@pytest.mark.parametrize(
    ("said", "rewrite", "printed"),
    [
        (
            "The unpacked image was whole [ev_0001].",
            "The content of the image is an open question filed after a failed tool call "
            "[ev_0001].",
            "The content of the image was not established [ev_0001].",
        ),
        (
            "The peers were found [ev_0001].",
            "The peers of the relay are an open question, filed as no_capable_tool [ev_0001].",
            "The peers of the relay were not established [ev_0001].",
        ),
        (
            "The second start ended well [ev_0001].",
            "Whether the second start ended was not established; the question is filed as "
            "tool_failed [ev_0001].",
            "Whether the second start ended was not established [ev_0001].",
        ),
        (
            "The relay loads its driver [ev_0001].",
            "Whether the relay loads it is an open question (filed as tool_failed) [ev_0001].",
            "Whether the relay loads it was not established [ev_0001].",
        ),
        (
            "The relay is signed [ev_0001].",
            "It is an open question whether the relay is signed [ev_0001].",
            "It was not established whether the relay is signed [ev_0001].",
        ),
        (
            "The cipher and the key were read [ev_0001].",
            "The cipher is an open question, filed as tool_failed, and the key was not read "
            "[ev_0001].",
            "The cipher was not established, and the key was not read [ev_0001].",
        ),
        # Where the sentence would not stay whole the label is left, and refused.
        *(
            ("The relay loads its driver [ev_0001].", rewrite, "")
            for rewrite in (
                "There is an open question, filed as tool_failed, about the driver [ev_0001].",
                "How it loads is an open question that the read code does not answer [ev_0001].",
                "Whether the driver loads was and remains an open question [ev_0001].",
                "Whether it loads is an open question filed with the status tool_failed [ev_0001].",
                "The load of the driver is an open question for a dynamic run [ev_0001].",
                "Which loads first are open questions, both filed as tool_failed [ev_0001].",
            )
        ),
        # A rewrite in no word of the run's own stands as the model wrote it.
        (
            "The file is an unmodified relay build [ev_0001].",
            "The file is a relay build; whether it is unmodified was not checked [ev_0001].",
            "The file is a relay build; whether it is unmodified was not checked [ev_0001].",
        ),
        # Once the label is off it says what the sentence says, which stands.
        (
            "The owner of the relay was not established [ev_0001].",
            "The owner of the relay is an open question, filed as no_capable_tool [ev_0001].",
            "",
        ),
    ],
)
def test_the_label_of_an_open_question_is_no_sentence_of_the_report(
    said: str, rewrite: str, printed: str, closing: bool
) -> None:
    place = _passage("limitations", said, closing=closing)
    question = _passage("open.1", "'What is it?', filed", FACT, cites=frozenset({"ev_0001"}))
    question.label = "open question an analyst filed on a failed call or a missing tool"
    row = _row(place.id, said, rewrite, "open.1")
    apply_rows({"sentences": [row]}, [question, place], citable=["ev_0001"])
    assert place.__dict__["written"] in ([[printed]] if printed else [[], [said]])


def test_the_values_a_sentence_affirms_are_named_ones() -> None:
    said = (
        "It writes D:\\Data\\relay.bin and HKLM\\Software\\Relay\\Run with /q --quiet, at "
        "0x4010a0, from 5312 to 7781 [ev_0123]; it never reads other.bin; 4000 files stand."
    )
    assert list(affirmed_values(said)) == [
        "D:\\Data\\relay.bin",
        "HKLM\\Software\\Relay\\Run",
        "--quiet",
        "0x4010a0",
        "5312",
        "7781",
    ]


def test_a_row_shown_is_bounded_and_says_what_it_leaves_out() -> None:
    long = "x " * 900 + "Add-IndexSkip " + "y " * 900
    entry = _entry(1, _rows_answer(*[long] * 6))
    text, more = rows_text(entry, ["Add-IndexSkip"])
    assert more == 2 and text.count("Add-IndexSkip") == 4 and len(text) < 4 * 700


def test_the_readers_cost_what_their_text_is_long() -> None:
    assert_scales_grown(lambda n: "Set-A \\ -x.y (0x1; not " * n, 200, affirmed_values)
    assert_scales_grown(lambda n: "never (d ; no a, b) " * n, 100, lambda t: new_denials(SAID, t))
    assert_scales_grown(
        lambda n: _entry(1, _rows_answer(*["shell -c Add-IndexSkip"] * n)),
        50,
        lambda entry: held_rows(entry, ["Add-IndexSkip"]),
    )
