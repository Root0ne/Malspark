"""A fact a section 5 sentence is answered on follows it as a sentence of its own.

The agreement round was shown "No routine uses X." with the function index's line listing a
call to X, and the report printed "No routine uses X; the function index lists a call to X
...": two opposite things in one sentence. The sentence stands whole now, whatever the model
answers for it, and the fact follows it under one opening of the platform's ("The record says:
the function index lists ..."), true whether the fact contradicts the sentence, agrees with it
or adds to it. Only a sentence that says nothing but what the fact contradicts gives way to
it. The two sentences are one statement to every reader that cuts prose into sentences: none
keeps one of them without the other.
Every address, entry and name here is a made-up value.
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

import pytest
from langchain_core.messages import AIMessage, BaseMessage

from malspark.pipeline.validation import EntryTexts
from malspark.reporting.composer_pro import sentences
from malspark.reporting.models import (
    BoundValue,
    CapabilityBullet,
    FileHashes,
    FlaggedStatement,
    FlowStep,
    MalwareReport,
    SampleIdentity,
    TechnicalAnalysis,
    TechnicalSubsection,
)
from malspark.reporting.prose_decisions import _sentences
from malspark.reporting.renderers import HtmlRenderer
from malspark.reporting.renderers.analyst import _first_sentence, flow_steps
from malspark.reporting.renderers.layout import ANALYST, BUNDLE, FULL
from malspark.reporting.renderers.markdown import MarkdownRenderer, entries_of_the_step
from malspark.reporting.section_agreement import (
    ABSENCE_KEPT_CODE,
    FACT,
    QUALIFIED_CODE,
    REWRITTEN_CODE,
    UNREAD_STANDING_CODE,
    Passage,
    _carries_clause,
    _of_the_routine_before,
    _qualified,
    _sentence_units,
    ask_section_agreement,
    listed_routine_clause,
    passages_of,
)
from malspark.reporting.sentence_ends import FACT_AFTER, ends_sentence
from malspark.schemas.evidence import LedgerEntry
from tests.linear_cost import assert_scales_grown

BASE = 0x2470000
GATE, CHECK, SLOT = BASE + 0x5A10, BASE + 0x5A38, BASE + 0xB90
CALLED, RESOLVED_ONLY = "QueryHostMode", "EmitTraceLine"
_DECOMPILE = {"v": 1, "kind": "decompile", "reader": "listing"}
_STRINGS = {
    "v": 1,
    "kind": "table",
    "key": "strings",
    "rows": "/strings",
    "columns": {"value": "/text"},
    "places": {"file_offset": "/offset"},
}


def _ledger() -> list[LedgerEntry]:
    body = f"  (*_DAT_{SLOT:x})(a);\n  if (FUN_{CHECK:x}(a) == 0) {{ return 0; }}\n  return 1;"
    index = {
        "image_base": hex(BASE),
        "rows": [
            {
                "function": hex(GATE),
                "offset": hex(GATE - BASE),
                "callees": [hex(CHECK)],
                "slot_calls": [{"name": CALLED, "slot": hex(SLOT), "sources": ["ev_0102"]}],
                "resolved": [{"name": RESOLVED_ONLY, "sources": ["ev_0102"]}],
            }
        ],
        "other_callees": {},
        "resolved_slots": {hex(SLOT): CALLED},
    }
    return [
        LedgerEntry(id="ev_0102", tool="name_hashes", output="{}"),
        LedgerEntry(
            id="ev_0105",
            tool="lift_routine",
            args={"address": hex(GATE)},
            ok=False,
            error="no function there",
            facts=_DECOMPILE,
        ),
        LedgerEntry(
            id="ev_0107",
            tool="lift_routine",
            args={"address": hex(GATE)},
            output=f"int FUN_{GATE:x}(int a)\n{{\n{body}\n}}\n",
            facts=_DECOMPILE,
        ),
        LedgerEntry(
            id="ev_0109",
            tool="routine_table",
            output=json.dumps(index),
            facts={"v": 1, "kind": "function_index", "reader": "function_table"},
        ),
    ]


LEAD = "The gate at 0x5a10 reads a host mode [ev_0107]."
LISTS = (
    "the ledger lists the code of the routine at offset 0x5a10 (decompiled or disassembled) "
    "[ev_0107]."
)
CALLS = (
    f"the function index lists a call to {CALLED} from the routine at offset 0x5a10 "
    "[ev_0102][ev_0107][ev_0109]."
)
UNLISTED = (
    "the routine at offset 0x5a38, called by the read routine at offset 0x5a10, has no listed "
    "code (decompiled or disassembled) in the answers read as code [ev_0107][ev_0109]."
)
NOT_READ = "The routine at 0x5a10 was not read."
NO_CALL = f"No routine calls {CALLED}."
UNUSED = f"{CALLED} is never used."


def _report(body: str, bound: bool = False) -> MalwareReport:
    value = BoundValue(
        value="qorvel-77",
        kind="mutex",
        role="mutex_name",
        role_words="the name of the mutex the call creates or opens",
        api="CreateMutexW",
        argument=3,
        parameter="lpName",
        entry="ev_0107",
        tool="decoder",
    )
    return MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="b" * 64), file_type="PE32+ DLL"),
        verdict="Malware",
        generated_at=datetime(2026, 1, 1, tzinfo=UTC),
        bound_values=[value] if bound else [],
        technical_analysis=TechnicalAnalysis(
            string_resolution=TechnicalSubsection(
                title="API and String Resolution", body=body, evidence_refs=["ev_0107"]
            )
        ),
    )


class _Reporter:
    def __init__(self, answer: Any) -> None:
        self.answer = json.dumps(answer)
        self.degradations: list[str] = []

    async def ask(self, turns: list[BaseMessage], *, call: str, what: str) -> AIMessage:
        return AIMessage(content=self.answer)


def _facts(sentence: str, kind: str, bound: bool = False) -> tuple[Passage, list[Passage]]:
    passages = passages_of(_report(f"{LEAD} {sentence}", bound), entries=_ledger())
    section = next(p for p in passages if p.id == "string_resolution")
    return section, [p for p in passages if p.kind == FACT and p.id.startswith(kind)]


def _printed(
    sentence: str, kind: str, rewrite: str = "", bound: bool = False
) -> tuple[str, list[str]]:
    """What the section prints of ``sentence`` where the model rewrites it so on that fact, both
    turns, or answers nothing, and the codes recorded."""
    rows = []
    if rewrite:
        _section, facts = _facts(sentence, kind, bound)
        rows = [
            {
                "passage": "string_resolution",
                "sentence": sentence,
                "sources": [facts[0].id],
                "decision": "rewrite",
                "rewrite": rewrite,
            }
        ]
    report, ledger = _report(f"{LEAD} {sentence}", bound), _ledger()
    done = asyncio.run(
        ask_section_agreement(
            _Reporter({"sentences": rows}),
            report,
            citable_ids=[str(e.id) for e in ledger],
            evidence_texts=EntryTexts.from_ledger(ledger),
        )
    )
    ta = report.technical_analysis
    assert ta is not None and ta.string_resolution is not None
    body = ta.string_resolution.body
    return body.removeprefix(LEAD).strip(), [r["code"] for r in done.tally.unresolved]


def _limitation(sentence: str) -> str:
    """What the limitations print of ``sentence`` after one on the gate, no row answering it."""
    report, ledger = _report(LEAD), _ledger()
    assert report.technical_analysis is not None
    limits = TechnicalSubsection(
        title="Limitations", body=f"{LEAD} {sentence}", evidence_refs=["ev_0107"]
    )
    report.technical_analysis.analyst_limitations = limits
    asyncio.run(
        ask_section_agreement(
            _Reporter({"sentences": []}),
            report,
            citable_ids=[str(e.id) for e in ledger],
            evidence_texts=EntryTexts.from_ledger(ledger),
        )
    )
    return report.technical_analysis.analyst_limitations.body.removeprefix(LEAD).strip()


# -- what prints


@pytest.mark.parametrize(
    ("sentence", "kind", "fact"),
    [
        # The fact contradicts the sentence.
        (UNUSED, "ledger.", CALLS),
        ("That routine was not read here.", "listed.", LISTS),
        ("The decompilation of 0x5a38 shows a clock check.", "unread.", UNLISTED),
        # It agrees with it.
        ("The decompilation of 0x5a38 failed.", "unread.", UNLISTED),
        ("The routine at 0x5a38 was not read.", "unread.", UNLISTED),
        (
            f"No routine calls {RESOLVED_ONLY}.",
            "ledger.",
            f"the function index lists no call to {RESOLVED_ONLY} [ev_0102][ev_0109].",
        ),
        # It adds to it.
        (f"The argument of {CALLED} is not established.", "ledger.", CALLS),
        (
            "The gate calls CreateMutexW before it returns.",
            "bound.",
            'the code passes "qorvel-77" to CreateMutexW as argument 3 (lpName) [ev_0107].',
        ),
        (
            "The listing of 0x5a10 failed once.",
            "answered.",
            "a later call for offset 0x5a10 answered it, so the address was not left unread "
            "[ev_0105][ev_0107].",
        ),
    ],
)
def test_the_sentence_stands_whole_and_the_fact_follows_under_one_opening(
    sentence: str, kind: str, fact: str
) -> None:
    rewrite = "Some words of the model [ev_0107]."
    printed, codes = _printed(sentence, kind, rewrite, bound=kind == "bound.")
    assert printed == f"{sentence} The record says: {fact}"
    assert codes == [REWRITTEN_CODE]


@pytest.mark.parametrize(
    "rewrite",
    [
        # Right, wrong, and right with a claim of its own beside it: all the same.
        f"Routine 0x5a10 calls {CALLED} through a slot [ev_0107][ev_0109].",
        f"No routine calls {CALLED} [ev_0109].",
        f"The index lists zero calls to {CALLED} from 0x5a10 [ev_0109].",
        f"It is doubtful that routine 0x5a10 calls {CALLED} [ev_0109].",
        f"Routine 0x5a10 calls {CALLED} to detect a virtual machine [ev_0109].",
        f"Routine 0x5a10 calls {CALLED} and WinExec [ev_0109].",
    ],
)
def test_no_word_of_the_model_s_prints_for_a_sentence_on_a_fact(rewrite: str) -> None:
    printed, codes = _printed(UNUSED, "ledger.", rewrite)
    assert printed == f"{UNUSED} The record says: {CALLS}"
    assert codes == [REWRITTEN_CODE]


@pytest.mark.parametrize(
    "sentence",
    [
        f"{NO_CALL[:-1]}, but the program exits when it returns zero [ev_0107].",
        f"{NO_CALL[:-1]}; the strings are present [ev_0102].",
        f"No other routine calls {CALLED}.",
        f"No routine calls {CALLED} or NtFoo.",
        f"No routine calls {CALLED} at start.",
        f"No routine calls {CALLED} [ev_0105].",
        f"{CALLED} is not called twice.",
        f"0x7000 does not call {CALLED}.",
    ],
)
def test_a_sentence_that_says_more_stands_whole_before_the_fact(sentence: str) -> None:
    printed, _codes = _printed(sentence, "ledger.", "Something else [ev_0109].")
    assert printed == f"{sentence} The record says: {CALLS}"


@pytest.mark.parametrize(
    "sentence",
    [NO_CALL, f"`{CALLED}` is never called.", f"{CALLED} is not called [ev_0109]."],
)
def test_a_sentence_that_says_only_that_nothing_calls_it_gives_way(sentence: str) -> None:
    assert _printed(sentence, "ledger.", "Something else.")[0] == f"T{CALLS[1:]}"
    fact = _facts(sentence, "ledger.")[1][0]
    assert _qualified(f"{CALLED} has no caller.", [fact]) == f"T{CALLS[1:]}"
    # Not where the fact lists no call, nor of another name.
    none = _facts(f"No routine calls {RESOLVED_ONLY}.", "ledger.")[1][0]
    for said, held in (
        (f"No routine calls {RESOLVED_ONLY}.", none),
        ("NtFoo has no caller.", fact),
    ):
        assert _qualified(said, [held]).startswith(f"{said} The record says: ")


@pytest.mark.parametrize(
    ("written", "printed"),
    [
        (f"**{UNUSED}**", f"**{UNUSED}**"),
        (f"{UNUSED[:-1]}\u2026", f"{UNUSED[:-1]}\u2026"),
        (f'"{UNUSED}"', f'"{UNUSED}"'),
        (f"{UNUSED}[ev_0109]", f"{UNUSED}[ev_0109]"),
        (f"{UNUSED[:-1]};", UNUSED),
        (UNUSED[:-1], UNUSED),
    ],
)
def test_the_sentence_ends_once_before_the_fact(written: str, printed: str) -> None:
    fact = _facts(UNUSED, "ledger.")[1][0]
    assert _qualified(written, [fact]) == f"{printed} The record says: {CALLS}"


def test_the_fact_s_entries_bear_the_sentence_it_follows() -> None:
    # The entry the sentence cites holds no such call; the fact's do. Read apart, the sentence
    # alone would fail the check of its citation and be left out with the fact.
    sentence = f"No other call to `{CALLED}` appears in the analysed code [ev_0107]."
    printed, codes = _printed(sentence, "ledger.", "Some words of the model [ev_0107].")
    assert printed == f"{sentence} The record says: {CALLS}"
    assert codes == [REWRITTEN_CODE]


# -- the listing of a routine called unread


def test_a_rewrite_calling_the_routine_unread_again_gives_way_to_the_listing() -> None:
    rewrite = "The body of 0x5a10 was not read [ev_0107]."
    sentence = "That routine was not read here."
    assert _printed(sentence, "listed.", rewrite)[0] == f"{sentence} The record says: {LISTS}"
    # Nor does a call of it say that its code was read.
    rewrite = "0x5a10 is called [ev_0107]."
    assert _printed(sentence, "listed.", rewrite)[0] == f"{sentence} The record says: {LISTS}"
    # One whose own clause names the routine is held to the listing by the checks, as before.
    rewrite = "The body of 0x5a10 was not read [ev_0107]."
    sentence = "Routine 0x6328 waits, and the body of 0x5a10 was not read."
    printed, codes = _printed(sentence, "listed.", rewrite)
    assert printed == f"{sentence} The record says: {LISTS}"
    assert {UNREAD_STANDING_CODE, ABSENCE_KEPT_CODE, QUALIFIED_CODE} <= set(codes)


@pytest.mark.parametrize(
    "sentence",
    [
        "The body of 0x5a10 was not read, but the program exits when it returns zero [ev_0107].",
        "The body of 0x5a10 was not read, so the guard is not confirmed; we assess it as likely.",
        "The strings are present [ev_0102], but routine 0x5a10 is not read, so no key is known.",
        "Routine 0x5a10, which is not read, writes the task [ev_0102].",
        "Routine 0x6328 and the routine at 0x5a10 were not read.",
        "The body of 0x5a10 was not read [ev_0105].",
        "The body of 0x5a10 was not read (its mutex was)",
    ],
)
def test_a_sentence_no_row_answers_stands_whole_before_the_listing(sentence: str) -> None:
    printed, codes = _printed(sentence, "listed.")
    stop = "" if sentence.endswith(".") else "."
    assert printed == f"{sentence}{stop} The record says: {LISTS}"
    assert QUALIFIED_CODE in codes


def test_a_listing_of_a_part_never_stands_alone() -> None:
    (fact,) = _facts(NOT_READ, "listed.")[1]
    part = replace(fact, qualifier=fact.qualifier.replace("the code", "only part of the code (a)"))
    said = f"{NOT_READ} The record says: the ledger lists only part of the code (a) of the routine"
    assert _qualified(NOT_READ, [part]).startswith(said)


@pytest.mark.parametrize("sentence", [NOT_READ, "The body of 0x5a10 was never read here."])
def test_the_listing_stands_alone_where_the_sentence_says_nothing_else(sentence: str) -> None:
    assert _printed(sentence, "listed.")[0] == f"T{LISTS[1:]}"


@pytest.mark.parametrize(
    ("sentence", "of_it"),
    [
        # The noun the sentence before writes for the address, code, and what is decompiled.
        ("The gate was not read.", True),
        ("Its body was not read.", True),
        ("The thread procedure was not decompiled.", True),
        ("The check itself was not disassembled.", True),
        # Something else than its code.
        ("The contents of the six dropped files were not read.", False),
        ("The registry handler was not read.", False),
        ("The files at the desktop were not read.", False),
    ],
)
def test_a_closing_denial_gets_the_listing_of_the_routine_the_text_before_names(
    sentence: str, of_it: bool
) -> None:
    assert _of_the_routine_before(LEAD, sentence) is of_it
    assert _limitation(sentence) == (f"{sentence} The record says: {LISTS}" if of_it else sentence)


@pytest.mark.parametrize(
    "lead",
    [
        "The gate (0x5a10) decides the run.",
        "The gate (`0x5a10`) decides the run.",
        "The gate at `0x5a10` decides the run.",
        "The gate, 0x5a10, decides the run.",
        "The gate **0x5a10** decides the run.",
        "The gate FUN_02475a10 decides the run.",
        "The gate routine at 0x5a10 decides the run.",
        "The gate is 0x5a10.",
        "The keys and the gate of 0x5a10 are listed.",
    ],
)
def test_the_noun_is_read_however_the_address_is_written(lead: str) -> None:
    assert _of_the_routine_before(lead, "The gate was not read.")
    # A word that only joins the noun and the address is no noun.
    for other in (
        "The contents of the six dropped files were not read.",
        "The keys and values of the store were not read.",
        "The reply from the server in the capture was not read.",
    ):
        assert not _of_the_routine_before(lead, other)


# -- the round over its own output, and the readers after it


def _again(body: str, kind: str = "") -> str:
    """What the section reads after one more round, its first sentence after the lead rewritten
    on the first fact of ``kind``, or no row answered."""
    sentence = _sentence_after_the_lead(body)
    report, ledger = _report(body), _ledger()
    facts = [p for p in passages_of(report, entries=ledger) if kind and p.id.startswith(kind)]
    rows = [
        {
            "passage": "string_resolution",
            "sentence": sentence,
            "sources": [fact.id],
            "decision": "rewrite",
            "rewrite": "Something else [ev_0107].",
        }
        for fact in facts[:1]
    ]
    asyncio.run(
        ask_section_agreement(
            _Reporter({"sentences": rows}),
            report,
            citable_ids=[str(e.id) for e in ledger],
            evidence_texts=EntryTexts.from_ledger(ledger),
        )
    )
    assert report.technical_analysis is not None
    return report.technical_analysis.string_resolution.body  # type: ignore[union-attr]


def _sentence_after_the_lead(body: str) -> str:
    starts, _ends = _sentence_units(body)
    return sorted((at, unit) for unit, ats in starts.items() for at in ats)[1][1]


@pytest.mark.parametrize(
    ("sentence", "kind"),
    [
        ("That routine was not read here.", "listed."),
        ("The body of 0x5a10 was not read, so the guard is open.", ""),
        (
            "The code of the routine at offset 0x5a10 (decompiled or disassembled) was not read.",
            "",
        ),
        ("The callers of 0x5a38 were not examined.", "unread."),
        ("The call at 0x5a10 was never redone.", "answered."),
    ],
)
def test_a_round_over_its_own_output_adds_nothing(sentence: str, kind: str) -> None:
    once = _again(f"{LEAD} {sentence}", kind)
    assert once.startswith(f"{LEAD} {sentence} The record says: ")
    assert _again(once, kind) == once


@pytest.mark.parametrize(
    ("said", "kind"),
    [
        # As a report written before joins the clause, in the words it had.
        (f"{UNUSED[:-1]}; {CALLS}", "ledger."),
        (f"That routine was not read here; {LISTS}", "listed."),
        (f"That routine was not read here; ev_0107 {LISTS[11:]}", "listed."),
        (
            "The callers of 0x5a38 were not examined; "
            + UNLISTED.replace(" in the answers read as code", ""),
            "unread.",
        ),
        # The clause at the sentence's start or in its middle.
        (f"The function index lists {CALLS[25:-1]}, so {CALLED} is not unused.", "ledger."),
        (f"The timer is armed, {UNLISTED[:-1]}, and it waits.", "unread."),
    ],
)
def test_a_sentence_that_says_the_clause_already_gets_none(said: str, kind: str) -> None:
    fact = next(fact for fact in _facts(said, kind)[1] if fact.qualifier)
    assert _carries_clause(said, fact.qualifier)
    assert FACT_AFTER not in _again(f"{LEAD} {said}", kind)


def test_the_words_of_a_listing_clause_alone_do_not_say_it() -> None:
    clause = listed_routine_clause("offset 0x5a10")
    bare = clause.removeprefix("the ledger lists ")
    assert _carries_clause(f"It holds; {clause}.", clause)
    for said in (f"{bare} was not read.", f"No entry lists {bare}.", f"ev_0107 holds {bare}."):
        assert not _carries_clause(said, clause)


def test_the_opening_alone_joins_the_fact_to_its_sentence_for_every_reader() -> None:
    text = f"{UNUSED}{FACT_AFTER}{CALLS}"
    assert text == f"{UNUSED} The record says: {CALLS}"
    assert not ends_sentence(text, len(UNUSED) - 1)
    for cut in (sentences, _sentences, lambda text: [_first_sentence(text)]):
        assert cut(text) == [text]
    # Words a model writes end the sentence before them.
    for own in (
        f"However, the function index lists no call to {CALLED}, so the check is inert.",
        "The record says that the sample waits.",
        "The record holds a file.",
    ):
        text = f"{UNUSED} {own}"
        assert ends_sentence(text, len(UNUSED) - 1)
        assert sentences(text) == _sentences(text) == [UNUSED, own]


def _flagged(sentence: str, code: str = "report.citation_wrong_entry") -> MalwareReport:
    """A report whose flagged ``sentence`` the round set a fact after."""
    body = _again(f"{LEAD} {sentence} The gate returns one on success [ev_0107].", "ledger.")
    report = _report(body)
    report.flagged_statements = [FlaggedStatement(sentence=sentence, code=code, label="x")]
    return report


def test_every_layout_prints_a_flagged_sentence_with_the_fact_after_it() -> None:
    report = _flagged(UNUSED)
    renders = [MarkdownRenderer(layout=one).render(report) for one in (ANALYST, BUNDLE, FULL)]
    for text in (*renders, HtmlRenderer(layout=ANALYST).render(report)):
        before, after = text.split(" The record says: the function index lists a call to", 1)
        assert UNUSED[:-1] in before[-300:]
        assert "The gate returns one on success" in after
    # A model's sentence on the record keeps no flagged one.
    ta = report.technical_analysis
    assert ta is not None and ta.string_resolution is not None
    ta.string_resolution.body = f"{LEAD} {UNUSED} The record says that it waits [ev_0107]."
    text = MarkdownRenderer(layout=ANALYST).render(report)
    assert UNUSED not in text and "The record says that it waits" in text


def test_a_step_is_drawn_and_cited_as_one_sentence_with_the_fact_after_it() -> None:
    action = f"{UNUSED} The record says: {CALLS}"
    report = _report(LEAD)
    assert report.technical_analysis is not None
    report.technical_analysis.execution_flow = [
        FlowStep(order=n, action=action, evidence_refs=["ev_0109"]) for n in (1, 2)
    ]
    _label, _mark, said = flow_steps(report)[0]
    assert said.startswith(f"1. {UNUSED} The record says: the function index lists")
    assert entries_of_the_step(action, ["ev_0109"]) == []


def test_a_summary_sentence_kept_for_a_value_keeps_the_fact_after_it() -> None:
    report = _report(LEAD)
    assert report.technical_analysis is not None
    report.technical_analysis.capability_summary = [
        CapabilityBullet(text="It reads a host mode.", evidence_refs=["ev_0107"])
    ]
    held = r"Nothing at C:\\Data\\held.bin was read"
    report.executive_summary = f"It waits. {held}. The record says: {LISTS}"
    text = MarkdownRenderer(layout=ANALYST).render(report)
    assert "held.bin was read. The record says: the ledger lists the code" in text
    assert "It waits." not in text


# -- the cost


def test_the_reading_of_a_sentence_stays_linear() -> None:
    called = _facts(NO_CALL, "ledger.")[1]
    for part in ("not called, ", "routine read ", "0x5a10 and ", "; but no use of it", '"a" '):

        def _text(count: int, part: str = part) -> str:
            return part * count

        def _reads(text: str) -> None:
            _qualified(text, called[:1])

        assert_scales_grown(_text, 200, _reads, factor=4)
