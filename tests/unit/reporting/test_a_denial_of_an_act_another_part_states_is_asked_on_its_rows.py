"""A section 5 denial of an act another part of the report states is asked on the rows.

The section's writer denied an act whose rows it was not shown, while a finding stated the act
and cited the entry that records it. The round listed both and tied neither to the other. The
denial is now held on the entry's rows: rewritten to what was searched, or left out after two
refusals. A claim whose entry's rows do not match sets no denial aside, and the judge's word on
a technique is not touched. Every name, value and id here is made up.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

import pytest

from malspark.reporting.denied_acts import Denial, Statement, denials_of, tied_denials
from malspark.reporting.section_agreement import DROPPED_CODE, FACT, Passage, passages_of
from malspark.schemas.evidence import LedgerEntry
from tests.linear_cost import assert_scales_grown
from tests.unit.reporting.test_a_rewrite_never_denies_what_the_cited_entry_holds import (
    CLOSING,
    KEY,
    ON,
    _entry,
    _report,
    _Reporter,
    _row,
)

LITERAL = "The routine stores the text 'Add-IndexSkip -SkipFolder' [ev_0002]."
DENIED = "No execution of a skip change appears in the records read."
BODY = f"{LITERAL} {DENIED}"
SEARCHED = (
    "The strings alone were searched for this section, and no skip change was found by that "
    "search [ev_0001]."
)


def _rows(command: str, in_tree: bool = True) -> dict[str, Any]:
    extra = {"sample_process_tree": in_tree}
    return {"items": [{"id": "proc:9", "fields": {"command_line": command, "extra": extra}}]}


def _ledger(command: str = "shell Add-IndexSkip -SkipFolder D:\\", in_tree: bool = True) -> Any:
    return [
        _entry(1, _rows(command, in_tree)),
        _entry(2, {"strings": ["Add-IndexSkip -SkipFolder"]}),
        _entry(3, "a plain listing"),
        _entry(4, {"packets": 12}),
    ]


def _with(body: str) -> Any:
    report = _report()
    assert report.technical_analysis is not None
    assert report.technical_analysis.evasion_antiforensics is not None
    report.technical_analysis.evasion_antiforensics.body = body
    return report


def _facts(body: str, ledger: Sequence[LedgerEntry]) -> list[Passage]:
    return [
        p
        for p in passages_of(_with(body), entries=ledger)
        if p.kind == FACT and "denied act" in p.label
    ]


def test_the_denial_is_shown_the_rows_the_other_part_cites() -> None:
    (fact,) = _facts(BODY, _ledger())
    assert fact.id.startswith("entry.") and fact.speaks_to == (DENIED,)
    assert f"{ON} denies" in fact.text and "execution_flow.1 states it on ev_0001" in fact.text
    assert "Add-IndexSkip -SkipFolder D:" in fact.text
    assert "Rewrite the denial to what was searched" in fact.text


@pytest.mark.parametrize(
    ("body", "ledger"),
    [
        # The rows hold the value, of a process that is not the sample's.
        (BODY, _ledger(in_tree=False)),
        # The entry cited holds no such row: the claim alone sets nothing aside.
        (BODY, _ledger("shell Get-Date")),
        # Another act is denied, one of the file's own words shared.
        (f"{LITERAL} No start of a relay was seen in the records read.", _ledger()),
        # What the sentence affirms beside its denial is not what it denies.
        ("The run shows Add-IndexSkip -SkipFolder, not a start of the relay.", _ledger()),
        # A question left open.
        (f"{LITERAL} Whether no skip change was executed is not known.", _ledger()),
    ],
)
def test_no_denial_is_asked_where_no_row_speaks_of_its_act(body: str, ledger: Any) -> None:
    assert _facts(body, ledger) == []


def _answered(*answers: Any) -> tuple[str, Any]:
    import asyncio

    from malspark.pipeline.validation import EntryTexts
    from malspark.reporting.section_agreement import ask_section_agreement

    report, entries = _with(BODY), EntryTexts.from_ledger(_ledger())
    done = asyncio.run(
        ask_section_agreement(
            _Reporter(*answers), report, citable_ids=list(entries.texts), evidence_texts=entries
        )
    )
    assert report.technical_analysis is not None
    section = report.technical_analysis.evasion_antiforensics
    return section.body if section is not None else "", done


def _with_the_rest(row: dict[str, Any]) -> dict[str, Any]:
    keep = {"decision": "keep", "reason": "no source speaks of it"}
    return {"sentences": [row, {**_row("conclusion", CLOSING, ""), **keep}]}


def test_a_denial_kept_twice_is_left_out_and_the_rest_stands() -> None:
    kept = {**_row(ON, DENIED, "", "entry.1"), "decision": "keep"}
    body, done = _answered(_with_the_rest(kept), _with_the_rest(kept))
    assert DENIED not in body and LITERAL in body
    assert done.tally.by_code.get(DROPPED_CODE) == 1


def test_a_denial_narrowed_to_what_was_searched_stands_so() -> None:
    row = _row(ON, DENIED, SEARCHED, "entry.1")
    body, _done = _answered(_with_the_rest(row), _with_the_rest(row))
    assert body == f"{LITERAL} {SEARCHED}"


NOTE = Statement(
    "attack_note.T1622",
    "The routine FUN_4010a0 compares the port at 0x4010c4.",
    frozenset({"ev_0005"}),
    ("T1622", "Debugger Evasion"),
)


@pytest.mark.parametrize(
    ("sentence", "tied"),
    [
        ("No anti-analysis check was identified.", True),
        ("T1622 was not observed as run by the code.", False),
        ("The code did not use T1622.", True),
        ("The file was not seen to use debugger evasion.", False),
        ("The code did not use a key file.", False),
    ],
)
def test_a_technique_ties_by_its_id_its_name_or_its_kind(sentence: str, tied: bool) -> None:
    """A denial set in what a run saw needs a row of the sample's own tree, a listing is none."""
    entries = {"ev_0005": _entry(5, {"code": "if (FUN_4010a0(0x4010c4)) return -1;"})}
    found = tied_denials([Denial(sentence, ())], [NOTE], entries, lambda _value: False)
    assert bool(found) is tied
    if tied:
        assert (found[0].place, found[0].entry) == ("attack_note.T1622", "ev_0005")
    # A note whose entry holds none of its values ties nothing.
    other = {"ev_0005": _entry(5, {"code": "return 0;"})}
    assert not tied_denials([Denial(sentence, ())], [NOTE], other, lambda _value: False)


def test_a_check_denied_by_its_kind_is_a_denial_and_an_open_one_is_none() -> None:
    (found,) = denials_of("No anti-debug check was identified in the code read.")
    assert found.values == ()
    assert not denials_of("Whether an anti-debug check is not present is left open.")
    assert not denials_of("The code holds an anti-debug check, and no key file.")
    # The check is named and what follows from it denied.
    assert not denials_of("The debugger and timing imports do not show a gate in the code read.")
    assert not denials_of("None of these branches changes the flow on a debugger result.")


def test_a_value_is_the_denied_act_s_by_more_than_a_word_of_any_act() -> None:
    body = "It calls WriteRelayMemory at 0x4010a0. {}"
    write = denials_of(body.format("No registry write was recorded."))
    both = denials_of(body.format("No write into relay memory was recorded."))
    assert write[0].values == () and both[0].values == ("WriteRelayMemory",)


def test_the_readers_cost_what_their_text_is_long() -> None:
    assert_scales_grown(lambda n: f"{BODY} " * n, 20, denials_of)
    entry = {"ev_0001": _entry(1, _rows("shell Add-IndexSkip -SkipFolder D:\\"))}
    said = Statement("key_findings.1", f"{KEY} Add-IndexSkip -SkipFolder ran [ev_0001].")
    assert_scales_grown(
        lambda n: denials_of(f"{BODY} " * n),
        20,
        lambda denials: tied_denials(denials, [said], entry, lambda _value: False),
    )
