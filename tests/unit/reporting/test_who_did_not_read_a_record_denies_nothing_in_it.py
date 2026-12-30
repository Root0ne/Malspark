"""A section that says it did not read a run's records does not deny what they would show.

A writer shown the processes of a run without their command lines wrote both that those were
not read for the section and that the act they show did not happen. The pair is asked about
at the writer's own check, the denial to go and the sentence on the section's scope to stay.
A wrong citation whose value stands in a row of the sample's process tree, beside a denial of
that act, is asked about the denial as well; where the cited entry holds the value inside a
longer run, only the denial is asked about. Every name, value and id here is made up.
"""

from __future__ import annotations

import json

import pytest

from malspark.pipeline.validation import (
    CITATION_WRONG_ENTRY_CODE,
    KEPT_WITH_A_FINDING,
    EntryTexts,
    asked_in_this_mode,
    wrong_entry_citations,
)
from malspark.reporting.composer import ASKED_ON_A_PARSED_ANSWER
from malspark.reporting.unread_denials import (
    DENIAL_WITHOUT_READING_CODE,
    DeniedActs,
    denial_without_reading_violations,
    denials_without_reading,
)
from malspark.schemas.evidence import LedgerEntry
from tests.linear_cost import assert_scales_grown

UNREAD = "The argument text of the process entries was not read for this section."
DENIED = "The sandbox did not attribute an Add-IndexSkip invocation to the sample."


@pytest.mark.parametrize(
    "unread",
    [
        UNREAD,
        "This section does not rely on the command-line text, which the records read here do "
        "not carry.",
        "The launch commands were not shown for this section.",
        "The sandbox's process rows were not opened in this section.",
        "No command line of the processes was shown for this section.",
        "This section was written without the command lines being read.",
    ],
)
@pytest.mark.parametrize(
    "denied",
    [
        DENIED,
        "No execution of an indexing change appears in the records read.",
        "The sample was not observed to add a skip entry.",
        "These are stored text only and were never run, and the sample has not used them.",
    ],
)
def test_the_pair_is_asked_about(unread: str, denied: str) -> None:
    body = f"Three children were started [ev_0002]. {unread}\n\n{denied}"
    (found,) = denial_without_reading_violations({"body": body})
    assert found.code == DENIAL_WITHOUT_READING_CODE and found.path == "body"
    assert unread in found.message and denied in found.message
    assert "Remove the denial" in found.message


@pytest.mark.parametrize(
    "body",
    [
        UNREAD,
        DENIED,
        # The denial cites the record it was read in.
        f"{UNREAD} No execution of an indexing change is listed [ev_0002].",
        # What was not read is code, and the denial names something else.
        f"Routine 0x4100 was not read here. {DENIED}",
        # A question left open denies nothing.
        f"{UNREAD} Whether the sample was not observed to run is left open.",
        # What is denied is the act, not the reading: the records were read here.
        "No neighbour listing or internal flow appears in the sandbox records read here. "
        "The sample was not observed to add a skip entry.",
        "The sandbox records read here name no neighbour. No start of a relay was seen.",
        # A record's name is no act.
        f"{UNREAD} The report holds no launch record.",
    ],
)
def test_neither_part_alone_is_asked_about(body: str) -> None:
    assert denials_without_reading(body) is None


def test_an_unread_thing_that_is_no_record_is_tied_to_the_denial_naming_it() -> None:
    body = "The batch script was not opened here. The batch script was not seen to be started."
    assert denials_without_reading(body) is not None


def test_a_kept_pair_keeps_the_section_and_is_asked_on_either_path() -> None:
    assert DENIAL_WITHOUT_READING_CODE in KEPT_WITH_A_FINDING
    assert DENIAL_WITHOUT_READING_CODE in ASKED_ON_A_PARSED_ANSWER


def _ledger(in_tree: bool, cited: str) -> EntryTexts:
    rows = {
        "items": [
            {
                "id": "proc:7",
                "fields": {
                    "command_line": 'shell "Add-IndexSkip -SkipFolder" D:\\',
                    "extra": {"sample_process_tree": in_tree},
                },
            }
        ]
    }
    return EntryTexts.from_ledger(
        [
            LedgerEntry(id="ev_0001", tool="decompile", output=cited),
            LedgerEntry(id="ev_0002", tool="rows", output=json.dumps(rows), structured=rows),
        ]
    )


STATED = "The routine holds the string 'Add-IndexSkip -SkipFolder' [ev_0001]."


ELSEWHERE = "s = OtherText;"
IN_A_RUN = 's = "Add-IndexSkip -SkipFolderfmt";'


def _asked(body: str, in_tree: bool = True, cited: str = ELSEWHERE) -> str:
    found = asked_in_this_mode(
        wrong_entry_citations({"body": body}, _ledger(in_tree, cited), prose=("body",))
    )
    assert {v.code for v in found} <= {CITATION_WRONG_ENTRY_CODE}
    return " ".join(f"{v.message} {v.shown}" for v in found)


@pytest.mark.parametrize("cited", [ELSEWHERE, IN_A_RUN])
def test_a_literal_found_in_the_sample_s_own_row_is_asked_about_the_denial(cited: str) -> None:
    said = _asked(f"{STATED} No execution of a skip change appears in the records.", cited=cited)
    assert "in a row of the sample's process tree, and the text denies the act" in said
    assert "Correct the denial" in said and "No execution of a skip change" in said
    # The citation is asked about only where the cited entry holds the value in no form.
    assert ("Cite an entry" in said) == (cited == ELSEWHERE)
    assert ("not the citation alone" in said) == (cited == ELSEWHERE)


@pytest.mark.parametrize(
    ("body", "in_tree"),
    [
        (STATED, True),
        (f"{STATED} No execution of a skip change appears in the records.", False),
        (f"{STATED}\n\nNo execution of a skip change appears in the records.", True),
        (f"{STATED} No start of a relay was seen.", True),
    ],
)
def test_nothing_is_added_where_no_such_row_or_denial_stands(body: str, in_tree: bool) -> None:
    said = _asked(body, in_tree)
    assert "Cite an entry" in said and "denies the act" not in said
    assert _asked(body, in_tree, IN_A_RUN) == ""


def test_the_readers_cost_what_their_text_is_long() -> None:
    text = f"{UNREAD} no a b c no {DENIED} did not a b "
    assert_scales_grown(lambda n: text * n, 20, denials_without_reading)
    assert_scales_grown(
        lambda n: "no a-b " * n,
        100,
        lambda t: DeniedActs([t]).beside([(t, 0, 5)])("Add-IndexSkip"),
    )
