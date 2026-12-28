"""An open question an analyst filed states nothing: no sentence is rewritten on it alone,
and its label, how it was filed, is no sentence of the report. The label a rewrite copies is
replaced by what it says, where the sentence stays whole; else the rewrite is refused. Every
name, value and id here is made up.
"""

from __future__ import annotations

import pytest

from malspark.reporting.section_agreement import (
    FACT,
    UNKNOWN_SOURCE_CODE,
    agreement_violations,
    apply_rows,
)
from tests.unit.reporting.test_a_rewrite_that_changes_a_denial_is_shown_the_cited_rows import (
    SECTION,
    _passage,
    _row,
)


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
