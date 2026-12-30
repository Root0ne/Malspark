"""The statement check loses nothing true: what it asks for before a sentence goes or changes.

A sentence goes only where its writer and a reader find nothing that carries it, one written
anew keeps what the record holds, and a denial gives way only to a row a reader calls otherwise.
Every value here is synthetic.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.reporting.models import ConfigItem, SeverityAssessment
from malspark.reporting.renderers.bundle import render_products
from malspark.reporting.statement_nature import (
    affirms,
    denial_changed,
    found_in,
    leads_in,
    stands_by_nature,
)
from malspark.reporting.statement_reading import list_sizes, whole_object
from malspark.reporting.statement_values import addresses_in, not_held, values_gone
from malspark.reporting.statements import statements_of
from tests.linear_cost import assert_ratio
from tests.unit.reporting.test_a_statement_without_evidence_does_not_stand import (
    CALLS,
    OPENS,
    PORT,
    READS,
    _as_a_job_shows_its_rows,
    _body,
    _by,
    _check,
    _codes,
    _entry,
    _finds_nothing,
    _report,
    _Reporter,
)

__all__ = ["_as_a_job_shows_its_rows"]

RUNS = {
    "task": "behavioral1",
    "processes": [
        {"pid": 90, "name": "worker.exe", "started_by": "the generated launcher"},
        {"pid": 91, "name": "helper.exe", "started_by": "worker.exe"},
    ],
    "flags": {"packed": False},
}
ENTRIES = (
    _entry(1, CALLS, args={"path": "a.bin"}),
    _entry(2, {"port": 4443, "hosts": []}),
    _entry(3, RUNS),
    _entry(4, "undefined8 FUN_00401230(void) { DAT_0053568c = 7; return 0; }"),
)
WORKER = {"entry": "ev_0003", "row": '"pid": 90, "name": "worker.exe"'}
WRITES = {"entry": "ev_0004", "row": "DAT_0053568c = 7;"}


def _asked(body: str, answers: Any, read: Any = _finds_nothing, **fields: Any) -> tuple[Any, ...]:
    """The report, its round and its reporter where the writer gives ``answers`` for a sentence
    with "It" in it, one after the other."""
    report = _report(body, **fields)
    reporter = _Reporter(read, _by(It=answers))
    return report, _check(report, reporter, "question", ENTRIES), reporter


def _why(reporter: _Reporter) -> str:
    """Why the first answer could not be used, as the second question says it."""
    second: str = reporter.calls("statement question")[1]
    return second.split("could not be used: ")[1].splitlines()[0]


def _message(done: Any) -> str:
    said: str = done.tally.unresolved[0]["message"]
    return said


# -- one sentence, several rows ----------------------------------------------------


def test_a_sentence_two_rows_show_together_cites_both() -> None:
    both = {"decision": "other_row", "evidence": [OPENS, PORT]}
    report, done, _ = _asked("It calls OpenThing and listens on 4443.", both)
    assert _body(report) == "It calls OpenThing and listens on 4443 [ev_0001, ev_0002]."
    assert _codes(done) == ["statement.entry_named"]
    assert "now cites ev_0001, ev_0002, as named by its writer" in _message(done)


def test_a_row_that_shows_a_part_is_answered_with_what_it_lacks() -> None:
    half = {"decision": "other_row", **OPENS}
    both = {"decision": "other_row", "evidence": [OPENS, WORKER]}
    body = "It calls OpenThing from worker.exe."
    report, _done, reporter = _asked(body, [half, both])
    why = _why(reporter)
    assert '"worker.exe" is not in ev_0001 (ev_0003 holds "worker.exe")' in why
    assert "name a further row beside it" in why
    assert _body(report) == "It calls OpenThing from worker.exe [ev_0001, ev_0003]."


def test_an_answer_names_three_rows_at_most_and_the_old_form_is_read() -> None:
    four = {"decision": "other_row", "evidence": [OPENS, PORT, WORKER, WRITES]}
    report, _done, _ = _asked("It calls OpenThing.", four)
    assert _body(report) == "It calls OpenThing [ev_0001, ev_0002, ev_0003]."
    report, _done, _ = _asked("It calls OpenThing.", {"decision": "other_row", **OPENS})
    assert _body(report) == "It calls OpenThing [ev_0001]."


@pytest.mark.parametrize(
    "body",
    [
        "It lists two processes.",
        "It names Worker and the API on Windows.",
        "It has a some_reader entry for a.bin.",
    ],
)
def test_a_count_of_a_list_a_common_word_and_a_call_need_no_further_row(body: str) -> None:
    rows = {"decision": "other_row", "evidence": [WORKER, OPENS]}
    report, done, reporter = _asked(body, rows)
    assert _codes(done) == ["statement.entry_named"]
    assert len(reporter.asked) == 1 and _body(report).endswith("[ev_0003, ev_0001].")


def test_a_record_lists_each_entry_named_for_its_statement() -> None:
    row = ConfigItem(key="port", value="4443 of worker.exe")
    both = {"decision": "other_row", "evidence": [PORT, WORKER]}
    report = _report("", configuration=[row])
    _check(report, _Reporter(None, _by(port=both)), "question", ENTRIES)
    assert row.evidence_refs == ["ev_0002", "ev_0003"]


# -- a sentence written anew loses nothing true ------------------------------------


def test_a_value_the_record_holds_does_not_go_with_a_new_sentence() -> None:
    less = {"decision": "cut", "text": "It calls OpenThing.", **OPENS}
    more = {"decision": "other_row", "evidence": [OPENS, WORKER]}
    report, done, reporter = _asked("It calls OpenThing for worker.exe.", [less, more])
    assert _why(reporter).startswith(
        'the new text leaves out "worker.exe", which ev_0003 holds; keep it, and name that row '
        "beside the other"
    )
    assert _body(report) == "It calls OpenThing for worker.exe [ev_0001, ev_0003]."
    assert _codes(done) == ["statement.entry_named"]


def test_a_value_no_entry_holds_goes_with_a_new_sentence() -> None:
    cut = {"decision": "cut", "text": "It calls OpenThing.", **OPENS}
    report, done, _ = _asked("It calls OpenThing for other.exe.", cut)
    assert _body(report) == "It calls OpenThing [ev_0001]."
    assert _codes(done) == ["statement.changed"]


def test_a_count_gives_way_only_to_another_a_copied_row_states() -> None:
    body = "It starts seven helpers."
    dropped = {"decision": "corrected", "text": "It starts worker.exe.", **WORKER}
    _report_, done, reporter = _asked(body, [dropped, dropped])
    assert 'leaves out the number "seven", and no copied row states another one' in _why(reporter)
    assert _codes(done) == ["statement.left_out"]

    counted = {"entry": "ev_0005", "row": '"helpers": 9'}
    other = {"decision": "corrected", "text": "It starts 9 helpers.", **counted}
    for why, code in (("nine and not seven", "statement.changed"), ("so", "statement.left_out")):
        report = _report(body)
        reporter = _Reporter(_finds_nothing, _by(It=other | {"why": why}))
        entries = (*ENTRIES, _entry(5, {"helpers": 9}))
        done = _check(report, reporter, "question", entries)
        assert _codes(done) == [code], why


def test_what_the_judge_decided_stays_in_a_new_sentence() -> None:
    body = "It is rated Critical at 0.92 confidence and calls OpenThing."
    less = {"decision": "cut", "text": "It calls OpenThing.", **OPENS}
    report = _report(body)
    report.verdict = "Malware"
    report.severity = SeverityAssessment(rating="Critical")
    reporter = _Reporter(_finds_nothing, _by(It=[less, {"decision": "other_row", **OPENS}]))
    _check(report, reporter, "question", ENTRIES)
    assert "which the judge decided and which need no row; keep them" in _why(reporter)
    assert _body(report) == f"{body[:-1]} [ev_0001]."


# -- a denial is turned by two -----------------------------------------------------

DENIES = "It starts no helper by worker.exe."
TURNED = {
    "decision": "corrected",
    "text": "It starts helper.exe by worker.exe.",
    "entry": "ev_0003",
    "row": '"pid": 91, "name": "helper.exe"',
}


@pytest.mark.parametrize(
    ("said", "stands"),
    [
        ({"answer": "holds", "entry": "ev_0003", "row": '"packed": false'}, True),
        ({"answer": "no_finding"}, True),
        ({"answer": "not_in_entry", "words": "no helper"}, True),
        ({"answer": "otherwise", "entry": "ev_0003", "row": '"name": "helper.exe"'}, False),
    ],
)
def test_a_denial_gives_way_only_where_a_reader_finds_otherwise(
    said: dict[str, Any], stands: bool
) -> None:
    report, done, reporter = _asked(DENIES, TURNED, _by(It=said))
    (reading,) = reporter.calls("statement reading")
    # The row the writer named stands there with the whole of its object.
    assert '\\"started_by\\": \\"worker.exe\\"' in reading
    assert "Judge by the whole object shown of ev_0003" in reading
    assert (DENIES[:-1] in _body(report)) is stands
    if not stands:
        assert _body(report) == "It starts helper.exe by worker.exe [ev_0003]."
        assert _codes(done) == ["statement.changed"]


def test_a_denial_whose_reader_gives_no_answer_stays() -> None:
    report, done, _ = _asked(DENIES, TURNED, None)
    assert _body(report) == DENIES and _codes(done) == ["statement.not_settled"]


def test_the_whole_object_of_a_row_is_shown_and_never_a_huge_one() -> None:
    from json import dumps, loads

    said = whole_object('"name": "helper.exe"', dumps(RUNS))
    assert loads(said)["processes"][1]["started_by"] == "worker.exe"
    rows = [{"name": f"item{n}", "note": "n" * 400} for n in range(40)]
    said = whole_object('"name": "item7"', dumps({"state": "partial", "rows": rows}))
    assert loads(said) == rows[7]
    huge = {"name": "item", "state": "partial", "note": "n" * 9_000}
    assert loads(whole_object('"name": "item"', dumps(huge))) == {
        "name": "item",
        "state": "partial",
    }
    assert whole_object("no such row", dumps(RUNS)) == whole_object("a", "plain text") == ""


# -- who decides that a sentence goes ----------------------------------------------


@pytest.mark.parametrize("answer", [{"decision": "withdrawn"}, {"decision": "other_row"}])
@pytest.mark.parametrize(
    ("said", "body", "codes"),
    [
        (READS, "It calls ReadThing [ev_0001].", ["statement.entry_named"]),
        ({"answer": "no_finding"}, "It calls ReadThing.", []),
        ({"answer": "not_in_entry", "words": "ReadThing"}, "", ["statement.left_out"]),
    ],
)
def test_a_sentence_goes_only_where_a_reader_finds_nothing_too(
    answer: dict[str, Any], said: dict[str, Any], body: str, codes: list[str]
) -> None:
    report, done, reporter = _asked("It calls ReadThing.", answer, _by(It=said))
    assert _body(report) == body and _codes(done) == codes
    assert len(reporter.calls("statement reading")) == 1


def test_a_sentence_that_opens_what_still_stands_is_not_taken_out_alone() -> None:
    lead = "It falls into two groups."
    for body in (
        f"{lead}\n- OpenThing [ev_0001]\n- worker.exe [ev_0003]",
        f"{lead} The first calls OpenThing [ev_0001].",
    ):
        report, done, _ = _asked(body, {"decision": "withdrawn"})
        assert _body(report) == body and _codes(done) == ["statement.kept"]
        assert "as it opens what follows it" in _message(done)
    # A sentence that names what it tells of opens nothing, and one goes with all it opened.
    report, _done, _ = _asked(
        "It calls two of other.exe. The first calls OpenThing [ev_0001].",
        {"decision": "withdrawn"},
    )
    assert _body(report) == "The first calls OpenThing [ev_0001]."
    report = _report(f"{lead}\n- OtherThing\n- MoreThing")
    out = lambda _sentence, _text: {"decision": "withdrawn"}  # noqa: E731
    _check(report, _Reporter(_finds_nothing, out), "question", ENTRIES)
    assert _body(report) == ""


# -- the forms of a value ----------------------------------------------------------


def test_the_forms_of_an_address_are_one_and_another_address_is_another() -> None:
    for told in ("0x53568c", "0x0053568c", "0053568c", "DAT_0053568c"):
        assert not_held("It writes 0x53568c.", "", [told], forms=True) == []
        report, _done, _ = _asked("It writes 0x53568c.", {"decision": "other_row", **WRITES})
        assert _body(report) == "It writes 0x53568c [ev_0004]."
    assert not_held("It writes 0x53568c.", "", ["0x53568d", "0x153568c"], forms=True)
    assert not_held("It writes 0x53568c.", "", ["0053568c"]) == ["0x53568c"]
    assert addresses_in("0x0053568c at 0053568c") == {"53568c"}
    assert not_held("It ends ...ed_18.svg.3d28.", "", ["s_sorted_18.svg.3d28"], forms=True) == []


def test_what_a_new_sentence_leaves_out_is_told_by_name_and_by_number() -> None:
    names, numbers = values_gone("OpenThing reads 0x53568c 12 times.", "It reads 0x0053568c.")
    assert names == ["OpenThing"] and numbers == ["12"]


# -- the nature of a sentence ------------------------------------------------------


def test_how_sure_a_finding_is_and_what_it_is_told_apart_from_free_no_finding() -> None:
    assert not stands_by_nature("We assess with moderate confidence that it calls OpenThing.")
    assert not stands_by_nature("It resolves OpenThing by name, not through the table.")
    assert stands_by_nature("It was not found.") and stands_by_nature("Its use is unclear.")


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("It is the only caller.", "It is a caller."),
        ("The file is unpacked.", "The file is available."),
        ("The code refutes the label.", "The code has the label."),
        ("It does not call CloseThing.", "It does call CloseThing."),
        ("We assess that it runs at sign-in.", "It runs at sign-in."),
    ],
)
def test_a_denial_that_went_is_told(old: str, new: str) -> None:
    assert denial_changed(old, new) and not denial_changed(old, old)


def test_a_denied_part_that_goes_whole_beside_one_that_stays_turns_nothing() -> None:
    old = "The note is a text file, not a program, so it does not run at sign-in."
    assert not denial_changed(old, "The note is a text file, not a program.")


@pytest.mark.parametrize(
    ("said", "row", "cites"),
    [
        # What it finds beside the denial has a row.
        ("It ran worker.exe with no arguments.", WORKER, True),
        # The row speaks of the very thing denied.
        ("It is not packed.", {"entry": "ev_0003", "row": '"packed": false'}, True),
        # The nearest row of a denial alone shows nothing of it.
        ("It has no persistence by SomeThing.", PORT, False),
    ],
)
def test_a_denial_cites_the_row_that_shows_what_it_finds(
    said: str, row: dict[str, str], cites: bool
) -> None:
    report, done, _ = _asked(said, {"decision": "other_row", **row})
    assert (f"[{row['entry']}]" in _body(report)) is cites
    assert _codes(done) == ["statement.entry_named" if cites else "statement.kept"]


def test_what_a_sentence_finds_is_read_beside_what_it_denies() -> None:
    assert affirms("The file is a text file, not a program.")
    assert "program" not in found_in("The file is a text file, not a program.")
    assert not affirms("No persistence was found.")


def test_a_lead_in_counts_and_names_nothing() -> None:
    assert leads_in("The paths fall into three groups.") and leads_in("These are used as follows.")
    assert not leads_in("Two calls reach OpenThing.") and not leads_in("The file is packed.")


# -- small ones --------------------------------------------------------------------


def test_a_citation_the_text_check_refuses_is_asked_about_and_never_called_named() -> None:
    body = 'It stores "worker.exe" beside 0x4021.'
    wrong = {"decision": "other_row", **OPENS}
    right = {"decision": "other_row", "evidence": [OPENS, WORKER]}
    report, done, _ = _asked(body, [wrong, right])
    assert _body(report) == 'It stores "worker.exe" beside 0x4021 [ev_0001, ev_0003].'
    assert _codes(done) == ["statement.entry_named"]


def test_a_quoted_stop_cuts_no_sentence_and_takes_no_citation() -> None:
    body = "It skips '.' and '..' and calls OpenThing. It reads \"!\" first. It ends."
    said = [one.text for one in statements_of(_report(body)) if one.place == "discovery"]
    assert said == [
        "It skips '.' and '..' and calls OpenThing.",
        'It reads "!" first.',
        "It ends.",
    ]
    report = _report("It skips '.' and '..' and calls OpenThing.")
    _check(report, _Reporter(None, _by(It={"decision": "other_row", **OPENS})), "question")
    assert _body(report) == "It skips '.' and '..' and calls OpenThing [ev_0001]."
    kept = [one.text for one in statements_of(_report("He said 'It ran.' Then it ended."))]
    assert "He said 'It ran.'" in kept


def test_the_bundle_says_of_the_judge_s_sentence_that_the_report_left_it_out() -> None:
    said = "It calls GoneThing first. It runs worker.exe."
    report = _report("It runs [ev_0001].")
    report.severity = SeverityAssessment(rating="High", business_impact=said)
    writer = _by(GoneThing={"decision": "withdrawn"}, worker={"decision": "other_row", **WORKER})
    done = _check(report, _Reporter(_finds_nothing, writer), "question", ENTRIES)
    assert "statement.left_out" in _codes(done)
    report.run_summary = {"validation": {"unresolved": done.tally.unresolved}}
    products = render_products(report)
    assert "GoneThing" not in products.report_markdown
    (quoted,) = (line for line in products.bundle_markdown.splitlines() if line.startswith("> It"))
    assert quoted == (
        "> It calls GoneThing first. **[left out of the analyst report; section 13 gives the "
        "reason]** It runs worker.exe."
    )


# -- cost --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("read", "piece"),
    [
        (addresses_in, "0053568c 0x4021 "),
        (found_in, "a file, not a program, with no name, "),
        (leads_in, "these two groups of OpenThing "),
        (lambda text: denial_changed(text, text), "it is not packed, and only read, "),
        (lambda text: values_gone(text, "OtherThing"), "OpenThing 0x4021 "),
        (lambda text: list_sizes("[" + "[1]," * (len(text) // 4) + "1]"), "abcd"),
        (lambda text: whole_object('"a": 1', '{"a": 1, "b": "' + text + '"}'), "abcd"),
    ],
)
def test_the_readers_stay_linear(read: Any, piece: str) -> None:
    small, large = (piece * (size // len(piece)) for size in (60_000, 240_000))
    assert_ratio(lambda: read(small), lambda: read(large), 4 * 2.2)
