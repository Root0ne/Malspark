"""An entry is named for a sentence only where its rows show all that the sentence states.

What the rows an answer names are held to, by code and by the reader that is shown them alone.
Every value here is synthetic.
"""

from __future__ import annotations

import re
from typing import Any

import pytest

from malspark.core.spend import SpendCeilingStop
from malspark.reporting.absence_answers import carries_negation
from malspark.reporting.models import ConfigItem, KeyFinding
from malspark.reporting.statement_nature import (
    affirms,
    found_in,
    gives_advice,
)
from malspark.reporting.statement_questions import (
    READER_PROMPT,
    WRITER_PROMPT,
    speaks_of_what_is_denied,
)
from malspark.reporting.statement_reading import list_sizes, whole_object
from malspark.reporting.statement_values import (
    addresses_in,
    in_another_unit,
    not_held,
)
from malspark.reporting.statements import statements_of
from tests.linear_cost import assert_ratio
from tests.unit.reporting.test_the_statement_check_names_the_entry_a_sentence_rests_on import (
    CALLS,
    OPENS,
    PORT,
    _as_a_job_shows_its_rows,
    _body,
    _by,
    _check,
    _codes,
    _entry,
    _report,
    _Reporter,
    _rows,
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


def _asked(body: str, *answers: dict[str, Any], **fields: Any) -> tuple[Any, ...]:
    """The report, its round and its reporter where the writer gives ``answers`` for a sentence
    with "It" in it, one after the other, and a reader finds that its first row shows all."""
    report = _report(body, **fields)
    return (report, *_held(report, answers, ENTRIES))


def _held(report: Any, answers: Any, entries: Any) -> tuple[Any, _Reporter]:
    reporter = _Reporter(
        lambda *_: {"answer": "holds", **answers[-1]["rows"][0]}, _by(It=list(answers))
    )
    return _check(report, reporter, "question", entries), reporter


def _why(reporter: _Reporter) -> str:
    """Why the first answer could not be used, as the second question says it."""
    second: str = reporter.calls("statement question")[1]
    return second.split("could not be used: ")[1].splitlines()[0]


def _message(done: Any) -> str:
    said: str = done.tally.unresolved[0]["message"]
    return said


# -- one sentence, several rows ----------------------------------------------------


def test_a_sentence_two_rows_show_together_cites_both() -> None:
    report, done, _ = _asked("It calls OpenThing and listens on 4443.", _rows(OPENS, PORT))
    assert _body(report) == "It calls OpenThing and listens on 4443 [ev_0001, ev_0002]."
    assert _codes(done) == ["statement.entry_named"]
    assert "now cites ev_0001, ev_0002, as named by its writer and a reader" in _message(done)


def test_a_row_that_shows_a_part_is_answered_with_what_it_lacks() -> None:
    body = "It calls OpenThing from worker.exe."
    report, _done, reporter = _asked(body, _rows(OPENS), _rows(OPENS, WORKER))
    why = _why(reporter)
    assert '"worker.exe" is not in ev_0001 (ev_0003 holds "worker.exe")' in why
    assert "name a further row beside it" in why
    assert _body(report) == "It calls OpenThing from worker.exe [ev_0001, ev_0003]."


def test_an_answer_names_three_rows_at_most() -> None:
    report, _done, _ = _asked("It calls OpenThing.", _rows(OPENS, PORT, WORKER, WRITES))
    # The other two hold nothing of the sentence, whose one value the first one holds.
    assert _body(report) == "It calls OpenThing [ev_0001]."
    # One row given three times takes the place of no other.
    report, _done, _ = _asked("It calls OpenThing on 4443.", _rows(OPENS, OPENS, OPENS, PORT))
    assert _body(report) == "It calls OpenThing on 4443 [ev_0001, ev_0002]."


def test_an_entry_is_cited_beside_another_for_a_value_or_a_word_it_alone_holds() -> None:
    kills = {"entry": "ev_0005", "row": '"action": "encrypt files"'}
    report = _report("It calls OpenThing to encrypt files.")
    entries = (*ENTRIES, _entry(5, {"action": "encrypt files"}))
    _held(report, [_rows(OPENS, PORT, kills)], entries)
    assert _body(report) == "It calls OpenThing to encrypt files [ev_0001, ev_0005]."


def test_a_row_that_does_not_stand_is_named_where_another_answer_is_asked_for() -> None:
    gone = {"entry": "ev_0003", "row": "no such row is here"}
    body = "It calls OpenThing from worker.exe."
    _report_, _done, reporter = _asked(body, _rows(OPENS, gone), _rows(OPENS, WORKER))
    assert '"no such row is here" of "ev_0003" did not stand and was left aside' in _why(reporter)


@pytest.mark.parametrize(
    "body",
    [
        "It lists two processes.",
        "It names Worker and the API on Windows.",
        "It has a some_reader entry for a.bin.",
    ],
)
def test_a_count_of_a_list_a_common_word_and_a_call_need_no_further_row(body: str) -> None:
    report, done, reporter = _asked(body, _rows(WORKER, OPENS))
    assert _codes(done) == ["statement.entry_named"]
    assert len(reporter.asked) == 2 and _body(report).endswith("[ev_0003, ev_0001].")


def test_a_record_lists_each_entry_named_for_its_statement() -> None:
    row = ConfigItem(key="port", value="4443 of worker.exe")
    look = {"answer": "holds", **PORT}
    reporter = _Reporter(_by(port=look), _by(port=_rows(PORT, WORKER)))
    _check(_report("", configuration=[row]), reporter, "question", ENTRIES)
    assert row.evidence_refs == ["ev_0002", "ev_0003"]


# -- the reader of the entries named -------------------------------------------------


def test_the_reader_sees_the_whole_object_of_a_row_and_no_entry_that_was_not_named() -> None:
    long = {"rows": [{"name": f"Item{n}", "state": "blocked", "n": n} for n in range(900)]}
    entries = (*ENTRIES, _entry(5, long))
    row = {"entry": "ev_0005", "row": '"name": "Item877"'}
    _done, reporter = _held(_report("It opens Item877."), [_rows(row)], entries)
    (reading,) = reporter.calls("statement reading")
    assert re.findall(r"^ENTRY (\S+)", reading, re.MULTILINE) == ["ev_0005"]
    assert '\\"state\\": \\"blocked\\", \\"n\\": 877' in reading


def test_a_reader_s_row_of_an_entry_that_was_not_named_shows_nothing() -> None:
    report = _report("It calls OpenThing. It listens on 4443.")
    reporter = _Reporter(
        lambda *_: {"answer": "holds", **OPENS}, _by(calls=_rows(OPENS), listens=_rows(PORT))
    )
    done = _check(report, reporter, "question", ENTRIES)
    assert _body(report) == "It calls OpenThing [ev_0001]. It listens on 4443."
    assert _codes(done) == ["statement.entry_named", "statement.without_evidence"]
    assert (
        "its writer named ev_0002; a reader gave no row of it"
        in (done.tally.unresolved[1]["message"])
    )


def test_the_writer_is_asked_for_rows_alone() -> None:
    assert '{"answers":[{"id":"u001","rows":[{"entry":"ev_0000","row":"..."}]}]}' in WRITER_PROMPT
    assert "Your answer changes no word of the report." in WRITER_PROMPT
    assert "copy the row that shows it was looked for" in WRITER_PROMPT
    assert len(WRITER_PROMPT) < 0.5 * len(READER_PROMPT)


# -- a denial ------------------------------------------------------------------------


TASK = {"scheduled_tasks": [{"task": "nightly-sync", "created": True, "hidden": False}]}
WITH_A_TASK = (*ENTRIES, _entry(5, TASK), _entry(6, {"urls": ["one.test", "two.test"]}))
CREATED = {"entry": "ev_0005", "row": '"task": "nightly-sync", "created": true'}
HIDDEN = {"entry": "ev_0005", "row": '"task": "nightly-sync", "created": true, "hidden": false'}
ONE_HOST = {"entry": "ev_0006", "row": '"one.test"'}
NO_TASK = "No scheduled task was created at logon."


@pytest.mark.parametrize("mode", ["question", "reading"])
@pytest.mark.parametrize("row", [CREATED, HIDDEN])
@pytest.mark.parametrize("body", [NO_TASK, "It runs worker.exe daily and creates no task."])
def test_a_denial_never_cites_the_row_that_speaks_of_the_thing_denied(
    mode: str, row: dict[str, str], body: str
) -> None:
    for said in ({"answer": "holds", **row}, {"answer": "otherwise", **row}):
        named = _rows(row, WORKER) if "worker" in body else _rows(row)
        report, reporter = _report(body), _Reporter(_by(task=said), _by(task=named))
        done = _check(report, reporter, mode, WITH_A_TASK)
        assert _body(report) == body, said
        assert _codes(done) == ["statement.without_evidence"]


@pytest.mark.parametrize(
    ("said", "body", "code"),
    [
        ({"answer": "holds", **ONE_HOST}, "[ev_0006].", "statement.entry_named"),
        ({"answer": "otherwise", **ONE_HOST}, "one.test.", "statement.without_evidence"),
        ({"answer": "not_in_entry", "words": "only"}, "one.test.", "statement.without_evidence"),
        (None, "one.test.", "statement.not_settled"),
    ],
)
def test_that_there_is_nothing_else_is_what_the_reader_says(
    said: dict[str, Any] | None, body: str, code: str
) -> None:
    report = _report("It only contacts one.test.")
    reporter = _Reporter(lambda *_: said, _by(It=_rows(ONE_HOST)))
    done = _check(report, reporter, "question", WITH_A_TASK)
    assert _body(report).endswith(body) and _codes(done) == [code]


ENDS_UNSETTLED = "statement.not_settled"
MISCOPIED = {"answer": "holds", "entry": "ev_0001", "row": "no such row is here"}


@pytest.mark.parametrize(
    ("answers", "why"),
    [
        # Each is what the reader's calls end with, one after the other; the last one repeats.
        (["raises"], "a call failed: RuntimeError"),
        (["times out"], "a call failed: TimeoutError"),
        (["no json"], "no answer to them could be read"),
        (["cut off"], "no answer to them could be read"),
        (["left out"], "no answer to them could be read"),
        ([MISCOPIED], "the answers to them broke a rule of the check"),
        ([{"answer": "perhaps"}], "the answers to them broke a rule of the check"),
        ([MISCOPIED, "raises"], "a call failed: RuntimeError"),
        ([MISCOPIED, "no json"], "no answer to them could be read"),
        (["no json", "raises"], "a call failed: RuntimeError"),
        (["no json", MISCOPIED], "broke a rule of the check"),
        (["stops"], "the limit is reached"),
        ([MISCOPIED, "stops"], "the limit is reached"),
        (["no json", "stops"], "the limit is reached"),
    ],
)
def test_however_a_reading_ends_without_an_answer_no_entry_is_written(
    answers: list[Any], why: str
) -> None:
    body, left = "It calls OpenThing.", list(answers)

    class _Ends(_Reporter):
        async def ask(self, turns: list[Any], *, call: str, what: str) -> Any:
            if call != "statement reading":
                return await super().ask(turns, call=call, what=what)
            end = left.pop(0) if len(left) > 1 else left[0]
            if end == "raises":
                raise RuntimeError("broken")
            if end == "times out":
                raise TimeoutError
            if end == "stops":
                raise SpendCeilingStop("the limit is reached")
            self.scripts[call] = lambda *_: None if isinstance(end, str) else end
            given = await super().ask(turns, call=call, what=what)
            if end == "no json":
                given.content = "I cannot say."
            if end == "cut off":
                given.content = '{"answers": [{"id": "u001", "answer": "hol'
            return given

    report = _report(body)
    done = _check(report, _Ends(None, _by(It=_rows(OPENS))), "question", ENTRIES)
    assert _body(report) == body and _codes(done) == [ENDS_UNSETTLED]
    assert "no reader answered whether that shows the sentence" in _message(done)
    (reason,) = done.degradations
    assert "got no answer from a reader on 1 statements" in reason and why in reason


@pytest.mark.parametrize("answer", [MISCOPIED, "stops"])
def test_a_reading_not_repeated_writes_no_entry_either(
    answer: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The price limit is reached before the reading, or findings are not fed back.
    if answer is MISCOPIED:
        monkeypatch.setattr("malspark.reporting.statement_round.feeds_back", lambda: False)

    class _Stops(_Reporter):
        async def ask(self, turns: list[Any], *, call: str, what: str) -> Any:
            given = await super().ask(turns, call=call, what=what)
            if answer == "stops" and "ReadThing" in turns[1].content.split("THE UNITS")[1]:
                raise SpendCeilingStop("the limit is reached")
            return given

    report = _report("It calls OpenThing.", findings=(KeyFinding(text="It calls ReadThing."),))
    done = _check(report, _Stops(_by(It=answer), _by(It=_rows(OPENS))), "question", ENTRIES)
    assert _body(report) == "It calls OpenThing."
    assert set(_codes(done)) == {ENDS_UNSETTLED} and done.degradations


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
        "note": "9000 characters, left out here",
    }
    # A short list stays beside a long field, and what a long one holds is told.
    note = {"name": "item", "urls": ["one.test", "two.test"], "rows": rows, "of": {"a": 1}}
    said = whole_object('"name": "item"', dumps(note))
    assert loads(said) == {
        "name": "item",
        "urls": ["one.test", "two.test"],
        "rows": "40 items, left out here",
        "of": "1 fields, left out here",
    }
    assert not speaks_of_what_is_denied("It names no rows.", "") and not carries_negation(said)
    # Many short lists give way to their sizes, and many of these to how many fields there are.
    lists = {f"list{n}": ["n" * 200] for n in range(40)}
    said = loads(whole_object('"name": "item"', dumps({"name": "item", **lists})))
    assert said["name"] == "item" and said["list7"] == "1 items, left out here"
    fields = {f"list{n}": ["n" * 400] for n in range(400)}
    said = loads(whole_object('"name": "item"', dumps({"name": "item", **fields})))
    assert said == {"name": "item", "left out here": "400 fields"}
    assert whole_object("no such row", dumps(RUNS)) == whole_object("a", "plain text") == ""


# -- the forms of a value ----------------------------------------------------------


def test_a_value_with_its_middle_left_out_is_the_one_that_begins_and_ends_so() -> None:
    whole = f"1234abcd{'0' * 50}ab38ef"
    texts = [f'{{"digest": "{whole}", "path": "C:/Files/one/two.exe"}}']
    for said, held in (
        ("1234abcd...ab38ef", True),
        ("1234abcd…38ef", True),
        ("1234abcd...ab38ee", False),
        ("1234abce...ab38ef", False),
        # Too few letters on one side tell nothing, nor do two halves with nothing left out.
        ("1234abcd...ef", False),
        (f"1234abcd{'0' * 50}...ab38ef", False),
    ):
        assert (not_held(f"The file {said} runs.", texts, forms=True) == []) is held, said
        assert not_held(f"The file {said} runs.", texts) != []


def test_the_forms_of_an_address_are_one_and_another_address_is_another() -> None:
    for told in ("0x53568c", "0x0053568c", "0053568c", "DAT_0053568c"):
        assert not_held("It writes 0x53568c.", [told], forms=True) == []
        report, _done, _ = _asked("It writes 0x53568c.", _rows(WRITES))
        assert _body(report) == "It writes 0x53568c [ev_0004]."
    assert not_held("It writes 0x53568c.", ["0x53568d", "0x153568c"], forms=True)
    assert not_held("It writes 0x53568c.", ["0053568c"]) == ["0x53568c"]
    assert addresses_in("0x0053568c at 0053568c") == {"53568c"}
    assert not_held("It ends ...ed_18.svg.3d28.", ["s_sorted_18.svg.3d28"], forms=True) == []


@pytest.mark.parametrize(
    ("said", "row", "wrong"),
    [
        ("It waits 30 minutes.", '"wait": "30 seconds"', ["30 minutes"]),
        ("It waits 30 minutes.", '"wait_minutes": 30', []),
        ("It waits 30 seconds.", '"wait": "30s"', []),
        ("It waits 30 seconds.", '"wait": 30', []),
        ("It reads 30 files.", '"wait": "30 seconds"', []),
    ],
)
def test_a_number_in_another_unit_is_another_value(said: str, row: str, wrong: list[str]) -> None:
    assert in_another_unit(said, row) == wrong


def test_a_row_in_another_unit_is_no_evidence() -> None:
    entries = (*ENTRIES, _entry(5, {"wait": "30 seconds"}))
    row = {"entry": "ev_0005", "row": '"wait": "30 seconds"'}
    report = _report("It waits 30 minutes.")
    _done, reporter = _held(report, [_rows(row)] * 2, entries)
    assert '"30 minutes"' in _why(reporter) and _body(report) == "It waits 30 minutes."


def test_a_count_is_borne_out_by_the_list_of_its_row_or_of_its_name_only() -> None:
    held = {
        "hosts": ["a.test", "b.test", "c.test"],
        "sizes": [{"a": 1, "b": 2, "c": 3}],
        "state": "read",
    }
    entries = (*ENTRIES, _entry(5, held))
    for body, row, cites in (
        ("It lists three hosts.", '"state": "read"', True),
        ("It lists three names.", '"b.test"', True),
        ("It lists three countries.", '"state": "read"', False),
    ):
        report = _report(body)
        named = _rows({"entry": "ev_0005", "row": row})
        _done, reporter = _held(report, [named] * 2, entries)
        assert ("[ev_0005]" in _body(report)) is cites, body
        if not cites:
            assert 'no copied row states "three countries"' in _why(reporter)


def test_only_the_report_s_own_confidence_needs_no_row() -> None:
    for sure, cites in ((None, False), (0.7, False), (0.99, True)):
        report = _report("It gives 0.99 confidence for port 4443.")
        report.overall_confidence = sure
        _held(report, [_rows(PORT)] * 2, ENTRIES)
        assert ("[ev_0002]" in _body(report)) is cites, sure


# -- the nature of a sentence ------------------------------------------------------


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
    report, done, _ = _asked(said, _rows(row))
    assert (f"[{row['entry']}]" in _body(report)) is cites
    assert _codes(done) == [f"statement.{'entry_named' if cites else 'without_evidence'}"]


def test_what_a_sentence_finds_is_read_beside_what_it_denies() -> None:
    assert affirms("The file is a text file, not a program.")
    assert "program" not in found_in("The file is a text file, not a program.")
    assert not affirms("No persistence was found.")
    assert found_in("It starts a.exe but not b.exe.") == "It starts a.exe."


def test_advice_is_the_report_s_own_and_never_what_the_file_says() -> None:
    assert gives_advice("Affected hosts should be isolated from the network.")
    assert gives_advice("We recommend a reset of the accounts.")
    for told in (
        "The ransom note says that users should pay at once.",
        "The systems it infects should show the ransom note at sign-in.",
        "The users should pay within two days, the note says.",
    ):
        assert not gives_advice(told), told


# -- small ones --------------------------------------------------------------------


def test_a_citation_the_text_check_refuses_is_asked_about_and_never_called_named() -> None:
    body = 'It stores "worker.exe" beside 0x4021.'
    report, done, _ = _asked(body, _rows(OPENS), _rows(OPENS, WORKER))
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
    report, _done, _ = _asked("It skips '.' and '..' and calls OpenThing.", _rows(OPENS))
    assert _body(report) == "It skips '.' and '..' and calls OpenThing [ev_0001]."
    kept = [one.text for one in statements_of(_report("He said 'It ran.' Then it ended."))]
    assert "He said 'It ran.'" in kept


# -- cost --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("read", "piece"),
    [
        (addresses_in, "0053568c 0x4021 "),
        (found_in, "a file, not a program, with no name, "),
        (lambda text: list_sizes("[" + "[1]," * (len(text) // 4) + "1]", ["1"], ["one"]), "abcd"),
        (lambda text: in_another_unit(text, text), "30 seconds and 3 files, "),
        (lambda text: not_held("1234...cdef", [text], forms=True), "1234567 "),
        (gives_advice, "the hosts should be isolated "),
        (lambda text: speaks_of_what_is_denied(text, text), "no task, was: created; "),
        (lambda text: whole_object('"a": 1', '{"a": 1, "b": "' + text + '"}'), "abcd"),
    ],
)
def test_the_readers_stay_linear(read: Any, piece: str) -> None:
    small, large = (piece * (size // len(piece)) for size in (60_000, 240_000))
    assert_ratio(lambda: read(small), lambda: read(large), 4 * 2.2)
