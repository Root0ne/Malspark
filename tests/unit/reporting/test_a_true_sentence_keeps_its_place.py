"""The statement check loses nothing true: what it asks for before a sentence goes or changes.

A sentence goes only where its writer and a reader find nothing that carries it, one written
anew keeps what the record holds, and a denial gives way only to a row a reader calls otherwise.
Every value here is synthetic.
"""

from __future__ import annotations

import re
from typing import Any

import pytest

from malspark.core.spend import SpendCeilingStop
from malspark.reporting.models import ConfigItem, KeyFinding, SeverityAssessment
from malspark.reporting.renderers.bundle import render_products
from malspark.reporting.statement_changes import changes, places_of
from malspark.reporting.statement_nature import (
    affirms,
    finds_beside,
    found_in,
    gives_advice,
    leads_in,
    only_limits,
    stands_by_nature,
)
from malspark.reporting.statement_questions import speaks_of_what_is_denied
from malspark.reporting.statement_reading import list_sizes, whole_object
from malspark.reporting.statement_values import (
    addresses_in,
    in_another_unit,
    not_held,
    values_gone,
)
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
    # The other two hold nothing of the sentence, whose one value the first one holds.
    assert _body(report) == "It calls OpenThing [ev_0001]."
    report, _done, _ = _asked("It calls OpenThing.", {"decision": "other_row", **OPENS})
    assert _body(report) == "It calls OpenThing [ev_0001]."
    # One row given three times takes the place of no other.
    said = {"decision": "other_row", "evidence": [OPENS, OPENS, OPENS, PORT]}
    report, _done, _ = _asked("It calls OpenThing on 4443.", said)
    assert _body(report) == "It calls OpenThing on 4443 [ev_0001, ev_0002]."


def test_an_entry_is_cited_beside_another_for_a_value_or_a_word_it_alone_holds() -> None:
    kills = {"entry": "ev_0005", "row": '"action": "encrypt files"'}
    report = _report("It calls OpenThing to encrypt files.")
    both = {"decision": "other_row", "evidence": [PORT, OPENS, kills]}
    entries = (*ENTRIES, _entry(5, {"action": "encrypt files"}))
    _check(report, _Reporter(_finds_nothing, _by(It=both)), "question", entries)
    assert _body(report) == "It calls OpenThing to encrypt files [ev_0001, ev_0005]."


def test_a_row_that_does_not_stand_is_named_where_another_answer_is_asked_for() -> None:
    gone = {"entry": "ev_0003", "row": "no such row is here"}
    first = {"decision": "other_row", "evidence": [OPENS, gone]}
    second = {"decision": "other_row", "evidence": [OPENS, WORKER]}
    _report_, _done, reporter = _asked("It calls OpenThing from worker.exe.", [first, second])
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


def test_a_value_no_entry_holds_goes_where_a_reader_finds_no_row_for_it() -> None:
    cut = {"decision": "cut", "text": "It calls OpenThing.", **OPENS}
    none = {"answer": "not_in_entry", "words": "for other.exe"}
    report, done, _ = _asked("It calls OpenThing for other.exe.", cut, _by(It=none))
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
    # Named in the answer, the two numbers settle it; else a reader is asked about the first one.
    for why, readings in (("nine and not seven", 0), ("so", 1)):
        report = _report(body)
        reporter = _Reporter(_finds_nothing, _by(It=other | {"why": why}))
        entries = (*ENTRIES, _entry(5, {"helpers": 9}))
        done = _check(report, reporter, "question", entries)
        assert _codes(done) == ["statement.changed"], why
        assert len(reporter.calls("statement reading")) == readings, why


def test_what_the_judge_decided_stays_in_a_new_sentence() -> None:
    body = "It is rated Critical at 0.92 confidence and calls OpenThing."
    less = {"decision": "cut", "text": "It calls OpenThing.", **OPENS}
    report = _report(body)
    report.verdict = "Malware"
    report.severity = SeverityAssessment(rating="Critical")
    report.overall_confidence = 0.92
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
        rows = [row, WORKER] if "worker" in body else [row]
        named = {"decision": "other_row", "evidence": rows}
        report, reporter = _report(body), _Reporter(_by(task=said), _by(task=named))
        done = _check(report, reporter, mode, WITH_A_TASK)
        # A reader sees the row with the whole of its object, and the denial stays uncited.
        assert _body(report) == body, said
        assert _codes(done)[0] in ("statement.kept", "statement.not_settled")
        assert len(reporter.calls("statement reading")) >= 1


@pytest.mark.parametrize(
    ("said", "body", "code"),
    [
        ({"answer": "holds", **ONE_HOST}, "[ev_0006].", "statement.entry_named"),
        ({"answer": "otherwise", **ONE_HOST}, "one.test.", "statement.not_settled"),
        ({"answer": "not_in_entry", "words": "only"}, "one.test.", "statement.kept"),
        (None, "one.test.", "statement.not_settled"),
    ],
)
def test_that_there_is_nothing_else_is_shown_by_no_row_alone(
    said: dict[str, Any] | None, body: str, code: str
) -> None:
    sentence = "It only contacts one.test."
    report = _report(sentence)
    reporter = _Reporter(
        lambda _sentence, _text: said, _by(It={"decision": "other_row", **ONE_HOST})
    )
    done = _check(report, reporter, "question", WITH_A_TASK)
    assert _body(report).endswith(body) and _codes(done) == [code]


def test_a_new_denial_needs_the_row_that_shows_it() -> None:
    nearest = {"decision": "corrected", "text": "It opens no listener.", **PORT}
    _report_, _done, reporter = _asked("It opens a listener.", nearest)
    assert _why(reporter).startswith(
        'the new text says "no", which neither the first sentence nor a copied row does; leave it '
        "out, or copy the row that shows it"
    )
    # One that shows it lets the denial come.
    empty = {"entry": "ev_0002", "row": '"hosts": []'}
    wrote = {"decision": "corrected", "text": "It contacts no hosts.", **empty}
    report, _done, reporter = _asked("It contacts hosts.", wrote)
    assert _body(report) == "It contacts no hosts [ev_0002]." and len(reporter.asked) == 1


def test_a_true_denial_is_not_cut_away_since_no_row_was_found_for_it() -> None:
    body = "It has no persistence and calls OpenThing."
    cut = {"decision": "cut", "text": "It calls OpenThing.", **OPENS}
    said = {"answer": "not_in_entry", "words": "has no persistence and"}
    report, done, _ = _asked(body, cut, _by(It=said))
    assert _body(report) == body and _codes(done) == ["statement.kept"]


ENDS_UNSETTLED = "statement.not_settled"
MISCOPIED = {"answer": "holds", "entry": "ev_0001", "row": "no such row is here"}


@pytest.mark.parametrize("before", ["withdrawn", "refused", "turned"])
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
        ([{"answer": "not_in_entry", "words": "other words"}], "broke a rule of the check"),
        ([MISCOPIED, "raises"], "a call failed: RuntimeError"),
        ([MISCOPIED, "no json"], "no answer to them could be read"),
        ([MISCOPIED, "left out"], "no answer to them could be read"),
        (["no json", "raises"], "a call failed: RuntimeError"),
        (["no json", MISCOPIED], "broke a rule of the check"),
        (["stops"], "the limit is reached"),
        ([MISCOPIED, "stops"], "the limit is reached"),
        (["no json", "stops"], "the limit is reached"),
    ],
)
def test_however_a_reading_ends_without_an_answer_the_sentence_stands(
    before: str, answers: list[Any], why: str
) -> None:
    body, wrote = {
        "withdrawn": ("It calls ReadThing.", {"decision": "withdrawn"}),
        "refused": ("It calls ReadThing.", {"decision": "other_row", "row": "nowhere"}),
        "turned": (DENIES, TURNED),
    }[before]
    left = list(answers)

    class _Ends(_Reporter):
        async def ask(self, turns: list[Any], *, call: str, what: str) -> Any:
            end = left[0] if call == "statement reading" else None
            if end is None:
                return await super().ask(turns, call=call, what=what)
            if len(left) > 1:
                left.pop(0)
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
    done = _check(report, _Ends(None, _by(It=wrote)), "question", ENTRIES)
    assert _body(report) == body
    assert _codes(done) == [ENDS_UNSETTLED]
    assert "since no reader answered whether the record carries it" in _message(done)
    (reason,) = done.degradations
    assert "got no answer from a reader on 1 statements" in reason and why in reason


@pytest.mark.parametrize("answer", [MISCOPIED, "stops"])
def test_a_reading_not_repeated_leaves_the_sentence_too(
    answer: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The price limit is reached before the reading, or findings are not fed back.
    if answer is MISCOPIED:
        monkeypatch.setattr("malspark.reporting.statement_round.feeds_back", lambda: False)

    class _Stops(_Reporter):
        async def ask(self, turns: list[Any], *, call: str, what: str) -> Any:
            given = await super().ask(turns, call=call, what=what)
            if answer == "stops" and "OtherThing" in turns[1].content:
                raise SpendCeilingStop("the limit is reached")
            return given

    report = _report("It calls ReadThing.", findings=(KeyFinding(text="It calls OtherThing."),))
    writer = _by(It={"decision": "withdrawn"})
    done = _check(report, _Stops(_by(It=answer), writer), "question", ENTRIES)
    assert _body(report) == "It calls ReadThing."
    assert set(_codes(done)) == {ENDS_UNSETTLED} and done.degradations


@pytest.mark.parametrize(
    ("old", "new", "row", "said", "gives_way"),
    [
        # The record holds the name that went, and the reader's row is of the port.
        ("It starts worker.exe on port 80.", "It listens on port 4443.", PORT, "", False),
        ("It starts worker.exe on port 80.", "It listens on port 4443.", PORT, "on port 80", False),
        (
            "It starts worker.exe on port 80.",
            "It listens on port 4443.",
            PORT,
            "starts worker.exe on port 80",
            True,
        ),
        # A denial gives way to a row that speaks against the denial, not against the port.
        (
            "It has no helper and uses port 80.",
            "It has helper.exe and uses port 4443.",
            PORT,
            "uses port 80",
            False,
        ),
        (
            "It has no helper and uses port 80.",
            "It has helper.exe and uses port 4443.",
            WORKER,
            "has no helper",
            True,
        ),
        # Of a sentence that states one thing, the row is of that thing.
        (DENIES, TURNED["text"], WORKER, "", True),
        ("The write was blocked at worker.exe.", "It was made at worker.exe.", WORKER, "", True),
    ],
)
def test_a_sentence_gives_way_where_the_reader_objects_to_what_goes(
    old: str, new: str, row: dict[str, str], said: str, gives_way: bool
) -> None:
    evidence = [PORT, {"entry": "ev_0003", "row": '"name": "helper.exe"'}, WORKER]
    wrote = {"decision": "corrected", "text": new, "evidence": evidence, "why": "4443, not 80"}
    reads = {"answer": "otherwise", "words": said, **row}
    report = _report(old)
    reporter = _Reporter(lambda *_: reads, lambda *_: wrote)
    done = _check(report, reporter, "question", ENTRIES)
    assert "Its writer would write" in reporter.calls("statement reading")[0]
    assert (old[:-1] in _body(report)) is not gives_way
    assert _codes(done) == ["statement.changed" if gives_way else ENDS_UNSETTLED]


HELPER = {"entry": "ev_0003", "row": '"pid": 91, "name": "helper.exe"'}
FILES = {"entry": "ev_0007", "row": '"files": 3'}
KEYS = {"entry": "ev_0007", "row": '"keys": 9'}
WITH_COUNTS = (*WITH_A_TASK, _entry(7, {"files": 3, "keys": 9}))
STANDS, GOES = "stands", "goes"
FOUR = "It encrypts documents, deletes backups, stops databases and listens on port 80."
NO_TWO = "It has no helper.exe and creates no scheduled task."


def _none(words: str) -> dict[str, Any]:
    return {"answer": "not_in_entry", "words": words}


def _other(row: dict[str, str], words: str = "") -> dict[str, Any]:
    return {"answer": "otherwise", "words": words, **row}


def _new(text: str, *rows: dict[str, str], cut: bool = False, why: str = "so") -> dict[str, Any]:
    said = "cut" if cut else "corrected"
    return {"decision": said, "text": text, "evidence": list(rows), "why": why}


@pytest.mark.parametrize("mode", ["question", "reading"])
@pytest.mark.parametrize(
    ("old", "wrote", "said", "end"),
    [
        # A part goes with a reader's word on it, a short number like any other.
        (
            "It writes 3 files and 7 keys.",
            _new("It writes 3 files.", FILES, cut=True),
            _none("7 keys"),
            "It writes 3 files.",
        ),
        (
            "It writes 3 files and 7 keys.",
            _new("It writes 3 files.", FILES, cut=True),
            _none("writes 3 files and 7 keys"),
            "It writes 3 files.",
        ),
        (
            "It calls OpenThing and stops two services.",
            _new("It calls OpenThing.", OPENS),
            _none("and stops two services"),
            "It calls OpenThing.",
        ),
        (
            "It calls OpenThing from gone.exe.",
            _new("It calls OpenThing.", OPENS, cut=True),
            _none("from gone.exe"),
            "It calls OpenThing.",
        ),
        (
            "It starts worker.exe and stops two services, gone.exe among them.",
            _new("It starts worker.exe.", WORKER, cut=True),
            _none("and stops two services, gone.exe among them"),
            "It starts worker.exe.",
        ),
        # An objection covers its own words: what nobody objects to is put back.
        (
            FOUR,
            _new("It listens on port 4443.", PORT, why="4443, not 80"),
            _other(PORT, "listens on port 80"),
            FOUR.replace("80", "4443"),
        ),
        (
            FOUR,
            _new("It listens on port 4443.", PORT, why="4443, not 80"),
            _none("deletes backups"),
            "It encrypts documents, stops databases and listens on port 4443.",
        ),
        (
            "It opens port 80 and encrypts documents.",
            _new("It opens port 4443.", PORT, why="4443, not 80"),
            _other(PORT, "opens port 80"),
            "It opens port 4443 and encrypts documents.",
        ),
        # An act told anew beside a number: the number alone is not written into the first one.
        (
            "It starts worker.exe on port 80.",
            _new("It listens on port 4443.", PORT, why="4443, not 80"),
            _other(PORT, "on port 80"),
            STANDS,
        ),
        # A denial goes only with a row against that very denial.
        (
            "It has no persistence and calls OpenThing.",
            _new("It calls OpenThing.", OPENS, cut=True),
            _none("has no persistence and"),
            STANDS,
        ),
        (NO_TWO, _new("It has helper.exe.", HELPER), _none(NO_TWO), STANDS),
        (
            NO_TWO,
            _new("It has helper.exe and creates a scheduled task.", HELPER),
            _other(HELPER, "has no helper.exe"),
            STANDS,
        ),
        (
            NO_TWO,
            _new("It has helper.exe and creates a scheduled task.", HELPER, CREATED),
            _other(HELPER, NO_TWO),
            "It has helper.exe and creates a scheduled task.",
        ),
        (
            "Neither helper.exe nor a scheduled task was seen.",
            _new("Helper.exe and a scheduled task was seen.", HELPER),
            _other(HELPER),
            STANDS,
        ),
        (
            "It has no persistence and opens port 80.",
            _new("It opens port 4443.", PORT, why="4443, not 80"),
            _none("has no persistence"),
            "It has no persistence and opens port 4443.",
        ),
        # A limit nobody confirmed does not come: it is refused, then left away.
        (
            "It calls OpenThing and GoneThing.",
            _new("It only calls OpenThing.", OPENS),
            _none("and GoneThing"),
            "It calls OpenThing.",
        ),
        (
            "It calls OpenThing and GoneThing.",
            _new("It calls OpenThing exclusively.", OPENS),
            _other(OPENS, "and GoneThing"),
            "It calls OpenThing.",
        ),
        (
            "It runs worker.exe.",
            _new("It runs worker.exe and deletes the backups.", WORKER),
            _none("runs worker.exe"),
            STANDS,
        ),
        # A word that limits, known to a list or not, gives way to no silence.
        *(
            (old, _new("It starts worker.exe.", WORKER, cut=cut), said, end)
            for old, words in (
                ("It hardly starts worker.exe.", "hardly"),
                ("It almost starts worker.exe.", "almost"),
                ("It starts worker.exe if the disk is full.", "if the disk is full"),
                ("It possibly starts worker.exe.", "possibly"),
                ("It starts worker.exe if run twice.", "if run twice"),
            )
            for cut in (True, False)
            for said, end in (
                (_none(words), STANDS),
                (_other(WORKER, words), "It starts worker.exe."),
            )
        ),
        # What neither its writer nor a reader finds goes; nothing else goes with it.
        (
            "It injects code into worker.exe.",
            _new("It starts worker.exe.", WORKER),
            _none("injects code into"),
            GOES,
        ),
        (
            "The write was blocked at worker.exe.",
            _new("The write was made at worker.exe.", WORKER),
            _none("was blocked"),
            GOES,
        ),
        (
            "It injects code into worker.exe and calls OpenThing.",
            _new("It starts worker.exe and calls OpenThing.", WORKER, OPENS),
            _none("injects code into"),
            STANDS,
        ),
        (
            "It injects code into worker.exe.",
            _new("It starts worker.exe.", WORKER),
            _other(WORKER, "injects code into"),
            "It starts worker.exe.",
        ),
    ],
)
def test_a_new_text_is_settled_part_by_part(
    mode: str, old: str, wrote: dict[str, Any], said: dict[str, Any], end: str
) -> None:
    report = _report(old)
    reporter = _Reporter(lambda *_: said, lambda *_: wrote)
    done = _check(report, reporter, mode, WITH_COUNTS)
    body = re.sub(r" \[ev_[^\]]*\]", "", _body(report))
    assert body == {STANDS: old, GOES: ""}.get(end, end)
    if end == STANDS:
        assert set(_codes(done)) <= {"statement.kept", ENDS_UNSETTLED} and _body(report) == old
    elif end != GOES:
        assert _codes(done) == ["statement.changed"]


def test_a_reader_is_told_the_parts_that_would_go() -> None:
    wrote = _new("It starts worker.exe.", WORKER)
    said = _none("injects code into")
    _report_, _done, reporter = _asked("It injects code into worker.exe.", wrote, _by(It=said))
    (reading,) = reporter.calls("statement reading")
    assert (
        'Its writer would write "starts" for "injects code into". Copy into "words", under '
        '"otherwise" too, each of these parts that a row speaks against or that no row carries, '
        'with "..." between two. Answer "otherwise" only where the row you copy bears out what '
        "would be written." in reading
    )
    old = " ".join(f"It calls Thing{n}, and" for n in range(9)) + " it calls OpenThing."
    _report_, _done, reporter = _asked(old, _new("It calls OpenThing.", OPENS), lambda *_: None)
    assert "change 3 more parts." in reporter.calls("statement reading")[0]


@pytest.mark.parametrize(
    ("old", "new", "gone"),
    [
        # Pure wording: an ending, an article, a joining word, the order, a denial told elsewhere.
        ("The files are read, and then written.", "Files were read and written.", []),
        ("No window was seen.", "A window was not seen.", []),
        ("Neither the key nor the name was seen.", "The key was read, but the name was not seen.",
         ["Neither"]),
        ("It makes no job at start and makes no job at stop.",
         "It makes a job at start and makes no job at stop.", ["no"]),
        # Each part of a run by itself, with what says how it is meant.
        ("It reads files, we assess it runs, with low confidence.", "It reads files.",
         ["we assess it runs, with low confidence."]),
        ("It stops a, b and c.exe and runs.", "It runs.", ["stops a,", "and c.exe and"]),
        ("It has 3 files and 7 keys.", "It has 7 files and 3 keys.", ["3", "7"]),
        ("It waits 30 seconds.", "It waits 30 minutes.", ["seconds."]),
        ("It fills 30 % of it and 30 files.", "It fills 30 files.", ["30 % of it and"]),
    ],
)  # fmt: skip
def test_two_texts_are_laid_side_by_side_part_by_part(old: str, new: str, gone: list[str]) -> None:
    assert [part.gone for part in changes(old, new).parts if part.needs] == gone
    assert changes(old, old).parts == ()


def test_copied_words_name_the_words_of_a_sentence_once() -> None:
    old = "It opens port 80 and writes 80 files to 0x8020.".split()
    for copied, places in (
        ("writes 80 files", {5, 6, 7}),
        ("80", set()),
        ("opens port 80 ... files", {1, 2, 3, 7}),
        ("802", set()),
        ("not there", set()),
        ("rites 80", {5, 6}),
    ):
        assert places_of(copied, old) == places, copied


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


@pytest.mark.parametrize("mode", ["question", "reading"])
@pytest.mark.parametrize(
    ("body", "words", "stays"),
    [
        ("It disables the firewall and wipes only the backups.", "wipes only the backups", False),
        ("It kills the unprotected agents at start.", "kills the unprotected agents", False),
        ("It encrypts documents and has no window.", "encrypts documents and has no window", False),
        ("It deletes the backups without a prompt.", "deletes the backups without a prompt", False),
        ("The same name appears in the listing.", "The same name appears in the listing", False),
        ("It is the only caller.", "the only", True),
        ("In the sandbox run, no window was seen.", "In the sandbox run, no window", True),
    ],
)
def test_a_word_that_limits_keeps_no_finding_without_a_row(
    mode: str, body: str, words: str, stays: bool
) -> None:
    said = {"answer": "not_in_entry", "words": words}
    report = _report(body)
    out = {"decision": "withdrawn"}
    done = _check(report, _Reporter(lambda *_: said, lambda *_: out), mode, ENTRIES)
    assert _body(report) == (body if stays else "")
    assert _codes(done) == ["statement.kept" if stays else "statement.left_out"]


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


@pytest.mark.parametrize(
    ("old", "new", "gone"),
    [
        ("It writes 3 files and 3 keys.", "It writes 3 files.", ["3 keys"]),
        ("It waits 30 seconds.", "It waits 30 minutes.", ["30 seconds"]),
        ("It waits 30 seconds.", "It waits 30.", ["30 seconds"]),
        ("It waits 30 seconds.", "It has a wait of 30 s and a 30-second pause.", []),
        ("It writes 3 files, 3 files in all.", "It writes 3 files.", []),
        ("It writes 3 hidden files.", "It writes 3 files.", []),
        ("It uses 4443 first and 4443 again.", "It uses 4443.", []),
        ("It has one file and one key.", "It has one file.", []),
    ],
)
def test_a_number_goes_with_what_it_counts_or_measures(old: str, new: str, gone: list[str]) -> None:
    assert values_gone(old, new)[1] == gone


@pytest.mark.parametrize(
    ("said", "was", "row", "wrong"),
    [
        ("It waits 30 minutes.", "", '"wait": "30 seconds"', ["30 minutes"]),
        ("It waits 30 minutes.", "It waits 30 seconds.", '"wait": 30', ["30 minutes"]),
        ("It waits 30 minutes.", "It waits 30 seconds.", '"wait_minutes": 30', []),
        ("It waits 30 seconds.", "", '"wait": "30s"', []),
        ("It waits 30 seconds.", "", '"wait": 30', []),
        ("It reads 30 files.", "", '"wait": "30 seconds"', []),
    ],
)
def test_a_number_in_another_unit_is_another_value(
    said: str, was: str, row: str, wrong: list[str]
) -> None:
    assert in_another_unit(said, was, row) == wrong


def test_a_row_in_another_unit_is_no_evidence_and_no_correction() -> None:
    entries = (*ENTRIES, _entry(5, {"wait": "30 seconds"}))
    row = {"entry": "ev_0005", "row": '"wait": "30 seconds"'}
    for body, answer in (
        ("It waits 30 minutes.", {"decision": "other_row", **row}),
        ("It waits 30 seconds.", {"decision": "corrected", "text": "It waits 30 minutes.", **row}),
    ):
        report = _report(body)
        reporter = _Reporter(_finds_nothing, _by(It=answer))
        _check(report, reporter, "question", entries)
        assert '"30 minutes"' in _why(reporter) and "[ev_0005]" not in _body(report)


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
        named = {"decision": "other_row", "entry": "ev_0005", "row": row}
        reporter = _Reporter(_finds_nothing, _by(It=named))
        _check(report, reporter, "question", entries)
        assert ("[ev_0005]" in _body(report)) is cites, body
        if not cites:
            assert 'no copied row states "three countries"' in _why(reporter)


def test_only_the_report_s_own_confidence_needs_no_row() -> None:
    body = "It gives 0.99 confidence for port 4443."
    for sure, cites in ((None, False), (0.7, False), (0.99, True)):
        report = _report(body)
        report.overall_confidence = sure
        reporter = _Reporter(_finds_nothing, _by(It={"decision": "other_row", **PORT}))
        _check(report, reporter, "question", ENTRIES)
        assert ("[ev_0002]" in _body(report)) is cites, sure


def test_what_a_new_sentence_leaves_out_is_told_by_name_and_by_number() -> None:
    names, numbers = values_gone("OpenThing reads 0x53568c 12 times.", "It reads 0x0053568c.")
    assert names == ["OpenThing"] and numbers == ["12"]


# -- the nature of a sentence ------------------------------------------------------


def test_how_sure_a_finding_is_and_what_it_is_told_apart_from_free_no_finding() -> None:
    assert not stands_by_nature("We assess with moderate confidence that it calls OpenThing.")
    assert not stands_by_nature("It resolves OpenThing by name, not through the table.")
    assert stands_by_nature("It was not found.") and stands_by_nature("Its use is unclear.")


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
    assert leads_in("The following services are stopped:")
    assert not leads_in("Two calls reach OpenThing.") and not leads_in("The file is packed.")
    # What tells an act beside its count is a finding.
    for act in (
        "These routines encrypt documents and delete the backups.",
        "Both routines encrypt documents.",
        "The two services are stopped before encryption.",
        "Two hosts were contacted.",
        "Both steps encrypt.",
    ):
        assert not leads_in(act), act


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
        (lambda text: changes(text, text + "x"), "it is not packed, and only read, "),
        (lambda text: changes(text, "It runs."), "no 0x4021 or 7 keys, and only read, "),
        (lambda text: changes("It runs.", text), "no 0x4021 or 7 keys, and only read, "),
        (lambda text: places_of("a b..." * 40, text.split()), "ab a bb "),
        (lambda text: values_gone(text, "OtherThing"), "OpenThing 0x4021 "),
        (lambda text: list_sizes("[" + "[1]," * (len(text) // 4) + "1]", ["1"], ["one"]), "abcd"),
        (lambda text: values_gone(text, text), "30 seconds and 3 files, 4 keys "),
        (lambda text: in_another_unit(text, text, text), "30 seconds and 3 files, "),
        (finds_beside, "it calls it and has no name, but runs, "),
        (only_limits, "only the unpacked one lacks it, "),
        (gives_advice, "the hosts should be isolated "),
        (lambda text: speaks_of_what_is_denied(text, text), "no task, was: created; "),
        (lambda text: whole_object('"a": 1', '{"a": 1, "b": "' + text + '"}'), "abcd"),
    ],
)
def test_the_readers_stay_linear(read: Any, piece: str) -> None:
    small, large = (piece * (size // len(piece)) for size in (60_000, 240_000))
    assert_ratio(lambda: read(small), lambda: read(large), 4 * 2.2)
