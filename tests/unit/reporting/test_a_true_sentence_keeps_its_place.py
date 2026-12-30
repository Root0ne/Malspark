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
from malspark.reporting import statement_questions
from malspark.reporting.absence_answers import carries_negation
from malspark.reporting.models import ConfigItem, KeyFinding, SeverityAssessment
from malspark.reporting.renderers.bundle import render_products
from malspark.reporting.statement_nature import (
    affirms,
    denies_more,
    finds_beside,
    found_in,
    gives_advice,
    leads_in,
    only_limits,
    stands_by_nature,
)
from malspark.reporting.statement_questions import (
    PAIR_PROMPT,
    READER_PROMPT,
    finds_more_than,
    speaks_of_what_is_denied,
)
from malspark.reporting.statement_reading import list_sizes, whole_object
from malspark.reporting.statement_round import _not_shared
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


def test_a_value_no_entry_holds_goes_where_a_reader_takes_the_new_wording() -> None:
    cut = {"decision": "cut", "text": "It calls OpenThing.", **OPENS}
    report, done, _ = _asked("It calls OpenThing for other.exe.", cut)
    assert _body(report) == "It calls OpenThing [ev_0001]."
    assert _codes(done) == ["statement.changed"]


def test_a_name_or_a_long_number_gives_way_to_another_a_copied_row_states() -> None:
    entries = (*ENTRIES, _entry(5, {"helpers": 912, "seen": 734}))
    counted = {"entry": "ev_0005", "row": '"helpers": 912'}
    for body, text, row, lost in (
        ("It starts 734 helpers.", "It starts 912 helpers.", counted, ""),
        ("It starts 734 helpers.", "It starts helpers.", counted, "734"),
        ("It starts 734 helpers.", "It starts worker.exe.", WORKER, "734"),
        ("It starts helper.exe.", "It starts worker.exe.", WORKER, ""),
        ("It starts helper.exe and OpenThing.", "It starts worker.exe.", WORKER, "OpenThing"),
        # Too short to be looked for in an entry: a reader of both is asked.
        ("It starts seven helpers.", "It starts worker.exe.", WORKER, ""),
    ):
        report = _report(body)
        wrote = {"decision": "corrected", "text": text, **row}
        reporter = _Reporter(_finds_nothing, _by(It=wrote))
        done = _check(report, reporter, "question", entries)
        if lost:
            assert "the new text leaves out" in _why(reporter) and lost in _why(reporter)
            assert reporter.calls("statement choice") == []
        else:
            assert _codes(done) == ["statement.changed"] and len(reporter.asked) == 2


def test_a_new_sentence_states_no_value_its_rows_do_not_hold_an_old_one_among_them() -> None:
    wrote = {"decision": "corrected", "text": "It starts gone.exe by OpenThing.", **OPENS}
    _report_, _done, reporter = _asked("It stops gone.exe by OpenThing.", wrote)
    assert _why(reporter).startswith('the new text states "gone.exe", which ev_0001 does not show')
    few = {"decision": "corrected", "text": "It starts 7 helpers by OpenThing.", **OPENS}
    _report_, _done, reporter = _asked("It starts helpers by OpenThing.", few)
    assert "which ev_0001 does not show" in _why(reporter)
    # What the statement cited holds its values, too.
    report = _report("It stops worker.exe by OpenThing [ev_0003].")
    wrote = {"decision": "corrected", "text": "It starts worker.exe by OpenThing.", **OPENS}
    read = _by(It={"answer": "otherwise", **WORKER})
    _check(report, _Reporter(read, _by(It=wrote)), "reading", ENTRIES)
    assert _body(report) == "It starts worker.exe by OpenThing [ev_0003, ev_0001]."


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


def test_a_reader_of_both_wordings_sees_the_whole_object_of_each_row_and_not_which_is_new() -> None:
    _report_, _done, reporter = _asked(DENIES, TURNED)
    (pair,) = reporter.calls("statement choice")
    assert '\\"started_by\\": \\"worker.exe\\"' in pair
    assert "Judge by the whole object shown of ev_0003" in pair
    assert reporter.calls("statement reading") == []
    unit = pair.split("THE UNITS")[1]
    assert sorted(re.findall(r"^WORDING [12]: \"(.*)\"$", unit, re.MULTILINE)) == sorted(
        [DENIES, TURNED["text"]]
    )
    for told in ("SENTENCE:", "writer", "new ", "THE CHECK", "because"):
        assert told not in unit
    # The same sentence is shown in the same order again, and not every new one second.
    again = _asked(DENIES, TURNED)[2].calls("statement choice")[0]
    assert again == pair
    firsts = set()
    for n in range(12):
        old, new = f"It starts no helper by Thing{n}.", "It starts helper.exe by worker.exe."
        asked = _asked(old, {**TURNED, "text": new})[2].calls("statement choice")
        firsts.add(asked[0].index(old) < asked[0].index(f'{new}"\n'))
    assert firsts == {True, False}


def test_the_rows_nearest_to_what_two_wordings_do_not_share_are_shown() -> None:
    filler = {"rows": [{"name": f"Item{n}", "note": "starts by worker.exe"} for n in range(300)]}
    entries = (*ENTRIES, _entry(5, filler), _entry(6, {"service": "the spooler of the printer"}))
    report = _report("It starts worker.exe.")
    new = {"decision": "corrected", "text": "It starts worker.exe with a printer.", **WORKER}
    reporter = _Reporter(None, _by(It=new))
    _check(report, reporter, "question", entries)
    assert "the spooler of the printer" not in reporter.calls("statement question")[0]
    assert "the spooler of the printer" in reporter.calls("statement choice")[0]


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


ENDS_UNSETTLED = "statement.not_settled"
MISCOPIED = {"answer": "holds", "entry": "ev_0001", "row": "no such row is here"}
NO_WORDS = {"answer": "not_in_entry", "words": "other words"}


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
        ([NO_WORDS], "broke a rule of the check"),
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
    # A miscopied row, as each of the two questions asks for it.
    pair = {"answer": "new", "entry": "ev_0001", "row": "no such row is here"}
    left = [pair if one in (MISCOPIED, NO_WORDS) else one for one in answers]
    left = left if before == "turned" else list(answers)
    reads = "statement choice" if before == "turned" else "statement reading"

    class _Ends(_Reporter):
        async def ask(self, turns: list[Any], *, call: str, what: str) -> Any:
            end = left[0] if call == reads else None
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
            self.scripts[call] = self.choose = lambda *_: None if isinstance(end, str) else end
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


HELPER = {"entry": "ev_0003", "row": '"pid": 91, "name": "helper.exe"'}
FILES = {"entry": "ev_0007", "row": '"files": 3'}
MATCH = {"entry": "ev_0008", "row": '"name": "Scheduled Task"'}
WITH_COUNTS = (
    *WITH_A_TASK,
    _entry(7, {"files": 3, "keys": 9}),
    _entry(8, {"techniques": [{"name": "Scheduled Task", "score": 40}]}),
)
STANDS, UNCITED, GOES = "stands", "stands, with no entry named for it", "goes"


def _none(words: str) -> dict[str, Any]:
    return {"answer": "not_in_entry", "words": words}


def _new(text: str, *rows: dict[str, str], cut: bool = False) -> dict[str, Any]:
    return {"decision": "cut" if cut else "corrected", "text": text, "evidence": list(rows)}


def _uncited(report: Any) -> str:
    return re.sub(r" \[ev_[^\]]*\]", "", _body(report))


# A sentence with the new one its writer gives, and whether the first one stands where a reader
# finds no row for either. A right answer and a wrong one are to be had for each: the first
# comment of a group says what was made of such a pair when code put parts together.
REWRITES = (
    # A denial cut away, turned, or half turned.
    ("It has no persistence and calls OpenThing.", _new("It calls OpenThing.", OPENS), False),
    (
        "It has no helper and creates no scheduled task.",
        _new("It has helper.exe and creates a scheduled task.", HELPER, CREATED),
        True,
    ),
    ("It found no gone.exe or lost.exe.", _new("It found worker.exe.", WORKER), True),
    (
        "No service, scheduled task or run key was created.",
        _new("A scheduled task was created, but no service or run key.", MATCH),
        True,
    ),
    (
        "It starts neither helper.exe nor gone.exe.",
        _new("It starts helper.exe but not gone.exe.", HELPER, HELPER),
        True,
    ),
    # A word that limits or doubts and goes, or comes.
    ("It hardly starts worker.exe.", _new("It starts worker.exe.", WORKER, cut=True), False),
    ("It starts worker.exe if run twice.", _new("It starts worker.exe.", WORKER, cut=True), False),
    ("It can start worker.exe.", _new("It starts worker.exe.", WORKER), False),
    ("It calls OpenThing and GoneThing.", _new("It only calls OpenThing.", OPENS), False),
    ("The write was blocked at worker.exe.", _new("It was made at worker.exe.", WORKER), False),
    # Parts that go: a short number, the last item of a list, a purpose, a bracket.
    ("It writes 3 files and 7 keys.", _new("It writes 3 files.", FILES, cut=True), False),
    (
        "It calls OpenThing, starts worker.exe, and steals passwords.",
        _new("It calls OpenThing and starts worker.exe.", OPENS, WORKER, cut=True),
        False,
    ),
    ("It uses OpenThing to steal passwords.", _new("It calls OpenThing.", OPENS), False),
    ("It hides worker.exe (a stealer).", _new("It hides worker.exe.", WORKER, cut=True), False),
    ("It both starts worker.exe and steals.", _new("It starts worker.exe.", WORKER), False),
    # Words that come and that no row says, and a finding that goes unsaid.
    (
        "It injects code into worker.exe.",
        _new("It starts worker.exe, which steals passwords.", WORKER),
        False,
    ),
    ("It encrypts documents and uses port 80.", _new("It listens on port 4443.", PORT), False),
)
CHOICES = ("new", "old", "both", "open", "neither", "a miscopied row", "nothing", "another word")


@pytest.mark.parametrize("first", [True, False])
@pytest.mark.parametrize("mode", ["question", "reading"])
@pytest.mark.parametrize(("old", "wrote", "denies"), REWRITES)
def test_a_new_sentence_is_written_whole_or_not_at_all_as_a_reader_of_both_says(
    old: str,
    wrote: dict[str, Any],
    denies: bool,
    mode: str,
    first: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(statement_questions, "_first_by_chance", lambda _one: first)
    row = wrote["evidence"][0]
    for choice in CHOICES:
        said: dict[str, Any] | None = {"answer": choice, **row}
        if choice in ("open", "neither"):
            said = {"answer": choice}
        if choice == "a miscopied row":
            said = {"answer": "new", "entry": "ev_0003", "row": "no such row is here"}
        if choice == "nothing":
            said = None
        report = _report(old)
        read = lambda *_: {"answer": "otherwise", **PORT}  # noqa: E731
        reporter = _Reporter(read, lambda *_: wrote, lambda *_, said=said: said)
        done = _check(report, reporter, mode, WITH_COUNTS)
        pair = reporter.calls("statement choice")[0]
        assert (f'WORDING 1: "{wrote["text"]}"' in pair) is first
        body, (code,) = _uncited(report), _codes(done)
        if choice == "new":
            assert (body, code) == (wrote["text"], "statement.changed")
        elif choice in ("old", "both"):
            # A denial or a text its check refuses the row's entry for does not cite it.
            assert body == old and (code != ENDS_UNSETTLED or "does not cite" in _message(done))
        elif choice == "open":
            # An answer: it is asked once, and nothing is missing.
            assert (_body(report), code) == (old, ENDS_UNSETTLED) and not done.degradations
            assert "the rows do not tell which of two wordings is right" in _message(done)
            assert len(reporter.calls("statement choice")) == 1
        elif choice == "neither":
            ends = (old, "statement.kept") if denies else ("", "statement.left_out")
            assert (body, code) == ends
        else:
            assert (_body(report), code) == (old, ENDS_UNSETTLED)
            assert len(reporter.calls("statement choice")) == 2
            assert "got no answer from a reader on 1 statements" in done.degradations[0]


def test_a_denial_that_comes_new_is_not_written_on_a_row_of_the_very_thing() -> None:
    done_ = "A scheduled task was created at logon."
    searched = {"entry": "ev_0002", "row": '"hosts": []'}
    signed = {"signature_status": "unsigned", "signed": True, "autostart": "disabled"}
    entries = (*WITH_A_TASK, _entry(9, signed))
    status = {"entry": "ev_0009", "row": '"signature_status": "unsigned"'}
    is_signed = {"entry": "ev_0009", "row": '"signed": true'}
    started = {"entry": "ev_0009", "row": '"autostart": "disabled"'}
    for old, new, row, written in (
        (done_, NO_TASK, CREATED, False),
        ("The file is signed.", "The file is not signed.", is_signed, False),
        # The row may tell the absence in words of its own, or be the nearest there is.
        ("The file is signed.", "The file is not signed.", status, True),
        ("The service starts by itself.", "The service does not start by itself.", started, True),
        ("It reads three hosts.", "It reads no hosts.", searched, True),
        # What the first wording denies, too, is no change.
        (f"{NO_TASK[:-1]}, and it stops the printer.", NO_TASK, PORT, True),
    ):
        report = _report(old)
        reporter = _Reporter(
            lambda *_: _none("stops the printer"),
            lambda *_, new=new, row=row: _new(new, row),
            lambda *_, row=row: {"answer": "new", **row},
        )
        done = _check(report, reporter, "question", entries)
        assert _uncited(report) == (new if written else old), (old, new)
        if not written:
            assert _codes(done) == [ENDS_UNSETTLED] and done.degradations
            again = reporter.calls("statement choice")[1]
            assert "the row shows the very thing that this wording denies" in again


def test_each_statement_of_a_request_is_read_in_the_order_it_was_shown_in(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    count = 12
    entries = (*ENTRIES, _entry(5, {"rows": [f"helper{n}.exe" for n in range(count)]}))
    wrote = {
        f"helper{n}.exe": f"It starts helper{n}.exe early, by worker.exe." for n in range(count)
    }
    rows = {name: {"entry": "ev_0005", "row": f'"{name}"'} for name in wrote}

    def _name(sentence: str) -> str:
        found = re.search(r"helper\d+\.exe", sentence)
        assert found is not None
        return found.group()

    def _takes_new(name: str) -> bool:
        return int(re.sub(r"\D", "", name)) % 3 == 0

    def _run(split: bool) -> None:
        tried: dict[str, int] = {}

        def _choose(old: str, _text: str) -> dict[str, Any]:
            name = _name(old)
            tried[name] = tried.get(name, 0) + 1
            if name == "helper4.exe" and tried[name] == 1:
                return {"answer": "perhaps"}
            return {"answer": "new" if _takes_new(name) else "old", **rows[name]}

        report = _report(" ".join(f"It starts {name} by worker.exe." for name in wrote))
        write = lambda sentence, _text: _new(  # noqa: E731
            wrote[_name(sentence)], rows[_name(sentence)], WORKER
        )
        reporter = _Reporter(None, write, _choose)
        done = _check(report, reporter, "question", entries)
        expected = (
            wrote[name] if _takes_new(name) else f"It starts {name} by worker.exe."
            for name in wrote
        )
        assert _uncited(report) == " ".join(expected) and not done.degradations
        pairs = reporter.calls("statement choice")
        assert tried == {name: 1 + (name == "helper4.exe") for name in wrote}
        firsts = [" early," in one for one in re.findall(r'WORDING 1: "(.*)"\n', pairs[0])]
        # One request holds both orders; the refused answer alone is asked again.
        assert split or (set(firsts) == {True, False} and len(pairs) == 2)
        assert not split or len(pairs) == count + 1
        assert pairs[-1].count("WORDING 1:") == 1 and "helper4.exe" in pairs[-1]

    _run(split=False)

    def _apart(self: Any, units: Any, _prompt: int, _by_section: bool) -> list[Any]:
        requests = []
        for unit in units:
            requests.append(statement_questions.Request(self.calls))
            requests[-1].add(unit)
        return requests

    monkeypatch.setattr("malspark.reporting.statement_round._Round._packed", _apart)
    _run(split=True)


def test_the_first_wording_cites_the_row_a_reader_copied_for_it() -> None:
    old = "It calls OpenThing to steal passwords."
    report = _report(old)
    takes = {"answer": "both", **OPENS}
    wrote = _new("It uses OpenThing.", OPENS)
    done = _check(report, _Reporter(None, _by(It=wrote), lambda *_: takes), "question", ENTRIES)
    assert _body(report) == "It calls OpenThing to steal passwords [ev_0001]."
    assert "now cites ev_0001, as named by a reader of both wordings" in _message(done)
    # A row that shows the very thing denied is not cited for the denial.
    report = _report(NO_TASK)
    wrote = _new("A scheduled task was created at logon.", CREATED)
    reporter = _Reporter(None, lambda *_: wrote, lambda *_: {"answer": "old", **CREATED})
    done = _check(report, reporter, "question", WITH_A_TASK)
    assert _body(report) == NO_TASK and _codes(done) == ["statement.kept"]


STEALS = "It starts worker.exe and steals passwords."
LESS = _new("It starts worker.exe.", WORKER, cut=True)
OUT = {"decision": "withdrawn"}
NOWHERE = {"decision": "other_row", "entry": "ev_0003", "row": "no such row is here"}


@pytest.mark.parametrize("mode", ["question", "reading"])
@pytest.mark.parametrize(
    ("old", "answers", "words", "choice", "end", "asked"),
    [
        # Its writer is asked once more, for a wording without the part.
        (STEALS, [OUT, LESS], "steals passwords", "new", LESS["text"], 2),
        (STEALS, [OUT, LESS], "steals passwords", "old", UNCITED, 2),
        (STEALS, [OUT, LESS], "steals passwords", "both", UNCITED, 2),
        (STEALS, [OUT, LESS], "steals passwords", "open", UNCITED, 2),
        (STEALS, [OUT, LESS], "steals passwords", "neither", UNCITED, 2),
        (STEALS, [OUT, LESS], "steals passwords", "another word", STANDS, 2),
        # It gives none, or one that does not hold, or was asked twice.
        (STEALS, [OUT, OUT], "steals passwords", "new", STANDS, 2),
        (STEALS, [OUT, {**LESS, **NOWHERE, "evidence": []}], "steals passwords", "new", STANDS, 2),
        (STEALS, [NOWHERE, NOWHERE], "and steals passwords", "new", STANDS, 2),
        (STEALS, [NOWHERE, OUT], "steals passwords", "new", STANDS, 2),
        # Lets it stand, and is told the words with its second question.
        (STEALS, [{"decision": "stands"}, LESS], "steals passwords", "new", LESS["text"], 2),
        # A name of the part an entry holds goes with the part.
        (
            "It calls OpenThing and injects code into worker.exe.",
            [OUT, _new("It calls OpenThing.", OPENS, cut=True)],
            "and injects code into worker.exe",
            "new",
            "It calls OpenThing.",
            2,
        ),
        # What is left names a thing no entry holds: it was found nowhere, either.
        ("It starts gone.exe and steals passwords.", [OUT], "steals passwords", "new", GOES, 1),
        (
            "It starts worker.exe by gone.exe and steals passwords.",
            [OUT, OUT],
            "steals passwords",
            "new",
            GOES,
            2,
        ),
        # What is left is a finding however its verb is written.
        (
            "The loader wrote worker.exe silently.",
            [OUT, _new("The loader wrote worker.exe.", WORKER, cut=True)],
            "silently",
            "new",
            "The loader wrote worker.exe.",
            2,
        ),
        ("The loaders start worker.exe silently.", [OUT, OUT], "silently", "new", UNCITED, 2),
        # The run holds what is left in another form, in a call, or as two names in one.
        *(
            (f"It {does} and steals passwords.", [OUT, OUT], "steals passwords", "new", UNCITED, 2)
            for does in (
                "starts an OpenThing-based loader",
                "reads a.bin",
                "calls OpenThing/ReadThing",
            )
        ),
        (
            "It calls OpenThing/CloseThing and steals passwords.",
            [OUT],
            "steals passwords",
            "new",
            GOES,
            1,
        ),
        # Two answers of a reader that do not agree carry nothing.
        (
            "It starts gone.exe and steals passwords.",
            [{"decision": "stands"}, _new("It starts worker.exe.", WORKER)],
            "steals passwords",
            "both",
            UNCITED,
            2,
        ),
        # No row for any of it, or for all that is said of its subject.
        (STEALS, [OUT, LESS], STEALS, "new", GOES, 1),
        ("The dropped loader steals passwords.", [OUT], "steals passwords", "new", GOES, 1),
        ("It injects code into worker.exe.", [OUT], "injects code into", "new", GOES, 1),
        # What denies or limits has no row by its nature.
        ("It starts worker.exe, the only one.", [OUT], "the only one", "new", STANDS, 1),
    ],
)
def test_a_part_without_a_row_is_taken_out_by_its_writer_or_not_at_all(
    mode: str,
    old: str,
    answers: list[dict[str, Any]],
    words: str,
    choice: str,
    end: str,
    asked: int,
) -> None:
    report, left = _report(old), [dict(one) for one in answers]
    reporter = _Reporter(
        lambda *_: _none(words),
        lambda *_: left.pop(0),
        lambda *_: {"answer": choice, **(OPENS if "OpenThing" in old else WORKER)},
    )
    done = _check(report, reporter, mode, ENTRIES)
    assert _uncited(report) == {STANDS: old, UNCITED: old, GOES: ""}.get(end, end)
    if end == UNCITED:
        assert _body(report) == old and _codes(done) == [ENDS_UNSETTLED]
        assert not done.degradations
    questions = reporter.calls("statement question")
    assert len(questions) == asked
    if asked == 2 and answers[0] is OUT:
        assert f'THE CHECK SAYS: no row found for: "{words}"; the check does not' in questions[1]


def test_a_text_without_a_part_is_asked_for_once_a_section_and_only_where_findings_are_fed_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    body = " ".join(f"It starts worker.exe {n} times and steals passwords." for n in range(2, 8))
    for fed, requests in ((True, 2), (False, 1)):
        monkeypatch.setattr("malspark.reporting.statement_round.feeds_back", lambda fed=fed: fed)
        report = _report(body)
        reporter = _Reporter(lambda *_: _none("steals passwords"), lambda *_: OUT)
        done = _check(report, reporter, "question", ENTRIES)
        assert _body(report) == body and set(_codes(done)) == {ENDS_UNSETTLED}
        assert len(reporter.calls("statement question")) == requests


def test_what_is_left_beside_words_without_a_row_is_a_finding_or_their_subject() -> None:
    for sentence, words, finds in (
        (STEALS, "steals passwords", True),
        ("It uses OpenThing to steal passwords.", "to steal passwords", True),
        ("Both routines call OpenThing and steal passwords.", "steal passwords", True),
        ("Both routines call OpenThing and steal passwords.", "call OpenThing and", True),
        ("It listens on 4443 with a stolen key.", "with a stolen key", True),
        ("The dropped loader steals passwords.", "steals passwords", False),
        ("The routine at 0x40 returns 7 when the byte is set.", "returns 7", False),
        ("The write was blocked at worker.exe.", "was blocked", False),
        ("It starts worker.exe.", "It starts worker.exe", False),
        ("It has no window and steals passwords.", "steals passwords", False),
        ("The loader wrote worker.exe silently.", "silently", True),
        ("The sample sent the key encoded.", "encoded", True),
        ("The loaders start worker.exe silently.", "silently", True),
        ("The loader at worker.exe stole passwords.", "stole passwords", False),
        ("It starts gone.exe and steals passwords.", "steals passwords", False),
        ("It starts gone.exe by worker.exe and steals.", "and steals", False),
        ("It starts 3 helpers and steals passwords.", "steals passwords", True),
        # What is left names something, and tells nothing of it.
        ("Credential theft through OpenThing and CloseThing.", "Credential theft", False),
        ("Keylogger inside worker.exe and helper.exe.", "Keylogger", False),
        ("The sample spread worker.exe.", "spread", False),
    ):
        held = lambda value: "gone" not in value  # noqa: E731
        assert finds_more_than(words, sentence, held) is finds, (sentence, words)
    mixed = "It starts gone.exe by worker.exe and steals."
    assert finds_more_than("and steals", mixed, held, every=False)


def test_the_question_of_two_wordings_says_what_shows_a_thing_as_the_reading_does() -> None:
    assert "does not show the thing itself" in PAIR_PROMPT
    assert "or leaves out something they bear out" in PAIR_PROMPT
    for prompt in (PAIR_PROMPT, READER_PROMPT):
        assert "unless a row speaks against it" in prompt
    for answer in ('"1" or "2"', '"both"', '"open"', '"neither"'):
        assert PAIR_PROMPT.count(f"\n- {answer}: ") == 1
    assert "no proof that a thing is absent" in PAIR_PROMPT
    assert len(PAIR_PROMPT) < 0.6 * len(READER_PROMPT)


def test_a_denial_whose_reader_gives_no_answer_stays() -> None:
    report = _report(DENIES)
    reporter = _Reporter(None, _by(It=TURNED), lambda *_: None)
    done = _check(report, reporter, "question", ENTRIES)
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
        assert (not_held(f"The file {said} runs.", "", texts, forms=True) == []) is held, said
        assert not_held(f"The file {said} runs.", "", texts) != []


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
    assert found_in("It starts a.exe but not b.exe.") == "It starts a.exe."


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


def _numbered(text: str) -> str:
    """``text`` with another number at each of its words."""
    return " ".join(f"{word}{n}" for n, word in enumerate(text.split()))


# -- cost --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("read", "piece"),
    [
        (addresses_in, "0053568c 0x4021 "),
        (found_in, "a file, not a program, with no name, "),
        (leads_in, "these two groups of OpenThing "),
        (lambda text: finds_more_than("reads files", text), "it reads files and calls OpenThing, "),
        (lambda text: values_gone(text, "OtherThing"), "OpenThing 0x4021 "),
        (lambda text: list_sizes("[" + "[1]," * (len(text) // 4) + "1]", ["1"], ["one"]), "abcd"),
        (lambda text: values_gone(text, text), "30 seconds and 3 files, 4 keys "),
        (lambda text: in_another_unit(text, text, text), "30 seconds and 3 files, "),
        (finds_beside, "it calls it and has no name, but runs, "),
        (only_limits, "only the unpacked one lacks it, "),
        (lambda text: denies_more(text, text), "it opens a file, reads no name, "),
        (lambda text: _not_shared(_numbered(text), _numbered(text)[1:]), "a word "),
        (lambda text: not_held("1234...cdef", "", [text], forms=True), "1234567 "),
        (gives_advice, "the hosts should be isolated "),
        (lambda text: speaks_of_what_is_denied(text, text), "no task, was: created; "),
        (lambda text: whole_object('"a": 1', '{"a": 1, "b": "' + text + '"}'), "abcd"),
    ],
)
def test_the_readers_stay_linear(read: Any, piece: str) -> None:
    small, large = (piece * (size // len(piece)) for size in (60_000, 240_000))
    assert_ratio(lambda: read(small), lambda: read(large), 4 * 2.2)
