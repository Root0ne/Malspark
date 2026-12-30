"""What a statement rests on: its own citation or its record's, and nothing else.

A statement with neither is "nothing yet", whatever an entry beside it holds: the entries of its
paragraph that hold a value of it are places to look first, never its entries. Every value here
is synthetic.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import pytest

from malspark.pipeline.validation import EntryTexts
from malspark.reporting.models import (
    ConfigItem,
    FileHashes,
    MalwareReport,
    SampleIdentity,
    TechnicalAnalysis,
    TechnicalSubsection,
)
from malspark.reporting.statement_entries import (
    FOUND_NOTHING,
    ITS_CALL_FAILED,
    ITS_OBJECT,
    ITS_OWN_CALL,
    ITSELF,
    NOTHING_YET,
    Grounds,
    PlaceToLook,
    Rests,
)
from malspark.reporting.statements import statements_of
from malspark.schemas.evidence import LedgerEntry, build_entry
from tests.linear_cost import assert_ratio, assert_under


def _entry(number: int, output: Any, **fields: Any) -> LedgerEntry:
    return build_entry(
        entry_id=f"ev_{number:04d}",
        seq=number,
        agent="static",
        tool=fields.pop("tool", "some_reader"),
        args=fields.pop("args", {}),
        server=None,
        output=output if isinstance(output, str) else json.dumps(output),
        **fields,
    )


def _report(body: str, **fields: Any) -> MalwareReport:
    return MalwareReport(
        generated_at=datetime(2026, 1, 2, tzinfo=UTC),
        identity=SampleIdentity(
            hashes=FileHashes(sha256="a" * 64, md5="b" * 32, sha1="c" * 40),
            file_name="sample.bin",
            file_size_bytes=4096,
        ),
        technical_analysis=TechnicalAnalysis(
            discovery=TechnicalSubsection(
                title="Discovery", body=body, evidence_refs=["ev_0001", "ev_0002"]
            ),
            **fields,
        ),
    )


def _rests(body: str, *entries: LedgerEntry, place: str = "discovery", **fields: Any) -> Rests:
    """What the last statement of ``place`` rests on."""
    report = _report(body, **fields)
    grounds = Grounds.of(EntryTexts.from_ledger(list(entries), None))
    return grounds.rests_on([s for s in statements_of(report) if s.place == place][-1])


CALLS = {"calls": [{"name": "OpenThing", "at": "0x4021"}, {"name": "ReadThing", "at": "0x4055"}]}
READ = "It opens the store [ev_0001]. It calls OpenThing and ReadThing."
OTHER = _entry(2, {"names": ["CloseThing"]})


def test_its_own_citation_comes_first_and_its_record_s_next() -> None:
    entries = (_entry(1, CALLS), OTHER)
    assert _rests("It calls OpenThing [ev_0002].", *entries) == Rests(ITSELF, ("ev_0002",))
    row = ConfigItem(key="port", value="4443", evidence_refs=["ev_0002"])
    said = _rests("It runs.", *entries, place="configuration.1", configuration=[row])
    assert said == Rests(ITS_OBJECT, ("ev_0002",))


def test_a_section_s_list_never_settles_one_sentence() -> None:
    assert _rests("It runs.", _entry(1, CALLS), OTHER).by == NOTHING_YET


def test_an_id_the_run_never_issued_is_no_entry() -> None:
    assert _rests("It calls OpenThing [ev_9999].", _entry(1, CALLS)).by == NOTHING_YET


def _places(rests: Rests) -> list[str]:
    """The entries to look in first, held to be no entries of the statement."""
    assert (rests.by, rests.entries) == (NOTHING_YET, ())
    return [place.entry for place in rests.look_first]


def test_an_entry_beside_it_that_holds_its_values_is_a_place_to_look() -> None:
    said = _rests(READ, _entry(1, CALLS), OTHER)
    assert said == Rests(
        NOTHING_YET, look_first=(PlaceToLook("ev_0001", ("OpenThing", "ReadThing")),)
    )


@pytest.mark.parametrize(
    "sentence",
    [
        "It lacks OpenThing and ReadThing.",
        "It never calls OpenThing or ReadThing.",
        "It calls just OpenThing and ReadThing.",
        "It calls OpenThing instead of ReadThing.",
        "Он не читает OpenThing и ReadThing.",
    ],
)
@pytest.mark.parametrize(
    "answer",
    [
        CALLS,
        {"not_found": ["OpenThing", "ReadThing"], "found": ["AThing"]},
        [{"name": "OpenThing", "status": "absent"}, {"name": "ReadThing", "present": None}],
        "Not found in the file:\nOpenThing\nReadThing",
    ],
)
def test_no_entry_beside_it_is_ever_attached(sentence: str, answer: Any) -> None:
    said = _rests(f"It opens the store [ev_0001]. {sentence}", _entry(1, answer), OTHER)
    assert _places(said) == ["ev_0001"]


def test_the_entry_that_holds_most_of_it_comes_first() -> None:
    one = _entry(1, {"names": ["ReadThing", "OpenThin"]})
    body = READ.replace("[ev_0001]", "[ev_0001, ev_0002, ev_0003]")
    said = _rests(body, one, OTHER, _entry(3, CALLS))
    assert _places(said) == ["ev_0003", "ev_0001"]
    assert said.look_first[1].holds == ("ReadThing",)


def test_an_entry_in_another_paragraph_is_no_place_to_look() -> None:
    body = READ.replace("]. ", "].\n\n")
    assert _places(_rests(body, _entry(1, CALLS), OTHER)) == []


@pytest.mark.parametrize("answer", ["", "[]", "{}", {"rows": []}])
def test_an_answer_that_failed_or_is_empty_is_looked_in_last_and_says_why(answer: Any) -> None:
    body = READ.replace("[ev_0001]", "[ev_0001, ev_0003, ev_0002]")
    failed = _entry(1, CALLS, ok=False, error="it failed on OpenThing")
    said = _rests(body, failed, OTHER, _entry(3, {"names": ["ReadThing"]}))
    assert _places(said) == ["ev_0003", "ev_0001"]
    assert [place.after for place in said.look_first] == ["", ITS_CALL_FAILED]
    assert said.look_first[1].lines().startswith("ev_0001: its call failed; holds")
    # The one that answered and holds none of it is counted.
    assert said.hold_none == 1
    empty = _rests(body, _entry(1, answer), OTHER, _entry(3, {"names": ["ReadThing"]}))
    assert _places(empty) == ["ev_0003", "ev_0001"]
    assert empty.look_first[1] == PlaceToLook("ev_0001", after=FOUND_NOTHING)
    assert empty.look_first[1].lines() == "ev_0001: it found nothing"


def test_a_statement_without_a_value_may_rest_on_an_empty_answer() -> None:
    said = _rests("It ran [ev_0001, ev_0002]. It opens no store.", _entry(1, "[]"), OTHER)
    assert (_places(said), said.hold_none) == (["ev_0001"], 1)


def test_the_read_of_the_very_thing_it_speaks_of_is_a_place_to_look() -> None:
    read = _entry(1, {"text": "a listing"}, args={"at": "0x4021"})
    said = _rests("It runs [ev_0001]. The function 0x4021 waits.", read, OTHER)
    (place,) = said.look_first
    assert (place.after, place.holds, place.asked_for) == (ITS_OWN_CALL, (), ("0x4021",))
    assert place.lines() == 'ev_0001: its own call names "0x4021", so it may only repeat it'


@pytest.mark.parametrize(
    "names",
    [
        ["OpenThing", "ReadThing"],
        ["/tmp/x/a.dat", "/tmp/x/b.dat"],
        ["C:\\Things\\x\\a.dat", "C:\\Things\\x\\b.dat"],
        ["HKLM\\Software\\Thing\\Run", "HKCU\\Software\\Thing"],
    ],
)
def test_what_an_entry_s_own_call_asked_for_is_never_said_to_be_held(names: list[str]) -> None:
    body = f"It opens the store [ev_0001]. It touches `{names[0]}` and `{names[1]}`."
    rows = [{"name": "unrelated"}]
    asked = _entry(1, {"names": names, "rows": rows}, args={"names": names})
    (place,) = _rests(body, asked, OTHER).look_first
    assert (place.after, place.holds) == (ITS_OWN_CALL, ())
    assert set(place.asked_for) == set(names)
    # The same answer to a call that names neither holds them.
    (place,) = _rests(body, _entry(1, {"names": names, "rows": rows}), OTHER).look_first
    assert (place.after, set(place.holds), place.asked_for) == ("", set(names), ())


def test_a_read_of_another_detonation_than_the_statement_names_comes_last_and_says_so() -> None:
    def _read(number: int, **answer: Any) -> LedgerEntry:
        read = _entry(number, answer, tool="sandbox_processes")
        changed = {"agent": "pipeline", "source": "pack", "structured": answer}
        return read.model_copy(update=changed)

    names = ["OpenThing.exe", "ReadThing.exe"]
    own = _read(1, names=names[:1])
    later = _read(2, names=names, detonation="d2", launched_with="--full")

    def _to_look(when: str) -> list[tuple[str, str]]:
        body = f"It ran [ev_0001, ev_0002]. {when} it started OpenThing.exe and ReadThing.exe."
        return [(p.entry, p.detonation) for p in _rests(body, own, later).look_first]

    first = ("ev_0001", "the job's own detonation")
    second = ("ev_0002", "detonation d2")
    assert _to_look("In the first detonation") == [first, second]
    assert _to_look("In the job's own detonation") == [first, second]
    assert _to_look("In detonation d2") == [second, first]
    assert _to_look("In the second detonation") == [second, first]
    # It names none: the one holding more comes first.
    assert _to_look("Then") == [second, first]
    assert [p.detonation for p in _rests(READ, _entry(1, CALLS), OTHER).look_first] == [""]


def test_the_entries_left_unread_are_counted() -> None:
    ids = ", ".join(f"ev_{n:04d}" for n in range(1, 46))
    entries = [_entry(n, {**CALLS, "part": n}) for n in range(1, 46)]
    said = _rests(READ.replace("ev_0001", ids), *entries)
    assert (len(said.look_first), said.unread) == (40, 5)


def test_a_text_in_another_script_is_read() -> None:
    body = "Он читает файл [ev_0001]. Он вызывает OpenThing и ReadThing."
    assert _places(_rests(body, _entry(1, CALLS), OTHER)) == ["ev_0001"]


def test_a_text_that_looks_like_a_citation_cites_nothing() -> None:
    said = _rests('It prints "OpenThing in [ev_0001] today".', _entry(1, CALLS), OTHER)
    assert _places(said) == []


def test_no_entry_is_no_ground() -> None:
    assert _rests(READ).by == NOTHING_YET


def test_ten_thousand_sentences_cost_what_their_number_costs() -> None:
    entries = EntryTexts.from_ledger([_entry(1, CALLS), OTHER], None)

    def _all(count: int) -> Any:
        body = "It opens the store [ev_0001]. " + " ".join(
            f"It calls OpenThing and ReadThing{n}." for n in range(count)
        )
        report = _report(body)
        statements = statements_of(report)

        def _read() -> None:
            grounds = Grounds.of(entries)
            for statement in statements:
                grounds.rests_on(statement)

        return _read

    assert_ratio(_all(2_500), _all(10_000), limit=9)


def test_an_entry_of_thirty_megabytes_is_read_in_seconds() -> None:
    rows = [{"name": f"Thing{n}", "note": "x" * 280} for n in range(100_000)]
    entry = _entry(1, {**CALLS, "rows": rows})
    report = _report(READ)
    entries = EntryTexts.from_ledger([entry, OTHER], None)
    statement = [s for s in statements_of(report) if s.place == "discovery"][-1]
    assert _places(Grounds.of(entries).rests_on(statement)) == ["ev_0001"]
    assert_under(lambda: Grounds.of(entries).rests_on(statement), 20)
