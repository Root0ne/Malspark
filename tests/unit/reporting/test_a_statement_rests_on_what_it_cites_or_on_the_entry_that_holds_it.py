"""What a statement rests on: its own citation, its record's, else an entry beside it that holds it.

An entry its paragraph cites settles a statement only where it holds every value the statement
writes and the values pick that entry out; everything else is "nothing yet". Every value here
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
    ITS_OBJECT,
    ITS_PARAGRAPH,
    ITSELF,
    NOTHING_YET,
    Grounds,
    Rests,
)
from malspark.reporting.statements import statements_of
from malspark.schemas.evidence import LedgerEntry, build_entry
from tests.linear_cost import assert_ratio, assert_under

SIZE = 48213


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
            file_size_bytes=SIZE,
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
    grounds = Grounds.of(EntryTexts.from_ledger(list(entries), None), report)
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


def test_the_entry_beside_it_that_holds_every_value_settles_it() -> None:
    said = _rests(READ, _entry(1, CALLS), OTHER)
    assert (said.by, said.entries, said.values) == (
        ITS_PARAGRAPH,
        ("ev_0001",),
        ("OpenThing", "ReadThing"),
    )


def test_a_count_is_named_as_not_asked() -> None:
    said = _rests(
        READ.replace("calls Open", "makes 12 calls, OpenThing among them, to Open"),
        _entry(1, CALLS),
    )
    assert (said.by, said.not_asked) == (ITS_PARAGRAPH, ("12",))


@pytest.mark.parametrize(
    "sentence",
    [
        # One value, or a value the entry lacks.
        "It calls OpenThing.",
        "It calls OpenThing, ReadThing and SendThing.",
        # A value inside a longer name is not held.
        "It calls OpenThin and ReadThin.",
        # A denial, and a claim that there is no other.
        "It never calls OpenThing or ReadThing.",
        "It calls only OpenThing and ReadThing.",
        # Addresses alone, short numbers, words in capitals and the file's own size.
        "It works at 0x4021 and 0x4055.",
        "It makes 12 of 40 calls to OpenThing.",
        "It uses DNS and TLS.",
        f"It is sample.bin of {SIZE} bytes with OpenThing.",
    ],
)
def test_what_does_not_pick_the_entry_out_settles_nothing(sentence: str) -> None:
    entry = _entry(1, {**CALLS, "about": f"12 of 40, DNS, TLS, sample.bin, {SIZE}"})
    assert _rests(f"It opens the store [ev_0001]. {sentence}", entry, OTHER).by == NOTHING_YET


def test_an_entry_in_another_paragraph_is_not_beside_it() -> None:
    body = READ.replace("]. ", "].\n\n")
    assert _rests(body, _entry(1, CALLS), OTHER).by == NOTHING_YET


def test_an_entry_that_failed_or_only_echoes_its_call_settles_nothing() -> None:
    failed = _entry(1, CALLS, ok=False, error="it failed on OpenThing and ReadThing")
    assert _rests(READ, failed, OTHER).by == NOTHING_YET
    args = {"names": ["OpenThing", "ReadThing"]}
    asked = _entry(1, {"query": args["names"], "rows": ["none of them"]}, args=args)
    assert _rests(READ, asked, OTHER).by == NOTHING_YET


def test_an_entry_saying_the_value_is_not_there_settles_nothing() -> None:
    rows = [{"name": "OpenThing", "found": False}, {"name": "ReadThing", "found": True}]
    assert _rests(READ, _entry(1, {"rows": rows}), OTHER).by == NOTHING_YET
    rows[0]["found"] = True
    assert _rests(READ, _entry(1, {"rows": rows}), OTHER).by == ITS_PARAGRAPH


def test_a_table_joined_out_of_other_entries_settles_nothing() -> None:
    joined = _entry(1, CALLS, args={"joined": ["ev_0002 some_reader"]})
    assert _rests(READ, joined, OTHER).by == NOTHING_YET


def test_two_values_many_answers_hold_together_settle_nothing() -> None:
    more = [_entry(n, {**CALLS, "part": n}) for n in range(3, 7)]
    noise = [_entry(n, {"part": n}) for n in range(7, 30)]
    assert _rests(READ, _entry(1, CALLS), OTHER, *more, *noise).by == NOTHING_YET
    assert _rests(READ, _entry(1, CALLS), OTHER, *noise).by == ITS_PARAGRAPH


def test_a_launch_the_platform_made_tells_nothing_of_the_sample() -> None:
    entry = _entry(1, {"launched_with": "--alpha_mode --beta_mode", "rows": [1]})
    body = "It ran [ev_0001]. It takes --alpha_mode and --beta_mode."
    assert _rests(body, entry, OTHER).by == NOTHING_YET


def test_two_entries_with_the_same_text_are_both_named() -> None:
    twin = _entry(2, CALLS)
    said = _rests(READ.replace("[ev_0001]", "[ev_0001, ev_0002]"), _entry(1, CALLS), twin)
    assert (said.by, said.entries) == (ITS_PARAGRAPH, ("ev_0001", "ev_0002"))


def test_a_text_in_another_script_is_read() -> None:
    body = "Он читает файл [ev_0001]. Он вызывает OpenThing и ReadThing."
    assert _rests(body, _entry(1, CALLS), OTHER).by == ITS_PARAGRAPH


def test_a_text_that_looks_like_a_citation_cites_nothing() -> None:
    said = _rests('It prints "seen in [ev_0001] today".', _entry(1, CALLS), OTHER)
    assert said.by == NOTHING_YET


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
            grounds = Grounds.of(entries, report)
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
    assert Grounds.of(entries, report).rests_on(statement).by == ITS_PARAGRAPH
    assert_under(lambda: Grounds.of(entries, report).rests_on(statement), 20)
