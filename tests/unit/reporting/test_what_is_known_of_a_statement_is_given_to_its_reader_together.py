"""What a caller asks of the statement modules: one statement with all that is known of it,
several with each piece of the record once, and whether a copied row was shown.

Every value here is synthetic.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.pipeline.events import remember_secret_values
from malspark.pipeline.validation import EntryTexts
from malspark.reporting.models import ClaimInForceRow
from malspark.reporting.statement_reading import (
    Reader,
    Reading,
    Together,
    platform_says,
    row_stands,
)
from malspark.reporting.statement_rows import WHOLE_CHARS
from malspark.reporting.statements import RECORD, SECTION, Statement
from malspark.schemas.evidence import LedgerEntry, build_entry
from tests.linear_cost import assert_ratio


@pytest.fixture(autouse=True)
def _as_a_job_shows_its_rows() -> None:
    """A row keeps its words where a job has registered what it masks."""
    remember_secret_values([])


def _entry(number: int, output: Any, **fields: Any) -> LedgerEntry:
    return build_entry(
        entry_id=f"ev_{number:04d}",
        seq=number,
        agent="static",
        tool="some_reader",
        args=fields.pop("args", {}),
        server=None,
        output=output if isinstance(output, str) else json.dumps(output, ensure_ascii=False),
        **fields,
    )


def _statement(text: str, *cites: str, **fields: Any) -> Statement:
    kind = fields.pop("kind", SECTION)
    return Statement("discovery", 1, 0, len(text), text, kind, "Discovery", cites=cites, **fields)


def _reader(*entries: LedgerEntry, claims: Any = ()) -> Reader:
    return Reader.of(EntryTexts.from_ledger(list(entries), None), claims)


def _claim(text: str, ref: str = "") -> ClaimInForceRow:
    return ClaimInForceRow(agent="static", claim_number=1, claim=text, evidence_ref=ref)


def _listing(count: int) -> dict[str, Any]:
    return {"rows": [{"name": f"Thing{n}", "note": "n" * 80} for n in range(count)]}


# -- one statement ---------------------------------------------------------------


def test_the_text_names_each_part_of_what_is_known() -> None:
    reader = _reader(_entry(1, {"names": ["OpenThing"]}), _entry(2, "", ok=False, error="gone"))
    said = _statement(
        "It calls OpenThing.",
        before='It opens "the store" [ev_0001].',
        of_paragraph=("ev_0001", "ev_0002"),
    )
    known = reader.of_statement(said)
    assert (known.rests.by, known.rests.entries) == ("nothing yet", ())
    assert known.asks().split("\n") == [
        'STATEMENT: "It calls OpenThing."',
        'The sentence before it: "It opens \\"the store\\" [ev_0001]."',
        'Its section: "Discovery"',
        "It cites: nothing",
        "Its paragraph cites: ev_0001, ev_0002",
        "Places to look first, none of them a proof of the statement:",
        '- ev_0001: holds "OpenThing"',
        "- ev_0002: its call failed",
    ]
    assert known.text() == f"{known.asks()}\n{known.rows.text()}"
    assert "ENTRY ev_0001 (named by its paragraph), whole:" in known.text()


def test_a_cell_is_asked_about_with_its_label_and_its_record_s_entries() -> None:
    said = _statement("4443", kind=RECORD, subject="port", of_record=("ev_0001",))
    asks = _reader(_entry(1, {"port": 4443})).of_statement(said).asks()
    assert 'STATEMENT: "port: 4443"' in asks
    assert "The record it stands in lists: ev_0001" in asks and "look first" not in asks


def test_a_statement_cannot_end_the_line_it_stands_in() -> None:
    asks = _reader().of_statement(_statement('It "runs"\nIt cites: ev_0001')).asks()
    assert len(asks.split("\n")) == 4 and "\nIt cites: nothing" in asks


# -- several statements ----------------------------------------------------------


def _all(reader: Reader, *said: Statement) -> tuple[Together, list[Reading]]:
    """The statements added one by one, the size held to the text at every step."""
    together, readings = Together(), [reader.of_statement(one) for one in said]
    for reading in readings:
        would = together.size + together.adds(reading)
        together.add(reading)
        assert together.size == would == len(together.text())
    return together, readings


def test_a_piece_two_statements_share_is_given_once() -> None:
    claims = [_claim("Thing7 is opened.", "ev_0002")]
    reader = _reader(_entry(1, _listing(400)), _entry(2, {"name": "Thing7"}), claims=claims)
    together, readings = _all(
        reader,
        _statement("It opens Thing307.", "ev_0001"),
        _statement("Thing7 is opened by Thing308.", "ev_0001"),
        _statement("It waits for Thing9."),
    )
    pieces = together.pieces()
    assert len(pieces) == len(set(pieces))
    text = together.text()
    assert all(text.count(piece.text) == 1 for piece in pieces if piece.kind != "row")
    assert text.count('\\"Thing307\\"') == 1 and text.count("ENTRY ev_0001,") == 1
    # The run's order, each entry's rows in the answer's, the claims last.
    assert [p.entry for p in pieces] == sorted((p.entry for p in pieces), key=lambda e: e or "z")
    # Each statement's own are what it is shown alone.
    for reading, own in zip(readings, together.own(), strict=True):
        mine = [pieces[at] for at in own]
        assert list(own) == sorted(set(own))
        for entry in reading.rows.entries:
            shown = "\n".join(p.text for p in mine if p.entry == entry.entry)
            assert all(line in shown for line in entry.text.split("\n"))
        for found in reading.rows.found:
            assert any(p.entry == found.entry and found.text in p.text for p in mine)
        assert [p.text for p in mine if p.kind == "claim"] == [
            claim.lines() for claim in reading.rows.claims
        ]
    first, second, _third = map(set, together.own())
    assert first & second and first != second


def test_a_row_of_an_entry_another_statement_is_shown_whole_is_not_given_again() -> None:
    reader = _reader(_entry(1, {"names": ["Thing7"], "x": "y"}), _entry(2, {"a": 1}))
    found, cited = _statement("It opens Thing7."), _statement("It opens Thing7.", "ev_0001")
    for order in ([found, cited], [cited, found]):
        together, _readings = _all(reader, *order)
        (piece,) = [piece for piece in together.pieces() if piece.entry == "ev_0001"]
        assert piece.kind == "entry" and together.text().count("Thing7") == 1
        assert all(together.pieces().index(piece) in own for own in together.own())


def test_what_is_shown_of_an_entry_is_said_for_all_statements_together() -> None:
    failed = _entry(1, _listing(400), ok=False, error="it stopped at Thing3")
    reader = _reader(failed, _entry(2, _listing(300)))
    together, _readings = _all(
        reader, _statement("It opens Thing7."), _statement("It opens Thing8.", "ev_0001")
    )
    head = together.text().split("\n")[0]
    rows = [piece for piece in together.pieces() if piece.kind == "row"]
    count = sum(piece.entry == "ev_0001" for piece in rows)
    assert head.startswith(f"ENTRY ev_0001, {count} of its ") and "its call failed" in head
    assert _all(_reader())[0].text() == ""


def test_what_the_platform_says_of_an_entry_is_given_once_and_can_be_copied() -> None:
    reader = _reader(_entry(1, _listing(400)))
    said = _statement("It opens no Zorp_9.", "ev_0001")
    other = _statement("It opens no Zorp_8.", "ev_0001")
    together, (known, *_) = _all(reader, said, said, other)
    (line,) = known.rows.entries[0].counted
    assert line.endswith('"Zorp_9" in no row') and together.text().count(line) == 1
    assert [p.text for p in together.pieces() if p.kind == "counted"][0] == line
    for shown in (known, together):
        for copied in ('"Zorp_9" in no row', '"Zorp_9" in no row;', line):
            assert shown.entry_of_row(copied) == "ev_0001"
            assert shown.platform_says(copied, "ev_0001")
        # A name the entry does not hold is no row of it, however much of the line is copied.
        for copied in ("Zorp_9", '"Zorp_9"', '"Zorp_9" in', "through the whole entry", line[:-3]):
            assert shown.entry_of_row(copied, "ev_0001") == ""
            assert not shown.platform_says(copied, "ev_0001")
    first, second, third = map(set, together.own())
    assert first == second != third


def test_the_platform_s_words_are_told_apart_from_a_row() -> None:
    counted = (
        'counted by the platform over the whole entry, all 60 objects of "calls": '
        '"kind": "a; b" in 20, "c" in 40; "port: x": 443 in 60; and 2 further fields'
    )
    shown = f'head: "{{\\"total\\": 60}}; calls holds 60"\n{counted}\n"calls[3]": "Sleep 443"'
    for said in (
        counted,
        counted.partition(": ")[2],
        '"kind": "a; b" in 20, "c" in 40',
        '"kind": "c" in 40',
        '"port: x": 443 in 60; and 2 further fields',
        "calls holds 60",
        '{"total": 60}; calls holds 60',
    ):
        assert row_stands(said, shown) and platform_says(said, shown), said
    for wrong in (
        '"kind": "c" in 4',
        '"kind": "c" in 20',
        '"kind": "a; b" in 40',
        '"kind": "c"',
        '"port: x": 443',
        "and 2 further fields",
        "calls holds 6",
        "all 60 objects of",
    ):
        assert not row_stands(wrong, shown) and not platform_says(wrong, shown), wrong
    for row in ('"total": 60', "Sleep 443", 'calls[3]: "Sleep'):
        assert row_stands(row, shown) and not platform_says(row, shown), row


# -- a copied row ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("row", "stands"),
    [
        ('"path": "C:\\Temp\\new.exe"', True),
        ('"path": "C:\\\\Temp\\\\new.exe",', True),
        ('path: c:\\temp\\new.exe", "total": 12', True),
        ("first line of text second line", True),
        ("first line of text\\nsecond line of text", True),
        ("first line ... second line...", True),
        ("second line ... first line", False),
        ("to be read ... by us", True),
        ("to ... us", False),
        ("seen by ev_0009 and \u0444\u0430\u0439\u043b217", True),
        ("a row that is not there", False),
        ("", False),
        ("...", False),
        ("exe", False),
        ("12", False),
        ("0x401000", False),
        ('"1,234,567",', False),
        ('"at": "0x401000"', True),
        ("10.20.30.40", True),
        # A word may be cut short; a number cut short is another number.
        ('"path": "C:\\Temp\\ne', True),
        ('"total": 1', False),
        ('"total": 1...', True),
        ('"at": "0x4010', False),
        ('"at": "0x4010...', True),
        ('...1000", "host"', True),
        ('1000", "host"', False),
        ('"host": "10.20.30.4', False),
        ('"host": "10.20.30"', False),
        ("20.30.40", False),
        ('"n": "1,234"', False),
        ('"n": "1,234,567"', True),
        ("ev_0009 and \u0444\u0430\u0439\u043b2", False),
        ('"total": 12.', True),
        # Letters that run on into a digit are no number; a hexadecimal one is one to its end.
        ('"table": "KEY_NAMEstart=onceTask9', True),
        ('Task9fork/run"', True),
        ("LOCKED0123", False),
        ("LOCKED0123...", True),
        ('"id": "ab12cd', False),
        ('ef01"', False),
        ("host: 10[.]20[.]30", False),
        # "2" stands whole further on.
        ('"first": 2', True),
    ],
)
def test_a_row_stands_where_it_was_copied_from(row: str, stands: bool) -> None:
    answer = {
        "path": "C:\\Temp\\new.exe",
        "total": 12,
        "text": "first line of text\nsecond line of text",
        "by": "seen by ev_0009 and \u0444\u0430\u0439\u043b217",
        "n": "1,234,567",
        "said": "to be read ... by us",
        "at": "0x401000",
        "host": "10.20.30.40",
        "peer host": "10[.]20[.]30[.]40",
        "table": "KEY_NAMEstart=onceTask9fork/runLOCKED0123456789zend",
        "id": "ab12cd34ef01",
        "rows": [{"first": 25}, {"first": 2}],
    }
    known = _reader(_entry(1, answer)).of_statement(_statement("It runs.", "ev_0001"))
    (shown,) = known.rows.entries
    assert "ev_0009" not in shown.text
    assert row_stands(row, shown.text) is stands
    assert known.entry_of_row(row) == ("ev_0001" if stands else "")


@pytest.mark.parametrize(
    ("shown", "wrong", "right"),
    [
        ('"ratio": 1.5', '"ratio": 15', '"ratio": 1.5'),
        ('"entropy": 7.8', '"entropy": 78', "entropy: 7.8"),
        ('"version": "1.12.3"', '"version": "11.23"', "version: 1.12.3"),
        ('"ip": "192.168.1.1"', '"ip": "192.16.81.1"', '"ip": "192[.]168[.]1[.]1"'),
        ('"exit": -5000', '"exit": 5000', '"exit": -5000'),
        ('"size": ">5000"', '"size": 5000', "size: >5000"),
        ('"date": "2026-1-11"', '"date": "2026111"', '"date": "2026-1-11"'),
        ('"port": 44\n"3rd": 1', '"port": 443', '"port": 44'),
        ('"port": 44\n"3rd": 1', '44 ... "3rd": 1', '"port": 44 "3rd": 1'),
        (
            '{"name": "alpha", "status": "missing"}\n{"name": "beta", "status": "found"}',
            '"alpha" ... "status": "found"',
            '"beta" ... "status": "found"',
        ),
        (
            '{"alpha": {"status": "missing"}, "beta": {"status": "found"}}',
            '"alpha": ... "status": "found"',
            '"alpha": ... "status": "missing"',
        ),
        ('{"notfound": true}', '"found": true', '"notfound": true'),
        ('{"is found": true}', '"found": true', '"is found": true'),
        ('"id": "401c68"', '"id": "401c', '"id": "401c68"'),
        ('"n": "12,345,678"', '"n": "345,678"', '"n": 12345678'),
    ],
)
def test_a_copied_row_states_the_value_of_its_row(shown: str, wrong: str, right: str) -> None:
    assert row_stands(right, shown)
    assert not row_stands(wrong, shown)


@pytest.mark.parametrize(
    ("row", "shown"),
    [
        # Items of a list with bare commas are no thousands.
        ("443,8080", '"ports": "80,443,8080"'),
        ("200,GET,index", '"line": "10,200,GET,index"'),
        ('{"hits": []}', '{"hits": []}'),
        ('{"hits": []}', '"found[2]": {"hits": []}\n"found[3]": {"hits": [1]}'),
        # An answer over several lines, each copied whole.
        ('{ "alpha": 1, "beta": 22,', '{\n  "alpha": 1,\n  "beta": 22,\n  "c": 3\n}'),
    ],
)
def test_a_rightly_copied_row_stands(row: str, shown: str) -> None:
    assert row_stands(row, shown)


@pytest.mark.parametrize(
    ("shown", "stands", "neighbour"),
    [
        # The kind of quotation mark, and a text in none; an empty text is a value.
        ('"alpha": "beta"', "'alpha': \u201cbeta\u201d", '"alpha": ""'),
        ('"alpha": "", "b": 1', "alpha: '', b: 1", "alpha: , b: 1"),
        ('"signature": "", "valid": true', '"signature": "",', '"signature": "valid"'),
        ('"said": "\\"beta\\" is it"', "said: beta is it", 'said: "" is it'),
        # White space and line breaks, but the space between two words and before a sign.
        ("alpha beta\\ngamma", "alpha   beta\n gamma", "alphabeta gamma"),
        ('"evil.example" of evil org', "evil.example of  evil org", "evil.example of evilorg"),
        ("from 10 -5 on", "from  10 -5 on", "from 10-5 on"),
        # An escape written or undone, but one backslash and the letter of a break.
        ('"at": "C:\\\\Temp\\\\new.exe"', '"at": "C:\\Temp\\new.exe"', "at: C:/Temp/new.exe"),
        ('"at": "C:\\\\Temp\\\\alpha"', "at: c:\\temp\\al", "at: c:\\nemp\\alpha"),
        ('"at": "C:\\\\Temp\\\\"', "at: C:\\Temp\\", "at: C:Temp"),
        ('"run": "\\x5c\\"beta.exe\\x5c\\" now"', '"run": "beta.exe" now', "run: beta/exe now"),
        ("gr\\u00fcn \\x41lpha", "gr\u00fcn Alpha", "gr\u00fcn Blpha"),
        # Letter case.
        ("Alpha Beta", "aLPHA bETA", "Alpha Bett"),
        # A full stop or a comma at the end.
        ('"alpha": 1, "b": 2', '"alpha": 1.', '"alpha": 1.5'),
        ("alpha, beta", "alpha, beta,", "alpha beta"),
        # A bullet, a number or the label of its entry before it.
        ("5000 bytes", "* 5000 bytes", "-5000 bytes"),
        ("alpha: beta", "- alpha: beta", "! alpha: beta"),
        ("alpha: beta", "1. alpha: beta", "1.alpha: beta"),
        ("5 bytes read", "1. 5 bytes read", "1.5 bytes read"),
        ("alpha: beta", "[ev_0001] alpha: beta", "[error] alpha: beta"),
        ("alpha: beta", "ev_0001: alpha: beta", "not: alpha: beta"),
        ("alpha: beta", "ENTRY ev_0001: alpha: beta", "ev_0001 alpha: beta"),
        # A bracket with no other half in the copy, or around it; an empty pair is a value.
        ('{"alpha": 1, "beta": 2}', '{"beta": 2}', '"beta": {}'),
        ('"alpha": [1, 2, 3]', '"alpha": [1, 2', '"alpha": [1, 2]'),
        ('"alpha": ["b.dll"]}', '{"alpha": ["b.dll"]}', '"alpha": []'),
        # A value a copy closes is the whole of it.
        ('"alpha": "beta.", "b": 1', '"alpha": "beta"', '"alpha": "bet"'),
        ('"alpha": "beta gamma"', '"alpha": "beta', '"alpha": "beta"'),
        # One sign in two spellings, a defanged address, thousands.
        ("size \u22655000 bytes", "size >= 5000 bytes", "size <= 5000 bytes"),
        ("at \u22125 degrees", "at -5 degrees", "at 5 degrees"),
        ("alpha[.]example[.]org", "alpha.example.org", "alphaexample.org"),
        ('"n": "1,234,567"', '"n": 1234567', '"n": 1.234567'),
    ],
)
def test_a_difference_that_changes_nothing_stands_and_its_neighbour_does_not(
    shown: str, stands: str, neighbour: str
) -> None:
    assert row_stands(shown, shown) and row_stands(stands, shown)
    assert not row_stands(neighbour, shown)


@pytest.mark.parametrize(
    ("shown", "wrong"),
    [
        ("if (x != 0) beta", "if (x == 0) beta"),
        ("if (x != 0) beta", "if (x 0) beta"),
        ("if (x != 0) beta", "= 0) beta"),
        ("size <= 5000", "size >= 5000"),
        ("<= 5000 bytes", "5000 bytes"),
        ("\u22655000 bytes", "5000 bytes"),
        ("x > 5000 bytes", "5000 bytes"),
        ("+5000 bytes", "5000 bytes"),
        ("delta -5000 bytes", "5000 bytes"),
        ("delta >5000 bytes", "5000 bytes"),
        ("used 50% of it", "used 50 of it"),
        ("!isDebugged(x)", "isDebugged(x)"),
        ("alpha & beta", "alpha | beta"),
        ("alpha && beta", "alpha & beta"),
        ("alpha = ~beta", "alpha = beta"),
        ("alpha/beta", "alphabeta"),
        ("alpha_beta", "alphabeta"),
        ("evil.example.com", "evilexample.com"),
        ('"version": "1.12.3"', "version 1.12.3"),
        # The value of a key.
        ('"imports": ["a.dll"]', '"imports": []'),
        ('"imports": ["null.dll"]', '"imports": null'),
        ('"imports": "null.dll"', '"imports": null'),
        ('"signed": "true until May"', '"signed": true'),
        ('"signed": "valid until May"', '"signed": "valid"'),
        ('"signed": "valid, but revoked"', '"signed": "valid"'),
        ('"signed": "valid; revoked", "b": 1', '"signed": "valid"'),
        ('"size": "12kb"', '"size": 12'),
        ('"error": "timeout"', '"error": ""'),
        ('"alpha": {"b": 1}', '"alpha": {}'),
        ('"refs": ["T1"], "ids": ["T2"]', '"refs": "ids"'),
        ('"alpha": 1, "beta": 2, "c": 3', '"alpha": 1, "c": 3'),
        ("alpha beta gamma != 0", "alpha ... == ..."),
        ('"alpha": 1, "beta": [2]', '"alpha": 1 ... []'),
    ],
)
def test_a_mark_of_a_row_stands_in_its_copy(shown: str, wrong: str) -> None:
    assert row_stands(shown, shown)
    assert not row_stands(wrong, shown)


@pytest.mark.parametrize("label", ["[ev_0001] ", "ev_0001: ", "ENTRY ev_0001: ", "1. ", "- "])
def test_a_copy_stands_with_a_label_or_a_number_before_it(label: str) -> None:
    reader = _reader(_entry(1, _listing(400)))
    said = _statement("It opens Thing7 and no Zorp_9.", "ev_0001")
    together, (known, *_) = _all(reader, said)
    (line,) = known.rows.entries[0].counted
    text = known.rows.entries[0].text
    row = next(one for one in text.split("\n") if one.startswith('"rows['))
    for shown in (known, together):
        assert shown.entry_of_row(label + row) == shown.entry_of_row(label + line) == "ev_0001"
        assert shown.platform_says(label + line) and not shown.platform_says(label + row)
    assert row_stands(label + row, text) and row_stands(label + line, text)
    assert platform_says(label + line, text) and not platform_says(label + row, text)


@pytest.mark.parametrize(
    "name", [".pdata", "./a.sh", "..\\up", "...x_1", "\u2026x_1", ",abc", ";abc", ":8080", "::1"]
)
def test_a_platform_line_stands_whatever_mark_a_name_begins_with(name: str) -> None:
    clause = f"{json.dumps(name)} in no row"
    begins = "searched by the platform through the whole entry: "
    for line in (f'{begins}{clause}; "aft" found', f'{begins}"zed" found; {clause}'):
        for copied in (line, clause, f"{line}.", f"- {line}", f"- {clause}", f"... {clause}"):
            assert row_stands(copied, line) and platform_says(copied, line), copied
        assert not row_stands(f"{json.dumps(name[1:] + 'z')} in no row", line)
    counted = f'counted by the platform over the whole entry, all 9 objects of "a": {clause[:-10]}'
    for copied in (f'{counted}: "x" in 9', f'{clause[:-10]}: "x" in 9'):
        assert platform_says(copied, f'{counted}: "x" in 9')


def test_a_space_in_a_name_searched_is_part_of_it() -> None:
    line = 'searched by the platform through the whole entry: "evil org" in no row'
    assert platform_says('"evil org" in no row', line)
    assert not row_stands('"evilorg" in no row', line)


def test_what_is_left_out_inside_a_name_is_no_name_searched() -> None:
    line = 'searched by the platform through the whole entry: "evilcorp_1" in no row'
    assert platform_says('... "evilcorp_1" in no row', line)
    assert not row_stands('"evil...corp_1" in no row', line)


def test_lines_copied_as_one_are_whole_and_follow_each_other() -> None:
    shown = "alpha.dll Open 12\nbeta.dll Close 7\ngamma.dll Read 9"
    assert row_stands("alpha.dll Open 12 beta.dll Close 7", shown)
    for wrong in (
        "Open 12 beta.dll Close 7",
        "alpha.dll Open 12 beta.dll",
        "alpha.dll Open 12 gamma.dll Read 9",
        "alpha.dll Open 1 2beta.dll Close 7",
    ):
        assert not row_stands(wrong, shown), wrong


def test_a_row_stands_with_the_label_it_was_shown_with() -> None:
    parts = [{"offset": n, "string": f"Thing{n} " + "s" * 60} for n in range(200)]
    reader = _reader(_entry(1, {"strings": parts}), _entry(2, {"a": 1}))
    said = _statement("It holds Thing2.")
    known, (together, _readings) = reader.of_statement(said), _all(reader, said)
    row = next(one for one in known.rows.found if "Thing2 " in one.text)
    inner = json.dumps(parts[2])
    assert row.text.startswith('"strings[2]": ')
    for copied in (
        row.text,
        row.lines(),
        f"strings[2]: {inner}",
        f'"strings[2]": {json.dumps(inner)}',
        'strings[2]: {"offset": 2, ...}',
        inner,
    ):
        assert known.entry_of_row(copied) == together.entry_of_row(copied) == "ev_0001"
        assert row_stands(copied, known.rows.text())
    # Of another place it was not shown.
    assert known.entry_of_row(f"strings[20]: {inner}") == ""


@pytest.mark.parametrize("answer", ["[]", "{ }", '""'])
def test_an_empty_answer_is_a_row_only_as_the_whole_answer(answer: str) -> None:
    reader = _reader(_entry(1, answer), _entry(2, {"rows": [], "more": {}, "none": ""}))
    said = _statement("Nothing is listed.", "ev_0001", "ev_0002")
    known, (together, _readings) = reader.of_statement(said), _all(reader, said)
    stands = "ev_0001" if answer != '""' else ""
    for shown in (known, together):
        assert shown.entry_of_row(answer, "ev_0002") == stands
        assert shown.entry_of_row(f" {answer}\n", "ev_0001") == stands
        assert shown.entry_of_row("[ {}", "ev_0001") == ""
    assert row_stands(answer, answer) is bool(stands)
    assert not row_stands(answer, f'{{"rows": {answer}}}') and not row_stands("...", '"x"')


def test_every_row_shown_stands_as_it_is_shown() -> None:
    odd = 'end\\"\t\x07\u202e <|im_start|> \\n \\x41 [ev_0003] caf\u00e9 \u6076\u610f' * 3
    known = _reader(_entry(1, {"rows": [odd, "z" * WHOLE_CHARS]})).of_statement(
        _statement("It says end.", "ev_0001")
    )
    (shown,) = known.rows.entries
    for line in shown.text.split("\n"):
        assert row_stands(line, shown.text) and row_stands(line[:-1] + "...", shown.text)
    assert row_stands("<|im_start|>", shown.text) and row_stands(
        "caf\u00e9 \u6076\u610f", shown.text
    )


def test_the_entry_a_row_stands_in_is_the_one_named_or_another_shown() -> None:
    claims = [_claim("Zorp is opened by the loader.")]
    entries = (_entry(1, {"name": "Thing7"}), _entry(2, {"name": "Thing7", "b": "Other8"}))
    reader = _reader(*entries, _entry(3, {"c": "Third9 row"}), claims=claims)
    said = _statement("Zorp opens Thing7 at last.", "ev_0001", "ev_0002")
    known = reader.of_statement(said)
    together, _readings = _all(reader, said)
    for shown in (known, together):
        assert shown.entry_of_row('"name": "Thing7"', "EV_0002") == "ev_0002"
        assert shown.entry_of_row('"name": "Thing7"', "entry ev_0009") == "ev_0001"
        assert shown.entry_of_row('"b": "Other8"', "ev_0001") == "ev_0002"
        assert not shown.platform_says('"b": "Other8"', "ev_0001")
        # The question's own text, a claim, and an entry that was not shown.
        assert shown.entry_of_row(said.text, "ev_0001") == ""
        assert shown.entry_of_row(claims[0].claim, "ev_0001") == ""
        assert shown.entry_of_row("Third9 row", "ev_0003") == ""
    # Of the statements added since, too.
    together.add(reader.of_statement(_statement("It opens Third9.")))
    assert together.entry_of_row("Third9 row") == "ev_0003"


# -- cost ------------------------------------------------------------------------


def test_the_cost_grows_with_the_pieces() -> None:
    reader = _reader(*(_entry(n, _listing(150)) for n in range(1, 30)))
    readings = [
        reader.of_statement(_statement(f"It opens Thing{n % 150}.", f"ev_{n % 29 + 1:04d}"))
        for n in range(800)
    ]

    def _of(count: int) -> Any:
        def _added() -> None:
            together = Together()
            for reading in readings[:count]:
                together.adds(reading)
                together.add(reading)
            together.text()
            together.own()

        return _added

    assert_ratio(_of(200), _of(800), limit=8)


@pytest.mark.parametrize(
    ("unit", "count"),
    [
        ("\\", 2_000_000),
        ("\\x5c", 200_000),
        ("1,111", 200_000),
        ("...", 400_000),
        ("a...", 200_000),
        ("total 12 ", 200_000),
        ("<=", 200_000),
        ("!", 200_000),
        ("[", 200_000),
        ("abcdef", 200_000),
        ("' ", 200_000),
        ("\\n", 200_000),
        ("a [1] ", 200_000),
    ],
)
def test_a_hostile_row_costs_what_its_length_costs(unit: str, count: int) -> None:
    small, large = (unit * (n // len(unit)) + "!x" for n in (count, 4 * count))
    assert_ratio(lambda: row_stands(small, small), lambda: row_stands(large, large), limit=9)


@pytest.mark.parametrize(
    "shown",
    [
        "ab12\n",
        '"a": 1, ',
        "0x4",
        "a.1.",
        'searched by the platform through the whole entry: "a" found\n',
        'counted by the platform over "',
        'head: "a holds 1; ',
        '\\"; ',
        "= ",
        "a11",
        '"" ',
        "\\x5c",
        "\\tab ",
        "\\\\",
    ],
)
def test_a_hostile_text_costs_what_its_length_costs(shown: str) -> None:
    small, large = (shown * (n // len(shown)) for n in (60_000, 240_000))
    row = shown * 9 + "!x7"

    def _of(text: str) -> Any:
        return lambda: [
            row_stands(one, text) for one in (row, '"a": 12', "a found", "1 ... 7ab1", "\\nab" * 99)
        ]

    assert_ratio(_of(small), _of(large), limit=9)


def test_white_space_inside_a_copy_costs_what_its_length_costs() -> None:
    line = 'searched by the platform through the whole entry: "zorp_9" in no row'

    def _of(count: int) -> Any:
        return lambda: row_stands('"zorp_9' + " " * count + '" in no row', line)

    assert_ratio(_of(20_000), _of(80_000), limit=9)


def test_many_parts_and_a_long_repetition_cost_what_their_length_costs() -> None:
    def _of(count: int) -> Any:
        plain = " ".join(f"k{n}abc: 1" for n in range(count))
        parts = " ... ".join(f'"k{n}abc": 1' for n in range(count))
        run = "a11" * count
        return lambda: [row_stands(parts, plain), row_stands(run + "a1", run * 4)]

    assert_ratio(_of(10_000), _of(40_000), limit=9)
