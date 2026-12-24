"""What a sentence says of a recorded answer is contradicted only by that answer's own words.

A search that repeats its argument, or a call that failed, does not hold the
value. "Shows no data exfiltration" does not say that the entry holds nothing,
and "not listed in the import table" does not say that the entry lacks the
value. Counters and error text are no findings. An address, a host with its port
and a grouped number are read as the entry records them, and two routines with
one low half-word are two while no image base is read.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.pipeline import validation
from malspark.pipeline.validation import (
    EntryTexts,
    _answer_places,
    _part_lacks,
    absence_holders_note,
    ledger_absence_contradictions,
    misstated_entry_contents,
    stated_value_violations,
    wrong_entry_citations,
)
from malspark.schemas.evidence import build_entry
from tests.linear_cost import assert_scales

API = "CreateRemoteThread"


def _entry(
    number: int, tool: str, args: dict[str, Any], output: Any, *, ok: bool = True, **more: Any
) -> Any:
    entry = build_entry(
        entry_id=f"ev_{number:04d}",
        seq=number,
        agent="reader",
        tool=tool,
        args=args,
        server="tools",
        output=output if isinstance(output, str) else json.dumps(output),
        ok=ok,
        error=None if ok else str(output),
    )
    return entry.model_copy(update=more) if more else entry


def _texts(*entries: Any) -> EntryTexts:
    return EntryTexts.from_ledger(list(entries))


def _contradicted(sentence: str, entries: EntryTexts) -> list[Any]:
    return ledger_absence_contradictions({"body": sentence}, entries)


# -- an entry that holds the value only in its echo, or that failed --------------


def test_a_search_that_found_nothing_holds_nothing() -> None:
    empty = _texts(_entry(1, "search_strings", {"pattern": API}, {"pattern": API, "matches": []}))
    assert _contradicted(f"`{API}` is not in the ledger.", empty) == []
    assert _contradicted(f"`{API}` is not listed in [ev_0001].", empty) == []
    assert absence_holders_note(f"`{API}` is not in the ledger.", empty) == ""

    found = {"pattern": API, "matches": [{"string": API, "offset": 64}]}
    held = _texts(_entry(1, "search_strings", {"pattern": API}, found))
    assert _contradicted(f"`{API}` is not in the ledger.", held)
    assert _contradicted(f"`{API}` is not listed in [ev_0001].", held)
    assert "ev_0001" in absence_holders_note(f"`{API}` is not in the ledger.", held)


def test_a_lookup_that_answers_about_its_argument_holds_it() -> None:
    name = "evil.example.com"
    answered = {"name": name, "answers": ["198.51.100.7"]}
    held = _texts(_entry(1, "dns_lookup", {"name": name}, answered))
    assert _contradicted(f"`{name}` is not in the ledger.", held)
    empty = _texts(_entry(1, "dns_lookup", {"name": name}, {"name": name, "answers": []}))
    assert _contradicted(f"`{name}` is not in the ledger.", empty) == []


def test_a_failed_call_holds_nothing() -> None:
    entries = _texts(
        _entry(1, "strings", {}, {"strings": ["one", "two"]}),
        _entry(2, "dns_lookup", {"name": "a"}, "could not resolve evil.example.com", ok=False),
    )
    assert _contradicted("`evil.example.com` is not listed in [ev_0002].", entries) == []
    assert _contradicted("`evil.example.com` is not in the ledger.", entries) == []
    assert (
        wrong_entry_citations({"body": "It contacts `evil.example.com` [ev_0001]."}, entries) == []
    )


# -- "holds nothing" --------------------------------------------------------------

CAPTURE = _entry(
    3,
    "capture_summary",
    {},
    {"flows": [{"peer": "198.51.100.7", "port": 80}, {"peer": "198.51.100.8", "port": 53}]},
)


@pytest.mark.parametrize(
    "sentence",
    [
        "The capture summary shows no data exfiltration [ev_0003].",
        "The capture output contains nothing of interest [ev_0003].",
    ],
)
def test_a_denial_of_one_thing_does_not_say_the_entry_is_empty(sentence: str) -> None:
    assert misstated_entry_contents({"body": sentence}, _texts(CAPTURE)) == []


@pytest.mark.parametrize(
    "sentence",
    [
        "The capture summary holds no data [ev_0003].",
        "The capture summary [ev_0003] returned nothing.",
        "The capture entry ev_0003 is empty [ev_0003].",
        "ev_0003 contains no records [ev_0003], so nothing is known of it.",
        "The capture summary lists no entries at all [ev_0003].",
    ],
)
def test_an_entry_called_empty_that_is_not_is_asked_about(sentence: str) -> None:
    assert misstated_entry_contents({"body": sentence}, _texts(CAPTURE))


def test_counters_status_and_error_text_are_no_values() -> None:
    declared = {"facts": {"v": 1, "kind": "search_matches", "rows": "/matches/*"}}
    scan = {"file": "x.exe", "rules_loaded": 1200, "scan_ms": 14, "matches": []}
    said = {"body": "The yara scan output returned nothing [ev_0001]."}
    for entry in (
        _entry(1, "yara_scan", {}, scan, structured=scan, **declared),
        _entry(1, "yara_scan", {}, "No matches found."),
        _entry(1, "yara_scan", {}, "error: timed out", ok=False),
    ):
        assert misstated_entry_contents(said, _texts(entry)) == []
    hit = {**scan, "matches": [{"rule": "one"}, {"rule": "two"}]}
    entry = _entry(1, "yara_scan", {}, hit, structured=hit, **declared)
    assert misstated_entry_contents(said, _texts(entry))


# -- "not listed in" --------------------------------------------------------------

TRIAGE = _entry(
    2,
    "triage",
    {},
    {"imports": ["CreateFileW", "ReadFile"], "strings": ["WriteProcessMemory", "one.example.com"]},
)


@pytest.mark.parametrize(
    "sentence",
    [
        "`WriteProcessMemory` is not listed in the import table [ev_0002].",
        "`WriteProcessMemory` is not shown in the imports of [ev_0002].",
    ],
)
def test_a_place_in_an_answer_is_not_the_answer(sentence: str) -> None:
    assert _contradicted(sentence, _texts(TRIAGE)) == []


@pytest.mark.parametrize(
    "sentence",
    [
        "`WriteProcessMemory` is not listed in [ev_0002].",
        "`WriteProcessMemory` is not listed in ev_0002 [ev_0002].",
        "`WriteProcessMemory` is not confirmed by the triage output [ev_0002].",
        "`WriteProcessMemory` is not shown in the cited entry [ev_0002].",
    ],
)
def test_the_entry_itself_is(sentence: str) -> None:
    assert _contradicted(sentence, _texts(TRIAGE))


# -- configuration values -----------------------------------------------------------

CONFIG = {
    "host": "evil.example.com",
    "port": 8443,
    "servers": ["10.0.0.1", "10.0.0.2"],
    "sleep_ms": 60000,
    "size": "1,024",
}


def _unheld(value: str, *entries: Any) -> list[Any]:
    refs = [e.id for e in entries]
    row = {"key": "Setting", "value": value, "how_obtained": "decoded", "evidence_refs": refs}
    return stated_value_violations({"items": [row]}, _texts(*entries))


@pytest.mark.parametrize(
    "value",
    [
        "10.0.0.1 and 10.0.0.2",
        "10.0.0.1, 10.0.0.2",
        "evil.example.com:8443",
        "10.0.0.2:8443",
        "1024",
    ],
)
def test_a_value_composed_of_what_the_entry_records_is_held(value: str) -> None:
    assert _unheld(value, _entry(1, "config", {}, CONFIG)) == []


def test_a_number_the_entry_writes_plainly_may_be_grouped() -> None:
    assert _unheld("60,000", _entry(1, "config", {}, CONFIG)) == []


@pytest.mark.parametrize("value", ["10.0.0.1 and 10.0.0.9", "evil.example.com:9443", "2048"])
def test_a_part_no_entry_holds_is_still_asked_about(value: str) -> None:
    assert _unheld(value, _entry(1, "config", {}, CONFIG))


def test_a_host_and_a_port_of_two_entries_are_no_endpoint() -> None:
    entries = (
        _entry(1, "config", {}, {"host": "evil.example.com"}),
        _entry(2, "sockets", {}, {"port": 8443}),
    )
    assert _unheld("evil.example.com:8443", *entries)


# -- routines without an image base ---------------------------------------------------


def _decompile(number: int, address: int) -> Any:
    return _entry(
        number,
        "decompile_function",
        {"address": hex(address)},
        f"int FUN_{address:x}(int a)\n{{\n  return a;\n}}\n",
    )


def test_two_routines_with_one_low_half_word_are_two() -> None:
    entries = _texts(_decompile(1, 0x1400))
    assert _contradicted("The routine at 0x11400 was not read.", entries) == []
    assert _contradicted("The routine at 0x1400 was not read.", entries)


def test_an_image_base_the_run_read_still_joins_an_offset_to_its_address() -> None:
    entries = _texts(
        _entry(1, "pe_info", {}, {"image_base": 0x140000000}), _decompile(2, 0x140001400)
    )
    assert _contradicted("The routine at 0x1400 was not read.", entries)


# -- cost --------------------------------------------------------------------------------


def test_the_readers_cost_linear_time() -> None:
    entries = _texts(TRIAGE, CAPTURE)
    units = (
        "`WriteProcessMemory` is not listed in the import table [ev_0002] ",
        "ev_0003 holds no data ",
        "holds nothing \t\t ",
        "is empty ",
        "not listed in ",
        "ev_0003 shows no data of interest \t",
        "`WriteProcessMemory` is not listed in the import \t ",
    )
    for check in (ledger_absence_contradictions, misstated_entry_contents):
        assert_scales(
            lambda n: [{"body": unit * (n // len(unit))} for unit in units],
            16000,
            lambda payloads, check=check: [check(payload, entries) for payload in payloads],
        )


def _imports(count: int) -> EntryTexts:
    names = [f"Name{n}W" for n in range(count)]
    return _texts(_entry(2, "triage", {}, {"imports": names, "strings": ["Other"]}))


def test_an_answer_is_parsed_once_however_many_values_are_asked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    entries = _imports(50)
    parsed: list[str] = []
    loads = json.loads

    def counted(text: str, *args: Any, **kwargs: Any) -> Any:
        parsed.append(text)
        return loads(text, *args, **kwargs)

    monkeypatch.setattr(validation.json, "loads", counted)
    lacks = [
        _part_lacks(entries, "ev_0002", place, value)
        for value in ("Name7W", "Absent", "Other")
        for place in ("import", "string")
    ]
    assert lacks == [False, True, True, True, True, False]
    assert len(parsed) == 1


def test_the_parts_of_an_answer_are_read_in_linear_time() -> None:
    assert_scales(
        lambda n: json.dumps(
            {
                "imports": [f"Name{k}W" for k in range(n)],
                "rows": [{"strings": [str(k)], "section": {"import": {"a": k}}} for k in range(n)],
            }
        ),
        2000,
        _answer_places,
    )


def test_many_values_asked_of_one_part_cost_linear_time() -> None:
    entries = _imports(500)
    said = "`Name{0}W` is not listed in the string list [ev_0002]."
    assert_scales(
        lambda n: {"body": " ".join(said.format(k) for k in range(n))},
        100,
        lambda payload: ledger_absence_contradictions(payload, entries),
    )


def test_an_answer_nested_past_reading_has_no_parts() -> None:
    assert _answer_places('{"imports": ' + "[" * 200000 + "]" * 200000 + "}") == {}
    assert _answer_places("no JSON") == {}
