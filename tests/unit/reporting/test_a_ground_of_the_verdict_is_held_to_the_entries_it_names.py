"""``reporting.verdict_grounds``: the check of one ground, the one question back, and the room.

Every value is made up. The judge is a list of answers.
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import replace
from typing import Any

import pytest

from malspark.core.platform_sources import SANDBOX_SOURCE
from malspark.pipeline.validation import EntryTexts
from malspark.reporting.absence_answers import rules_out_the_rest
from malspark.reporting.models import HARM, HARMLESS, OPEN, VerdictGround, VerdictGrounds
from malspark.reporting.verdict_grounds import (
    _IN_PLACE_OF_A_DENIAL,
    ABSENT_AT_MOST,
    GROUNDS_SYSTEM,
    PART_SHOWN,
    PRINTED,
    QUESTION,
    READ_AT_MOST,
    SENTENCE_CHARS,
    SHOWS_CHARS,
    Record,
    Shown,
    against_left_out,
    ask_for_grounds,
    no_ground_sentence,
    printed,
    rows_of,
    texts_of,
)
from malspark.schemas.evidence import build_entry
from tests.linear_cost import assert_scales

ENTRIES: dict[str, Any] = {
    "ev_0001": {"strings": ["your files are locked", "vault_note.txt"], "offset": "0x4010"},
    "ev_0002": {"signer": "Example Tools Ltd", "valid": True},
    "ev_0003": {"matches": []},
    "ev_0005": {
        "machine": 0x8664,
        "entropy": 7.999,
        "imports": [{"name": "OpenOneThing"}, {"name": "OpenTwoThing"}, {"name": "OpenLastThing"}],
        "authenticode": {"present": False, "subject": None},
    },
    "ev_0008": {"note": "no packer was recognised", "flagged": 0, "engines": 70},
}
# The platform's read of the run's second detonation.
SECOND = {"detonation": "d2", "launched_with": {"arguments": "/go"}, "processes": ["wiper.exe"]}


# The platform's lines on the entries, as the judge was shown them.
FACTS = """Facts read before analysis (cite by id)
[ev_0001] strings: 2 of 2 runs, the longest of 21 characters
[ev_0003] rules: 0 hits of 35 rules
[ev_0004] reputation: 12 engines asked
[ev_0005] program: highest entropy 8.00 (.rdata), 3 imports from 1 libraries, \
linker 14.0 […] signature: none
[ev_0001, ev_0002] both read by 1 reader in 77 seconds
[ev_0007] search: 0 of 912 runs hold ".locked7"
the same file has 41 sections [ev_0005]
[…] of 55 programs, compared with [ev_0002] signer"""


def _record(facts: str = "") -> Record:
    ledger = [
        build_entry(
            entry_id=key,
            seq=at,
            agent="static",
            tool=f"reader_{at}",
            args={},
            server=None,
            output=json.dumps(value),
        )
        for at, (key, value) in enumerate(ENTRIES.items(), 1)
    ]
    failed = build_entry(
        entry_id="ev_0004",
        seq=9,
        agent="static",
        tool="reader_9",
        args={},
        server=None,
        output="",
        ok=False,
        error="the reader stopped",
    )
    second = build_entry(
        entry_id="ev_0006",
        seq=10,
        agent="pipeline",
        tool="read_detonation",
        args={},
        server=SANDBOX_SOURCE,
        source=SANDBOX_SOURCE,
        output=json.dumps(SECOND),
    )
    searched = build_entry(
        entry_id="ev_0007",
        seq=11,
        agent="static",
        tool="search_strings",
        args={"pattern": ".locked7"},
        server=None,
        output=json.dumps({"pattern": ".locked7", "matches": []}),
    )
    entries = EntryTexts.from_ledger([*ledger, failed, second, searched], None)
    return Record(entries, facts)


def _row(says: Any, *entries: str, points: Any = HARM, **more: Any) -> dict[str, Any]:
    return {"says": says, "entries": list(entries), "points": points, **more}


HOLDS = _row('It drops "vault_note.txt".', "ev_0001", shows="vault_note.txt")
HARMLESS_HOLDS = _row(
    'Its signer is "Example Tools Ltd".',
    "ev_0002",
    points=HARMLESS,
    shows='"signer": "Example Tools Ltd"',
)
WRONG = _row('It drops "other_note.txt".', "ev_0001", shows="vault_note.txt")


class _Judge:
    """Answers from a list and keeps what it was sent."""

    def __init__(self, *answers: Any) -> None:
        self.answers = list(answers)
        self.sent: list[list[Any]] = []

    async def __call__(self, turns: list[Any]) -> tuple[str, str]:
        self.sent.append(list(turns))
        said = self.answers.pop(0)
        if isinstance(said, BaseException):
            raise said
        if isinstance(said, tuple):
            return said
        return json.dumps({"answers": said}), ""


def _ask(judge: _Judge, verdict: str = "Malware") -> tuple[VerdictGrounds | None, dict[str, Any]]:
    return asyncio.run(ask_for_grounds(judge, "THE QUESTION", verdict, _record()))


class TestOneGround:
    @pytest.mark.parametrize(
        "row",
        [
            HOLDS,
            HARMLESS_HOLDS,
            _row("The text stands at offset 16400.", "ev_0001", points=OPEN, shows="0x4010"),
            _row('It drops "vault_note.txt" [ev_0001].', points=HARM, shows="vault_note.txt"),
            _row("No rule matched the file.", "ev_0003", points=OPEN, shows='"matches": []'),
        ],
        ids=["quoted", "a name", "another spelling", "its id in the sentence", "nothing found"],
    )
    def test_one_the_entry_shows_holds(self, row: dict[str, Any]) -> None:
        ground = _record().held(row)
        assert ground.reason == ""
        assert ground.evidence_ids
        assert "[ev_" not in ground.sentence

    @pytest.mark.parametrize(
        ("row", "why"),
        [
            (_row("", "ev_0001"), "it says nothing"),
            (_row(["a", "list"], "ev_0001"), "it says nothing"),
            (_row('It drops "vault_note.txt".', shows="vault_note.txt"), "it names no entry"),
            ({**HOLDS, "entries": ["ev_9999"]}, "ev_9999 is no entry of this run"),
            (_row('It drops "vault_note.txt".', "ev_0001", points="maybe"), '"points" is none'),
            (WRONG, "ev_0001 does not show"),
            (
                _row('It drops "vault_note.txt".', "ev_0002", shows="Example Tools"),
                "ev_0002 does not show",
            ),
            (_row("It encrypts with AES.", "ev_0001", shows="vault_note.txt"), 'show "AES"'),
            (_row("It drops 2 files.", "ev_0001", shows="vault_note.txt"), 'show "2"'),
            (_row("Its entropy is 8.0.", "ev_0005", shows="7.999"), "write it as the entry does"),
            (_row("It behaves badly.", "ev_0001", shows="other_note.txt"), 'the words in "shows"'),
            (_row('It drops "vault_note.txt".', "ev_0004", shows="vault_note.txt"), "every call"),
            (_row(f'It drops "vault_note.txt" {"so " * 200}.', "ev_0001"), str(SENTENCE_CHARS)),
            (_row("# It drops `vault_note.txt`", "ev_0001"), "mark of a page"),
            (
                _row(
                    'It drops "vault_note.txt".', *(f"ev_{n:04}" for n in range(1, 15)), shows="x"
                ),
                "12",
            ),
        ],
    )
    def test_one_it_does_not_show_says_why(self, row: dict[str, Any], why: str) -> None:
        assert why in _record().held(row).reason

    def test_an_entry_that_holds_none_of_the_values_is_named_apart(self) -> None:
        ground = _record().held({**HOLDS, "entries": ["ev_0001", "ev_0002"]})
        assert (ground.reason, ground.evidence_ids) == ("", ["ev_0001"])
        assert ground.shows_nothing_of_it == ["ev_0002"]

    @pytest.mark.parametrize(
        ("said", "entry", "shows"),
        [
            ("It asks for money.", "ev_0001", "your files are locked"),
            ("No rule matched the file.", "ev_0003", '"matches": []'),
        ],
    )
    def test_a_plain_sentence_rests_on_the_entry_its_words_stand_in(
        self, said: str, entry: str, shows: str
    ) -> None:
        ground = _record().held(_row(said, "ev_0002", entry, shows=shows))
        assert (ground.reason, ground.shows, ground.evidence_ids) == ("", shows, [entry])
        assert ground.shows_nothing_of_it == ["ev_0002"]

    def test_and_on_each_of_several_that_hold_them(self) -> None:
        row = _row(
            "No rule matched the file.", "ev_0002", "ev_0003", "ev_0007", shows='"matches": []'
        )
        ground = _record().held(row)
        assert (ground.reason, ground.evidence_ids) == ("", ["ev_0003", "ev_0007"])
        assert ground.shows_nothing_of_it == ["ev_0002"]

    def test_the_entry_the_words_stand_in_is_not(self) -> None:
        ground = _record().held({**HOLDS, "entries": ["ev_0001", "ev_0002"], "shows": "Tools Ltd"})
        assert (ground.reason, ground.evidence_ids) == ("", ["ev_0001", "ev_0002"])

    def test_a_technique_id_is_asked_for_in_words(self) -> None:
        reason = _record().held({**HOLDS, "says": 'It drops "vault_note.txt" (T1486).'}).reason
        assert "technique id T1486" in reason and "say in words" in reason
        assert "no technique id" in GROUNDS_SYSTEM

    def test_a_fault_of_the_check_lets_nothing_stand(self, monkeypatch: Any) -> None:
        def broken(*_args: Any) -> Any:
            raise RuntimeError("no")

        monkeypatch.setattr("malspark.reporting.verdict_grounds.not_held", broken)
        assert "the check of it failed (RuntimeError)" in _record().held(HOLDS).reason


class TestTheWordsThatShowIt:
    @pytest.mark.parametrize(
        ("shows", "why"),
        [
            ("", '"shows" is empty'),
            (None, '"shows" is empty'),
            (["vault_note.txt"], '"shows" is empty'),
            ("a note of ransom", "do not stand in the answer of ev_0001"),
            ("your files are ... vault_note.txt", "do not stand in the answer of ev_0001"),
            ("vault.note.txt", "do not stand in the answer of ev_0001"),
            ("a", "do not stand in the answer of ev_0001"),
            ("your files " * 20, f"longer than {SHOWS_CHARS} characters"),
        ],
    )
    def test_those_the_entry_does_not_hold_lose_the_ground(self, shows: Any, why: str) -> None:
        ground = _record().held({**HOLDS, "shows": shows})
        assert why in ground.reason and ground.shows == ""

    def test_those_it_holds_stand_beside_the_sentence(self) -> None:
        ground = _record().held({**HOLDS, "shows": "your  files are locked"})
        assert (ground.reason, ground.shows) == ("", "your files are locked")

    def test_what_a_call_only_asked_for_shows_nothing(self) -> None:
        said = _row('It names files ".locked7".', "ev_0007", "ev_0001", shows="vault_note.txt")
        assert 'does not show ".locked7"' in _record().held(said).reason
        # Nor does it stand as the words of an entry beside one that answered.
        beside = _row('It drops "vault_note.txt".', "ev_0001", "ev_0007", shows=".locked7")
        assert "do not stand in the answer" in _record().held(beside).reason


class TestSeveralTextsCopiedAsAList:
    """Texts of one entry that do not stand side by side in it."""

    SAID = "It names some of its imports."

    @pytest.mark.parametrize(
        "shows",
        [
            '"OpenOneThing", "OpenLastThing"',
            '"OpenOneThing","OpenLastThing"',
            '"OpenLastThing"; "OpenTwoThing" and "OpenOneThing"',
            '"name": "OpenOneThing", "name": "OpenLastThing"',
        ],
    )
    def test_each_that_stands_there_shows_it(self, shows: str) -> None:
        ground = _record().held(_row(self.SAID, "ev_0002", "ev_0005", shows=shows))
        assert (ground.reason, ground.shows, ground.evidence_ids) == ("", shows, ["ev_0005"])
        assert ground.shows_each and not ground.from_summary

    @pytest.mark.parametrize(
        ("shows", "missing"),
        [
            ('"OpenOneThing", "OpenNoThing"', ["OpenNoThing"]),
            ('"OpenNoThing", "OpenOneThing", "CloseThing"', ["OpenNoThing", "CloseThing"]),
            # The two entries hold one each.
            ('"OpenOneThing", "vault_note.txt"', ["vault_note.txt"]),
            # A field and its value stand together or not at all.
            ('"name": "OpenOneThing", "name": "OpenNoThing"', ["OpenNoThing"]),
            # Too short to mean anything.
            ('"OpenOneThing", "a"', ["a"]),
        ],
    )
    def test_one_that_is_missing_is_named(self, shows: str, missing: list[str]) -> None:
        reason = _record().held(_row(self.SAID, "ev_0005", "ev_0001", shows=shows)).reason
        assert "not stand in the answer of ev_0005; copy each whole" in reason
        named = reason.partition("; ")[0]
        assert all(one in named for one in missing) and "OpenOneThing" not in named.replace(
            '"name": "OpenOneThing"', ""
        )

    @pytest.mark.parametrize(
        "shows",
        [
            "OpenOneThing, OpenLastThing",
            '"OpenOneThing" "OpenLastThing"',
            'both "OpenOneThing", "x"',
            '"name": "OpenOneThing", "signer": "OpenLastThing"',
            '"name": "OpenOneThing", "OpenLastThing"',
        ],
    )
    def test_anything_else_is_read_as_one_text(self, shows: str) -> None:
        reason = _record().held(_row(self.SAID, "ev_0005", shows=shows)).reason
        assert reason.startswith('the words in "shows" do not stand')

    @pytest.mark.parametrize(
        ("said", "shows"),
        [
            ("The process one.exe is validly signed.", '"name": "one.exe", "signed": true'),
            ("The process one.exe ran as process 22.", '"name": "one.exe", "pid": 22'),
            ("The file keep.txt was deleted.", '"path": "keep.txt", "action": "deleted"'),
            ("The file keep.txt was deleted.", '"keep.txt", "action": "deleted"'),
        ],
    )
    def test_values_of_two_records_are_no_finding(self, said: str, shows: str) -> None:
        rows = {
            "processes": [
                {"name": "one.exe", "pid": 11, "signed": False},
                {"name": "two.exe", "pid": 22, "signed": True},
            ],
            "files": [
                {"path": "keep.txt", "action": "created"},
                {"path": "gone.txt", "action": "deleted"},
            ],
        }
        entry = build_entry(
            entry_id="ev_0001",
            seq=1,
            agent="static",
            tool="reader_1",
            args={},
            server=None,
            output=json.dumps(rows),
        )
        record = Record(EntryTexts.from_ledger([entry], None), "")
        reason = record.held(_row(said, "ev_0001", shows=shows)).reason
        assert reason.startswith('the words in "shows" do not stand')
        # Those of one field name several records, each by itself.
        both = _row("It ran two programs.", "ev_0001", shows='"name": "one.exe", "name": "two.exe"')
        assert record.held(both).shows_each

    def test_words_that_stand_side_by_side_are_one_text(self) -> None:
        row = _row("It is a program.", "ev_0005", shows='"machine": 34404, "entropy": 7.999')
        ground = _record().held(row)
        assert (ground.reason, ground.shows_each) == ("", False)

    def test_two_places_show_no_denial(self) -> None:
        row = _row("It is not signed.", "ev_0005", shows='"present": false, "name": "OpenOneThing"')
        assert "copy them whole" in _record().held(row).reason

    def test_what_a_call_only_asked_for_is_none_of_them(self) -> None:
        row = _row(self.SAID, "ev_0007", "ev_0005", shows='"OpenOneThing", ".locked7"')
        assert ".locked7" in _record().held(row).reason

    def test_a_list_in_the_platforms_line_is_said_to_be_there(self) -> None:
        facts = '[ev_0005] names: "first_one" at 1, "second_one" at 2'
        row = _row(self.SAID, "ev_0005", shows='"first_one", "second_one"')
        ground = _record(facts).held(row)
        assert (ground.reason, ground.from_summary, ground.shows_each) == ("", True, True)

    def test_the_reading_stays_linear(self) -> None:
        def read(words: str) -> list[str]:
            return texts_of(words, False)

        assert_scales(lambda n: '"a b", ' * n, 4_000, read)
        assert_scales(lambda n: '"' + "\\\\" * n, 40_000, read)
        assert_scales(lambda n: '"' + "a" * n + '"', 80_000, read)
        assert_scales(lambda n: '"a"' + " " * n + "x", 40_000, read)


class TestThePlatformsLineOnAnEntry:
    """What the judge was shown of an entry counts as that entry's words, and is said to be."""

    @pytest.mark.parametrize(
        ("said", "entry", "shows"),
        [
            ("Its highest entropy is 8.00.", "ev_0005", "highest entropy 8.00 (.rdata)"),
            ("It has 3 imports from one library.", "ev_0005", "3 imports from 1 libraries"),
            ("It carries no signature.", "ev_0005", "signature: none"),
            ("None of the 35 rules matched.", "ev_0003", "0 hits of 35 rules"),
            ("Its highest entropy is 8.00.", "ev_0005", "[ev_0005] program: highest entropy 8.00"),
            ("It was read in 77 seconds.", "ev_0001", "both read by 1 reader in 77 seconds"),
            ("It was read in 77 seconds.", "ev_0002", "both read by 1 reader in 77 seconds"),
        ],
    )
    def test_shows_what_its_answer_writes_otherwise(
        self, said: str, entry: str, shows: str
    ) -> None:
        row = _row(said, entry, shows=shows)
        ground = _record(FACTS).held(row)
        assert (ground.reason, ground.shows, ground.from_summary) == ("", shows, True)
        without = _record().held(row)
        assert without.reason and not without.from_summary

    @pytest.mark.parametrize(
        ("said", "entry", "shows"),
        [
            ("Its highest entropy is 8.00.", "ev_0001", "highest entropy 8.00 (.rdata)"),
            ("It has 41 sections.", "ev_0005", "the same file has 41 sections"),
            ("It was compared with 55 programs.", "ev_0002", "of 55 programs"),
            ("Its linker is 14.0, its signature gone.", "ev_0005", "linker 14.0 signature: none"),
            ("Its linker is 15.0.", "ev_0005", "linker 14.0"),
            ("The rules are 35.", "ev_0003", "0 hits of 35 rules"),
            ("It was asked of 12 engines.", "ev_0004", "12 engines asked"),
        ],
        ids=[
            "another entry's",
            "a line that opens with none",
            "a line whose head is left out",
            "across what is left out",
            "another value",
            "nothing found, and affirmed",
            "a call that failed",
        ],
    )
    def test_and_nothing_else(self, said: str, entry: str, shows: str) -> None:
        ground = _record(FACTS).held(_row(said, entry, shows=shows))
        assert ground.reason and not ground.from_summary

    def test_the_words_of_the_answer_are_the_answers(self) -> None:
        ground = _record("[ev_0001] strings: vault_note.txt").held(HOLDS)
        assert (ground.reason, ground.from_summary) == ("", False)

    def test_a_value_of_it_bears_words_of_the_answer_out(self) -> None:
        row = _row('It drops "vault_note.txt", one of 2 runs.', "ev_0001", shows="vault_note.txt")
        assert 'does not show "2"' in _record().held(row).reason
        ground = _record(FACTS).held(row)
        assert (ground.reason, ground.from_summary) == ("", False)

    def test_what_the_call_only_asked_for_is_no_value_of_it(self) -> None:
        row = _row('No run but ".locked7" is there.', "ev_0007", shows="0 of 912 runs")
        assert 'does not show ".locked7"' in _record(FACTS).held(row).reason

    def test_it_proves_no_absence(self) -> None:
        record = _record("[ev_0005] program: imports kernel.dll alone")
        whole = _row('It imports no "CloseThing".', "ev_0005", absent="CloseThing")
        assert record.held(whole).reason == ""
        cut = Record(replace(record.entries, partial=frozenset({"ev_0005"})), record.facts)
        assert "ev_0005 is kept in part" in cut.held(whole).reason


NO_IMPORT = 'It imports no "OpenOtherThing".'


class TestWhatIsAbsent:
    @pytest.mark.parametrize(
        ("said", "absent"),
        [
            (NO_IMPORT, "OpenOtherThing"),
            (NO_IMPORT, ['"OpenOtherThing"']),
            ("It imports no OpenOtherThing, ShutThing or CloseThing.", ["ShutThing", "CloseThing"]),
            ("OpenOtherThing is never imported.", "openotherthing"),
            ("It waits for no 47 seconds.", "47"),
        ],
        ids=["one", "in marks of its own", "a list", "before the denial", "a number"],
    )
    def test_a_name_no_entry_holds_stands_without_other_words(self, said: str, absent: Any) -> None:
        if isinstance(absent, list) and len(absent) == 2:
            absent = ["OpenOtherThing", *absent]
        ground = _record().held(_row(said, "ev_0005", absent=absent))
        assert (ground.reason, ground.shows) == ("", "")
        assert ground.absent and ground.evidence_ids == ["ev_0005"]

    @pytest.mark.parametrize(
        "absent",
        [
            "OpenOtherThing, ShutThing, CloseThing",
            "OpenOtherThing, ShutThing, and CloseThing",
            '"OpenOtherThing"; "ShutThing" or "CloseThing"',
            "OpenOtherThing, ShutThing nor CloseThing",
            ["OpenOtherThing", "ShutThing and CloseThing"],
        ],
    )
    def test_several_names_given_as_one_text_are_a_list(self, absent: Any) -> None:
        said = "It imports no OpenOtherThing, ShutThing or CloseThing."
        ground = _record().held(_row(said, "ev_0005", absent=absent))
        assert (ground.reason, ground.absent) == ("", ["OpenOtherThing", "ShutThing", "CloseThing"])
        # Each of them is looked up.
        said = "It imports no OpenOneThing, ShutThing or CloseThing."
        row = _row(said, "ev_0005", absent="OpenOneThing, ShutThing, CloseThing")
        assert "ev_0005 holds it" in _record().held(row).reason

    @pytest.mark.parametrize("name", ["ShutThing, CloseThing", "ShutThing or CloseThing", "1,402"])
    def test_a_name_that_holds_a_comma_or_a_joining_word_stays_one(self, name: str) -> None:
        said = f'It holds no "{name}".' if " " in name else f"It holds no {name} rows."
        ground = _record().held(_row(said, "ev_0005", absent=name))
        assert (ground.reason, ground.absent) == ("", [name])

    @pytest.mark.parametrize(
        "absent", ["ShutThing, CloseThing", ["ShutThing", "CloseThing"]], ids=["a text", "a list"]
    )
    @pytest.mark.parametrize(
        "said",
        [
            "It imports no ShutThing, CloseThing or OpenOneThing.",
            "It imports no OpenOneThing, ShutThing, or CloseThing.",
            "It imports no ShutThing, no CloseThing and no `OpenOneThing`.",
            "It imports no ShutThing, CloseThing and OpenOneThing.",
            "It imports neither ShutThing nor CloseThing nor OpenOneThing.",
            "No ShutThing, CloseThing or OpenOneThing is imported.",
            "No ShutThing, CloseThing and OpenOneThing is imported.",
            "It imports neither the ShutThing nor the CloseThing nor the OpenOneThing.",
            "ShutThing, CloseThing and OpenOneThing are not imported.",
            "OpenOneThing, ShutThing and CloseThing are not imported.",
        ],
    )
    def test_every_name_the_sentence_denies_is_given(self, said: str, absent: Any) -> None:
        reason = _record().held(_row(said, "ev_0005", absent=absent)).reason
        assert reason.startswith('its "absent" leaves out "OpenOneThing", which the sentence joins')

    @pytest.mark.parametrize(
        "said",
        [
            "It imports no ShutThing, but OpenOneThing.",
            "It imports no ShutThing, and OpenOneThing stands in its imports.",
            "It imports no ShutThing and OpenOneThing is imported.",
            "It imports no ShutThing and OpenOneThing may load it.",
            "It imports no ShutThing, OpenOneThing only.",
            "It imports no ShutThing, and OpenOneThing and OpenTwoThing are imported.",
            "It imports OpenOneThing and no ShutThing.",
            "It imports OpenOneThing or OpenTwoThing, and no ShutThing.",
            "It imports OpenOneThing, and ShutThing is not imported.",
            "It imports OpenOneThing, not ShutThing.",
            "It imports no ShutThing; OpenOneThing is there.",
            "It imports no ShutThing, the OpenOneThing import is there.",
            "Beside OpenOneThing, ShutThing is not imported.",
            "It imports no ShutThing, 0x8664 being its machine.",
        ],
    )
    def test_a_name_it_affirms_beside_them_is_not_asked_for(self, said: str) -> None:
        row = _row(said, "ev_0005", absent="ShutThing", shows="OpenOneThing")
        assert _record().held(row).reason == ""

    @pytest.mark.parametrize("name", ["OpenOneThing, ShutThing", "ShutThing or OpenOneThing"])
    def test_one_quoted_text_of_several_names_hides_none(self, name: str) -> None:
        reason = _record().held(_row(f'It holds no "{name}".', "ev_0005", absent=name)).reason
        assert 'ev_0005 holds "OpenOneThing"; quote each name by itself' in reason

    @pytest.mark.parametrize("absent", [".onion", ".onion address"])
    def test_an_ending_an_entry_holds_is_not_absent(self, absent: str) -> None:
        entry = build_entry(
            entry_id="ev_0001",
            seq=1,
            agent="static",
            tool="reader",
            args={},
            server=None,
            output=json.dumps({"note": "write to the address http://examplevault.onion/x"}),
        )
        record = Record(EntryTexts.from_ledger([entry], None))
        said = f'It holds no "{absent}".'
        assert "ev_0001 holds it" in record.held(_row(said, "ev_0001", absent=absent)).reason
        shown = _row("It names an .onion address.", "ev_0001", shows="write to the address")
        assert record.held(shown).reason == ""

    @pytest.mark.parametrize(
        ("said", "absent", "entry"),
        [
            ('It imports no "OpenOneThing".', "OpenOneThing", "ev_0005"),
            ("It imports no ShutThing or OpenTwoThing.", ["ShutThing", "OpenTwoThing"], "ev_0005"),
            ("It is not a machine of 0x8664.", "0x8664", "ev_0005"),
            ('It drops no "vault_note".', "vault_note", "ev_0001"),
            ('Nothing says "files locked".', "files locked", "ev_0001"),
        ],
        ids=["one", "one of a list", "another spelling", "a part of a name", "its words apart"],
    )
    def test_a_name_an_entry_holds_is_not(self, said: str, absent: Any, entry: str) -> None:
        reason = _record().held(_row(said, "ev_0002", entry, absent=absent)).reason
        assert f"and {entry} holds it or its words" in reason

    @pytest.mark.parametrize(
        ("row", "why"),
        [
            ({"absent": "ShutThing"}, "which the sentence does not write"),
            ({"absent": "OtherThing"}, "which the sentence does not write"),
            ({"absent": ["OpenOtherThing"] * (ABSENT_AT_MOST + 1)}, f"over {ABSENT_AT_MOST} names"),
            ({"absent": "OpenOtherThing " * 20}, f"one over {SHOWS_CHARS} characters"),
            ({"says": "It has no child process.", "absent": "child process"}, "a description; put"),
            ({"says": "It is not ransomware.", "absent": "ransomware"}, "as a description"),
            (
                {"says": "It names no shutthing.", "absent": "shutthing"},
                "put it in quotation marks",
            ),
            (
                {"says": "It has no child process.", "absent": "child process"},
                "state in place of the denial what the entry does hold",
            ),
            (
                {"says": "It imports no ShutThing.", "absent": "ShutThing, CloseThing"},
                'gives "ShutThing, CloseThing" as one name; give a list',
            ),
            (
                {"says": "It imports no ShutThing.", "absent": "ShutThing nor CloseThing"},
                'gives "ShutThing nor CloseThing" as one name; give a list',
            ),
            (
                {
                    "says": "It imports no ShutThing.",
                    "absent": f"ShutThing, {'CloseThing, ' * 20}",
                },
                "as one name; give a list",
            ),
            (
                {
                    "says": f"It imports no {', '.join(f'Shut{n}Thing' for n in range(7))}.",
                    "absent": ", ".join(f"Shut{n}Thing" for n in range(7)),
                },
                f"over {ABSENT_AT_MOST} names",
            ),
            ({"absent": [" ", None, '"']}, "it denies something"),
            ({"absent": "OpenOtherThing", "shows": "ShutThing"}, 'the words in "shows"'),
            ({"absent": "OpenOtherThing", "entries": ["ev_0004"]}, "every call it names failed"),
        ],
    )
    def test_one_of_another_form_says_why(self, row: dict[str, Any], why: str) -> None:
        assert why in _record().held({**_row(NO_IMPORT, "ev_0005"), **row}).reason

    def test_a_sentence_that_affirms_has_none(self) -> None:
        reason = _record().held(_row("It encrypts with AES.", "ev_0005", absent="AES")).reason
        assert "denies nothing" in reason

    def test_the_other_values_are_looked_up(self) -> None:
        said = 'It imports "OpenOneThing" and no "ShutThing".'
        row = _row(said, "ev_0005", absent="ShutThing")
        both = _record().held({**row, "shows": "OpenOneThing"})
        assert (both.reason, both.shows, both.absent) == ("", "OpenOneThing", ["ShutThing"])
        assert (
            'does not show "OpenOneThing"' in _record().held({**row, "entries": ["ev_0002"]}).reason
        )

    def test_what_a_call_only_asked_for_is_not_held(self) -> None:
        row = _row('Its strings hold no ".locked7".', "ev_0007", absent=".locked7")
        assert _record().held(row).reason == ""

    @pytest.mark.parametrize(
        "answer",
        [
            "No strings matching '.locked7' found.",
            "Searching for .locked7 ... 0 results",
        ],
    )
    def test_nor_is_it_in_a_plain_text_that_says_it_found_none(self, answer: str) -> None:
        searched = build_entry(
            entry_id="ev_0007",
            seq=1,
            agent="static",
            tool="search_strings",
            args={"pattern": ".locked7"},
            server=None,
            output=answer,
        )
        record = Record(EntryTexts.from_ledger([searched], None), "")
        assert (
            record.held(
                _row('Its strings hold no ".locked7".', "ev_0007", absent=".locked7")
            ).reason
            == ""
        )
        assert record.held(_row('It names files ".locked7".', "ev_0007", shows=answer)).reason

    @pytest.mark.parametrize(
        ("answer", "args", "why"),
        [
            (
                {"rows": ["a.b"] * 3, "asked": [1], "total": 1412, "next_offset": 3},
                {},
                "ev_0001 shows 3 of 1,412 rows: what it lacks proves nothing",
            ),
            (
                {"rows": ["a.b"] * 3, "total": 1412, "next_offset": 9},
                {"offset": 6},
                "ev_0001 shows 3 of 1,412 rows",
            ),
            ({"rows": ["a.b"] * 3, "total_rows": 9}, {}, "ev_0001 shows 3 of 9 rows"),
            (
                {"rows": ["a.b"] * 3, "total": 1412, "total_matched": 7, "next_offset": 3},
                {},
                "ev_0001 may be kept in part",
            ),
            (
                {
                    "rows": ["a.b"] * 3,
                    "total": 86,
                    "kept": ["x"],
                    "kept_total": 1,
                    "total_pages": 29,
                    "next_offset": 3,
                },
                {},
                "ev_0001 shows 3 of 86 rows",
            ),
            ({"rows": ["a.b"] * 3, "truncated": True}, {}, "ev_0001 may be kept in part"),
            ({"rows": ["a.b"] * 3}, {"limit": 3}, "ev_0001 may be kept in part"),
            ({"rows": ["a.b"] * 3, "total": 3}, {}, ""),
        ],
        ids=[
            "a page",
            "a later page",
            "a count",
            "two totals",
            "a total of another list",
            "no count",
            "a full page",
            "whole",
        ],
    )
    def test_nor_does_one_page_of_its_rows(self, answer: Any, args: Any, why: str) -> None:
        entry = build_entry(
            entry_id="ev_0001",
            seq=1,
            agent="static",
            tool="a_tool_nobody_declared",
            args=args,
            server=None,
            output=json.dumps(answer),
        )
        record = Record(EntryTexts.from_ledger([entry], None), "[ev_0001] rows: 1412, no Vault9")
        reason = record.held(_row('It names no "Vault9".', "ev_0001", absent="Vault9")).reason
        assert reason.startswith(why) and bool(reason) is bool(why)

    def test_an_entry_kept_in_part_shows_no_absence(self) -> None:
        entries = replace(_record().entries, partial=frozenset({"ev_0005"}))
        row = _row(NO_IMPORT, "ev_0005", absent="OpenOtherThing")
        assert "kept in part" in Record(entries).held(row).reason
        beside = Record(entries).held({**row, "entries": ["ev_0002", "ev_0005"]}).reason
        assert beside == (
            "ev_0005 is kept in part: what it lacks proves nothing; say what is absent in a "
            "sentence of its own, on entries that show all their rows"
        )
        assert Record(entries).held({**row, "entries": ["ev_0002"]}).reason == ""


class TestADenialWithoutAName:
    @pytest.mark.parametrize(
        ("said", "entry", "shows"),
        [
            ("It carries no signature.", "ev_0005", '"present": false'),
            ("Its signature names no subject.", "ev_0005", '"subject": null'),
            ("No rule matched the file.", "ev_0003", '"matches": []'),
            ("It could not be unpacked.", "ev_0008", "no packer was recognised"),
            ("None of the engines flags it.", "ev_0008", '"flagged": 0'),
        ],
    )
    def test_stands_where_the_words_say_no(self, said: str, entry: str, shows: str) -> None:
        ground = _record().held(_row(said, entry, shows=shows))
        assert (ground.reason, ground.shows, ground.evidence_ids) == ("", shows, [entry])

    @pytest.mark.parametrize(
        "shows", ["", "OpenOneThing", '"entropy": 7.999', '"offset": "0x4010"']
    )
    def test_and_goes_back_where_they_do_not(self, shows: str) -> None:
        for said in ("It carries no signature.", 'It started "OpenOneThing" without arguments.'):
            reason = _record().held(_row(said, "ev_0005", "ev_0001", shows=shows)).reason
            assert reason.startswith('it denies something: give in "absent" the name')
            assert 'in place of the denial what the entry does hold ("the process tree' in reason

    def test_what_the_entry_does_hold_stands_in_its_place(self) -> None:
        said = 'The process tree holds "wiper.exe".'
        row = _row(said, "ev_0006", shows='"processes": ["wiper.exe"]')
        assert _record().held(row).reason == ""
        # The form asked for denies nothing itself.
        for asked in (GROUNDS_SYSTEM, _IN_PLACE_OF_A_DENIAL):
            assert "the process tree holds one.exe and two.exe" in asked
            assert "holds only" not in asked


class TestThatThereIsNothingBeside:
    """ "Only" denies the rest, which an entry shown in part does not show."""

    ANSWERS = {
        "whole": {"processes": ["a.exe"], "total": 1},
        "a page": {"processes": ["a.exe"], "total": 40, "next_offset": 1},
        "truncated": {"processes": ["a.exe"], "truncated": True},
    }

    def _held(self, said: str, form: str, cut: bool = False) -> VerdictGround:
        entry = build_entry(
            entry_id="ev_0001",
            seq=1,
            agent="static",
            tool="a_tool_nobody_declared",
            args={},
            server=None,
            output=json.dumps(self.ANSWERS[form]),
        )
        texts = EntryTexts.from_ledger([entry], None)
        texts = replace(texts, partial=frozenset({"ev_0001"})) if cut else texts
        return Record(texts).held(_row(said, "ev_0001", shows='"a.exe"'))

    @pytest.mark.parametrize(
        "said",
        [
            'The process tree holds only "a.exe".',
            'It is solely "a.exe" that runs.',
            'It runs just "a.exe".',
            '"a.exe" runs alone.',
            'The tree is exclusively "a.exe".',
            'Its sole process is "a.exe".',
            'It runs merely "a.exe".',
        ],
    )
    def test_is_shown_by_a_whole_entry_alone(self, said: str) -> None:
        whole = self._held(said, "whole")
        assert (whole.reason, whole.shows) == ("", '"a.exe"')
        proves = "that does not show what "
        assert f"ev_0001 shows 1 of 40 rows: {proves}" in self._held(said, "a page").reason
        assert f"ev_0001 may be kept in part: {proves}" in self._held(said, "truncated").reason
        cut = self._held(said, "whole", cut=True).reason
        assert f"ev_0001 is kept in part: {proves}" in cut
        # The reason names the word itself, and what to do about it.
        assert f'"{rules_out_the_rest(said)}" says; leave that word out' in cut

    @pytest.mark.parametrize("words", ["nothing but", "no other than", "nothing else than"])
    def test_a_word_of_denial_beside_it_asks_for_its_own_proof(self, words: str) -> None:
        reason = self._held(f'It runs {words} "a.exe".', "a page").reason
        assert reason.startswith("it denies something")

    @pytest.mark.parametrize(
        "said",
        [
            'The process tree holds "a.exe".',
            'It starts "a.exe" just after it runs.',
            'It runs "a.exe" from read-only memory.',
            'It has just started "a.exe".',
            'It loads "a.exe" only after a delay.',
            'It loads "a.exe" only when it is asked to.',
        ],
    )
    def test_a_sentence_that_rules_nothing_out_stands_on_a_part(self, said: str) -> None:
        assert self._held(said, "a page").reason == ""

    def test_the_word_in_a_quoted_text_is_the_files(self) -> None:
        assert rules_out_the_rest("It runs only one.") == "only"
        assert not rules_out_the_rest('It shows "for members only".')


class TestTheDetonationItSpeaksOf:
    @pytest.mark.parametrize("nth", ["second", "first"])
    def test_is_the_one_the_entry_was_read_of(self, nth: str) -> None:
        row = _row(f'In the {nth} detonation it started "wiper.exe".', "ev_0006")
        reason = _record().held({**row, "shows": "wiper.exe"}).reason
        assert reason == (
            ""
            if nth == "second"
            else "ev_0006 was read of detonation d2, and the sentence speaks of another"
        )


class TestTheQuestionBack:
    def test_grounds_that_hold_are_asked_once(self) -> None:
        judge = _Judge([HOLDS, HARMLESS_HOLDS])
        grounds, said = _ask(judge)
        assert grounds is not None and len(judge.sent) == 1
        assert [one.points_to for one in grounds.standing] == [HARM, HARMLESS]
        assert grounds.borne_out and not grounds.left_out
        assert said == {
            "requests": 1,
            "answered": True,
            "standing": 2,
            "left_out": 0,
            "borne_out": True,
        }

    def test_what_failed_and_the_missing_side_go_back_together_and_once(self) -> None:
        judge = _Judge([HARMLESS_HOLDS, WRONG], [{**HOLDS, "corrects": 2}])
        grounds, said = _ask(judge)
        assert grounds is not None and said["requests"] == len(judge.sent) == 2
        back = judge.sent[1][-1].content
        assert "ground 2" in back and "ground 1" not in back
        assert "No ground that holds points to harm" in back
        # The first request stands unchanged before it.
        assert judge.sent[1][:2] == judge.sent[0]
        assert [one.sentence for one in grounds.standing] == [
            'Its signer is "Example Tools Ltd".',
            'It drops "vault_note.txt".',
        ]
        assert not grounds.left_out

    def test_what_still_fails_is_left_out_with_the_reason(self) -> None:
        grounds, _said = _ask(_Judge([HOLDS, WRONG], [{**WRONG, "corrects": 2}]))
        assert grounds is not None
        assert [one.sentence for one in grounds.standing] == ['It drops "vault_note.txt".']
        (left,) = grounds.left_out
        assert "does not show" in left.reason

    @pytest.mark.parametrize("second", [[], ("", "the answer was cut off at its output limit")])
    def test_no_second_answer_leaves_the_first_as_checked(self, second: Any) -> None:
        grounds, said = _ask(_Judge([HOLDS, WRONG], second))
        assert grounds is not None and said["answered"]
        assert (len(grounds.standing), len(grounds.left_out)) == (1, 1)
        assert said.get("second") == (second[1] if second else None)

    @pytest.mark.parametrize(
        ("verdict", "given", "borne"),
        [
            ("Malware", HARMLESS_HOLDS, False),
            ("Suspicious", HARMLESS_HOLDS, False),
            ("Benign", HOLDS, False),
            ("Suspicious", HOLDS, True),
            ("Benign", HARMLESS_HOLDS, True),
        ],
    )
    def test_the_side_the_verdict_needs(self, verdict: str, given: Any, borne: bool) -> None:
        judge = _Judge([given], [])
        grounds, _said = _ask(judge, verdict)
        assert grounds is not None and grounds.borne_out is borne
        assert len(judge.sent) == (1 if borne else 2)
        assert bool(no_ground_sentence(grounds)) is not borne
        # What speaks against the verdict stands with the rest.
        assert len(grounds.standing) == 1

    def test_a_ground_said_twice_stands_once(self) -> None:
        grounds, _said = _ask(_Judge([HOLDS, HOLDS]))
        assert grounds is not None and len(grounds.standing) == 1
        assert grounds.left_out[0].reason == "it repeats another ground"

    def test_an_answer_to_a_ground_that_holds_replaces_nothing(self) -> None:
        again = {**HARMLESS_HOLDS, "corrects": 1}
        grounds, _said = _ask(_Judge([HOLDS, WRONG], [again]))
        assert grounds is not None and len(grounds.standing) == 2

    def test_rows_past_the_bound_are_counted(self) -> None:
        many = [HOLDS, *[WRONG] * (READ_AT_MOST + 4)]
        grounds, _said = _ask(_Judge(many, []))
        assert grounds is not None and grounds.not_read == 5


class TestNoAnswer:
    @pytest.mark.parametrize(
        ("answer", "why"),
        [
            (("", "the question timed out"), "the question timed out"),
            (("", "not asked: the ceiling is reached"), "not asked: the ceiling is reached"),
            (("I rest it on the strings.", ""), "the answer holds no list of grounds"),
            (RuntimeError("host 10.0.0.1"), "the question failed (RuntimeError)"),
        ],
    )
    def test_there_are_no_grounds_and_the_summary_says_why(self, answer: Any, why: str) -> None:
        grounds, said = _ask(_Judge(answer))
        assert grounds is None
        assert said == {"requests": 1, "answered": False, "why": why}

    def test_a_cancelled_job_is_not_held_up(self) -> None:
        with pytest.raises(asyncio.CancelledError):
            _ask(_Judge(asyncio.CancelledError()))

    @pytest.mark.parametrize("text", ['{"answers": 3}', "null", "[]", '{"answers": ["a", 4]}'])
    def test_an_answer_of_another_shape_is_read_without_a_fault(self, text: str) -> None:
        assert not rows_of(text)

    @pytest.mark.parametrize("before", ["I first had [] here. ", "[]\n", "[ ], then:\n```json\n"])
    def test_an_empty_list_before_the_json_is_not_the_answer(self, before: str) -> None:
        for said in ({"answers": [HOLDS]}, [HOLDS]):
            assert rows_of(f"{before}{json.dumps(said)}") == [HOLDS]
        assert rows_of(f'{before}{{"answers": []}}') == []


class TestWhatTheJudgeIsShown:
    def _shown(self, rows: int) -> Shown:
        report = "\n".join(f"- row {n} of the report names value_{n:05}" for n in range(rows))
        return Shown(
            decided='{"verdict": "Malware", "rationale": "value_00007 is harmful"}',
            standing="THE RUN",
            facts="\n".join(f"fact {n}: item_{n:05}" for n in range(rows)),
            parts={"static report": report, "network report": "nothing was sent", "empty": " "},
        )

    def test_with_room_it_is_whole(self) -> None:
        text, part, facts = self._shown(5).text(None)
        assert facts == self._shown(5).facts
        assert not part and PART_SHOWN not in text
        assert "value_00004" in text and "item_00004" in text and "nothing was sent" in text
        assert text.endswith(QUESTION) and "YOUR VERDICT" in text

    @pytest.mark.parametrize("room", [0, 2_000, 20_000])
    def test_without_it_is_a_part_that_fits_and_says_so(self, room: int) -> None:
        shown = self._shown(3_000)
        text, part, facts = shown.text(room)
        assert facts in text and len(facts) < len(shown.facts)
        assert part and text.startswith(PART_SHOWN)
        assert "value_00007 is harmful" in text and text.endswith(QUESTION)
        # What stands in every request, and the room kept for the question back, is beside it.
        assert len(GROUNDS_SYSTEM) + len(text) <= shown.fixed() + room

    @pytest.mark.parametrize("reads", [True, False])
    @pytest.mark.parametrize("facts", ["[ev_0001] strings: 3", ""])
    def test_it_says_where_to_copy_from(self, facts: str, reads: bool) -> None:
        shown = Shown(decided="{}", facts=facts, reads=reads)
        text = shown.text(None)[0]
        assert ("sum entries up" in text) is bool(facts)
        assert ("read_evidence" in text) is reads
        assert len(GROUNDS_SYSTEM) + len(text) <= shown.fixed() + len(facts)
        assert "read_evidence" not in GROUNDS_SYSTEM


class TestWhatIsPrinted:
    def _grounds(self, *points: str, verdict: str = "Malware") -> VerdictGrounds:
        return VerdictGrounds(
            verdict=verdict,
            standing=[
                VerdictGround(sentence=f"Finding {n}.", evidence_ids=["ev_0001"], points_to=point)
                for n, point in enumerate(points)
            ],
            borne_out=True,
        )

    def test_every_one_against_the_verdict_and_the_first_of_the_others(self) -> None:
        points = [*[HARM] * 9, HARMLESS, OPEN, HARMLESS]
        shown = printed(self._grounds(*points))
        assert len(shown) == PRINTED
        assert [one.points_to for one in shown] == [HARM] * 4 + [HARMLESS] * 2

    def test_one_that_bears_the_verdict_out_is_always_among_them(self) -> None:
        shown = printed(self._grounds(*[HARM] * 8, HARMLESS, verdict="Benign"))
        assert [one.points_to for one in shown].count(HARMLESS) == 1

    @pytest.mark.parametrize("verdict", ["Malware", "Benign"])
    def test_what_failed_against_the_verdict_is_counted(self, verdict: str) -> None:
        against, for_it = (HARMLESS, HARM) if verdict == "Malware" else (HARM, HARMLESS)

        def said(*left: tuple[str, str], sentence: str = "It is {}.") -> str:
            grounds = self._grounds(for_it, verdict=verdict)
            grounds.left_out = [
                VerdictGround(sentence=sentence.format(at), points_to=points, reason=why)
                for at, (points, why) in enumerate(left)
            ]
            return against_left_out(grounds)

        failed = (against, "it names no entry")
        assert said(failed) == (
            "One finding the judge named against the verdict did not pass the platform's check; "
            "the evidence bundle lists it with the reason."
        )
        assert said(failed, failed, (for_it, "it says nothing")) == (
            "2 findings the judge named against the verdict did not pass the platform's check; "
            "the evidence bundle lists them with the reasons."
        )
        assert said(failed, failed, sentence="It is.") == said(failed)
        repeated = (against, "it repeats another ground")
        assert said((for_it, "x"), (OPEN, "x"), ("", "x"), repeated) == ""


HOSTILE = {
    "a long word list": ("a.b/ ", "vault_note.txt "),
    "denials": ("no A1, nor B2 and ", "no "),
    "quotes": ('"x" not ', '"'),
    "marks": ("_ / : ; ", "\\"),
    "numbers": ("7.999 of its 3 ", "7.9 "),
}


@pytest.mark.parametrize(("says", "shows"), HOSTILE.values(), ids=HOSTILE)
def test_a_long_answer_costs_what_its_length_does(says: str, shows: str) -> None:
    record = _record()

    def one(size: int) -> Any:
        row = _row('"' + says * size, "ev_0001 " * size, points="x" * size, shows=shows * size)
        row["absent"] = [says * size] * size if size < 5_000 else says * size
        return lambda: record.held(row)

    assert_scales(one, 50_000, lambda call: call())


@pytest.mark.parametrize(("says", "shows"), HOSTILE.values(), ids=HOSTILE)
def test_a_hostile_sentence_that_fits_raises_nothing(says: str, shows: str) -> None:
    said = (says * SENTENCE_CHARS)[:SENTENCE_CHARS]
    for entry in _record().entries.entries:
        row = _row(said, entry, shows=(shows * SHOWS_CHARS)[:SHOWS_CHARS])
        for absent in (None, says, said[:SHOWS_CHARS], [said[:9], {}, 4, shows]):
            ground = _record().held({**row, "absent": absent})
            assert "the check of it failed" not in ground.reason


def test_long_facts_cost_what_their_length_does() -> None:
    entries = _record().entries
    row = _row("Its entropy is 8.00.", "ev_0005", shows="entropy 8.00")

    def one(size: int) -> Any:
        facts = "[ev_0005] a b, " * size + "\n[ev_0005] x" * size + "\n[ev_0005] entropy 8.00"

        def held() -> None:
            assert Record(entries, facts).held(row).reason == ""

        return held

    assert_scales(one, 4_000, lambda call: call())


def test_a_long_entry_costs_what_its_length_does() -> None:
    def one(size: int) -> Any:
        rows = [{"name": f"Open{n}Thing"} for n in range(size)]
        entry = build_entry(
            entry_id="ev_0001",
            seq=1,
            agent="static",
            tool="reader",
            args={},
            server=None,
            output=json.dumps({"imports": rows, "entropy": 7.999}),
        )
        said = "It imports Open1Thing, no CloseThing or ShutThing, and has an entropy of 7.999."
        row = _row(said, "ev_0001", shows="Open1Thing", absent=["CloseThing", "ShutThing"])

        def held() -> None:
            entries = EntryTexts.from_ledger([entry], None)
            assert Record(entries).held(row).reason == ""

        return held

    assert_scales(one, 4_000, lambda call: call())
