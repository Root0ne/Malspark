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
from malspark.reporting.models import HARM, HARMLESS, OPEN, VerdictGround, VerdictGrounds
from malspark.reporting.verdict_grounds import (
    GROUNDS_SYSTEM,
    PART_SHOWN,
    PRINTED,
    QUESTION,
    READ_AT_MOST,
    SENTENCE_CHARS,
    SHOWS_CHARS,
    Record,
    Shown,
    ask_for_grounds,
    no_ground_sentence,
    printed,
    rows_of,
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
}
# The platform's read of the run's second detonation.
SECOND = {"detonation": "d2", "launched_with": {"arguments": "/go"}, "processes": ["wiper.exe"]}


def _record(**more: Any) -> Record:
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
    return Record(entries, list(entries.entries), **more)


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
            _row("No rule matched the file.", "ev_0003", points=OPEN),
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
            (_row('It drops "vault_note.txt".'), "it names no entry"),
            (_row('It drops "vault_note.txt".', "ev_9999"), "ev_9999 is no entry of this run"),
            (_row('It drops "vault_note.txt".', "ev_0001", points="maybe"), '"points" is none'),
            (WRONG, "ev_0001 does not show"),
            (_row('It drops "vault_note.txt".', "ev_0002"), "ev_0002 does not show"),
            (_row("It behaves badly.", "ev_0001"), "names no value"),
            (_row("It does not behave badly.", "ev_0001"), "names no value"),
            (_row('It drops "vault_note.txt".', "ev_0004"), "every call it names failed"),
            (_row(f'It drops "vault_note.txt" {"so " * 200}.', "ev_0001"), str(SENTENCE_CHARS)),
            (_row("# It drops `vault_note.txt`", "ev_0001"), "mark of a page"),
            (_row('It drops "vault_note.txt".', *(f"ev_{n:04}" for n in range(1, 15))), "12"),
        ],
    )
    def test_one_it_does_not_show_says_why(self, row: dict[str, Any], why: str) -> None:
        assert why in _record().held(row).reason

    def test_an_entry_that_holds_none_of_the_values_is_named_apart(self) -> None:
        ground = _record().held({**HOLDS, "entries": ["ev_0001", "ev_0002"]})
        assert (ground.reason, ground.evidence_ids) == ("", ["ev_0001"])
        assert ground.shows_nothing_of_it == ["ev_0002"]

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
        said = {"says": 'It names files ".locked7".', "entries": ["ev_0007"], "points": HARM}
        assert 'does not show ".locked7"' in _record().held({**said, "shows": ".locked7"}).reason
        # Nor does it stand as the words of an entry beside one that answered.
        beside = _row('It drops "vault_note.txt".', "ev_0001", "ev_0007", shows=".locked7")
        assert "do not stand in the answer" in _record().held(beside).reason

    def test_a_denial_needs_none(self) -> None:
        ground = _record().held(_row('It imports no "OpenOtherThing".', "ev_0005"))
        assert (ground.reason, ground.shows) == ("", "")


class TestWhatASentenceDenies:
    @pytest.mark.parametrize(
        "said",
        [
            'It imports no "OpenOtherThing".',
            "Its imports name no OpenOtherThing, ShutThing or CloseThing.",
            "It has 3 imports and does not import OpenOtherThing.",
            "It carries no Authenticode signature.",
        ],
        ids=["one", "a list", "a value beside it", "a field that holds nothing"],
    )
    def test_what_the_entry_does_not_hold_is_denied_truly(self, said: str) -> None:
        assert _record().held(_row(said, "ev_0005", shows="OpenOneThing")).reason == ""

    @pytest.mark.parametrize(
        ("said", "value"),
        [
            ('It imports no "OpenOneThing".', "OpenOneThing"),
            ("Its imports name no OpenOtherThing, OpenTwoThing or CloseThing.", "OpenTwoThing"),
            ("OpenOneThing is never imported.", "OpenOneThing"),
            ('It has 3 imports and does not import "OpenOneThing".', "OpenOneThing"),
        ],
        ids=["one", "one of a list", "before the denial", "beside a true value"],
    )
    def test_what_it_holds_is_not(self, said: str, value: str) -> None:
        reason = _record().held(_row(said, "ev_0005", shows="OpenLastThing")).reason
        assert f'it denies "{value}", and ev_0005 holds it' == reason

    def test_an_entry_kept_in_part_denies_nothing(self) -> None:
        entries = replace(_record().entries, partial=frozenset({"ev_0005"}))
        record = Record(entries, list(entries.entries))
        reason = record.held(_row('It imports no "OpenOtherThing".', "ev_0005")).reason
        assert "kept in part" in reason

    def test_no_failed_call_denies_anything(self) -> None:
        reason = _record().held(_row('It imports no "OpenOtherThing".', "ev_0004")).reason
        assert "every call it names failed" in reason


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


class TestAValueTheEntryBearsOut:
    @pytest.mark.parametrize(
        ("said", "holds"),
        [
            ("Its entropy is 8.00.", True),
            ("Its entropy is 8.0.", True),
            ("Its entropy is 7.99.", False),
            ("Its entropy is 8.", False),
            ("It has 3 imports.", True),
            ("It has three imports.", True),
            ("It has 4 imports.", False),
            ("It has 3 sections.", False),
            ("It is a 64-bit program.", True),
            ("It is a 32-bit program.", False),
            ("It waits for 64 seconds.", False),
            ("It encrypts with AES.", False),
            ("It imports OpenOneThing and encrypts with AES.", False),
        ],
    )
    def test_a_rounded_number_a_count_and_the_word_length(self, said: str, holds: bool) -> None:
        ground = _record().held(_row(said, "ev_0005", shows="OpenOneThing"))
        assert (ground.reason == "") is holds, ground.reason
        if not holds:
            assert "does not show" in ground.reason and "out of the sentence" in ground.reason

    def test_a_technique_id_is_asked_for_in_words(self) -> None:
        reason = _record().held({**HOLDS, "says": 'It drops "vault_note.txt" (T1486).'}).reason
        assert "technique id T1486" in reason and "say in words" in reason
        assert "A technique id is no value of an entry" in GROUNDS_SYSTEM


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
        text, part = self._shown(5).text(None)
        assert not part and PART_SHOWN not in text
        assert "value_00004" in text and "item_00004" in text and "nothing was sent" in text
        assert text.endswith(QUESTION) and "YOUR VERDICT" in text

    @pytest.mark.parametrize("room", [0, 2_000, 20_000])
    def test_without_it_is_a_part_that_fits_and_says_so(self, room: int) -> None:
        shown = self._shown(3_000)
        text, part = shown.text(room)
        assert part and text.startswith(PART_SHOWN)
        assert "value_00007 is harmful" in text and text.endswith(QUESTION)
        # What stands in every request, and the room kept for the question back, is beside it.
        assert len(GROUNDS_SYSTEM) + len(text) <= shown.fixed() + room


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
        return lambda: record.held(row)

    assert_scales(one, 50_000, lambda call: call())


@pytest.mark.parametrize(("says", "shows"), HOSTILE.values(), ids=HOSTILE)
def test_a_hostile_sentence_that_fits_raises_nothing(says: str, shows: str) -> None:
    said = (says * SENTENCE_CHARS)[:SENTENCE_CHARS]
    for entry in _record().entries.entries:
        ground = _record().held(_row(said, entry, shows=(shows * SHOWS_CHARS)[:SHOWS_CHARS]))
        assert "the check of it failed" not in ground.reason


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
        said = f"It has {size} imports, no CloseThing or ShutThing, and an entropy of 8.0."
        row = _row(said, "ev_0001", shows="Open1Thing")

        def held() -> None:
            entries = EntryTexts.from_ledger([entry], None)
            assert Record(entries, ["ev_0001"]).held(row).reason == ""

        return held

    assert_scales(one, 4_000, lambda call: call())
