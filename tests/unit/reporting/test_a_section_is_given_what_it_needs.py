"""A section's request holds its whole material where that fits, else a selection of it by code.

The selection keeps the values the material states, names everything it leaves out where it can
be opened, and never takes more than the room it is given.
"""

from __future__ import annotations

import asyncio
import json
import re
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest
from langchain_core.messages import BaseMessage

from malspark.reporting.composer import (
    _SYSTEM,
    CLAIMS_BY_OPENING_HEADING,
    SELECTED_NO_READS_NOTE,
    SELECTED_NOTE,
    ReportComposer,
    _captured_view,
)
from malspark.reporting.models import FileHashes, MalwareReport, SampleIdentity
from malspark.reporting.section_selection import (
    LEFT_OUT,
    LONG_FACT_CHARS,
    Answer,
    Claim,
    Elsewhere,
    Material,
    Selection,
    labels_line,
    select,
    values,
)
from tests.linear_cost import assert_scales, peak_bytes

FRAME = len(_captured_view("")) + 1


def _claim(number: int, words: str, agent: str = "static") -> Claim:
    label = f"{agent} claim {number}"
    return Claim(label, f'- [{label}] "{words}"', words, " [ev_0001]")


def _listing(at: int, lines: int) -> str:
    return "\n".join(f"  v{n} = call_{at}_{n}(0x{at:02x}{n:04x});" for n in range(lines))


def _material(claims: int = 60, answers: int = 12, lines: int = 200) -> Material:
    return Material(
        claims=[
            _claim(
                n,
                f"The routine 0x4{n:05x} writes value_{n}. It is read by worker_{n % 7}.exe. "
                + "It goes on in the same way. " * 20,
            )
            for n in range(1, claims + 1)
        ],
        answers=[
            Answer(f'- "listing" ["0x{n:02x}0000"] (source: ev_{n:04d})', _listing(n, lines))
            for n in range(10, 10 + answers)
        ],
        pack="\n".join(
            [
                "Facts read before analysis",
                "[ev_0002] kind: a program",
                "[ev_0003] index: functions",
                *(f'- 0x4{n:05x} ("part_{n}", 90 bytes): 1 string' for n in range(400)),
            ]
        ),
        facts=["FACTS:", "- size: 12", ""],
        elsewhere=[
            Elsewhere(f"dynamic claim {n}", f'- [dynamic claim {n}] "It opens port_{n}…"')
            for n in range(1, 200)
        ],
    )


def _length(material: Material, shown: Selection) -> int:
    """What a request takes of the room for what ``shown`` holds."""
    size = len(shown.pack) + len(shown.unnamed) + len(shown.unheaded)
    size += sum(len(line) + 1 for line in (*shown.claims, *shown.openings, *shown.elsewhere))
    size += sum(len(text) for text in shown.facts.values())
    for answer, given in zip(material.answers, shown.answers, strict=False):
        if given is None:
            size += len(answer.head) + len(answer.body) + len(answer.tail) + FRAME + 2
        else:
            size += (
                len(answer.head) + len(given[1]) + 3 + (len(given[0]) + FRAME if given[0] else 0)
            )
    return size


@pytest.mark.parametrize("room", [4_000, 15_000, 60_000, 90_000])
def test_what_is_shown_fits_the_room_and_every_unit_is_named(room: int) -> None:
    material = _material()
    shown = select(material, room, frame=FRAME)

    assert _length(material, shown) <= room * 1.01
    named = "\n".join([*shown.claims, *shown.openings, shown.unnamed])
    left = re.search(r"^- (\d+) more claims", shown.unnamed)
    assert len(shown.claims) + len(shown.openings) + int(left.group(1) if left else 0) == 60
    assert "static claim" in named
    heads = len(shown.answers)
    assert heads == 12 or f"- {12 - heads} more tool answers" in shown.unheaded
    for given in shown.answers:
        # Whole, every row of it, some of them, or its heading alone with its length.
        rows = r"(\([\d,]+ of [\d,]+ rows\)|\(not shown, [\d,]+ characters\))?"
        assert given is None or re.fullmatch(rows, given[1])


def test_a_material_that_fits_is_shown_whole() -> None:
    material = _material(claims=5, answers=2, lines=5)
    shown = select(material, 200_000, frame=FRAME)

    assert shown.claims == [claim.line for claim in material.claims]
    assert shown.answers == [None, None] and shown.pack == material.pack
    assert shown.elsewhere == [row.line for row in material.elsewhere]
    assert not shown.openings and not shown.unnamed and not shown.unheaded and not shown.facts


def test_only_the_openings_give_way_where_the_rest_fits() -> None:
    material = _material(claims=5, answers=2, lines=5)
    whole = _length(material, select(material, 200_000, frame=FRAME))
    shown = select(material, whole - 1_000, frame=FRAME)

    assert shown.answers == [None, None] and len(shown.claims) == 5
    assert shown.elsewhere[-1].endswith("more claims of the run are not listed here")


def test_a_claim_that_repeats_what_is_shown_gives_way_to_one_that_adds() -> None:
    same = "The routine 0x401000 writes alpha.exe and beta.exe to disk. " * 6
    claims = [_claim(n, same) for n in range(1, 11)] + [_claim(11, "It opens port_9 at 0x402000.")]
    shown = select(Material(claims=claims), 1_500)

    assert "static claim 11" in shown.whole_claims
    assert len([label for label in shown.whole_claims if label != "static claim 11"]) <= 1


def test_a_claim_shown_by_its_opening_keeps_the_sentence_with_a_new_value() -> None:
    long = "It has many parts. " * 30
    claims = [
        _claim(1, f"The first is read. {long}Then it starts worker_a.exe. {long}"),
        _claim(2, f"The second is read. {long}Then it starts worker_b.exe. {long}"),
    ]
    shown = select(Material(claims=claims), 900)

    assert "worker_a.exe" in "".join([*shown.claims, *shown.openings])
    assert "worker_b.exe" in "".join([*shown.claims, *shown.openings])
    assert LEFT_OUT in shown.openings[0] and shown.openings[0].endswith(" [ev_0001]")


def test_a_text_a_claim_quotes_stays_whole_inside_a_run_with_no_separator() -> None:
    letters = "abcdefghijklmnopqrstuvwxyz"
    before = "".join(letters[(n * 7) % 26] for n in range(6_000))
    wanted = "stopeverybackupserviceonthishostnow"
    body = "\n".join([*(f"x{n} = {n};" for n in range(500)), before + wanted + before])
    claim = _claim(1, 'It holds the text "stop every backup service on this host now".')
    for shift in range(0, 330, 30):
        answer = Answer('- "strings" (source: ev_0004)', "y" * shift + body)
        given = select(Material(claims=[claim], answers=[answer]), 2_500).answers[0]
        assert given is not None and wanted in given[0]


def test_the_beginning_of_a_long_quoted_run_is_shown() -> None:
    run = "Remove every copy of the backup" + "someothertextoftheprogram" * 80
    body = "\n".join([*("  next = next + step;" for n in range(900)), f'  p = "{run}";'])
    given = select(Material(answers=[Answer('- "code"', body)]), 2_000).answers[0]

    assert given is not None and "Remove every copy of the backup" in given[0]


def test_a_very_long_fact_is_shown_by_its_rows_and_a_short_one_whole() -> None:
    long = "- processes: [" + ", ".join(f'"run_{n}.exe /x{n}"' for n in range(2_000)) + "]"
    assert len(long) > LONG_FACT_CHARS
    material = Material(facts=["- size: 12", long])
    shown = select(material, 5_000)

    assert set(shown.facts) == {1}
    assert shown.facts[1].startswith("- processes: ") and "\n" not in shown.facts[1]
    assert re.search(r"\([\d,]+ of [\d,]+ rows\)$", shown.facts[1])


def test_lines_of_the_pack_left_out_name_their_entry() -> None:
    shown = select(_material(claims=0, answers=6), 9_000, frame=FRAME)

    assert "[ev_0002] kind: a program" in shown.pack
    assert re.search(
        r"^- \d+ more lines of these facts are not shown, of ev_0003$", shown.pack, re.M
    )


def test_labels_are_named_by_analyst_and_bounded() -> None:
    claims = [_claim(n, "x") for n in (1, 2, 3, 7)] + [_claim(4, "x", "dynamic")]
    assert labels_line(claims, 900) == (
        "- 5 more claims of this section are not shown: static claim 1 to 3, 7; dynamic claim 4"
    )
    many = [_claim(2 * n, "x", f"agent{n % 50}") for n in range(5_000)]
    line = labels_line(many, 900)
    assert len(line) <= 900 and re.search(r"; and [\d,]+ there is no room to name$", line)


def test_values_are_read_by_their_form() -> None:
    assert values("It calls FUN_00401000 at 0x00401000 with --path, 12,345 and worker.exe.") == {
        "0x401000",
        "--path",
        "12345",
        "worker.exe",
    }
    assert values("The plain words say nothing here.") == set()


class TestTheCost:
    def test_linear_in_the_material(self) -> None:
        def _of(size: int) -> Material:
            return _material(claims=size, answers=size, lines=100)

        assert_scales(_of, 40, lambda material: select(material, 40_000), factor=4)

    def test_linear_in_values_that_repeat(self) -> None:
        def _of(size: int) -> Material:
            row = " ".join(f"part_{n}.exe" for n in range(12))
            return Material(
                claims=[_claim(n, row) for n in range(size)],
                answers=[Answer('- "x" (source: ev_0004)', "\n".join([row] * size * 4))],
            )

        assert_scales(_of, 400, lambda material: select(material, 40_000), factor=4)

    @pytest.mark.parametrize("piece", ["a", "a\\", "\\", '"', "0x41,", "a "])
    def test_one_line_costs_its_reading_and_bounded_memory(self, piece: str) -> None:
        def _of(size: int) -> Material:
            return Material(
                claims=[_claim(1, f'It holds "{"a" * 100}".')],
                answers=[Answer('- "x" (source: ev_0004)', piece * (size // len(piece)))],
            )

        # More rows than are held at once, and then twice that.
        room = 1_500
        small, large = _of(30_000), _of(60_000)
        assert_scales(_of, 40_000, lambda material: select(material, room), factor=4)
        held = peak_bytes(lambda: select(small, room))
        assert peak_bytes(lambda: select(large, room)) < held + 1_000_000

    def test_very_many_labels_take_a_bounded_line(self) -> None:
        claims = [_claim(n, "same words") for n in range(50_000)]
        shown = select(Material(claims=claims), 5_000)

        assert _length(Material(claims=claims), shown) <= 5_050
        assert len(shown.unnamed) <= 900


class _Model:
    """Answers every section with a text, and keeps what each was sent first."""

    def __init__(self) -> None:
        self.sent: dict[str, str] = {}

    async def ainvoke(self, messages: list[BaseMessage], **_: Any) -> Any:
        text = str(messages[1].content)
        section = text.split("The evidence for the ", 1)[-1].split(" section", 1)[0]
        self.sent.setdefault(section, text)
        return SimpleNamespace(content=json.dumps({"text": "An example."}))


def _composed(claims: int, pack: str = "", **options: Any) -> tuple[dict[str, str], list[str]]:
    llm = _Model()
    composer = ReportComposer(llm=llm, per_section_timeout=30, **options)  # type: ignore[arg-type]
    rows = [
        SimpleNamespace(
            claim=f"The sample writes value_{n} at 0x40{n:04x}. " + "It goes on so. " * 20,
            evidence_ref="ev_0001",
        )
        for n in range(claims)
    ]
    report = MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="e" * 64)), verdict="Malware"
    )
    with patch(
        "malspark.reporting.composer.structured_output_supported_for_llm", return_value=False
    ):
        asyncio.run(
            composer.compose(
                report,
                isr_reports={"static": SimpleNamespace(claims=rows)},
                facts_block=pack or "Facts read before analysis",
            )
        )
    return llm.sent, composer.degradations


class TestTheRequest:
    def test_one_that_fits_is_what_no_window_sends(self) -> None:
        unbounded, _said = _composed(20)
        fits, _said = _composed(20, window_tokens=200_000, output_cap=1000)

        assert fits == unbounded and SELECTED_NOTE not in "".join(fits.values())

    def test_one_that_does_not_fit_is_a_selection_within_the_window(self) -> None:
        pack = "Facts read before analysis\n" + "\n".join(
            f'- 0x4{n:05x} ("part_{n}"): 1 string' for n in range(1_000)
        )
        sent, said = _composed(200, pack, window_tokens=16_000, output_cap=1000)
        prompt = sent["introduction"]

        assert SELECTED_NOTE + SELECTED_NO_READS_NOTE in prompt
        assert CLAIMS_BY_OPENING_HEADING in prompt
        assert 0.9 * 45_000 < len(_SYSTEM) + len(prompt) <= 45_000
        assert not [reason for reason in said if "exceeds" in reason]

    def test_a_window_with_no_room_still_shows_the_least_and_says_it_is_past(self) -> None:
        sent, said = _composed(200, window_tokens=2_000, output_cap=2_000)

        assert "static claim" in sent["introduction"]
        assert any("exceeds the 0 its model's context window leaves" in reason for reason in said)
