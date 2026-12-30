"""What a section written from a selection never loses the sense of.

A running text is shown whole or named where it stood; an option keeps what it does, a constant
the condition that sets it, a row what its list is a list of; and a row of the sandbox says the
detonation it was recorded in, taken out of its entry too.
"""

from __future__ import annotations

import json
import re
from types import SimpleNamespace

import pytest

from malspark.agents.tool_fence import quoted_value
from malspark.reporting.composer import BELOW_THE_STEP, sandbox_detonations, selected_note
from malspark.reporting.section_selection import (
    LEFT_OUT,
    TOGETHER_CHARS,
    Answer,
    Claim,
    Material,
    Selection,
    reads_as_text,
    select,
)
from tests.linear_cost import assert_scales

OPTIONS = [(f"--mode{n}", f"works in the way number {n} of the tool") for n in range(16)]
USAGE = "Usage: tool [options]\n" + "\n".join(f"  {o:12} {said}" for o, said in OPTIONS)
NOTE = (
    "YOUR ID: 00\n\nYour files are closed.\n"
    + "\n".join(f"{n}. Do not try the way {n}, it never opens a file." for n in range(20))
    + "\nWrite to us at help@example.org.\n"
)
SCRIPT = "; ".join(f"$v{n} = Get-Part -Name 'part {n}' | Select-Object Name" for n in range(12))
# A program's texts with nothing between them.
RUN = "".join(f"readPart{n}openFile{n}closeWindow{n} of the" for n in range(40))


def _claim(number: int, words: str) -> Claim:
    label = f"static claim {number}"
    return Claim(label, f'- [{label}] "{words}"', words, " [ev_0002]")


def _row(*texts: str, names: int = 400) -> str:
    """One line of the pack with ``texts`` among many short values."""
    short = [f"part_{n}.exe" for n in range(names)]
    held = [*short[: names // 2], *texts, *short[names // 2 :]]
    return f"- 0x401000 (own code): {len(held)} texts: {', '.join(map(quoted_value, held))}"


def _material(*texts: str, claims: tuple[Claim, ...] = (), **options: object) -> Material:
    pack = f"[ev_0002] index: functions\n{_row(*texts)}"
    return Material(claims=claims, pack=pack, **options)  # type: ignore[arg-type]


class TestARunningText:
    @pytest.mark.parametrize("text", [USAGE, NOTE, SCRIPT])
    @pytest.mark.parametrize("room", [900, 2_000, 3_000, 4_500, 6_000])
    def test_is_whole_or_not_there(self, text: str, room: int) -> None:
        whole = str(quoted_value(text))
        # What is asked for stands in its middle.
        asked = f"What is `{text[len(text) // 2 :][:50].replace(chr(10), ' ')}`?"
        pack = select(_material(text, asked=asked), room).pack

        assert LEFT_OUT in pack
        parts = [whole[at : at + 40] for at in range(120, len(whole) - 40, 40)]
        assert (whole in pack) or not any(part in pack for part in parts)

    @pytest.mark.parametrize("text", [USAGE, NOTE])
    def test_the_section_s_own_goes_in_first(self, text: str) -> None:
        quotes = [line for line in text.split("\n") if len(line) > 20][3:7]
        claims = tuple(_claim(n, f'It writes "{line}".') for n, line in enumerate(quotes, 1))
        # Many rows a claim names compete with it.
        more = Answer(
            '- "listing" (source: ev_0004)',
            "\n".join(f"call_{n}(0x40{n:04x}, part_{n}.dll);" for n in range(900)),
        )
        shown = select(_material(text, claims=claims, answers=[more]), 9_000)

        assert str(quoted_value(text)) in shown.pack
        assert not shown.own_left

    def test_its_place_says_what_it_is_how_long_and_how_it_is_read(self) -> None:
        shown = select(_material(NOTE), 1_200)
        length = len(str(quoted_value(NOTE)))

        said = f'[not shown, a text of {length:,} characters that begins "YOUR ID: 00 Your files'
        assert said in shown.pack
        assert 'in ev_0002: read_evidence {"evidence_id": "ev_0002"}]' in shown.pack
        closed = select(_material(NOTE, reads=False), 1_200).pack
        assert said in closed and "read_evidence" not in closed

    def test_a_second_copy_is_said_to_stand_elsewhere(self) -> None:
        claims = tuple(_claim(n, f'It says "Do not try the way {n}, it never".') for n in (3, 4))
        other = Answer('- "strings" (source: ev_0009)', _row(NOTE).replace("part_", "name_"))
        shown = select(_material(NOTE, claims=claims, answers=[other]), 6_000)

        given = shown.answers[0]
        assert given is not None
        assert (shown.pack + given[0]).count("Do not try the way 9") == 1
        assert "stands whole elsewhere in this request]" in shown.pack + given[0]

    def test_an_answer_that_is_one_text_is_one_row(self) -> None:
        answer = Answer('- "read_file" (source: ev_0005)', "\n".join([NOTE] * 6))
        given = select(Material(answers=[answer]), 2_000).answers[0]
        assert given == ("", f"(not shown, {len(answer.body):,} characters)")

    def test_a_long_report_is_read_by_its_rows(self) -> None:
        # One no request may hold whole: all or nothing would be nothing.
        body = "\n".join(f"The part {n} opens name_{n}.dat and writes it." for n in range(900))
        given = select(Material(answers=[Answer('- "report" (source: ev_0005)', body)]), 2_000)
        assert given.answers[0] is not None and "name_" in given.answers[0][0]

    def test_a_section_is_told_of_its_own_that_found_no_room(self) -> None:
        claims = tuple(_claim(n, f'It says "Do not try the way {n}, it never".') for n in (3, 4))
        material = _material(NOTE * 3, claims=claims)
        shown = select(material, 2_500)

        note = selected_note(material, shown, reads=True)
        line = note.split("\n")[-1]
        assert line.startswith("NOT SHOWN, AND THIS SECTION'S CLAIMS SPEAK OF IT, open it before")
        assert "ev_0002" in line and "YOUR ID: 00" in line
        assert "open it" not in selected_note(material, shown, reads=False)
        # One no claim speaks of is no text of the section's.
        other = _material(NOTE * 3)
        assert "\n" not in selected_note(other, select(other, 2_500), reads=True)

    def test_what_reads_as_one(self) -> None:
        for text in (USAGE, NOTE, SCRIPT):
            assert reads_as_text(str(quoted_value(text)))
        assert not reads_as_text(RUN)
        assert not reads_as_text("readPartOpenFile" * 80)
        listing = "\n".join(f"  v{n} = call_{n}(0x40{n:04x});" for n in range(400))
        assert not reads_as_text(listing)


class TestWhatBelongsTogether:
    @pytest.mark.parametrize("room", [900, 1_500, 2_500, 4_000])
    def test_an_option_with_what_it_does(self, room: int) -> None:
        rows = [{"option": option, "does": said} for option, said in OPTIONS * 12]
        listed = json.dumps([{**row, "at": n} for n, row in enumerate(rows)])
        fact = select(Material(pack=f"[ev_0002] options: {listed}"), room).pack

        shown = set(re.findall(r'"(--mode\d+)"', fact))
        assert shown and LEFT_OUT in fact
        for option, said in OPTIONS:
            assert option not in shown or f'"{option}", "does": "{said}"' in fact

    def test_an_option_alone_on_its_line_with_the_next(self) -> None:
        body = "\n".join(
            line
            for n in range(300)
            for line in (f"--flag-{n}", f"    sets value_{n} and what follows from it, at once;")
        )
        given = select(Material(answers=[Answer('- "help"', body)]), 3_000).answers[0]
        assert given is not None
        lines = given[0].split("\n")
        flags = [at for at, line in enumerate(lines) if line.startswith("--flag-")]
        assert flags
        for at in flags:
            assert lines[at + 1].startswith(f"sets value_{lines[at].rpartition('-')[2]} ")

    def test_a_constant_with_the_condition_that_sets_it(self) -> None:
        filler = [f"  a_{n} = b_{n}(c_{n}, d_{n});" for n in range(300)]
        block = [
            "  if (*DAT_fast == 0) {",
            "    if (*DAT_slow == 0) {",
            "      _DAT_rate_of_the_part = 0x3fb1;",
            "      _DAT_next_of_the_part = 0x3fb2;",
            "    }",
            "    else {",
            "      _DAT_rate_of_the_part = 0x3f92;",
            "      _DAT_next_of_the_part = 0x3f93;",
            "    }",
            "  }",
            "  else {",
            "    _DAT_rate_of_the_part = 0x3f63;",
            "  }",
        ]
        asked = "When is `_DAT_rate_of_the_part = 0x3f63` set?"
        body = "\n".join([*filler[:150], *block, *filler[150:]])
        answer = Answer('- "listing" (source: ev_0004)', body)
        given = select(Material(answers=[answer], asked=asked), 1_200).answers[0]

        assert given is not None and LEFT_OUT in given[0]
        assert "\n".join(line.strip() for line in block) in given[0]

    def test_a_row_with_what_its_list_is_a_list_of(self) -> None:
        lists = "; ".join(
            f"signature {name} ({n} of 60 listed): "
            + " | ".join(f"tool_{name}_{m}.exe opened key_{name}_{m}" for m in range(60))
            for n, name in ((60, "alpha"), (60, "beta"), (60, "gamma"))
        )
        pack = f"[ev_0003] signatures: {lists}"
        asked = "It opened key_beta_41, key_gamma_33."
        shown = select(Material(pack=pack, asked=asked), 1_800).pack

        for name, number in (("beta", 41), ("gamma", 33)):
            before = shown[: shown.index(f"key_{name}_{number}")]
            assert re.findall(r"signature (\w+) \(60 of 60 listed\)", before)[-1] == name
        # Said again where the rows before it were of another list.
        assert re.search(r"\[…\] \(signature gamma \(60 of 60 listed\)\) tool_gamma_", shown)

    def test_a_row_of_a_line_stands_behind_what_names_the_line(self) -> None:
        shown = select(_material(asked="It holds part_377.exe."), 1_500).pack
        row = shown.split("\n")[1]
        assert "part_377.exe" in row and row.startswith("- 0x401000 (own code): 400 texts: ")


def _indicators(word: str, count: int = 90) -> str:
    return " | ".join(
        f"{word}_{n}.exe (process {n}): opened key_{word}_{n} [task {1 + n % 2}]"
        for n in range(count)
    )


class TestADetonation:
    PACK = "\n".join(
        [
            f"[ev_0010] signatures: {_indicators('first')}",
            f"[ev_0020] detonation 2, launched with `-x`: signatures: {_indicators('later')}",
            "[ev_0011] kind: a program",
        ]
    )
    HELD = {"ev_0010": "d1", "ev_0020": "d2"}

    def _shown(self, room: int = 2_600) -> Selection:
        asked = "It opened key_first_61 and key_later_62."
        return select(Material(pack=self.PACK, detonations=self.HELD, asked=asked), room)

    def test_every_run_of_rows_says_it(self) -> None:
        lines = self._shown().pack.split("\n")
        assert lines[0].startswith("[ev_0010] (d1) signatures: ")
        assert "[ev_0011] kind: a program" in lines
        for line, mark in zip(lines[:2], ("d1", "d2"), strict=True):
            parts = [part for part in line.split(LEFT_OUT)[1:] if part.strip()]
            assert parts and all(part.lstrip().startswith(f"({mark}") for part in parts)

    def test_a_row_keeps_its_task(self) -> None:
        for line in self._shown().pack.split("\n")[:2]:
            for part in line.split(LEFT_OUT):
                assert part.count("opened key_") == part.count("[task ")

    def test_the_entries_the_claims_cite(self) -> None:
        material = Material(
            claims=[Claim("a claim 1", '- "It runs." [ev_0010, ev_0020]', "It runs.")],
            pack=self.PACK,
            detonations=self.HELD,
        )
        said = material.cited_detonations(select(material, 2_600))
        assert said.endswith("was recorded in: d1: ev_0010; d2: ev_0020")
        assert Material(claims=material.claims).cited_detonations(Selection()) == ""

    def test_a_list_of_a_long_fact_says_the_one_it_was_recorded_in(self) -> None:
        rows, others = (
            [f"{n} | sample.exe | {name}_{n} --x {n}" for n in range(1_500)]
            for name in ("run", "go")
        )
        fact = "- later: " + json.dumps(
            [
                {"observed": "Processes when launched with `-x` (detonation 2)", "rows": rows},
                {"observed": "Processes when launched with `-y` (detonation 3)", "rows": others},
            ]
        )
        asked = "It ran run_700, go_1200."
        shown = select(Material(facts=[fact], asked=asked), 3_000).facts[0]
        marks = re.findall(r"\[…\] \((d\d)", shown)
        assert {"d2", "d3"} == set(marks) and marks == sorted(marks)

    def test_a_run_of_one_detonation_marks_nothing(self) -> None:
        shown = select(Material(pack=self.PACK), 2_600).pack
        assert "(d1)" not in shown

    def test_which_entries_are_a_detonation_s(self) -> None:
        def _entry(name: str, tool: str, *marks: str, source: str = "pack") -> SimpleNamespace:
            observed = [SimpleNamespace(detonation=mark) for mark in marks]
            return SimpleNamespace(
                id=name, tool=tool, source=source, agent="pipeline", observed_in=observed, facts={}
            )

        own = _entry("ev_0010", "sandbox_processes")
        other = _entry("ev_0011", "strings")
        later = _entry("ev_0020", "sandbox_processes", "d2")
        held = sandbox_detonations(SimpleNamespace(evidence_index=[own, other, later]))  # type: ignore[arg-type]
        assert held == {"ev_0010": "d1", "ev_0020": "d2"}
        one = SimpleNamespace(evidence_index=[own, other])
        assert sandbox_detonations(one) == {}  # type: ignore[arg-type]


def test_a_request_denser_than_the_mean_of_its_run_stays_below_the_step() -> None:
    # The densest of the stored first requests held 1.123 times the tokens its run's mean says.
    assert BELOW_THE_STEP * 1.123 < 1


@pytest.mark.parametrize(
    "piece",
    ['[{"a": 1, ', '"a 1": "', "x | ", "1 of 2 listed): ", "{ ", '{"a": [', "} else {\n", "--x\n"]
    + [f'"{"some words of a text " * 20}", ', "]", '}"'],
)
def test_the_cost_is_linear_in_a_hostile_text(piece: str) -> None:
    def _of(size: int) -> Material:
        text = piece * (size // len(piece))
        return Material(pack=f"[ev_0002] {text}", answers=[Answer('- "x" (ev_0004)', text)])

    assert_scales(_of, 60_000, lambda material: select(material, 6_000), factor=4)


def test_a_value_is_parted_only_where_it_is_a_run_of_texts() -> None:
    value = "command.exe " + " ".join(f"/part{n}" for n in range(60))
    assert 320 < len(value) < TOGETHER_CHARS
    pack = select(_material(value, RUN), 3_000).pack
    assert (value in pack) or "/part30" not in pack
