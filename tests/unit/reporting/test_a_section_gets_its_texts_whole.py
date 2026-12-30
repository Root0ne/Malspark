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

from malspark.agents.ledger_reads import LedgerReads
from malspark.agents.tool_fence import quoted_value
from malspark.reporting.composer import (
    BELOW_THE_STEP,
    SelectedFrame,
    sandbox_detonations,
    selected_note,
    selected_request,
)
from malspark.reporting.section_selection import (
    CODE_CHARS,
    LEFT_OUT,
    LONG_FACT_CHARS,
    TOGETHER_CHARS,
    Answer,
    Claim,
    Material,
    Selection,
    reads_as_text,
    select,
)
from malspark.reporting.verdict_grounds import Shown
from malspark.schemas.evidence import LedgerEntry
from tests.linear_cost import assert_scales, assert_under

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
        shown = select(_material(NOTE, reads=True), 1_200)
        # As the text is, not as a quoted value writes it out.
        length = len(NOTE)

        said = f'[not shown, a text of {length:,} characters that begins "YOUR ID: 00 Your files'
        assert said in shown.pack
        assert 'in ev_0002: read_evidence {"evidence_id": "ev_0002"}]' in shown.pack
        closed = select(_material(NOTE), 1_200).pack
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

    def _own_left(self) -> tuple[Material, Selection]:
        claims = tuple(_claim(n, f'It says "Do not try the way {n}, it never".') for n in (3, 4))
        material = _material(NOTE * 3, claims=claims, reads=True)
        return material, select(material, 2_500)

    def test_a_section_is_told_of_its_own_that_found_no_room(self) -> None:
        material, shown = self._own_left()
        line = selected_note(material, shown, reads=True).split("\n")[-1]
        assert line.startswith("NOT SHOWN, AND THIS SECTION'S CLAIMS SPEAK OF IT: a text of")
        assert line.endswith(", in ev_0002.") and "YOUR ID: 00" in line
        # One no claim speaks of is no text of the section's.
        other = _material(NOTE * 3)
        assert "\n" not in selected_note(other, select(other, 2_500), reads=True)

    def test_it_is_to_be_opened_where_the_call_shows_it_whole_and_fits(self) -> None:
        material, shown = self._own_left()
        whole = f"[strings]\n{json.dumps({'text': NOTE * 3})}"

        def _line(answer: str, spare: int) -> str:
            note = selected_note(
                material, shown, reads=True, opened=lambda _entry: answer, spare=spare
            )
            return note.split("\n")[-1]

        said = _line(whole, len(whole) + 3_000)
        assert "open it before you write: a text of" in said
        assert f'read_evidence {{"evidence_id": "ev_0002"}} answers {len(whole):,} char' in said
        for answer, spare in ((whole, len(whole)), (whole[:-90], 90_000), ("", 90_000)):
            assert "open it" not in _line(answer, spare)

    def test_a_request_orders_no_call_that_takes_it_over_its_bound(self) -> None:
        claims = tuple(_claim(n, f'It says "Do not try the way {n}, it never".') for n in (3, 4))
        text = NOTE * 9
        assert len(str(quoted_value(text))) < LONG_FACT_CHARS
        material = _material(text, claims=claims, reads=True)
        for size in (len(text) + 40, 90_000):
            answer = text.ljust(size)
            frame = SelectedFrame(
                "ransom_note", asked="Write it.", opened=lambda _entry, a=answer: a
            )
            for room in (9_000, 14_000, 20_000):
                request = selected_request(frame, material, room)
                if "open it before you write" in request.text:
                    assert len(request.text) + size <= room

    def test_what_a_read_shows_whole(self) -> None:
        def _entry(name: str, output: str) -> LedgerEntry:
            return LedgerEntry(id=name, agent="static", tool="strings", output=output)

        reads = LedgerReads([_entry("ev_0002", NOTE)])
        assert NOTE.strip() in reads.whole_answer("ev_0002")
        assert reads.whole_answer("ev_0002") in reads.read({"evidence_id": "ev_0002"})
        assert reads.whole_answer("ev_0009") == ""
        reads._sizer = SimpleNamespace(_max_output_chars=200)  # type: ignore[assignment]
        assert reads.whole_answer("ev_0002") == ""

    def test_one_no_request_can_hold_is_read_by_its_rows(self) -> None:
        text = "\n".join(f"The part {n} opens name_{n}.dat and writes it." for n in range(400))
        assert len(text) > LONG_FACT_CHARS
        pack = f"[ev_0002] texts: {quoted_value(text)}"
        shown = select(Material(pack=pack, asked="It opens name_233.dat."), 3_000)
        assert "name_233.dat" in shown.pack and "a text of" not in shown.pack

    @pytest.mark.parametrize(
        "row",
        [
            "0040{n:04x}  4d 5a 90 00 03 00 00 {n:02x}  MZ......",
            "{n},name_{n}.dll,0x{n:x},true",
            "| {n} | name_{n} | {n} |",
            "name_{n}.dll\topen_{n}\tyes, it is",
            "0x40{n:04x}: mov eax, 0x{n:x}",
        ],
    )
    def test_a_long_table_is_read_by_its_rows(self, row: str) -> None:
        table = "\n".join(row.format(n=n) for n in range(100, 300))
        assert not reads_as_text(str(quoted_value(table)))

    @pytest.mark.parametrize(
        "line",
        [
            "setting.name_{n} = value-{n}",
            "Setting{n}   =   {n}",
            "stop /f /im program_{n}.exe",
            "del %TEMP%\\part_{n}.tmp",
        ],
    )
    def test_the_lines_of_a_configuration_or_a_script_are_no_table(self, line: str) -> None:
        text = "\n".join(line.format(n=n) for n in range(1_000, 1_250))
        assert CODE_CHARS < len(text) < LONG_FACT_CHARS
        assert reads_as_text(str(quoted_value(text)))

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

    def test_a_row_of_a_record_with_the_name_of_its_own_list(self) -> None:
        # A line closes one record and opens the next, and no list is named by the one before.
        body = json.dumps(
            {
                "alpha": [{"part": f"a_{n}.exe", "size": n} for n in range(150)],
                "beta": [{"part": f"b_{n}.exe", "size": n} for n in range(150)],
            },
            indent=1,
        ).replace("},\n  {", "}, {")
        given = select(
            Material(answers=[Answer('- "x"', body)], asked="It holds a_77.exe, b_99.exe."), 2_500
        ).answers[0]
        assert given is not None
        for name, part in (("alpha", "a_77.exe"), ("beta", "b_99.exe")):
            before = given[0][: given[0].index(part)]
            assert re.findall(r'"(alpha|beta)"', before)[-1:] == [name]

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

    @pytest.mark.parametrize(("name", "mark"), [("run_900.exe", "d2"), ("go_900.exe", "d3")])
    def test_a_list_within_a_list_leaves_it_its_own(self, name: str, mark: str) -> None:
        # The names behind the list that is closed are still of the detonation around it.
        fact = "- later: " + json.dumps(
            [
                {
                    "observed": f"started (detonation {number})",
                    "rows": [["a", "b"], *(f"{word}_{n}.exe" for n in range(1_500))],
                }
                for number, word in ((2, "run"), (3, "go"))
            ]
        )
        shown = select(Material(facts=[fact], asked=f"It ran {name}."), 3_000).facts[0]
        assert re.findall(r"\((d\d)[,)]", shown[: shown.index(name)])[-1:] == [mark]

    def test_the_heading_of_an_answer_says_it(self) -> None:
        answers = [
            Answer(
                '- "processes" (source: ev_0020)',
                "\n".join(f"later_{n}.exe started part_{n}.exe" for n in range(900)),
            ),
            Answer('- "strings" (source: ev_0011)', "a text"),
        ]
        material = Material(answers=answers, detonations=self.HELD)
        assert [one.head for one in material.marked_answers] == [
            '- "processes" (source: ev_0020) (d2)',
            '- "strings" (source: ev_0011)',
        ]
        request = selected_request(SelectedFrame("discovery", tools=2), material, 20_000)
        assert "(source: ev_0020) (d2)" in request.text
        # A correction that asks about the entry says it as well.
        assert "(source: ev_0020) (d2)" in request.about("What of ev_0020?", 5_000)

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


class TestWhatTheSelectionAddsIsNoEntrys:
    def _shown(self, reads: bool = False) -> tuple[str, bool, str]:
        facts = f"[ev_0002] index: functions\n[ev_0003] texts: {_row(NOTE)[2:]}"
        return Shown(decided="It holds `part_377.exe`.", facts=facts, reads=reads).text(3_000)

    def test_the_facts_a_ground_is_held_to_hold_none_of_it(self) -> None:
        text, part, facts = self._shown()
        assert part and LEFT_OUT in text and "a text of" in text
        assert "part_377.exe" in facts and "[ev_0003] texts: " in facts
        assert not any(said in facts for said in (LEFT_OUT, "not shown", "a text of", "YOUR ID"))

    def test_no_words_stand_across_a_place_left_out(self) -> None:
        facts = self._shown()[2]
        line = next(line for line in facts.split("\n") if line.startswith("[ev_0003]"))
        whole = f"[ev_0003] texts: {_row(NOTE)[2:]}"
        parts = line.split("\0")
        assert len(parts) > 1 and all(one.strip() in whole for one in parts)

    def test_the_head_of_a_list_is_the_entry_s_own(self) -> None:
        lists = [f"indicators of {w} (90 of 90 listed): {_indicators(w)}" for w in ("go", "stop")]
        facts = f"[ev_0003] {'; '.join(lists)}"
        asked = "It names `stop_60.exe`."
        shown = select(Material(pack=facts, asked=asked), 1_200)
        assert "stop_60.exe" in shown.pack and shown.pack_held.count("\0") > 1
        parts = [one.strip() for one in shown.pack_held.split("\0") if one.strip()]
        assert all(one in facts for one in parts)
        assert any("indicators of stop" in one for one in parts)

    def test_no_call_is_named_the_question_does_not_offer(self) -> None:
        assert "read_evidence" not in self._shown()[0]
        assert 'read_evidence {"evidence_id": "ev_0003"}' in self._shown(reads=True)[0]


@pytest.mark.parametrize("lined", [False, True], ids=["one line", "many"])
@pytest.mark.parametrize(
    "piece",
    ['[{"a": 1, ', '"a 1": "', "x | ", "1 of 2 listed): ", "{ ", '{"a": [', "} else {", "--x"]
    + [f'"{"some words of a text " * 20}", ', "]", '}"', "(", "( ", "[", "{", ") ", "}, {"]
    + ["\\", '"\\', "\\n", '\\"'],
)
def test_the_cost_is_linear_in_a_hostile_text(piece: str, lined: bool) -> None:
    piece += "\n" if lined else ""

    def _of(size: int) -> Material:
        text = piece * (size // len(piece))
        return Material(pack=f"[ev_0002] {text}", answers=[Answer('- "x" (ev_0004)', text)])

    assert_scales(_of, 60_000, lambda material: select(material, 6_000), factor=4)


@pytest.mark.parametrize("piece", ["(", "( ", "[", "{", "x("])
def test_the_cost_is_linear_in_the_brackets_of_one_line_of_many(piece: str) -> None:
    def _of(size: int) -> Material:
        body = "\n".join(["a line of it", piece * (size // len(piece)), *["b"] * 50])
        return Material(answers=[Answer('- "x" (ev_0004)', body)])

    assert_scales(_of, 4_000, lambda material: select(material, 2_000), factor=4)


@pytest.mark.parametrize("piece", ["A", "Ab ", "'", "ab '", "a,", "=", "| ", "0", "x  "])
def test_a_table_is_looked_for_in_a_value_at_the_cost_of_its_length(piece: str) -> None:
    values = ["ab " + piece * (11_000 // len(piece)) + str(n) for n in range(24)]
    material = Material(pack=f"[ev_0002] {_row(*values, names=4)}")
    # Read once a character it takes a tenth of a second, and half a minute read from each.
    assert_under(lambda: select(material, 2_000), 5)


def test_a_line_shown_in_part_keeps_the_name_of_its_entry() -> None:
    def _part(entry: int, part: int) -> str:
        said = " same words again" * (entry * part % 5 + 1)
        keys = " opened " + " ".join(f"key_{entry}_{part}_{n}" for n in range(part + 1))
        return f"value_{entry}_{part}.exe{said if (entry + part) % 2 else keys}"

    lines = [
        f"[ev_{entry:04d}] indicators of thing{entry} (5 of 5 listed): "
        + " | ".join(_part(entry, part) for part in range(5))
        for entry in range(2, 22)
    ]
    material = Material(pack="\n".join(lines), asked="It starts `value_7_3.exe`.")
    for room in range(1_000, 7_000, 100):
        for line in select(material, room).pack.split("\n"):
            assert line.startswith(("[ev_", "- ")) or line.strip() in ("", LEFT_OUT)


@pytest.mark.parametrize("piece", ["\\", "\\\\ ", "\\\\x"])
def test_the_cost_is_linear_in_the_backslashes_of_a_quoted_value(piece: str) -> None:
    def _of(size: int) -> Material:
        return Material(pack=f"[ev_0002] {_row(piece * (size // len(piece)), names=4)}")

    assert_scales(_of, 4_000, lambda material: select(material, 2_000), factor=4)


def test_a_value_is_parted_only_where_it_is_a_run_of_texts() -> None:
    value = "command.exe " + " ".join(f"/part{n}" for n in range(60))
    assert 320 < len(value) < TOGETHER_CHARS
    pack = select(_material(value, RUN), 3_000).pack
    assert (value in pack) or "/part30" not in pack
