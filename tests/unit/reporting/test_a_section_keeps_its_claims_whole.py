"""A section that is given a selection of its material keeps its own claims whole.

A claim is shown whole or by its opening, never with a hole in it; the code a claim names is
shown by the rows that decide; and the request says once what a place left out does not mean.
"""

from __future__ import annotations

import re
from dataclasses import replace

import pytest

from malspark.pipeline.validation import EntryTexts
from malspark.reporting import section_selection
from malspark.reporting.composer import (
    CLAIMS_BY_OPENING_HEADING,
    SELECTED_NO_READS_NOTE,
    SELECTED_NOTE,
    SELECTED_READS_NOTE,
    _material,
    selected_note,
)
from malspark.reporting.section_selection import (
    _COMPARES_RE,
    _HANDS_A_TEXT_RE,
    CLAIMS_SHARE,
    DECIDING_LEFT,
    LEFT_OUT,
    WHERE_QUOTED_LEAD,
    Answer,
    Claim,
    Elsewhere,
    Material,
    select,
)
from malspark.schemas.evidence import LedgerEntry
from tests.linear_cost import assert_scales

PLACE = "0x401000"


def _claim(number: int, words: str, agent: str = "static") -> Claim:
    label = f"{agent} claim {number}"
    return Claim(label, f'- [{label}] "{words}"', words, " [ev_0002]")


def _claims(count: int) -> list[Claim]:
    return [
        _claim(
            n,
            f"The part {n} is read. It writes value_{n}. " + "It goes on in the same way. " * 12,
        )
        for n in range(count)
    ]


def _listing(lines: int) -> str:
    return "\n".join(f"  v{n} = part_{n}.name_{n};" for n in range(lines))


ANSWERS = [Answer(f'- "listing" (source: ev_{n:04d})', _listing(300)) for n in range(10, 16)]


class TestTheClaims:
    def test_all_stand_whole_before_any_tool_answer(self) -> None:
        claims = _claims(60)
        need = sum(len(claim.line) + 1 for claim in claims)
        shown = select(Material(claims=claims, answers=ANSWERS), int(need / CLAIMS_SHARE) + 50)

        assert shown.claims == [claim.line for claim in claims]
        assert not shown.openings and not shown.unnamed
        assert any(given and given[0] for given in shown.answers)

    @pytest.mark.parametrize("room", [3_000, 6_000, 12_000, 25_000])
    def test_one_is_whole_or_its_opening(self, room: int) -> None:
        claims = _claims(60)
        others = [
            _claim(
                n, f"The part {n} was seen. {'It is so. ' * 30}It never writes value_{n}.", "net"
            )
            for n in range(60)
        ]
        rows = [Elsewhere(c.label, f'- [{c.label}] "The part…" [ev_0002]', c) for c in others]
        shown = select(Material(claims=claims, answers=ANSWERS, elsewhere=rows), room)

        words = {claim.label: claim.words for claim in (*claims, *others)}
        for line in (*shown.claims, *shown.openings, *shown.elsewhere):
            label, text = re.match(r'- \[([^\]]+)\] "([^"]*)"', line).groups()  # type: ignore[union-attr]
            begins = text.removesuffix("…").removesuffix(f" {LEFT_OUT}")
            assert LEFT_OUT not in begins and words[label].startswith(begins)

    def test_another_section_s_that_denies_one_of_them_goes_in_whole(self) -> None:
        own = _claim(1, "The option --quick reads 9 parts.")
        words = "The names do not fit the code. " + "It was read once more. " * 9
        said = f"{words}So --quick does not read 9 parts. — [ev_0007] `rate = 0x3f9e;`"
        other = Claim("net claim 1", f'- [net claim 1] "{said}"', words, read=said)
        plain = [_claim(n, f"It reads part_{n}.", "peer") for n in range(400)]
        rows = [Elsewhere(c.label, f'- [{c.label}] "It…"', c) for c in (*plain, other)]
        shown = select(Material(claims=[own], answers=ANSWERS, elsewhere=rows), 30_000)

        assert any(line.startswith(other.line) for line in shown.elsewhere)

    def test_one_in_the_words_of_the_section_s_task_goes_in_first(self) -> None:
        said = "The order of the steps: one, then two, then three. " + "It goes on so. " * 40
        material = Material(claims=[*_claims(60), _claim(99, said)], answers=ANSWERS)
        task = "List the steps of the program in their order."

        assert "static claim 99" not in select(material, 12_000).whole_claims
        assert "static claim 99" in select(replace(material, task=task), 12_000).whole_claims

    def test_a_word_of_the_task_many_claims_use_counts_nothing(self) -> None:
        """Plain words are in every task and in most claims: names and values go before them."""
        plain = [
            _claim(n, f"What the program does from its state, part {n}. " + "It goes on so. " * 20)
            for n in range(100, 140)
        ]
        material = Material(claims=[*_claims(60), *plain], answers=ANSWERS)
        task = "State what the program does from its start."

        chosen = select(material, 12_000).whole_claims
        assert chosen and select(replace(material, task=task), 12_000).whole_claims == chosen

    def test_the_openings_are_of_the_claims_that_count_most(self) -> None:
        said = "The order of the steps: one, then two. " + "It goes on so. " * 400
        material = Material(
            claims=[*_claims(60), _claim(99, said)],
            answers=ANSWERS,
            task="List the steps of the program in their order.",
        )
        shown = select(material, 9_000)

        assert shown.unnamed and "static claim 99" not in shown.whole_claims
        assert any("[static claim 99]" in line for line in shown.openings)

    def _noted(self, ref: str) -> Claim:
        rows = [
            LedgerEntry(id=f"ev_000{n}", agent="static", tool=tool, output=output)
            for n, tool, output in (
                (1, "strings", "alpha_part.exe and beta_part.exe"),
                (2, "imports", "beta_part.exe"),
            )
        ]
        claim = {
            "label": "static claim 1",
            "claim": 'It names "alpha_part.exe" and "beta_part.exe".',
            "evidence_ref": ref,
        }
        return _material({"claims": [claim]}, EntryTexts.from_ledger(rows, None), None).claims[0]

    def test_the_note_on_a_whole_one_repeats_no_entry_it_cites(self) -> None:
        assert WHERE_QUOTED_LEAD in self._noted("ev_0002").line
        # Both values are in an entry the claim cites.
        assert self._noted("ev_0001").whole == self._noted("ev_0001").line.split(" (the run")[0]
        # One is held by an entry it does not cite: that one stays named, the other goes.
        whole = self._noted("ev_0002").whole
        note = whole.partition(f"({WHERE_QUOTED_LEAD}")[2]
        assert "alpha_part.exe" in note and "ev_0001 (strings)" in note
        assert "beta_part.exe" not in note and whole.endswith(")")

    def test_a_value_the_note_says_more_of_stays(self) -> None:
        note = f' ({WHERE_QUOTED_LEAD}"C:\\\\a.exe" (started from here) is in ev_0002 (events))'
        claim = _claim(1, "It ran C:\\\\a.exe — ev_0002")
        claim = Claim(claim.label, claim.line + note, claim.words)
        assert claim.whole == claim.line


def _code(rows: int = 160) -> str:
    """A function of many like rows, a few of which decide."""
    lines = [f"  field_{n} = table_{n}.name_{n} + base_{n};" for n in range(rows)]
    lines[40] = '  iVar1 = compare(pcVar1,"-V");'
    lines[80] = "  if (command == 8) {"
    lines[120] = "  uVar2 = FUN_00402000(param_1,param_2);"
    return "void FUN_00401000(void) {\n" + "\n".join(lines) + "\n}"


DECIDING = ('compare(pcVar1,"-V")', "command == 8", "FUN_00402000(param_1")


class TestTheCodeOfAFunction:
    def _given(self, words: str, room: int = 3_000) -> tuple[str, str]:
        answer = Answer(f'- "decompile" ["{PLACE}"] (source: ev_0009)', _code())
        given = select(Material(claims=[_claim(1, words)], answers=[answer]), room).answers[0]
        assert given is not None
        return given

    def test_one_a_claim_names_shows_what_it_compares_and_calls(self) -> None:
        rows, note = self._given(f"The function {PLACE} calls FUN_00402000.")

        assert all(line in rows for line in DECIDING)
        assert re.fullmatch(r"\(\d+ of \d+ rows\)", note)

    def test_the_caller_of_one_a_claim_names_shows_the_call(self) -> None:
        rows, _note = self._given("The function 0x402000 parts a line.")

        assert DECIDING[2] in rows

    def test_the_caller_of_one_a_claim_names_by_its_name_shows_the_call(self) -> None:
        call = "  iVar1 = install_service(param_1,param_2);"
        body = _code().replace("  field_140 = table_140.name_140 + base_140;", call)
        answer = Answer('- "decompile" ["main"] (source: ev_0009)', body)
        for words, decides in (
            ("The function install_service sets it up.", 1),
            ("The function remove_service is not called.", 0),
        ):
            given = select(Material(claims=[_claim(1, words)], answers=[answer]), 3_000)
            shown = given.answers[0]
            assert shown is not None
            assert (call.strip() in shown[0]) is bool(decides)

    def test_the_heading_counts_those_left_out(self) -> None:
        lines = "\n".join(f"  if (command == {n}) {{ run_{n}(); }}" for n in range(2, 300))
        answer = Answer(f'- "decompile" ["{PLACE}"] (source: ev_0009)', f"{lines}\n")
        claim = _claim(1, f"The function {PLACE} runs a command.")
        given = select(Material(claims=[claim], answers=[answer]), 3_000).answers[0]

        assert given is not None
        shown, of, left = map(int, re.findall(r"\d+", given[1]))
        assert given[1].endswith(f", {DECIDING_LEFT.format(count=left)})")
        assert left == of - shown


@pytest.mark.parametrize("words", [f"The function {PLACE} runs.", "Another one runs."])
def test_a_row_that_prints_a_text_counts_and_is_not_in_the_number(
    words: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(section_selection, "DECIDES", 50.0)
    call = '  report_problem("The archive is damaged");'
    body = _code().replace("  field_140 = table_140.name_140 + base_140;", call)
    answer = Answer(f'- "decompile" ["{PLACE}"] (source: ev_0009)', body)
    given = select(Material(claims=[_claim(1, words)], answers=[answer]), 2_000).answers[0]

    assert given is not None
    assert (call.strip() in given[0]) is (PLACE in words)
    assert re.fullmatch(r"\(\d+ of \d+ rows\)", given[1])


@pytest.mark.parametrize(
    "row",
    [
        "if (x == 0xFF) {",
        "if (x == 0xC0000005) {",
        "if (x == 0xff) {",
        "if (x == L'V') {",
        "if (x == 'a') {",
        "if (8 == x) {",
        "if (x == PAGE_EXECUTE) {",
        "if (x == -1) {",
        "if (x < 0.5) {",
        "if (x == 8U) {",
        "case 5:",
        'iVar1 = strcmp(p,"-s");',
        'if (strcmp(p,"-s") == 0) {',
        "if (x == (int)0x1f4) {",
        "if (*p == (char *)0x20) {",
        'iVar1 = (int)strcmp(p,"-s");',
    ],
)
def test_a_row_that_decides(row: str) -> None:
    assert _COMPARES_RE.search(row)


@pytest.mark.parametrize(
    "row",
    [
        "if (a == b) {",
        "if (a == bad) {",
        "if (x == count) {",
        "if (x == 0) {",
        "if (x == NULL) {",
        "if (x == '\\0') {",
        "if (x == DAT_00401000) {",
        "if (x == PTR_DAT_00401000) {",
        "if (x == (int)y) {",
        'puts("hello");',
        'log_message(1, "started");',
        "vector<abc> v;",
        "array<8> v;",
        "x <<= 4;",
        "y = x >> 8;",
        "p->f = 3;",
        "switch (x) {",
    ],
)
def test_a_row_that_does_not(row: str) -> None:
    assert not _COMPARES_RE.search(row)


@pytest.mark.parametrize("reads", [True, False])
def test_what_a_place_left_out_does_not_mean_is_said_once(reads: bool) -> None:
    material = Material(claims=_claims(40), answers=ANSWERS)
    note = selected_note(material, select(material, 9_000), reads=reads)

    assert note == SELECTED_NOTE + (SELECTED_READS_NOTE if reads else SELECTED_NO_READS_NOTE)
    assert note.count("no ground to write") == note.count("leave the point out") == 1
    assert ("read_evidence" in note) is reads
    # A tool, or the bound of an answer, can have cut it: what was cut nobody read.
    assert "stands in this run's record" in note
    assert "or was cut from an answer before it came here" in note
    assert "was read in this run" not in note


def test_the_heading_of_the_openings_says_what_the_rest_of_a_claim_can_do() -> None:
    assert "can limit or take back what the opening says" in CLAIMS_BY_OPENING_HEADING
    # True where nothing can be opened too: how to open one the note says.
    assert "never state the claim from its opening alone" in CLAIMS_BY_OPENING_HEADING


@pytest.mark.parametrize(
    "piece",
    [
        '"a" is in ev_0001 (x); ',
        '"',
        '"a" is in ',
        "ev_1, ",
        "(",
        "a(",
        "== ",
        "case(",
        '\\"',
        "a.",
        "0",
        "== 0",
        "(0.",
        "A_",
    ],
)
def test_the_cost_is_linear_in_a_hostile_text(piece: str) -> None:
    def _of(size: int) -> Material:
        text = piece * (size // len(piece))
        line = f'- [static claim 1] "x" ({WHERE_QUOTED_LEAD}{text}'
        claims = [Claim("static claim 1", line, "x"), _claim(2, f"The function {PLACE} runs.")]
        body = "\n".join(["  a = 1;", "  b = 2;", text])
        return Material(claims=claims, answers=[Answer(f'- "code" ["{PLACE}"]', body)])

    assert_scales(_of, 20_000, lambda material: select(material, 3_000), factor=4)


@pytest.mark.parametrize("piece", ["1.", "0.", "0.0", "1e", "a ", "x*", "_a.b"])
def test_what_compares_is_read_in_a_time_that_grows_with_the_row(piece: str) -> None:
    def _of(size: int) -> list[str]:
        long = piece * (size // len(piece))
        return [f'"< {long}1>"', f"x == ({long}1>", f"x == ({long})1>", f"f({long}1>"] * 5

    def _read(rows: list[str]) -> None:
        for row in rows:
            _COMPARES_RE.search(row)
            _HANDS_A_TEXT_RE.search(row)

    assert_scales(_of, 40_000, _read, factor=4)
