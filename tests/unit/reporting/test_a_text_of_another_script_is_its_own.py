"""Two texts are the same text by the letters of any script, not by the Latin ones alone.

A note in Cyrillic holds no Latin letter: read by those alone, every such note was the same text,
and a request said of one it left out that it stands whole elsewhere because another did.
"""

from __future__ import annotations

import json
import re

import pytest

from malspark.agents.tool_fence import quoted_value
from malspark.reporting.section_selection import (
    Claim,
    Material,
    OwnText,
    _letters,
    _Quoted,
    _same,
    rows_of,
    select,
)
from tests.linear_cost import assert_scales

FIRST = "\n".join(["Ваши файлы закрыты и не будут открыты."] * 9)
SECOND = "\n".join(["Напишите нам письмо, чтобы вернуть всё обратно быстро."] * 60)
RULE = "\n".join(["=" * 60] * 6)
STARS = "\n".join(["* " * 30] * 60)
CHINESE = "\n".join(["您的文件已被加密，请联系我们。"] * 20)
OTHER_CHINESE = "\n".join(["请在三天之内付款，否则数据将被公开。"] * 160)


def _said_of(shown_whole: str, left_out: str) -> tuple[bool, bool, list[str]]:
    parts = [f"part_{n}.exe" for n in range(400)]
    row = ", ".join([*parts[:200], quoted_value(left_out), *parts[200:]])
    pack = f"[ev_0002] index\n[ev_0003] note: {quoted_value(shown_whole)}\n- 401 texts: {row}"
    shown = select(Material(pack=pack), 3000).pack
    said = re.findall(r"\[(?:not shown|a text)[^\]]*\]", shown)
    return quoted_value(shown_whole) in shown, quoted_value(left_out) in shown, said


@pytest.mark.parametrize(
    ("whole", "left"),
    [(FIRST, SECOND), (RULE, STARS), (CHINESE, OTHER_CHINESE)],
    ids=["cyrillic", "no letters", "chinese"],
)
def test_a_text_left_out_does_not_stand_elsewhere_because_another_does(
    whole: str, left: str
) -> None:
    stands, shown, said = _said_of(whole, left)
    assert stands and not shown
    assert said
    assert not any("elsewhere in this request" in one for one in said)


def test_the_same_text_is_known_however_it_is_escaped() -> None:
    for text in (FIRST, CHINESE):
        escaped = json.dumps(text)
        assert _same(escaped) == _same(json.dumps(text, ensure_ascii=False))
        assert _same(escaped) == _same(json.dumps(escaped)) == _same(text.upper().lower())


def test_an_entry_holds_a_text_by_all_of_its_letters() -> None:
    assert OwnText("", "ev_0001", FIRST).stands_in(json.dumps({"note": FIRST}))
    assert not OwnText("", "ev_0001", FIRST).stands_in(json.dumps({"note": SECOND}))
    assert not OwnText("", "ev_0001", RULE).stands_in("a page with no such line")
    assert OwnText("", "ev_0001", RULE).stands_in(f"head\n{RULE}\ntail")


def test_the_places_of_the_letters_are_those_of_the_text() -> None:
    text = "İki DOSYA \\u0412 \\u001b, Übung\\n№ 7 \\ud840\\udc00"
    letters, begins, ends = _letters(text)
    assert letters == "ikidosyaвübung7𠀀"
    held = [text[a:b] for a, b in zip(begins, ends, strict=True)]
    assert held == [*"İkiDOSYA", "\\u0412", *"Übung7", "\\ud840\\udc00"]


@pytest.mark.parametrize(
    ("one", "other"),
    [
        ("ΟΙ ΦΑΚΕΛΟΙ ΣΑΣ", json.dumps("ΟΙ ΦΑΚΕΛΟΙ ΣΑΣ")),
        ("𠀀𠀁 text", json.dumps("𠀀𠀁 text")),
        ("Ваши файлы", json.dumps("ВАШИ ФАЙЛЫ").upper().replace("U", "u")),
    ],
    ids=["greek", "a pair of halves", "upper case digits"],
)
def test_two_spellings_are_one_text(one: str, other: str) -> None:
    assert _same(one) == _same(other)


def test_two_paths_are_two_texts() -> None:
    assert _same(r"C:\udead1") != _same(r"C:\udaaa1")


def test_a_quotation_written_as_escapes_ends_no_row_inside_one() -> None:
    quoted = "Ваши файлы закрыты навсегда ключ"
    claims = [Claim("static claim 1", "", f'The note says "{quoted}".', "")]
    around = [json.dumps(f"слово{n} ещё", ensure_ascii=True)[1:-1] for n in range(120)]
    text = " ".join([*around[:60], json.dumps(quoted)[1:-1], *around[60:]])
    rows = [piece.text for piece in rows_of(text, _Quoted(claims))]
    assert len(rows) > 2 and "".join(rows).replace(" ", "") == text.replace(" ", "")
    assert any(json.dumps(quoted)[1:-1] in row for row in rows)
    assert not [row for row in rows if re.search(r"\\(?:u[0-9a-f]{0,3})?\Z", row)]


def test_a_text_a_claim_quotes_is_found_in_its_own_script() -> None:
    quoted = _Quoted([])
    letters = _same("Напишите нам письмо")
    quoted.by_start[letters[:8]] = [letters]
    row = "x" * 40 + "Напишите нам письмо" + "y" * 40
    assert quoted.within(row) == [(letters, 40, 40 + len("Напишите нам письмо"))]


@pytest.mark.parametrize(
    "unit", ["Напишите \\u0412 ", "\\", "\\ud840"], ids=["text", "run", "halves"]
)
def test_reading_the_letters_stays_linear(unit: str) -> None:
    assert_scales(lambda size: unit * (size // len(unit)), 40_000, _letters)
