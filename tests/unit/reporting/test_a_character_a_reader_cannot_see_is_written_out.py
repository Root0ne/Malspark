"""A character that shows nothing, or turns the text round it, is printed as its escape.

A file named with a direction override shows as another name in any viewer that
applies it. Every rendered surface writes such a character out where it stands
(``\\u202e``) and drops none; a line break and a tab stay what they are, a sign
that is seen stays itself, and a joiner or a selector stays where a word or an emoji needs it.
"""

from __future__ import annotations

import unicodedata

import pytest

from malspark.reporting.figures import build_process_tree
from malspark.reporting.models import (
    DynamicBehavior,
    FamilyAttribution,
    FileHashes,
    MalwareReport,
    ProcessNode,
    SampleIdentity,
)
from malspark.reporting.renderers.html import HtmlRenderer
from malspark.reporting.renderers.layout import ANALYST, BUNDLE, FULL
from malspark.reporting.renderers.markdown import MarkdownRenderer
from malspark.utils import written_forms
from malspark.utils.written_forms import code_escape
from tests.linear_cost import assert_ratio, assert_scales

OVERRIDE, ZERO_WIDTH, ISOLATE, ESCAPE = "\u202e", "\u200b", "\u2066", "\x1b"
NAME = f"inv{OVERRIDE}fdp.exe"


def _report() -> MalwareReport:
    return MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64), file_name=NAME),
        verdict="Malware",
        executive_summary=f"It drops {NAME} and `{NAME}`.\n\nIt{ZERO_WIDTH} runs{ISOLATE} it.",
        attribution=FamilyAttribution(family=f"Fam{ESCAPE}ily"),
        dynamic=DynamicBehavior(process_tree=[ProcessNode(pid=1, name=NAME)]),
    )


def _unseen(text: str) -> set[str]:
    return {c for c in text if unicodedata.category(c) in ("Cc", "Cf") and c not in "\n\t"}


@pytest.mark.parametrize("layout", [ANALYST, BUNDLE, FULL])
@pytest.mark.parametrize("renderer", [MarkdownRenderer, HtmlRenderer])
def test_no_rendered_report_holds_one_and_each_is_written_where_it_stood(
    renderer: type, layout: str
) -> None:
    text = renderer(layout=layout).render(_report())
    assert _unseen(text) == set()
    assert "inv\\u202efdp.exe" in text


def test_a_figure_s_label_writes_it_out() -> None:
    report = _report()
    figure = build_process_tree(report)
    assert figure is not None
    assert "inv\\u202efdp.exe" in figure.content and _unseen(figure.content) == set()
    # A stored figure drawn with the character in it is read again.
    stored = figure.model_copy(update={"content": figure.content.replace("\\u202e", OVERRIDE)})
    html = HtmlRenderer(layout=FULL).render(report.model_copy(update={"figures": [stored]}))
    assert _unseen(html) == set()


def test_line_breaks_and_tabs_stand_and_the_rest_is_written_once() -> None:
    text = "a\r\nb\tc\nd\re\u00ad\U000e0041é😀"
    out = written_forms.unseen_written_out(text)
    assert out == "a\r\nb\tc\nd\\re\\xad\\U000e0041é😀"
    assert written_forms.unseen_written_out(out) == out


# Characters of each kind that shows nothing: separators, fillers, joiners, an empty cell.
HIDDEN = "\u200b\u200c\u200d\u2028\u2029\u034f\u115f\u1160\u3164\uffa0\u2800\u00ad\ufeff"
# Vowels no text is written with, and selectors of a form behind a letter that has none.
HIDDEN += "\u17b4\u17b5\ufe00\ufe05\ufe0e\ufe0f\u180b\u180e\u180f\U000e0100\U000e01ef\U000e0061"


@pytest.mark.parametrize("hidden", HIDDEN, ids=[f"{ord(ch):04x}" for ch in HIDDEN])
def test_a_name_split_by_a_character_that_shows_nothing_says_so(hidden: str) -> None:
    out = written_forms.unseen_written_out(f"invoice{hidden}.exe pay{hidden}load")
    written = code_escape(hidden)
    assert out == f"invoice{written}.exe pay{written}load"
    assert written_forms.unseen_written_out(out) == out


PERSIAN = "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645"  # a prefix, a non-joiner, a verb
HINDI = "\u0915\u094d\u200d\u0937"  # ka, virama, joiner, ssa
BENGALI = "\u09b0\u200d\u09cd\u09af"  # ra, joiner, virama, ya
FAMILY = "\U0001f468\u200d\U0001f469\u200d\U0001f467"
HEART = "\u2764\ufe0f\u200d\U0001f525"
ENGINEER = "\U0001f469\U0001f3fd\u200d\U0001f4bb"


@pytest.mark.parametrize("text", [PERSIAN, HINDI, BENGALI, FAMILY, HEART, ENGINEER])
def test_a_joiner_stays_where_the_writing_needs_it(text: str) -> None:
    assert written_forms.unseen_written_out(f"a {text} b") == f"a {text} b"


@pytest.mark.parametrize(
    "text",
    [
        "\u0645\u200c.exe",  # after a letter, before no letter
        "a\u200c\u0645",  # between letters of two scripts
        "\u0915\u200d\u0645",
        "\u0645\u200c\u200c\u062e",  # two of them: the second joins nothing
        "\U0001f468\u200c\U0001f469",  # a non-joiner makes no emoji
        "\U0001f468\u200dx",
        "\u200d",
    ],
)
def test_a_joiner_anywhere_else_is_written_out(text: str) -> None:
    out = written_forms.unseen_written_out(text)
    assert "\u200c" not in out and "\u200d" not in out
    assert out.count("\\u200") == text.count("\u200c") + text.count("\u200d")
    assert written_forms.unseen_written_out(out) == out


def test_a_format_character_that_is_seen_stays() -> None:
    seen = "\u0600\u0601\u0605\u06dd\u070f\u0890\u0891\u08e2\U000110bd\U000110cd"
    assert written_forms.unseen_written_out(seen) == seen


KATSURAGI = "\u845b\U000e0100\u57ce\u5e02"  # a place name in the variant its people write
COMPATIBILITY = "\u795e\ufe00"
MONGOLIAN = "\u1820\u180b\u182d\u180f"
KEYCAP = "1\ufe0f\u20e3 #\ufe0f\u20e3"
SIGNS = "\u00a9\ufe0f \u2122\ufe0f \u2139\ufe0f \u203c\ufe0f \u2764\ufe0e"
TONED = "\u261d\U0001f3fd\ufe0f"
DOTTED = "\u1000\ufe00 \uaa60\ufe00"  # letters of Khamti
SLASHED = "\u2268\ufe00 \u2a9d\ufe00"
STOPS = "\u3001\ufe00 \u3002\ufe01 \uff0c\ufe00"
SEPARATED = "\u182d\u1821\u180e\u1821"  # a Mongolian word and its last vowel
SCOTLAND = "\U0001f3f4" + "".join(chr(0xE0000 + ord(ch)) for ch in "gbsct") + "\U000e007f"
TWO = "\U0001f3f4\U000e0075\U000e0073\U000e007f"  # the fewest letters a flag has
SIX = "\U0001f3f4" + "\U000e0061" * 6 + "\U000e007f"
DRAWING = "\u2800\u2800\u2880\u2800 \u2800\n\u28ff\u2800"  # Braille cells, the empty ones between
WRITTEN = [KATSURAGI, COMPATIBILITY, MONGOLIAN, KEYCAP, SIGNS, TONED, DOTTED, SLASHED, STOPS]
WRITTEN += [DRAWING]


@pytest.mark.parametrize("text", [*WRITTEN, SEPARATED, SCOTLAND, TWO, SIX])
def test_a_character_that_shows_nothing_stays_where_the_writing_needs_it(text: str) -> None:
    assert written_forms.unseen_written_out(f"a {text} b") == f"a {text} b"


@pytest.mark.parametrize(
    ("text", "written"),
    [
        ("invoice\ufe0f.exe", "invoice\\ufe0f.exe"),
        ("1\ufe0f.exe", "1\\ufe0f.exe"),  # a digit, and no keycap
        ("\ufe0f", "\\ufe0f"),
        ("\u2764\ufe0f\ufe0f", "\u2764\ufe0f\\ufe0f"),  # the second selects nothing
        ("\u845b\ufe0f", "\u845b\\ufe0f"),  # each behind the other one's character
        ("\u2764\U000e0100", "\u2764\\U000e0100"),
        ("\u845b\u180b", "\u845b\\u180b"),
        ("\u1820\ufe00", "\u1820\\ufe00"),
        ("\u845b\ufe03", "\u845b\\ufe03"),  # no form is selected by this one
        ("\u1000\ufe01", "\u1000\\ufe01"),
        ("+\ufe00", "+\\ufe00"),
        ("\u3001\ufe02", "\u3001\\ufe02"),
        (".\ufe00", ".\\ufe00"),
        ("\u182d\u180e.exe", "\u182d\\u180e.exe"),  # behind a letter, before none
        ("a\u180e\u1821", "a\\u180e\u1821"),
        ("\u2800 \u2800", "\\u2800 \\u2800"),  # empty cells, and none with dots
        ("a\u2800b \u28ff", "a\\u2800b \u28ff"),  # one apart from it
        ("\U0001f3f4\U000e0067\U000e007f", "\U0001f3f4\\U000e0067\\U000e007f"),  # one letter
        ("\U0001f3f4\U000e0067\U000e0062", "\U0001f3f4\\U000e0067\\U000e0062"),  # no end
        ("a\U000e0067\U000e0062\U000e007f", "a\\U000e0067\\U000e0062\\U000e007f"),  # no flag
        (SIX[:-1] + "\U000e0061\U000e007f", "\U0001f3f4" + "\\U000e0061" * 7 + "\\U000e007f"),
    ],
)
def test_the_same_character_anywhere_else_is_written_out(text: str, written: str) -> None:
    assert written_forms.unseen_written_out(text) == written
    assert written_forms.unseen_written_out(written) == written


def test_the_reading_is_linear() -> None:
    # Joiners apart by runs of marks: each is read past the marks on both its sides.
    marks = "\u094d" * 8 + "\u200d"
    for unit in (PERSIAN, FAMILY, marks):
        assert_scales(lambda n, u=unit: u * n, 4_000, written_forms.unseen_written_out)
    apart = (OVERRIDE, "\r", "a" + ZERO_WIDTH, "\u3164")
    for unit in (*apart, "\u2800" + " " * 8 + "a", "a\ufe0f", KATSURAGI, SCOTLAND, SIX[:-1]):
        assert_scales(lambda n, u=unit: u * n, 20_000, written_forms.unseen_written_out)
    for unit in ("\u2800", "\u2800 "):
        assert_scales(lambda n, u=unit: u * n, 400_000, written_forms.unseen_written_out)


def test_the_reading_costs_about_a_loop_over_the_characters() -> None:
    # A whole report is read, megabytes of it, and most hold no such character.
    text = "https://www.example.com/report/0123456789 \u2014 a line of a report\n" * 12_000

    assert_ratio(
        lambda: "".join(ch if ch.isprintable() else ch for ch in text),
        lambda: written_forms.unseen_written_out(text),
        1.5,
    )
