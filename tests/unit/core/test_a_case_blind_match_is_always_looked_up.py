"""A text a case-blind pattern matches is found in the table the pattern was built from.

``re.IGNORECASE`` matches look-alike letters ``str.lower`` does not fold (the
dotless i, the long s, the Kelvin sign), and a sample's text can hold any of
them. Every reader that looks up what such a pattern matched reads one.
"""

from __future__ import annotations

import re

import pytest
from tests.linear_cost import assert_scales

from malspark.core.text_case import case_key
from malspark.pipeline.claim_drops import defanged
from malspark.pipeline.debate_facts import _count_value
from malspark.reporting.dedupe import canonical_value
from malspark.reporting.defang import ProseDefanger, defang, defang_text, inert_text

DOTLESS, DOTTED, LONG_S, KELVIN = "\u0131", "\u0130", "\u017f", "\u212a"


def test_every_letter_a_pattern_matches_shares_its_key() -> None:
    cased = [
        c
        for c in map(chr, range(0x110000))
        if not 0xD800 <= ord(c) < 0xE000 and (c.lower() != c or c.upper() != c)
    ]
    every = "".join(cased)
    apart = [
        (hex(ord(c)), hex(ord(d)))
        for c in cased
        for d in re.findall(re.escape(c), every, re.IGNORECASE)
        if case_key(c) != case_key(d)
    ]
    assert apart == []


def test_a_lower_case_ascii_text_is_its_own_key() -> None:
    assert case_key("hxxps://a-b.example/six_7") == "hxxps://a-b.example/six_7"


@pytest.mark.parametrize("letter", [DOTLESS, DOTTED])
def test_a_look_alike_of_a_recorded_domain_is_defanged(letter: str) -> None:
    said = defang_text(f"C:\\m{letter}crosoft.com\\x.pdb", [("microsoft.com", "domain")])
    assert said == f"C:\\m{letter}crosoft[.]com\\x.pdb"


def test_each_look_alike_letter_is_read_as_the_kind_it_matched() -> None:
    read = ProseDefanger([("desk.example", "domain"), ("ask@mail.example", "email")])
    assert read(f"de{LONG_S}{KELVIN}.example") == f"de{LONG_S}{KELVIN}[.]example"
    assert read(f"a{LONG_S}k@mail.example") == f"a{LONG_S}k[@]mail[.]example"


@pytest.mark.parametrize("found", ["{}x.example", "{}X.EXAMPLE"])
@pytest.mark.parametrize("letter", [DOTTED, DOTTED.lower(), DOTLESS, "i"])
@pytest.mark.parametrize("recorded", [f"{DOTTED}x.example", f"{DOTTED}x.example".lower()])
def test_a_recorded_value_with_a_dotted_capital_matches_every_way_it_is_written(
    recorded: str, letter: str, found: str
) -> None:
    text = found.format(letter)
    assert defang_text(f"to {text}.", [(recorded, "domain")]) == f"to {text.replace('.', '[.]')}."


@pytest.mark.parametrize("found", ["stra\u00dfe.example", "STRA\u1e9eE.EXAMPLE"])
def test_a_recorded_sharp_s_matches_itself_and_its_capital(found: str) -> None:
    said = defang_text(f"to {found}.", [("stra\u00dfe.example", "domain")])
    assert said == f"to {found.replace('.', '[.]')}."


def test_a_look_alike_scheme_leaves_no_live_host() -> None:
    url = f"http{LONG_S}://evil.example/x"
    assert defang(url, "url") == "hxxps://evil[.]example/x"
    assert defang_text(url, [("https://evil.example/x", "url")]) == "hxxps://evil[.]example/x"
    assert defang_text(url, [("evil.example", "domain")]) == "hxxps://evil[.]example/x"


def test_a_claim_s_sentence_with_a_look_alike_is_written() -> None:
    said = defanged(f"It contacts evil-site.com, ev{DOTLESS}l-site.com and {url_of(LONG_S)}.")
    assert "evil-site.com" not in said and f"ev{DOTLESS}l-site.com" not in said


def url_of(letter: str) -> str:
    return f"http{letter}://evil-site.com/x"


def test_a_defanged_spelling_and_a_number_word_with_a_look_alike_are_read() -> None:
    assert canonical_value(f"hxxp{LONG_S}://a[.]example/") == "https://a.example/"
    assert _count_value(f"{LONG_S}ix") == 6


def test_a_row_s_small_number_with_a_look_alike_is_read() -> None:
    from malspark.pipeline import validation

    match = validation._SMALL_NUMBER_RE.search(f"CONF_A is {LONG_S}even")
    assert match is not None
    assert validation._SMALL_NUMBER_WORDS[case_key(match.group(2))] == 7


class TestTheStrictRule:
    @pytest.mark.parametrize(
        ("live", "inert"),
        [
            ("https://evil.example/a.php", "https[:]//evil[.]example/a[.]php"),
            ("192.0.2.1:8080", "192[.]0[.]2[.]1[:]8080"),
            ("2001:db8::1", "2001[:]db8[:][:]1"),
            ("ops@evil.example", "ops[@]evil[.]example"),
            ("evil\u3002example", "evil[.]example"),
            ("evil&#46;example", "evil&amp;#46;example"),
            ("[x](//evil.example)", "[x] (//evil[.]example)"),
            ("[.](//2130706433/x)", "[[.]] (//2130706433/x)"),
            ("[:](//localhost/x)", "[:] (//localhost/x)"),
            ("[:]: //localhost/x", "[:] : //localhost/x"),
            ("[x]: \\//2130706433/p", "[x] : \\//2130706433/p"),
            ("[x]: /\\/localhost", "[x] : /\\/localhost"),
            ("[x]: http:2130706433/p", "[x] : http:2130706433/p"),
            ("[x]: http:\\//localhost/p", "[x] : http:\\//localhost/p"),
            ("[:]:ftp:2130706433/p", "[:] :ftp:2130706433/p"),
            ("> [x]:\n> //localhost/p", "> [x] :\n> //localhost/p"),
            ("It ended. Then: nothing.", "It ended. Then: nothing."),
        ],
    )
    def test_no_mark_of_an_address_stays(self, live: str, inert: str) -> None:
        assert inert_text(live) == inert

    def test_what_is_bracketed_already_stays(self) -> None:
        assert inert_text("hxxp://a[.]example b[@]c[.]example") == (
            "hxxp[:]//a[.]example b[@]c[.]example"
        )
        for rest_of_an_address in ("[:]:1", "fe80[:]:1", "2001[:]db8[:]:a:"):
            assert inert_text(rest_of_an_address) == rest_of_an_address

    def test_the_cost_grows_with_the_text(self) -> None:
        def read(text: str) -> None:
            # One reading of the smaller text is too quick to time.
            for _ in range(10):
                inert_text(text)

        assert_scales(lambda n: "a.b:c@d//[.](&#46;" * n, 4_000, read)
        assert_scales(lambda n: "[:]:" + "a" * n + "[x]:" + " " * n, 60_000, read)
