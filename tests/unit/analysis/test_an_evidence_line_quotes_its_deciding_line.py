"""A claim's evidence line quotes the entry it cites: the quotation is read as the entry's
text, and never makes a right claim fail."""

from __future__ import annotations

import pytest
from tests.linear_cost import assert_scales_grown

from malspark.agents.base_agent import read_claim_blocks
from malspark.agents.prompt_fragments import (
    CLAIM_FORMAT_FRAGMENT,
    CLAIM_FORMAT_WITHOUT_TECHNIQUE_FRAGMENT,
    CLAIM_VALUES_RULE,
    EVIDENCE_LINE_FORMAT,
    EVIDENCE_LINE_RULE,
)
from malspark.analysis.evidence_quotes import quotations, without_quotations
from malspark.analysis.stated_absence import stated_absences
from malspark.pipeline.validation import (
    _cites_to_negate,
    _holds_a_negation,
    _negated_for_its_technique,
    _only_entry_references,
)
from malspark.schemas.evidence import entry_ids_in

LONG = "A" * 900
# Evidence lines as models write them, each with what stands outside its quotations.
SHAPES = {
    'plain [ev_0002] "MaxRetries (REG_DWORD) = 5"': "plain [ev_0002]  ",
    '[ev_0002] "a"; [ev_0003] "b"': "[ev_0002]  ; [ev_0003]  ",
    '[ev_0002] "strcat(s, "\\"");"; it was not seen in the trace': (
        "[ev_0002]  ; it was not seen in the trace"
    ),
    '[ev_0002] "x = "\\"";"; it was not seen in the trace': (
        "[ev_0002]  ; it was not seen in the trace"
    ),
    '[ev_0002] "wcscat(L"\\"", x);"; it was not seen in the trace': (
        "[ev_0002]  ; it was not seen in the trace"
    ),
    '[ev_0002] "cmd.exe /c "del a.txt" & exit"': "[ev_0002]  ",
    '[ev_0002] ""C:\\a b\\x.exe" -k "one two""': "[ev_0002]  ",
    '[ev_0002] "Open(h, L"Load", 0, 1)"': "[ev_0002]  ",
    '[ev_0002] "{\\"name\\": \\"x\\", \\"n\\": 5}"': "[ev_0002]  ",
    '[ev_0002] "C:\\dir\\" and "D:\\"': "[ev_0002]   and  ",
    f'[ev_0002] "{LONG}"; NOT IN: [ev_0007]': "[ev_0002]  ; NOT IN: [ev_0007]",
    '[ev_0002] "cut before its end': "[ev_0002]  ",
    '[ev_0002] "cut before its end\nNOT IN: [ev_0007]': "[ev_0002]  \nNOT IN: [ev_0007]",
    '[ev_0002] "one line\nand the next"': "[ev_0002]  ",
    "[ev_0002] “typographic”, `code`": "[ev_0002]  ,  ",
    '"first" [ev_0002]': "  [ev_0002]",
    "`ev_0002`, a 5 inch disk": "`ev_0002`, a 5 inch disk",
    # A line of code ends in any character, and the sentence goes on after its mark.
    '[ev_0002] "return 0;"; the file was not found': "[ev_0002]  ; the file was not found",
    '[ev_0002] "if (x) {", not seen in the trace': "[ev_0002]  , not seen in the trace",
    '[ev_0002] "if (x) {". It was not found.': "[ev_0002]  . It was not found.",
    '[ev_0002] "if (x) {"—not seen': "[ev_0002]  —not seen",
    '[ev_0002] "return 0;";not seen': "[ev_0002]  ;not seen",
    '[ev_0002] "x =",not seen': "[ev_0002]  ,not seen",
    '[ev_0002] ("a = (b,") and not seen': "[ev_0002] ( ) and not seen",
    '[ev_0002] **"y;"** not seen': "[ev_0002] ** ** not seen",
    '[ev_0002] "a", "return;", "b {"; not seen': "[ev_0002]  ,  ,  ; not seen",
    # Literals: with a prefix, empty, of punctuation, or first in the quotation.
    '[ev_0002] "x = f(L"");"; not seen': "[ev_0002]  ; not seen",
    '[ev_0002] "wsprintfW(b, L"%s not found", n)"; not seen': "[ev_0002]  ; not seen",
    '[ev_0002] "wcscat(b, L", ");", not seen': "[ev_0002]  , not seen",
    '[ev_0002] "split(s, ",")"; not seen': "[ev_0002]  ; not seen",
    '[ev_0002] "printf("; not found")"; not seen': "[ev_0002]  ; not seen",
    '[ev_0002] ""%s" -k "a b""; not seen': "[ev_0002]  ; not seen",
    '[ev_0002]"%s not found"; not seen': "[ev_0002] ; not seen",
    '[ev_0002] "{"a": "not found", "b": ""}", not seen': "[ev_0002]  , not seen",
    # A mark that is a character literal opens and closes nothing.
    """[ev_0002] "if (c == '"') return;"; it was not seen""": "[ev_0002]  ; it was not seen",
    """[ev_0002] "if (c == '\\"') return;"; it was not seen""": "[ev_0002]  ; it was not seen",
    """[ev_0002] "f('"')"; it was not seen""": "[ev_0002]  ; it was not seen",
    """[ev_0002] "s+='"';"; it was not seen""": "[ev_0002]  ; it was not seen",
    """[ev_0002] "g(L'"', '`', "a")"; it was not seen""": "[ev_0002]  ; it was not seen",
    """[ev_0002] `c == '`'`; it was not seen""": "[ev_0002]  ; it was not seen",
    """[ev_0002] '"a b"', not seen""": "[ev_0002] ' ', not seen",
    # The prefixes of other languages' literals, one letter or two.
    '[ev_0002] "print(f"{x} not found")"; not seen': "[ev_0002]  ; not seen",
    '[ev_0002] "print(f"; not found")"; not seen': "[ev_0002]  ; not seen",
    '[ev_0002] "re.match(rb"(a", b)"; not seen': "[ev_0002]  ; not seen",
    '[ev_0002] "f(Rb"%s", b")")"; not seen': "[ev_0002]  ; not seen",
    # One kind of mark inside another, and a line cut at its end.
    '[ev_0002] "a`n"; not seen in `b`': "[ev_0002]  ; not seen in  ",
    '[ev_0002] `printf("%d` and not seen': "[ev_0002]   and not seen",
    '[ev_0002] "x “y"; not seen': "[ev_0002]  ; not seen",
    '[ev_0002] "puts("not found\nIt was not seen': "[ev_0002]  \nIt was not seen",
    'a 5" disk, not seen, "x"': 'a 5" disk, not seen,  ',
}


@pytest.mark.parametrize(("line", "outside"), SHAPES.items())
def test_a_quotation_is_the_entry_s_text(line: str, outside: str) -> None:
    assert without_quotations(line) == outside
    assert entry_ids_in(without_quotations(line)) == entry_ids_in(line)


@pytest.mark.parametrize("line", SHAPES)
def test_a_quoted_evidence_line_is_read_whole(line: str) -> None:
    block = f"CLAIM: It sets a value.\nEVIDENCE: {line}\nCONFIDENCE: 0.8\nTECHNIQUE: T1112\n---\n"
    read = read_claim_blocks(block * 2, require_evidence=True)
    assert [c.evidence_ref for c in read.claims] == [line] * 2
    assert [(c.confidence, c.technique_id) for c in read.claims] == [(0.8, "T1112")] * 2
    assert read.unread == 0


def test_a_label_inside_a_quotation_ends_no_field() -> None:
    line = '[ev_0002] "usage: CONFIDENCE: low TECHNIQUE: none"'
    read = read_claim_blocks(f"CLAIM: a\nEVIDENCE: {line}\nCONFIDENCE: 0.7\nTECHNIQUE: T1112\n")
    assert read.claims[0].evidence_ref == line
    assert (read.claims[0].confidence, read.claims[0].technique_id) == (0.7, "T1112")


@pytest.mark.parametrize(
    "quoted",
    [
        "The file was not found.",
        f"{LONG} was not detected",
        'echo "no match was found" & exit',
        "value not detected, retry",
        "no process was observed",
        "it was not observed. Stop",
        "the event was not recorded",
        """if (c == '"') return; // not found""",
        """if (c == '\\"') return; // not found""",
        """s+='"'; puts("not found");""",
        """x = "\\""; // not found""",
        'print(f"{x} not found")',
        'print(rb"{x} was not found")',
        'print(BR"%s not found", b"")',
    ],
)
def test_a_negation_inside_a_quotation_denies_nothing(quoted: str) -> None:
    claim = "The sample writes the value Load."
    said = f'{claim} [ev_0002] "{quoted}"'
    assert not _holds_a_negation(said)
    assert not _cites_to_negate(said, "ev_0002", claim)
    assert not _negated_for_its_technique(said, "ev_0002", claim, found_nothing=True)


def test_a_negation_of_the_analyst_s_own_is_still_read() -> None:
    claim = "Injection was not observed."
    said = f'{claim} [ev_0002] "0 rows"'
    assert _holds_a_negation(said)
    assert _cites_to_negate(said, "ev_0002", claim)
    said = 'It injects. [ev_0002] was not observed to hold "a.exe"'
    assert _cites_to_negate(said, "ev_0002", "It injects.")


@pytest.mark.parametrize("line", [line for line in SHAPES if "not seen" in line])
def test_a_negation_after_a_quoted_line_of_code_is_the_analyst_s(line: str) -> None:
    assert _holds_a_negation(line)


def test_an_entry_cited_for_an_absence_after_its_quoted_code_supports_nothing() -> None:
    claim = "It opens the file."
    said = f'{claim} [ev_0002] "if (x) {{", not seen in the trace'
    assert _cites_to_negate(said, "ev_0002", claim)


def test_a_label_inside_a_long_quotation_is_the_entry_s() -> None:
    assert stated_absences(f'[ev_0002] "{LONG}, NOT IN: [x]" [ev_0003]') is None
    assert stated_absences(f'[ev_0002] "{LONG}"; NOT IN: [ev_0007]') == {"ev_0007"}


def test_the_text_of_a_failed_call_is_no_reference_beside_it() -> None:
    assert _only_entry_references('[ev_0002] "connection refused"')
    assert not _only_entry_references('[ev_0002] "connection refused", proc:84')


def test_a_quotation_costs_time_linear_in_its_line() -> None:
    units = ('"a ', 'a" ', '"a [ev_0002] ', '"a\n', '("', "“`", '" ')
    for unit in (*units, '"";', '(";', 'L", ', "`", '",x', "'\"' ", 'f"; ', "(\"'\"'; "):
        assert_scales_grown(lambda n, unit=unit: unit * n, 2_000, quotations)


def test_the_format_asks_for_the_line_and_its_values() -> None:
    for text in (CLAIM_FORMAT_FRAGMENT, CLAIM_FORMAT_WITHOUT_TECHNIQUE_FRAGMENT):
        assert EVIDENCE_LINE_FORMAT in text
        assert text.count(CLAIM_VALUES_RULE) == text.count(EVIDENCE_LINE_RULE) == 1
    example = EVIDENCE_LINE_RULE.partition("before it: ")[2]
    assert stated_absences(example) == {"ev_0007"}
    assert without_quotations(example) == "[ev_0002]  ; NOT IN: [ev_0007]."
