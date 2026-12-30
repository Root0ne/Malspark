"""The citation check costs what a text is long, however many cited sentences it has.

Each cited sentence whose value another entry holds is asked about, and for each the check
looks for the denial of an act the value's row shows, in the sentence and in the rest of its
paragraph. The denials of a text are read once; what is found is what reading the rest of the
paragraph again for each sentence finds.
"""

from __future__ import annotations

import json
import random
from collections.abc import Callable

import pytest

from malspark.pipeline.validation import EntryTexts, _sentence_pieces, wrong_entry_citations
from malspark.schemas.evidence import LedgerEntry
from tests.linear_cost import assert_scales_grown

# Invented values.
NAME = "KeyName"
ASKED = f'The sample writes "{NAME}" at a step [ev_0001]. '
OF_ITS_OWN = 'The sample writes "Key{at:06d}Name" at a step [ev_0001]. '
DENIED = f'No row names "{NAME}" [ev_0001]. '
DENIED_ACT = f'It writes "{NAME}" [ev_0001]. No launch of a relay was seen. '


def _entry(entry_id: str, answer: object) -> LedgerEntry:
    return LedgerEntry(
        id=entry_id, agent="static", server="static", tool="t", output=json.dumps(answer)
    )


def _asked(given: tuple[str, EntryTexts]) -> int:
    text, entries = given
    return len(wrong_entry_citations({"body": text}, entries, prose=("body",)))


@pytest.mark.parametrize(
    ("written", "asked"),
    [
        (lambda at: ASKED, 1),
        (lambda at: OF_ITS_OWN.format(at=at), 1),
        (lambda at: DENIED, 0),
        (lambda at: DENIED_ACT, 1),
        (lambda at: f"- {DENIED}\n", 0),
        (lambda at: f"{ASKED}\n\n", 1),
    ],
    ids=["one value", "a value each", "denied", "a denied act", "a list", "paragraphs"],
)
def test_a_text_of_many_cited_sentences_is_checked_in_linear_time(
    written: Callable[[int], str], asked: int
) -> None:
    def _given(size: int) -> tuple[str, EntryTexts]:
        rows = [{"v": NAME}, *({"v": f"Key{at:06d}Name"} for at in range(size))]
        ledger = [_entry("ev_0001", {"note": "none of them"}), _entry("ev_0002", {"rows": rows})]
        return "".join(map(written, range(size))), EntryTexts.from_ledger(ledger)

    assert _asked(_given(2)) == asked
    assert_scales_grown(_given, 200, _asked)


@pytest.mark.parametrize(
    ("text", "asked"),
    [
        (f'~~~\n# a\nNo row names "{NAME}" [ev_0001].\n~~~\n', 1),
        (f'~~~\n# a\n~~~\n# b\nNo row names "{NAME}" [ev_0001].\n', 0),
    ],
    ids=["inside a block of code", "behind one"],
)
def test_a_denial_inside_a_block_of_code_is_not_the_writer_s_own(text: str, asked: int) -> None:
    ledger = [
        _entry("ev_0001", {"note": "none of them"}),
        _entry("ev_0002", {"rows": [{"v": NAME}]}),
    ]
    assert _asked((text, EntryTexts.from_ledger(ledger))) == asked


# Sentences that state a value, deny it, deny an act of it or of something else, leave one open,
# or hold another one's words.
SENTENCES = (
    'It writes "{value}" [ev_0001].',
    "No launch of {value} was seen.",
    "No use of the relay appears.",
    "It was not executed.",
    'Whether "{value}" ran is open, It was not executed.',
    "The rest is not known of {value}.",
    '"{value}" stands here, and a piano launch is heard.',
    "A key name was never written",
    "",
)
VALUES = ("KeyName", "relay.exe", "Add-IndexSkip", "piano launch", "a\nb")


def _read_again_for_each(spans: list[tuple[str, int, int]], value: str) -> str:
    """The plain reading: the rest of the paragraph cut into its sentences for every span."""
    from malspark.reporting.absence_answers import said_of
    from malspark.reporting.unread_denials import denied_act, value_words

    for text, begin, end in spans:
        paragraph = text.find("\n\n", end)
        rest = text[begin : paragraph if paragraph >= 0 else len(text)]
        for sentence in (piece.strip() for piece, _begin, _end in _sentence_pieces(rest)):
            if denied_act(sentence) and (
                sentence in text[begin:end].strip()
                or value.lower() in sentence.lower()
                or said_of(sentence).count(value_words(value))
            ):
                return sentence
    return ""


def test_the_denial_found_is_the_one_each_sentence_s_own_reading_finds() -> None:
    from malspark.reporting.unread_denials import DeniedActs

    drawn = random.Random(7)
    found = 0
    for _ in range(1500):
        texts = [
            "".join(
                drawn.choice(SENTENCES).format(value=drawn.choice(VALUES[:4]))
                + drawn.choice((" ", " ", "  ", "\n", "\n\n", "\n \n\n"))
                for _ in range(drawn.randint(1, 9))
            )
            for _ in range(drawn.randint(1, 3))
        ]
        spans = []
        for text in texts:
            for piece, begin, _end in _sentence_pieces(text):
                if piece.strip() and drawn.random() < 0.5:
                    begin += len(piece) - len(piece.lstrip())
                    spans.append((text, begin, begin + len(piece.strip())))
        beside = DeniedActs(texts).beside(spans)
        for value in VALUES:
            assert beside(value) == _read_again_for_each(spans, value), (spans, value)
            found += bool(beside(value))
    assert found > 1000
