"""A claim that writes the words ATT&CK's own text uses for its technique describes it.

``data/attck_technique_words.json`` holds them for every technique, card or no
card: an identifier, a program or a command line of the text, two content words
of it, or the short form the text gives the technique's name beside one more word
of the technique. Each sentence here is asked without that file and not asked with
it, and a sentence that writes none of them is asked as before.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from malspark.memory import technique_words
from malspark.pipeline import validation
from malspark.pipeline.validation import (
    claim_does_not_describe_violation,
    described_by_its_words,
    procedure_words,
)
from malspark.schemas.isr_models import ClaimEvidence
from malspark.tools import knowledge
from tests.linear_cost import assert_scales

_READ_ONCE = (
    validation.procedure_words,
    validation._catalogue_phrases_by_id,
    validation._catalogue_description_phrases,
    validation._short_names,
)


def _clear() -> None:
    for read in _READ_ONCE:
        read.cache_clear()


@pytest.fixture
def without_the_file(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setattr(technique_words, "load_words", dict)
    _clear()
    yield
    monkeypatch.undo()
    _clear()


def _asked(sentence: str, technique_id: str) -> bool:
    claim = ClaimEvidence(
        claim=sentence, evidence_ref="[ev_0002]", confidence=0.6, technique_id=technique_id
    )
    return claim_does_not_describe_violation(claim, technique_id, knowledge) is not None


DESCRIBED = [
    # The short form the text gives the technique's name.
    ("T1047", "It starts the next process through WMI."),
    ("T1047", "It sends a WMI query and reads the answer."),
    ("T1047", "WMI is used for the deletion of shadow copies."),
    ("T1498", "It takes part in a DoS on the address it is sent."),
    # A program written as something run, a module as something called, an identifier.
    ("T1222.001", "It runs takeown on the folder before it writes there."),
    ("T1106", "It calls a routine of kernel32 and exits."),
    ("T1417.001", "It implements onAccessibilityEvent and stores what is typed."),
    # A program and the word after it, with and without the program's ending.
    ("T1490", "It runs vssadmin.exe delete shadows and exits."),
    ("T1685.005", "It runs wevtutil cl for every channel it finds."),
    # Two content words of the one technique.
    ("T1557.002", "It broadcasts an unsolicited reply with its own address."),
    ("T1129", "It resolves dlopen and dlsym and fetches each plugin by them."),
]

STILL_ASKED = [
    # A short form that is an everyday term too, with no other word of the technique.
    ("T1055.005", "It talks to its server over TLS on port 443."),
    ("T1559.001", "It writes a file whose name ends in .COM."),
    ("T1047", "It is WMI."),
    ("T1047", "It holds WMI, and it sends no query."),
    ("T1129", "It opens a window on the desktop."),
    # The program with another word after it, and the program named as an object.
    ("T1490", "It runs vssadmin list shadows and exits."),
    ("T1222.001", "The kill list holds takeown.exe."),
    # Another word in small letters, and one content word alone.
    ("T1498", "The header says it cannot be run in dos mode."),
    ("T1129", "It resolves the address of dlopen."),
    # What the sample is said not to do.
    ("T1557.002", "It does not broadcast an unsolicited reply with its own address."),
    ("T1490", "It does not run vssadmin delete shadows."),
]


@pytest.mark.parametrize(("technique_id", "sentence"), DESCRIBED)
def test_a_sentence_in_the_catalogue_s_words_is_not_asked(technique_id: str, sentence: str) -> None:
    assert not _asked(sentence, technique_id)


@pytest.mark.usefixtures("without_the_file")
@pytest.mark.parametrize(("technique_id", "sentence"), DESCRIBED)
def test_without_the_file_it_is_asked_as_before(technique_id: str, sentence: str) -> None:
    assert _asked(sentence, technique_id)


@pytest.mark.parametrize(("technique_id", "sentence"), STILL_ASKED)
def test_a_sentence_that_writes_none_of_them_is_asked(technique_id: str, sentence: str) -> None:
    assert _asked(sentence, technique_id)


def test_a_sentence_about_another_technique_in_the_same_words_is_asked() -> None:
    assert _asked("It runs vssadmin.exe delete shadows and exits.", "T1222.001")


def test_a_command_line_is_the_program_and_the_word_after_it() -> None:
    words = procedure_words("T1490")

    assert ("vssadmin", "delete") in words.commands
    for text in ("vssadmin delete", "vssadmin.exe  /Delete", '"vssadmin" delete'):
        assert words.places(text), text
    for text in ("vssadmin deleted", "vssadmin, delete", "vssadmin\ndelete", "vssadmin"):
        assert not [p for p in words.places(text) if p[1] - p[0] > len("vssadmin.exe")], text


def test_a_parent_reads_its_sub_techniques_words() -> None:
    assert "takeown" in procedure_words("T1222").programs
    assert described_by_its_words("a broadcast of an unsolicited reply", "T1557")


def test_the_words_of_a_card_weigh_what_they_did(monkeypatch: pytest.MonkeyPatch) -> None:
    """The catalogue's words are weighed among themselves: beside its texts most words of
    a card would be in too many families to say anything."""
    before = validation.procedure_word_families(), validation.description_stem_families()
    monkeypatch.setattr(technique_words, "load_words", dict)
    _clear()
    try:
        assert before == (
            validation.procedure_word_families(),
            validation.description_stem_families(),
        )
    finally:
        monkeypatch.undo()
        _clear()


@pytest.mark.parametrize("piece", ["vssadmin ", "vssadmin    ", 'vssadmin.exe" /', "WMI dlopen "])
def test_the_reading_costs_in_step_with_the_sentence(piece: str) -> None:
    assert_scales(lambda size: piece * size, 400, lambda text: _asked(text, "T1490"))
