"""What was read out of long texts is kept while it fits, counted by its characters."""

from __future__ import annotations

from malspark.utils.kept_readings import KeptReadings


def _reader(characters: int) -> tuple[KeptReadings, list[str]]:
    asked: list[str] = []

    def _read(text: str) -> str:
        asked.append(text)
        return text.upper()

    return KeptReadings(_read, characters), asked


def test_a_text_is_read_once_while_it_is_kept() -> None:
    read, asked = _reader(100)
    assert [read("ab"), read("ab"), read("")] == ["AB", "AB", ""]
    assert asked == ["ab", ""]
    assert read.characters == 4


def test_the_least_recently_asked_for_is_given_up_first() -> None:
    read, asked = _reader(8)
    for text in ("aa", "bb", "aa", "cc", "aa", "bb"):
        assert read(text) == text.upper()
        assert read.characters <= 8
    assert asked == ["aa", "bb", "cc", "bb"]


def test_a_text_that_does_not_fit_pushes_nothing_out() -> None:
    read, asked = _reader(8)
    read("aa")
    assert read("x" * 9) == "X" * 9
    assert read("aa") == "AA"
    assert asked == ["aa", "x" * 9]


def test_many_short_texts_are_all_kept() -> None:
    read, asked = _reader(1_000_000)
    texts = [f"text {number}" for number in range(3_000)]
    for _ in range(2):
        for text in texts:
            read(text)
    assert len(asked) == len(texts)


def test_what_is_kept_is_given_up_when_asked() -> None:
    read, asked = _reader(8)
    read("aa")
    read.forget()
    assert read.characters == 0
    assert read("aa") == "AA"
    assert asked == ["aa", "aa"]
