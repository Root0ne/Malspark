"""The static decoder calls a text recovered only where chance would not give it.

Many positions, keys and lengths are tried over a file, so a short text turns
up in random bytes. What is held here:

* the expected number is what seeded random bytes give, within a small factor;
* a short text in a large section is a candidate with its number, a longer one
  a result, and the same short text is one in a small section too;
* two texts under one key vouch for each other where each alone is too short;
* a table of small numbers is letters under many keys, at any length, and never
  a result;
* a text a decoder recovered too is a result at any length;
* neither the counts nor the pack's line speaks of a candidate as decoded text.
"""

from __future__ import annotations

import random
from pathlib import Path
from typing import Any

import pytest

from malspark.pipeline.triage_pack import _decoded_blobs
from malspark.tools import string_blobs
from malspark.tools.string_blob_chance import CHANCE_BOUND, Chance, past_chance, text_share
from malspark.tools.string_blobs import Found
from tests.linear_cost import assert_scales
from tests.unit.tools.test_string_blobs import _decode, _only, _with_blob, _xor8


def _chance(*ranges: bytes) -> Chance:
    return Chance(
        ranges,
        base64_runs=string_blobs._BASE64,
        longest_key=string_blobs.LONGEST_KEY,
        shortest_stated=string_blobs._STATED_MIN_LENGTH,
    )


def _sweep(length: int, key: str = "0x9c", letter: bytes = b"a", **more: Any) -> Found:
    return Found(0, 0, "xor8", {"key": key}, letter * length, **more)


def _noise(size: int, seed: int, zeros: float = 0.0) -> bytes:
    draw = random.Random(seed)
    return bytes(0 if draw.random() < zeros else draw.randrange(1, 256) for _ in range(size))


def test_the_expected_number_is_what_random_bytes_give() -> None:
    found = 0
    expected = 0.0
    for seed in range(4):
        raw = _noise(60_000, seed, zeros=0.1)
        found += sum(1 for _ in string_blobs._xor8(raw, 0, 6))
        expected += _chance(raw).expected(_sweep(6))
    assert found > 20
    # The test's smaller demands (repeats, steps, printable bytes) only lower the count.
    assert found <= expected * 1.3
    assert expected <= found * 4


def test_the_expected_number_falls_with_the_length_and_grows_with_the_section() -> None:
    small, large = _chance(_noise(2_000, 1, 0.1)), _chance(_noise(60_000, 1, 0.1))
    for length in range(6, 20):
        assert large.expected(_sweep(length)) > large.expected(_sweep(length + 1))
        assert large.expected(_sweep(length)) > small.expected(_sweep(length))
    assert 0 < text_share(12) < text_share(12, words=False) < 1


def _in_noise(blob: bytes, size: int = 0x8000) -> Any:
    image = _with_blob(blob)
    image.extra_sections.append((b".noise", _noise(size, 7, zeros=0.2), 0x40000040))
    return image


def test_a_short_text_in_a_large_section_is_a_candidate_with_its_number(tmp_path: Path) -> None:
    answer = _decode(tmp_path, _in_noise(_xor8(b"cmd4exec\0", 0x9C)))
    assert "cmd4exec" not in [row["text"] for row in answer["results"]]
    (row,) = [r for r in answer["candidates"] if r["text"] == "cmd4exec"]
    assert row["chance_texts"] >= CHANCE_BOUND
    assert answer["total"] == len(answer["results"])
    assert answer["recovered_test"] == string_blobs.RECOVERED_TEST


def test_a_longer_text_in_the_same_section_is_a_result(tmp_path: Path) -> None:
    text = b"open the settings file of the program"
    answer = _decode(tmp_path, _in_noise(_xor8(text + b"\0", 0x9C)))
    row = _only({**answer, "candidates": []})
    assert row["text"] == text.decode() and row["chance_texts"] < CHANCE_BOUND


def test_two_short_texts_under_one_key_vouch_for_each_other() -> None:
    raw = _noise(4_000, 3, zeros=0.1)
    chance = _chance(raw)
    one, two = _sweep(9), _sweep(9, letter=b"b")
    number = chance.expected(one)
    assert CHANCE_BOUND < number < 1
    assert past_chance(chance, [(one, number, True)]) == set()
    both = [(one, number, True), (two, number, True)]
    assert past_chance(chance, both) == {id(one), id(two)}
    # Neither under another key, nor where no code refers to the second, nor a text repeated.
    for other, referred in (
        (_sweep(9, key="0x9d", letter=b"b"), True),
        (two, False),
        (_sweep(9), True),
    ):
        assert past_chance(chance, [(one, number, True), (other, number, referred)]) == set()


def test_a_stored_seed_the_file_is_full_of_vouches_for_nothing() -> None:
    chance = _chance(bytes(4_000))
    zeros = Found(0, 6, "xor8_rolling_header", {"seed": "0x00000000"}, b"abc")
    assert chance.key_share(zeros) == pytest.approx(1.0)


def test_a_run_of_small_numbers_is_no_text_at_any_length(tmp_path: Path) -> None:
    letters = b"QUARTERLYLEDGERNUMBERSFOLLOW"
    table = b"\0" + bytes(1 + number % 0x1F for number in range(40)) + b"\0"
    image = _with_blob(_xor8(letters, 0x50) + b"\0")
    image.extra_sections.append((b".table", table * 3, 0x40000040))
    answer = _decode(tmp_path, image)
    assert answer["results"] == []
    raw = (b"\0" + _xor8(letters, 0x50) + b"\0") * 3
    held = _sweep(len(letters), small_numbers=True)
    assert _chance(raw).expected(held) > 1


def test_a_text_another_decoder_recovered_is_a_result_at_any_length(tmp_path: Path) -> None:
    text = "cmd4exec"
    rows = [{"kind": "decoded", "string": text, "function_rva": "0x1", "called_at_rva": "0x2"}]
    answer = _decode(tmp_path, _in_noise(_xor8(b"cmd4exec\0", 0x9C)), recovered=rows)
    assert text in [row["text"] for row in answer["results"]]


def test_the_pack_says_a_candidate_is_no_recovered_text(tmp_path: Path) -> None:
    answer = _decode(tmp_path, _in_noise(_xor8(b"cmd4exec\0", 0x9C)))
    line = _decoded_blobs({**answer, "results": [], "total": 0})
    assert line.startswith("no encoded text found by the platform's static schemes")
    assert "of a length chance gives too" in line and "no recovered text" in line
    assert '"cmd4exec"@' in line and "such texts expected by chance" in line
    short = _decoded_blobs({**answer, "results": [], "total": 0}, len(line) - 1)
    assert "listed under candidates" in short and "cmd4exec" not in short
    bare = {k: v for k, v in answer.items() if k != "candidates"}
    assert "chance" not in _decoded_blobs({**bare, "results": [], "total": 0})


def test_the_count_is_taken_in_linear_time() -> None:
    assert_scales(lambda size: _noise(size, 5, 0.1), 100_000, _chance)
