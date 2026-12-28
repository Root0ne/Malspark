"""The static decoder calls a text recovered only where chance would not give it.

Many positions, keys and lengths are tried over a file, so a short text turns
up in random bytes. What is held here:

* the expected number is what seeded random bytes give, within a small factor;
* a short text in a large section is a candidate with its number, a longer one
  a result, and the same short text is one in a small section too;
* two texts under one key vouch for each other where each alone is too short;
* a table of small numbers is letters under many keys, at any length, and never
  a result;
* a text a decoder recovered too is a result at any length, and a long one is a
  result where a decoder recovered only its other reading and no code refers to it;
* a short text under a header that code refers to is a result, for chance is
  counted at the places code refers to, and a sweep's text of that length is not;
* neither the counts nor the pack's line speaks of a candidate as decoded text.
"""

from __future__ import annotations

import random
import struct
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from malspark.pipeline.triage_pack import _decoded_blobs
from malspark.tools import pe_image, string_blob_chance, string_blobs
from malspark.tools.string_blob_chance import CHANCE_BOUND, Chance, past_chance, text_share
from malspark.tools.string_blobs import Found
from tests.linear_cost import assert_scales
from tests.unit.tools.synthetic_pe import DATA_RVA
from tests.unit.tools.test_string_blobs import (
    _decode,
    _image,
    _only,
    _rising,
    _with_blob,
    _xor8,
)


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


OTHER_READING = "`ococx-gnimy`4ys}dtlq<((#).&"


def _for_the_other_reading(tmp_path: Path, text: bytes, other: str, size: int) -> dict[str, Any]:
    """The answer where no code refers to the text and a decoder recovered its other reading."""
    image = _with_blob(_xor8(text + b"\0", 0x86), referred=False)
    image.extra_sections.append((b".noise", _noise(size, 7, zeros=0.2), 0x40000040))
    rows = [{"kind": "decoded", "string": other, "function_rva": "0x1", "called_at_rva": "0x2"}]
    return _decode(tmp_path, image, recovered=rows)


def test_a_long_text_no_code_refers_to_is_a_result_beside_its_other_reading(
    tmp_path: Path,
) -> None:
    text = b"cobalt meadow lantern 52817"
    row = _only(_for_the_other_reading(tmp_path, text, OTHER_READING, 0x100))
    assert row["text"] == text.decode() and row["references"] == []
    assert row["chance_texts"] < CHANCE_BOUND


def test_the_pack_says_code_refers_to_a_candidate_only_where_it_does(tmp_path: Path) -> None:
    answer = _decode(tmp_path, _in_noise(_xor8(b"cmd4exec\0", 0x9C)))
    (referred,) = answer["candidates"]
    bare = {**referred, "references": []}
    line = _decoded_blobs({**answer, "results": [], "total": 0, "candidates": [bare]})
    assert "code refers to is" not in line
    assert "1 reading no code refers to, listed for the other reading a decoder recovered," in line
    both = _decoded_blobs({**answer, "results": [], "total": 0, "candidates": [bare, referred]})
    assert "1 reading code refers to is of a length chance gives too" in both
    assert "1 reading no code refers to, listed for" in both


# Short texts a program keeps, each under a header with its own seed.
SHORT = ("cmd.exe", "taskkill", "evil.com", "vssadmin", "net user", "explorer", "GET", "wmic")


def _headed(text: str, seed: int) -> bytes:
    plain = text.encode() + b"\0"
    return struct.pack("<IH", seed, len(plain)) + _rising(plain, (seed + 1) & 0xFF)


def _headers_beside_noise(seed: int, referred: bool = True) -> Any:
    draw = random.Random(seed)
    image = _image()
    for index, text in enumerate(SHORT):
        rva = image.put("data", 0x20 + 0x20 * index, _headed(text, draw.randrange(1, 1 << 32)))
        if referred:
            image.lea_to(0x100 + 8 * index, rva)
    image.extra_sections.append((b".noise", _noise(300_000, seed, zeros=0.2), 0x40000040))
    return image


@pytest.mark.parametrize("seed", range(3))
def test_a_short_text_under_a_header_code_refers_to_is_a_result(tmp_path: Path, seed: int) -> None:
    answer = _decode(tmp_path, _headers_beside_noise(seed))
    assert {row["text"] for row in answer["results"]} == set(SHORT)
    assert not answer.get("candidates")
    for row in answer["results"]:
        assert row["chance_texts"] < CHANCE_BOUND
        assert row["chance_at"] == string_blobs.CODE_REFERRED


def test_the_number_of_a_header_is_the_count_times_the_share_code_refers_to(
    tmp_path: Path,
) -> None:
    path = tmp_path / "s.exe"
    path.write_bytes(_headers_beside_noise(1).build())
    image = pe_image.load(path)
    assert image is not None
    decoded = string_blobs.decode(image)
    share = image.referred_share([(at, len(raw)) for at, raw in decoded.ranges])
    size = sum(len(raw) for _, raw in decoded.ranges)
    assert len(SHORT) / size <= share < 0.01
    chance = _chance(*(raw for _, raw in decoded.ranges))
    (item,) = [i for i in decoded.items if i.text.rstrip(b"\0") == b"cmd.exe"]
    whole = chance.expected(item)
    (row,) = [
        r for r in string_blobs.decode_string_blobs(str(path))["results"] if r["text"] == "cmd.exe"
    ]
    assert whole > CHANCE_BOUND
    # The header's start and its text's are the addresses code may refer to it by.
    assert row["chance_texts"] == pytest.approx(whole * share * 2, rel=0.05)


def test_a_header_only_a_table_refers_to_keeps_the_whole_count(tmp_path: Path) -> None:
    image = _headers_beside_noise(2, referred=False)
    image.put("rdata", 0, struct.pack("<Q", image.image_base + DATA_RVA + 0x20))
    answer = _decode(tmp_path, image)
    assert answer["results"] == []
    (row,) = answer["candidates"]
    assert row["text"] == SHORT[0] and row["chance_texts"] >= CHANCE_BOUND
    assert "chance_at" not in row


def test_a_sweep_s_reading_keeps_the_whole_count(tmp_path: Path) -> None:
    (row,) = _decode(tmp_path, _in_noise(_xor8(b"cmd4exec\0", 0x9C)))["candidates"]
    assert "chance_at" not in row


@pytest.mark.parametrize("is64", [True, False])
def test_the_share_is_of_the_offsets_a_place_in_code_refers_to(is64: bool, tmp_path: Path) -> None:
    image = _image()
    image.is64 = is64
    image.image_base = 0x140000000 if is64 else 0x400000
    draw = random.Random(4)
    for index in range(60):
        target = DATA_RVA + draw.randrange(0x400)
        if is64 and index % 2:
            image.lea_to(16 * index, target)
        else:
            image.put(
                "text", 16 * index, struct.pack("<Q" if is64 else "<I", image.image_base + target)
            )
    # A pointer in data refers to a place too, but no code does.
    image.put("rdata", 0, struct.pack("<Q" if is64 else "<I", image.image_base + DATA_RVA + 0x3FF))
    path = tmp_path / "s.exe"
    path.write_bytes(image.build())
    held = pe_image.load(path)
    assert held is not None
    (data,) = [s for s in held.sections if s.rva == DATA_RVA]
    length = len(held.section_view(data))
    executable = [s for s in held.sections if s.executable]
    found = held.references(set(range(DATA_RVA, DATA_RVA + length)))
    referred = sum(
        any(s.raw_offset <= at < s.raw_offset + s.raw_size for at in places for s in executable)
        for places in found.values()
    )
    assert referred >= 50
    assert held.referred_share([(data.raw_offset, length)]) == referred / length
    assert held.referred_share([]) == 0.0


def test_the_counts_do_not_depend_on_how_many_places_are_read_at_a_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raws = [_noise(3_000, 2, 0.1), b"\1" * 700, b"\1" * 33 + b"\0" + b"\x40" * 7, b""]
    whole = _chance(*raws)
    monkeypatch.setattr(string_blob_chance, "_COUNTED_AT_ONCE", 7)
    pieces = _chance(*raws)
    for name in ("_runs", "_number_runs", "_base64"):
        assert getattr(pieces, name) == getattr(whole, name)
    assert (pieces._seeded == whole._seeded).all() and (pieces._keyed == whole._keyed).all()
    assert pieces._key_places == whole._key_places
    runs = Counter(len(run) for raw in raws for run in raw.split(b"\0") if run)
    assert whole._runs == runs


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
