"""The vendored words of each technique: of the table's release, words and never a sentence.

``data/attck_technique_words.json`` stands beside ``data/attck_techniques.json``
and is written by the same script from the same bundles, so it covers the same
techniques. It holds what few technique families write, by the cuts the check
that reads it keeps.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

import pytest

from malspark.memory import attck_loader, technique_words
from malspark.pipeline.validation import DESCRIPTION_MAX_FAMILIES, PROCEDURE_WORD_MAX_FAMILIES


@pytest.fixture(scope="module")
def shipped() -> dict[str, Any]:
    return json.loads(technique_words.WORDS_FILE.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def table() -> dict[str, Any]:
    return json.loads(attck_loader.TECHNIQUES_FILE.read_text(encoding="utf-8"))


def _most_families(rows: dict[str, Any], domains: dict[str, str], field: str) -> int:
    """The most technique families of one domain that hold one item of ``field``."""
    held: dict[tuple[str, str], set[str]] = defaultdict(set)
    for tid, row in rows.items():
        for item in row[field]:
            held[domains[tid], item.lower()].add(tid.split(".")[0])
    return max(map(len, held.values()))


def test_every_technique_of_the_table_has_a_row_of_the_same_release(
    shipped: dict[str, Any], table: dict[str, Any]
) -> None:
    assert shipped["_meta"]["attck_version"] == table["_meta"]["attck_version"]
    assert {t for t in shipped if t != "_meta"} == {t for t in table if not t.startswith("_")}


def test_no_item_is_a_sentence(shipped: dict[str, Any]) -> None:
    for tid, row in shipped.items():
        if tid == "_meta":
            continue
        assert set(row) in ({"names", "words"}, {"names", "words", "short", "beside"}), tid
        # A name is one word, or a program and the word after it; a word is one word.
        assert all(re.fullmatch(r"[A-Za-z][\w-]*(?: [A-Za-z][\w-]*)?", n) for n in row["names"]), (
            tid
        )
        assert all(re.fullmatch(r"[a-z][\w]*", w) for w in row["words"] + row.get("beside", [])), (
            tid
        )
        assert all(re.fullmatch(r"[A-Z][A-Za-z]{2,}", s) for s in row.get("short", [])), tid


def test_what_many_technique_families_write_is_not_in_it(
    shipped: dict[str, Any], table: dict[str, Any]
) -> None:
    rows = {tid: row for tid, row in shipped.items() if tid != "_meta"}
    domains = {tid: table[tid]["domain"] for tid in rows}

    assert _most_families(rows, domains, "names") <= PROCEDURE_WORD_MAX_FAMILIES
    assert _most_families(rows, domains, "words") <= DESCRIPTION_MAX_FAMILIES


def test_most_techniques_are_written_with_words_of_their_own(shipped: dict[str, Any]) -> None:
    rows = [row for tid, row in shipped.items() if tid != "_meta"]

    assert sum(len(row["words"]) >= 2 for row in rows) > 0.95 * len(rows)


def test_the_loader_reads_every_row(shipped: dict[str, Any]) -> None:
    read = technique_words.load_words()

    assert set(read) == {tid for tid in shipped if tid != "_meta"}
    assert read["T1047"].short == ("WMI",)
    assert "process" in read["T1047"].beside
    assert "vssadmin delete" in read["T1490"].names


@pytest.mark.parametrize("content", [None, "{not json", "[]"], ids=["missing", "broken", "a list"])
def test_a_file_that_cannot_be_read_is_empty_rather_than_fatal(
    tmp_path: Path, content: str | None
) -> None:
    path = tmp_path / "words.json"
    if content is not None:
        path.write_text(content, encoding="utf-8")

    assert technique_words.read_words(path) == {}


def test_a_row_in_another_shape_is_read_as_far_as_it_goes(tmp_path: Path) -> None:
    path = tmp_path / "words.json"
    path.write_text(json.dumps({"t1047": {"names": "wmic", "words": ["a"]}, "T1": 3}), "utf-8")

    assert technique_words.read_words(path) == {
        "T1047": technique_words.TechniqueWords(words=("a",))
    }
