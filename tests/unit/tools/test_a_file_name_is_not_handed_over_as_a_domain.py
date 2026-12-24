"""A name with a country's two-letter ending is read by what stands around it.

``.rs`` and ``.pl`` end a host's name and a source file's alike, and so does any
other two-letter ending. No list decides which: a name at the end of a file path
is a file's and is given apart, with the reason; a name written as a host is a
domain; and a name that stands alone stays listed as a domain, and the answer
says that it may be a file's name.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.pipeline.triage_pack import _iocs
from malspark.tools.ioc_spans import string_iocs_with_spans
from malspark.tools.strings import (
    ADDRESSES_LISTED,
    ALSO_IN_A_FILE_PATH,
    FILE_PATH_LEFT_OUT,
    MAY_BE_A_FILE_NAME,
    iocs_from_text,
)
from tests.linear_cost import assert_scales


def _read(text: str) -> tuple[list[str], dict[str, list[str]], dict[str, list[str]]]:
    """The domains listed, and the two groups of names that are or may be a file's, by why."""
    answer = iocs_from_text(text, ["domain"])
    return (
        [row["value"] for row in answer["iocs"]],
        {row["why"]: row["values"] for row in answer.get("file_names_left_out", [])},
        {row["why"]: row["values"] for row in answer.get("may_be_file_names", [])},
    )


@pytest.mark.parametrize(
    ("text", "name"),
    [
        ("src/Main.rs", "Main.rs"),
        ("called at src/main.rs:120:5", "main.rs"),
        ("/opt/tool/scripts/build.pl", "build.pl"),
        (r"C:\work\tool\foo.pl", "foo.pl"),
        (r"C:\\work\\tool\\foo.pl", "foo.pl"),
        (r"C:\My Tools\foo.pl", "foo.pl"),
        ("../lib/helper.test.rs", "helper.test.rs"),
        # An ending no language is known by reads the same way.
        ("assets/table.qa", "table.qa"),
    ],
)
def test_a_name_at_the_end_of_a_file_path_is_given_apart(text: str, name: str) -> None:
    assert _read(text) == ([], {FILE_PATH_LEFT_OUT: [name]}, {})


@pytest.mark.parametrize(
    ("text", "name"),
    [
        ("https://evil.rs/gate", "evil.rs"),
        ("https://evil.pl", "evil.pl"),
        ("Host: evil.pl", "evil.pl"),
        ("evil.rs:8443", "evil.rs"),
        ("evil.pl/gate.php", "evil.pl"),
        (r"\\evil.rs\share", "evil.rs"),
        ("//evil.pl/x.js", "evil.pl"),
        ("cdn.evil.rs", "cdn.evil.rs"),
        # A directory named for its host is no file.
        ("/var/www/evil.co.uk/index.html", "evil.co.uk"),
    ],
)
def test_a_name_written_as_a_host_is_a_domain_and_nothing_more_is_said(
    text: str, name: str
) -> None:
    assert _read(text) == ([name], {}, {})


@pytest.mark.parametrize("name", ["Main.rs", "build.pl", "foo.pl", "evil.rs", "evil.pl", "c2.ru"])
def test_a_name_that_stands_alone_stays_listed_and_is_said_to_be_maybe_a_file(name: str) -> None:
    assert _read(name) == ([name], {}, {MAY_BE_A_FILE_NAME: [name]})


def test_a_url_s_path_decides_nothing() -> None:
    listed, left_out, maybe = _read("https://cdn.example.com/dist/main.rs")
    assert listed == ["cdn.example.com", "main.rs"]
    assert (left_out, maybe) == ({}, {MAY_BE_A_FILE_NAME: ["main.rs"]})
    # Hosts listed with a slash between them are both kept.
    assert _read("one.rs/two.rs")[0] == ["one.rs", "two.rs"]


def test_a_name_is_read_in_every_place_it_stands() -> None:
    # Alone and in a path: listed, and said to stand in a path too.
    assert _read("src/main.rs | main.rs") == (["main.rs"], {}, {ALSO_IN_A_FILE_PATH: ["main.rs"]})
    # Written as a host once: a domain, whatever else holds it.
    assert _read("src/evil.rs | evil.rs | https://evil.rs/") == (["evil.rs"], {}, {})


def test_a_name_with_another_ending_is_read_as_before() -> None:
    assert _read("bin/evil.com evil.net") == (["evil.com", "evil.net"], {}, {})


def test_the_answer_says_nothing_of_domains_it_was_not_asked_for() -> None:
    assert set(iocs_from_text("src/main.rs build.pl", ["ip"])) == {"iocs", "kinds"}


def test_a_long_list_is_counted_whole() -> None:
    text = "\n".join(f"src/part{i}.rs" for i in range(ADDRESSES_LISTED + 6))
    (row,) = iocs_from_text(text)["file_names_left_out"]
    assert (row["count"], len(row["values"]), row["listed"]) == (
        ADDRESSES_LISTED + 6,
        ADDRESSES_LISTED,
        ADDRESSES_LISTED,
    )


def test_the_scan_with_spans_lists_the_same_domains() -> None:
    blob = rb"src/main.rs | build.pl | https://evil.rs/x | C:\a\b.pl"
    rows: list[dict[str, Any]] = string_iocs_with_spans(blob, ["domain"])
    assert [row["value"] for row in rows] == _read(blob.decode())[0] == ["build.pl", "evil.rs"]


def test_the_pack_s_line_says_which_names_and_why() -> None:
    line = _iocs(iocs_from_text("src/main.rs | build.pl"))
    assert f"not listed as domains: 1 (main.rs): {FILE_PATH_LEFT_OUT}" in line
    assert f"listed as domains and maybe file names: 1 (build.pl): {MAY_BE_A_FILE_NAME}" in line


@pytest.mark.parametrize("piece", ["a/", "b.rs/", "src/m.rs ", "x.pl ", r"\\", "https://a.rs/"])
def test_reading_what_stands_around_a_name_is_linear(piece: str) -> None:
    assert_scales(lambda size: piece * size, 2_000, iocs_from_text)
