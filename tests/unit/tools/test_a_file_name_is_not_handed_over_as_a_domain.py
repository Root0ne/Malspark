"""A name with a country's two-letter ending is read by what stands around it.

``.rs`` and ``.pl`` end a host's name and a source file's alike, and so does any
other two-letter ending. No list decides which: a name at the end of a file path
is a file's and is given apart, with the reason; a name written as a host is a
domain; and a name that stands alone stays listed as a domain, and the answer
says that it may be a file's name.

Only the answers that hand those names over leave them out. Every other reader
of the scan, which defangs, checks or exports what it finds, lists each name of
a domain's shape.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

import pytest

from malspark.extractors.pe_extractor import _extract_string_iocs
from malspark.pipeline.claim_drops import defanged
from malspark.pipeline.triage_pack import _iocs
from malspark.pipeline.validation import network_values_in
from malspark.reporting.models import FileHashes, MalwareReport, SampleIdentity
from malspark.reporting.renderers.markdown import MarkdownRenderer
from malspark.reporting.renderers.stix_renderer import decoded_indicators
from malspark.tools.ioc_spans import string_iocs_with_spans
from malspark.tools.strings import (
    ADDRESSES_LISTED,
    ALSO_IN_A_FILE_PATH,
    FILE_PATH_LEFT_OUT,
    MAY_BE_A_FILE_NAME,
    iocs_from_text,
    iter_string_iocs,
)
from tests.linear_cost import assert_scales


def _domains(rows: Iterable[dict[str, Any]]) -> list[str]:
    return [row["value"] for row in rows if row["kind"] == "domain"]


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


def test_the_scan_with_spans_lists_the_names_the_answer_gives_apart() -> None:
    blob = rb"src/main.rs | build.pl | https://evil.rs/x"
    rows: list[dict[str, Any]] = string_iocs_with_spans(blob, ["domain"])
    assert [row["value"] for row in rows] == _domains(iter_string_iocs(blob))
    assert [row["value"] for row in rows] == ["main.rs", "build.pl", "evil.rs"]
    assert _read(blob.decode())[0] == ["build.pl", "evil.rs"]


def test_a_number_after_a_path_s_last_part_is_read_as_a_line() -> None:
    assert _read("src/main.rs:120") == ([], {FILE_PATH_LEFT_OUT: ["main.rs"]}, {})
    # Of the same shape, so given apart too, where the reason says it may be a host.
    assert _read("x/evilc2.ru:443") == ([], {FILE_PATH_LEFT_OUT: ["evilc2.ru"]}, {})


def test_the_pack_s_line_says_which_names_and_why() -> None:
    line = _iocs(iocs_from_text("src/main.rs | build.pl"))
    assert f"not listed as domains: 1 (main.rs): {FILE_PATH_LEFT_OUT}" in line
    assert f"listed as domains and maybe file names: 1 (build.pl): {MAY_BE_A_FILE_NAME}" in line


@pytest.mark.parametrize("piece", ["a/", "b.rs/", "src/m.rs ", "x.pl ", r"\\", "https://a.rs/"])
def test_reading_what_stands_around_a_name_is_linear(piece: str) -> None:
    assert_scales(lambda size: piece * size, 2_000, iocs_from_text)


# Each spelling with what the shared readers give for it: the scan's domains, the
# domains ``network_values_in`` reads, and the indicators of a decoded string. No
# rule on file names moves one of them.
SHARED_READINGS: list[tuple[str, list[str], list[str], list[str]]] = [
    (
        "https://evilc2.ru/gate",
        ["evilc2.ru"],
        ["evilc2.ru"],
        ["https://evilc2.ru/gate", "evilc2.ru"],
    ),
    ("hxxp://evilc2[.]ru/gate", [], ["evilc2.ru"], ["hxxp://evilc2[.]ru/gate"]),
    ("evilc2[.]ru", [], ["evilc2.ru"], []),
    ("Host: evilc2.ru", ["evilc2.ru"], ["evilc2.ru"], ["evilc2.ru"]),
    ("evilc2.ru:443", ["evilc2.ru"], ["evilc2.ru"], ["evilc2.ru"]),
    ("evilc2.ru/gate.php", ["evilc2.ru"], ["evilc2.ru"], ["evilc2.ru"]),
    ("tcp/evilc2.ru:443", ["evilc2.ru"], ["evilc2.ru"], ["evilc2.ru"]),
    ("x/evilc2.ru:443", ["evilc2.ru"], ["evilc2.ru"], ["evilc2.ru"]),
    ("HTTP/evilc2.ru", ["evilc2.ru"], ["evilc2.ru"], ["evilc2.ru"]),
    ("primary/backup.evilc2.ru", ["backup.evilc2.ru"], ["backup.evilc2.ru"], ["backup.evilc2.ru"]),
    ("%s/evilc2.ru", ["evilc2.ru"], ["evilc2.ru"], ["evilc2.ru"]),
    ("localhost/evilc2.ru", ["evilc2.ru"], ["evilc2.ru"], ["evilc2.ru"]),
    ("cmd/sub.evilc2.ru:8080", ["sub.evilc2.ru"], ["sub.evilc2.ru"], ["sub.evilc2.ru"]),
    ("/evilc2.ru", ["evilc2.ru"], ["evilc2.ru"], ["evilc2.ru"]),
    ("//evilc2.ru/x.js", ["evilc2.ru"], ["evilc2.ru"], ["evilc2.ru"]),
    ("\\\\evilc2.ru\\share", ["evilc2.ru"], ["evilc2.ru"], ["evilc2.ru"]),
    ("dir\\evilc2.ru", ["evilc2.ru"], ["evilc2.ru"], ["evilc2.ru"]),
    ("one.ru/two.ru", ["one.ru", "two.ru"], ["one.ru", "two.ru"], ["one.ru", "two.ru"]),
    (
        "one.ru/two.ru/three.ru",
        ["one.ru", "two.ru", "three.ru"],
        ["one.ru", "two.ru", "three.ru"],
        ["one.ru", "two.ru", "three.ru"],
    ),
    ("one.ru, two.pl", ["one.ru", "two.pl"], ["one.ru", "two.pl"], ["one.ru", "two.pl"]),
    ("evilc2.ru", ["evilc2.ru"], ["evilc2.ru"], ["evilc2.ru"]),
    ("evil.pl", ["evil.pl"], ["evil.pl"], ["evil.pl"]),
    ("Main.rs", ["Main.rs"], ["main.rs"], ["Main.rs"]),
    ("cdn.evilc2.ru", ["cdn.evilc2.ru"], ["cdn.evilc2.ru"], ["cdn.evilc2.ru"]),
    ("src/main.rs", ["main.rs"], ["main.rs"], ["main.rs"]),
    ("src/main.rs:120:5", ["main.rs"], ["main.rs"], ["main.rs"]),
    ("/opt/tool/build.pl", ["build.pl"], ["build.pl"], ["build.pl"]),
    ("C:\\work\\foo.pl", ["foo.pl"], ["foo.pl"], ["foo.pl"]),
    (
        "https://cdn.example.com/dist/main.rs",
        ["cdn.example.com", "main.rs"],
        ["cdn.example.com", "main.rs"],
        ["https://cdn.example.com/dist/main.rs", "cdn.example.com", "main.rs"],
    ),
    ("bin/evilc2.com", ["evilc2.com"], ["evilc2.com"], ["evilc2.com"]),
    ("src/main.py", [], [], []),
    ("c2.ru", ["c2.ru"], ["c2.ru"], ["c2.ru"]),
    ("It contacts HTTP/evilc2.ru over TCP/443.", ["evilc2.ru"], ["evilc2.ru"], ["evilc2.ru"]),
]


@pytest.mark.parametrize(("text", "scan", "named", "decoded"), SHARED_READINGS)
def test_the_shared_readers_list_every_name_of_a_domain_s_shape(
    text: str, scan: list[str], named: list[str], decoded: list[str]
) -> None:
    blob = text.encode()
    assert _domains(iter_string_iocs(blob)) == scan
    assert _domains(string_iocs_with_spans(blob)) == scan
    assert [row.value for row in _extract_string_iocs(blob) if row.kind == "domain"] == scan
    assert [value for kind, value in network_values_in(text) if kind == "domain"] == named
    assert decoded_indicators(text) == decoded


@pytest.mark.parametrize(
    "text", ["tcp/evilc2.ru:443", "primary/backup.evilc2.ru", "HTTP/evilc2.ru", "src/evilc2.ru"]
)
def test_a_host_after_a_slash_is_printed_defanged(text: str) -> None:
    assert "evilc2[.]ru" in defanged(text)
    assert "evilc2.ru" not in defanged(text)
    message = f"CLAIM 'The sample connects to {text}.' names no entry."
    report = MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64)),
        verdict="Malware",
        run_summary={
            "validation": {
                "retries": 1,
                "unresolved": [{"agent": "judge", "code": "claim.uncited", "message": message}],
            }
        },
    )
    markdown = MarkdownRenderer().render(report)
    assert "evilc2[.]ru" in markdown
    assert "evilc2.ru" not in markdown
