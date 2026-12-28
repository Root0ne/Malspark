"""A value leaves the program whole: where it ends, how long it may be, and what a count is."""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.agents._indicator_denylists import whole_path_in, whole_value_in
from malspark.enrichment.declared import EnrichmentSource, _count, read_record
from malspark.extractors.network_extractor import host_failure, host_is_public
from malspark.reporting.renderers.stix_renderer import CUT_REASON, reads_as_a_host_in_the_bytes
from malspark.tools import strings
from malspark.tools.ioc_spans import string_iocs_with_spans
from tests.linear_cost import assert_scales

URL = b"http://crl.authority.example/Root.crl"
MAILBOX = b"security@authority.example"


def _read(blob: bytes, kind: str) -> list[str]:
    rows = [row["value"] for row in strings.iter_string_iocs(blob) if row["kind"] == kind]
    placed = [row for row in string_iocs_with_spans(blob) if row["kind"] == kind]
    assert [row["value"] for row in placed] == rows
    for row in placed:
        assert blob[row["start"] : row["end"]].decode("ascii") == row["value"]
    return rows


@pytest.mark.parametrize("tag", [b"\x86", b"\x16", b"\x0c"])
@pytest.mark.parametrize("behind", [b"0", b"0#\x06\x08", b"1\x0b"])
def test_a_url_in_a_certificate_ends_where_its_length_says(tag: bytes, behind: bytes) -> None:
    blob = b"\x30\x2b" + tag + bytes([len(URL)]) + URL + behind + b"\x00"

    assert _read(blob, "url") == [URL.decode()]


def test_a_long_url_and_a_mailbox_in_a_certificate_end_there_too() -> None:
    long = URL + b"a" * 120
    assert _read(b"\x86\x81" + bytes([len(long)]) + long + b"0\x82", "url") == [long.decode()]
    assert _read(b"\x81" + bytes([len(MAILBOX)]) + MAILBOX + b"0\x82", "email") == [
        MAILBOX.decode()
    ]


@pytest.mark.parametrize(
    "before",
    [b"\x00\x00", b"\x86\x10", b"\x86" + bytes([len(URL) + 1]), b"see "],
)
def test_a_url_no_length_ends_keeps_its_last_character(before: bytes) -> None:
    assert _read(before + URL + b"0\x00", "url") == [URL.decode() + "0"]


@pytest.mark.parametrize("end", [".", "...", ". Then", ".\n"])
def test_the_full_stop_behind_a_url_is_the_sentence_s(end: str) -> None:
    assert _read(f"see http://a.example.org/x/y.php{end}".encode(), "url") == [
        "http://a.example.org/x/y.php"
    ]


def test_a_url_that_ends_as_a_query_is_built_keeps_its_end() -> None:
    assert _read(b"http://a.example.org/gate.php?id=", "url") == [
        "http://a.example.org/gate.php?id="
    ]


def test_the_scan_for_a_certificate_s_strings_is_linear() -> None:
    assert_scales(lambda n: b"\x86\x7faaaa.bbbb" * n, 20_000, strings.without_der_tags)


def test_a_label_that_ends_in_a_line_break_is_no_label() -> None:
    assert host_failure("relay\n.example.org").startswith("its label ")
    assert not host_is_public("relay\n.example.org")
    assert not reads_as_a_host_in_the_bytes("relay\n.example.org")


def test_a_name_longer_than_dns_carries_is_no_host() -> None:
    label = "a" * 49
    whole = ".".join([label] * 5) + ".org"
    assert len(whole) == 253 and host_failure(whole) == ""
    assert host_is_public(whole + ".")
    assert host_failure("b" + whole).endswith("is 254 characters long, more than 253")


@pytest.mark.parametrize("escape", ["\r\n", "\n", "\t", "\x00", "\x1b"])
def test_an_escape_behind_a_whole_path_ends_it(escape: str) -> None:
    path = "c:\\data\\run\\tool.exe"
    text = json.dumps({"written": f"{path}{escape}next"}).lower()

    assert whole_path_in(path.replace("\\", "\\\\"), text)
    assert not whole_path_in("c:\\\\data\\\\run", text)


def test_a_path_that_goes_on_is_still_no_whole_path() -> None:
    assert not whole_path_in("c:\\data", "c:\\data\\new.txt")
    assert not whole_path_in("\\\\host", "\\\\host\\new\\x.txt")
    assert not whole_path_in("c:\\\\data", '"c:\\\\data\\\\new.txt"')
    assert not whole_path_in("c:\\data\\u0041", "c:\\data\\u0041\\x")
    assert not whole_value_in("ew.txt", "c:\\data\\new.txt")


def test_a_path_inside_a_longer_string_is_not_called_cut() -> None:
    assert CUT_REASON == (
        "it stands inside a longer string in the file, so it is not known to be a whole value"
    )


@pytest.mark.parametrize(
    ("given", "held"),
    [
        (3, 3),
        (3.0, 3),
        ("3", 3),
        (2.5, None),
        ("2.5", None),
        (float("inf"), None),
        (float("nan"), None),
        (True, None),
    ],
)
def test_a_count_is_a_whole_number_or_no_count(given: Any, held: int | None) -> None:
    assert _count(given) == held


def test_a_boolean_is_no_whole_number_of_a_record() -> None:
    source = EnrichmentSource.model_validate(
        {
            "kinds": ["domain"],
            "server": "reputation",
            "record": [
                {"name": "seen", "path": "/seen", "read": "whole"},
                {"name": "engines", "path": "/engines", "read": "count"},
            ],
        }
    )

    record = read_record("one", source, '{"seen": true, "engines": 1e999, "x": 1}')
    assert record is None or not {"seen", "engines"} & record.keys()
    assert read_record("one", source, {"seen": 4, "engines": 2}) == {
        "source": "one",
        "seen": 4,
        "engines": 2,
    }
