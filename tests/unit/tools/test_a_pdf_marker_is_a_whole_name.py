"""A PDF's markers are whole names, read wherever the file keeps them, and what was not is said."""

from __future__ import annotations

import zlib
from pathlib import Path

import pytest

from malspark.tools import binary, pdf_markers
from malspark.tools.pdf_markers import read_markers
from tests.linear_cost import assert_scales


def _object_stream(content: bytes, *, filters: bytes = b"/FlateDecode", raw: bytes = b"") -> bytes:
    body = raw or zlib.compress(content)
    head = b"7 0 obj\n<< /Type /ObjStm /N 1 /First 4 /Filter %b /Length %d >>\n" % (
        filters,
        len(body),
    )
    return b"%PDF-1.7\n" + head + b"stream\n" + body + b"\nendstream\nendobj\n"


@pytest.mark.parametrize(
    ("name", "counted"),
    [
        (b"/AA", {"/AA": 1}),
        (b"/AAPL:Keywords", {}),
        (b"/JSON", {}),
        (b"/URIs", {}),
        (b"/JavaScript(x)", {"/JavaScript": 1}),
        (b"/JS<</S", {"/JS": 1}),
        (b"/Open#41ction", {"/OpenAction": 1}),
        (b"/#4a#53", {"/JS": 1}),
        (b"/EmbeddedFiles", {"/EmbeddedFiles": 1}),
    ],
)
def test_a_marker_counts_only_as_a_whole_name(name: bytes, counted: dict[str, int]) -> None:
    markers, encrypted, unread = read_markers(b"%PDF-1.7\n<< " + name + b" 1 >>\n")
    assert (markers, encrypted, unread) == (counted, False, "")


def test_a_marker_inside_an_object_stream_is_read(tmp_path: Path) -> None:
    target = tmp_path / "a.pdf"
    target.write_bytes(_object_stream(b"1 0 << /OpenAction 2 0 R /JS (x) >>"))
    answer = binary.document_info(str(target))
    assert answer["markers"] == {"/JS": 1, "/OpenAction": 1}
    assert "markers_unread" not in answer


@pytest.mark.parametrize(
    ("blob", "why"),
    [
        (_object_stream(b"<< /JS 1 >>", raw=b"\x00not deflate"), pdf_markers.DAMAGED),
        (_object_stream(b"<< /JS 1 >>", filters=b"[/ASCII85Decode /FlateDecode]"), "a filter"),
        (_object_stream(b"<< /JS 1 >>", filters=b"[/FlateDecode /FlateDecode]"), "a filter"),
        (_object_stream(b"<< /JS 1 >>", filters=b"5 0 R"), pdf_markers.UNNAMED_FILTER),
        (_object_stream(b"<< /JS 1 >>", filters=b"/NoSuchFilter"), pdf_markers.UNNAMED_FILTER),
        (
            _object_stream(b"<< /JS 1 >>").replace(b"/Filter /FlateDecode", b""),
            pdf_markers.UNNAMED_FILTER,
        ),
    ],
)
def test_an_object_stream_that_was_not_read_is_said(tmp_path: Path, blob: bytes, why: str) -> None:
    target = tmp_path / "a.pdf"
    target.write_bytes(blob)
    answer = binary.document_info(str(target))
    assert answer["markers"] == {}
    assert answer["markers_unread"].startswith("1 of the 1 object streams were not read")
    assert why in answer["markers_unread"]


@pytest.mark.parametrize(
    "text", [b"(an obj here)", b"(9 0 obj )", b"(an endstream here)", b"(an endobj here)"]
)
def test_a_text_in_the_dictionary_does_not_cut_it(text: bytes) -> None:
    whole = _object_stream(b"1 0 << /JS (x) >>")
    split = whole.replace(b" /N 1", b" /X " + text + b" /N 1")
    assert split != whole
    assert read_markers(split) == ({"/JS": 1}, False, "")


def test_an_object_stream_with_no_filter_was_read_with_the_file() -> None:
    plain = b"7 0 obj\n<< /Type /ObjStm /N 1 /First 4 >>\nstream\n1 0 << /JS 1 >>\nendstream\n"
    assert read_markers(b"%PDF-1.7\n" + plain) == ({"/JS": 1}, False, "")


_PAGE = (
    b"%PDF-1.7\n1 0 obj\n<< /Length 40 >>\nstream\nBT (the /ObjStm type) Tj ET\nendstream\nendobj\n"
)


def _object(dictionary: bytes, body: bytes) -> bytes:
    return b"2 0 obj\n<< " + dictionary + b" >>\nstream\n" + body + b"\nendstream\nendobj\n"


@pytest.mark.parametrize(
    ("dictionary", "body"),
    [
        (b"/Subtype /Image /Filter /DCTDecode", b"\xff\xd8\xff\xe0"),
        (b"/Filter /FlateDecode", zlib.compress(b"BT (/JS and /Launch) Tj ET")),
    ],
)
@pytest.mark.parametrize(
    "before",
    [
        _PAGE,
        _PAGE.replace(b"\nendstream", b""),
        _PAGE.replace(b"Tj", b"Tj stream\n"),
        b"%PDF-1.7\n1 0 obj\n<< /Title (the /ObjStm type) >>\nendobj\n",
    ],
)
def test_a_name_outside_a_stream_s_dictionary_says_nothing_of_it(
    before: bytes, dictionary: bytes, body: bytes
) -> None:
    assert read_markers(before + _object(dictionary, body)) == ({}, False, "")


@pytest.mark.parametrize("line_end", [b"\n", b"\r\n", b"\r", b" \n", b"  \r\n", b"\t\r"])
def test_an_object_stream_opens_at_every_line_end(line_end: bytes) -> None:
    whole = _object_stream(b"1 0 << /JS (x) >>").replace(b"\nstream\n", b"\nstream" + line_end)
    assert read_markers(whole) == ({"/JS": 1}, False, "")


def test_a_filter_list_with_nothing_in_it_is_no_filter() -> None:
    plain = b"7 0 obj\n<< /Type /ObjStm /Filter [] >>\nstream\n1 0 << /JS 1 >>\nendstream\n"
    assert read_markers(b"%PDF-1.7\n" + plain) == ({"/JS": 1}, False, "")


def test_an_object_stream_behind_one_that_does_not_close_is_read() -> None:
    first = _object_stream(b"1 0 << /AA 1 >>").replace(b"\nendstream", b"")
    markers, _encrypted, _unread = read_markers(first + _object_stream(b"1 0 << /JS 1 >>"))
    assert markers == {"/AA": 1, "/JS": 1}


def test_a_stream_past_the_cap_says_so(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pdf_markers, "SAMPLE_UPLOAD_MAX_BYTES", 1000)
    _markers, _encrypted, unread = read_markers(_object_stream(b" " * 5000 + b"/JS 1"))
    assert "past the 1000 bytes" in unread


def test_an_ordinary_image_stream_is_not_an_object_stream() -> None:
    blob = b"%PDF-1.7\n<< /Filter /DCTDecode >>\nstream\n\xff\xd8obj /AA\x00\nendstream\n"
    assert read_markers(blob)[2] == ""


def test_the_reading_is_linear_in_the_file() -> None:
    texts = (b"/ObjStm (1 0 obj ", b"1 0 obj ", b"1 ", b"endstream /A ", b"stream  ", b"stream\r/A")
    for piece in (b"/", b"/A", b"stream\n", b"/ObjStm stream\n", b"/#41", *texts):
        assert_scales(lambda size, p=piece: p * (size // len(p)), 200_000, read_markers)
