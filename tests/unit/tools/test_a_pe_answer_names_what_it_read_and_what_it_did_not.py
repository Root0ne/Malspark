"""A PE's signature is no overlay, its header holds tables too, and other code is not read."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from malspark.analysis.directed_text import file_regions
from malspark.extractors.pe_extractor import _carve_from
from malspark.extractors.sample_identity import _is_certificate_table, certificate_table
from malspark.pipeline.triage_pack import _pe
from malspark.tools import artefact_index, binary, pe_image

from .synthetic_pe import SyntheticPE

_MACHINE_AT = 0x84
_DIRECTORIES_AT = 0x80 + 24 + 112
_IMPORTS, _SECURITY = 1, 4
_READ_ONLY_DATA = 0x40000040


def _with_directory(blob: bytes, index: int, address: int, size: int) -> bytearray:
    out = bytearray(blob)
    struct.pack_into("<II", out, _DIRECTORIES_AT + 8 * index, address, size)
    return out


def _signed(
    *,
    before: bytes = b"",
    after: bytes = b"",
    revision: int = 0x0200,
    kind: int = 2,
    held: bytes = b"\x30\x82" + b"\x11" * 22,
) -> tuple[bytes, int, int]:
    """An image with a certificate table behind its last section: the file and the table's range."""
    plain = SyntheticPE().build() + before
    table = struct.pack("<IHH", 8 + len(held), revision, kind) + held
    signed = _with_directory(plain + table + after, _SECURITY, len(plain), len(table))
    return bytes(signed), len(plain), len(table)


def _written(tmp_path: Path, blob: bytes) -> str:
    target = tmp_path / "a.exe"
    target.write_bytes(blob)
    return str(target)


class TestTheCertificateTable:
    def test_a_signature_alone_is_no_overlay(self, tmp_path: Path) -> None:
        pytest.importorskip("pefile")
        blob, start, size = _signed()
        answer = binary.pe_info(_written(tmp_path, blob))
        assert answer["overlay"]["present"] is False and answer["overlay"]["size"] == 0
        assert answer["certificate_table"] == {"offset": start, "size": size}

    @pytest.mark.parametrize(("before", "after"), [(b"P" * 64, b""), (b"", b"P" * 64)])
    def test_bytes_beside_the_table_are_the_overlay(
        self, tmp_path: Path, before: bytes, after: bytes
    ) -> None:
        pytest.importorskip("pefile")
        blob, start, size = _signed(before=before, after=after)
        answer = binary.pe_info(_written(tmp_path, blob))
        assert answer["overlay"]["present"] is True and answer["overlay"]["size"] == 64
        assert answer["overlay"]["offset"] == (start - 64 if before else start + size)

    @pytest.mark.parametrize(("revision", "kind"), [(0x4141, 2), (0x0200, 0x4141)])
    def test_appended_bytes_are_no_table_for_a_length_that_fits(
        self, tmp_path: Path, revision: int, kind: int
    ) -> None:
        """The security directory points at a payload, and the signature reader agrees."""
        pytest.importorskip("pefile")
        blob, start, size = _signed(revision=revision, kind=kind)
        answer = binary.pe_info(_written(tmp_path, blob))
        assert answer["overlay"] == {"offset": start, "size": size, "present": True}
        assert "certificate_table" not in answer
        assert not _is_certificate_table(blob, start, size)

    def test_the_pack_line_states_the_table_and_its_size(self, tmp_path: Path) -> None:
        pytest.importorskip("pefile")
        blob, _start, size = _signed()
        line = _pe(binary.pe_info(_written(tmp_path, blob)))
        assert f", certificate table {size} bytes" in line and "overlay" not in line
        plain = _pe(binary.pe_info(_written(tmp_path, SyntheticPE(overlay=b"P" * 10).build())))
        assert "overlay 10 bytes" in plain and "certificate table" not in plain

    def test_a_carved_file_in_the_table_is_not_called_overlay(self) -> None:
        nested = b"\x7fELF\x02\x01\x01".ljust(2_000, b"\0")
        inside, start, _size = _signed(held=nested)
        behind, _start, _size = _signed(after=nested)
        overlay_start = len(SyntheticPE().build())
        for blob, source in ((inside, "certificate_table"), (behind, "overlay")):
            rows = _carve_from(blob, overlay_start, certificate_table(blob))
            assert [row["source"] for row in rows if row["type"] == "carved:ELF"] == [source]
        assert certificate_table(inside) == (start, start + 8 + len(nested))

    def test_an_unsigned_file_answers_as_before(self, tmp_path: Path) -> None:
        pytest.importorskip("pefile")
        image = SyntheticPE(overlay=b"P" * 10)
        answer = binary.pe_info(_written(tmp_path, image.build()))
        assert answer["overlay"]["size"] == 10
        assert "certificate_table" not in answer

    def test_text_in_the_table_is_placed_in_it(self, tmp_path: Path) -> None:
        pytest.importorskip("pefile")
        blob, start, size = _signed(after=b"P" * 64)
        regions, unplaced = file_regions(binary.pe_info(_written(tmp_path, blob)))
        placed = {region.name: (region.start, region.end) for region in regions}
        assert unplaced == 0
        assert placed["certificate table"] == (start, start + size)
        assert placed["overlay"] == (start + size, None)


class TestAnImportDirectoryInTheHeaders:
    def _image(self, directory: int) -> bytes:
        """Four sections make the headers 0x400 bytes, with room behind the section table."""
        blob = SyntheticPE(extra_sections=[(b".pad", b"\0" * 16, _READ_ONLY_DATA)]).build()
        out = _with_directory(blob, _IMPORTS, directory, 40)
        struct.pack_into("<IIIII", out, 0x240, 0x280, 0, 0, 0x2C0, 0x290)
        struct.pack_into("<QQQQ", out, 0x280, 0x2D0, 0, 0x2D0, 0)
        out[0x2C0:0x2CD] = b"KERNEL32.dll\0"
        out[0x2D0:0x2DA] = b"\0\0WinExec\0"
        return bytes(out)

    def test_its_names_are_read(self, tmp_path: Path) -> None:
        image = pe_image.load(_written(tmp_path, self._image(0x240)))
        slots = image.imports_by_slot()
        assert [slot for slot in slots] == [0x290]
        assert slots[0x290].endswith("!WinExec")
        assert image.imports_note == ""

    def test_one_that_is_nowhere_is_said(self, tmp_path: Path) -> None:
        image = pe_image.load(_written(tmp_path, self._image(0x900000)))
        assert len(image.imports_by_slot()) == 0
        assert "names an import directory at rva 0x900000" in image.imports_note


class TestAnotherMachine:
    def _arm(self, tmp_path: Path) -> str:
        blob = bytearray(SyntheticPE(functions=[(0x1000, 0x1010)]).build())
        struct.pack_into("<H", blob, _MACHINE_AT, 0xAA64)
        return _written(tmp_path, bytes(blob))

    def test_its_functions_are_not_read_and_it_says_so(self, tmp_path: Path) -> None:
        path = self._arm(tmp_path)
        whole = artefact_index.served_index(path)
        assert "0xaa64" in whole["not_read"] and whole["table"] == whole["not_read"]
        assert "rows" not in whole
        assert artefact_index.head_text(whole, 0) == whole["not_read"]
        assert artefact_index.served_index(path, "0x1000")["row"] == whole["not_read"]

    def test_the_pack_s_index_says_it_too(self, tmp_path: Path) -> None:
        answer = artefact_index.function_index(self._arm(tmp_path))
        assert "x86 and x64 code only" in answer["not_read"] and "rows" not in answer

    @pytest.mark.parametrize("is64", [True, False])
    def test_x86_and_x64_are_read(self, tmp_path: Path, is64: bool) -> None:
        image = SyntheticPE(is64=is64, image_base=0x140000000 if is64 else 0x400000)
        assert "not_read" not in artefact_index.served_index(_written(tmp_path, image.build()))


def test_a_fat64_mach_o_is_a_mach_o(tmp_path: Path) -> None:
    from malspark.extractors.sample_identity import _detect_file_type

    target = tmp_path / "a.bin"
    target.write_bytes(struct.pack(">II", 0xCAFEBABF, 1) + b"\0" * 64)
    assert _detect_file_type(target, target.read_bytes()) == "mach-o"
    assert binary.macho_info(str(target)).get("error") != "not a Mach-O file"
