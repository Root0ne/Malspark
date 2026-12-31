"""A pack line prints a count, a zero or "none" only for what was read, and names the rest.

Every answer here is the one the tool or the sandbox view itself gives, so a
line cannot be tested on fields no tool writes.
"""

from __future__ import annotations

import json
import struct
import zipfile
from pathlib import Path
from typing import Any

import pytest

from malspark.core.pack_steps import default_steps
from malspark.pipeline.triage_pack import PIPELINE, pack_row_heads, render_pack
from malspark.providers import sandbox_tools
from malspark.schemas.evidence import build_entry, format_entry_id
from malspark.tools import binary
from malspark.tools.strings import FIRST_OCTET_LEFT_OUT, URL_MAY_END_EARLIER, iocs_from_text
from tests.unit._elf_image import INTERP, LIBRARY, dynamic_elf

UNKNOWN = "whether there was any is not known"
VIEWS = {
    "sandbox_processes": ("processes", "0 processes"),
    "sandbox_network": (
        "network",
        "no network activity recorded (the sandbox's lists need not hold every contact there was)",
    ),
    "sandbox_signatures": ("signatures", "0 signatures"),
    "sandbox_dropped_files": ("dropped_files", "0 files"),
}


def _entry(tool: str, answer: dict[str, Any]) -> Any:
    return build_entry(
        entry_id=format_entry_id(1),
        seq=1,
        agent=PIPELINE,
        tool=tool,
        args={},
        server=PIPELINE,
        output=json.dumps(answer),
        ok=True,
        error=None,
        stage="triage_pack",
    )


def _line(tool: str, answer: dict[str, Any]) -> str:
    return render_pack([_entry(tool, answer)], 0)


class TestTheSandboxLines:
    @pytest.mark.parametrize("tool", sorted(VIEWS))
    def test_a_part_the_report_does_not_hold_is_not_a_negative(self, tool: str) -> None:
        part, negative = VIEWS[tool]
        answer = getattr(sandbox_tools, tool)({"info": {"id": 1}})
        assert answer["absent"] == [part]
        line = _line(tool, answer)
        assert line.endswith(f": not given by the sandbox report: {part}; {UNKNOWN}")
        assert negative not in line

    @pytest.mark.parametrize(
        ("tool", "report"),
        [
            ("sandbox_processes", {"behavior": {"processes": []}}),
            ("sandbox_signatures", {"signatures": []}),
            ("sandbox_dropped_files", {"dropped": []}),
            ("sandbox_network", {"network": {k: [] for k in sandbox_tools.NETWORK_VIEW_KINDS}}),
        ],
    )
    def test_a_part_the_report_holds_empty_still_reads_as_none(
        self, tool: str, report: dict[str, Any]
    ) -> None:
        line = _line(tool, getattr(sandbox_tools, tool)(report))
        assert line.endswith(f": {VIEWS[tool][1]}")

    @pytest.mark.parametrize("kind", sandbox_tools.NETWORK_VIEW_KINDS)
    def test_every_kind_of_the_network_view_is_counted(self, kind: str) -> None:
        network: dict[str, Any] = {k: [] for k in sandbox_tools.NETWORK_VIEW_KINDS}
        network[kind] = [{"dst": "203.0.113.7", "domain": "a.example"}] * 2
        line = _line("sandbox_network", sandbox_tools.sandbox_network({"network": network}))
        assert line.endswith(f": {kind} 2; the entry lists all 2 rows")

    def test_the_kinds_not_given_are_named_beside_the_ones_given(self) -> None:
        report = {"network": {"dns": [{"request": "a.example"}], "tcp": []}}
        line = _line("sandbox_network", sandbox_tools.sandbox_network(report))
        assert ": dns 1; not given by the sandbox report: network.hosts, " in line
        assert "network.tcp" not in line

        empty = sandbox_tools.sandbox_network({"network": {"dns": []}})
        none_given = _line("sandbox_network", empty)
        assert ": no row of the kinds given; not given by the sandbox report: " in none_given
        assert "no network activity recorded" not in none_given

    def test_a_page_of_the_network_view_says_the_whole_count(self) -> None:
        network: dict[str, Any] = {k: [] for k in sandbox_tools.NETWORK_VIEW_KINDS}
        network["dns"] = [{"request": f"h{i}.example"} for i in range(9)]
        answer = sandbox_tools.sandbox_network({"network": network}, limit=2)
        assert _line("sandbox_network", answer).endswith(": dns 9; the entry lists 2 of the 9 rows")

    def test_the_head_of_the_line_keeps_the_sentence(self) -> None:
        entry = _entry("sandbox_processes", sandbox_tools.sandbox_processes({"info": {"id": 1}}))
        assert UNKNOWN in pack_row_heads([entry])[entry.id]


def _slice(cpu: int, filetype: int, dylib: str) -> bytes:
    """A 64-bit Mach-O header with one ``LC_LOAD_DYLIB``."""
    name = dylib.encode() + b"\0"
    size = (24 + len(name) + 7) & ~7
    command = struct.pack("<IIIIII", 0xC, size, 24, 0, 0, 0) + name.ljust(size - 24, b"\0")
    header = struct.pack("<IIIIIIII", 0xFEEDFACF, cpu, 0, filetype, 1, len(command), 0, 0)
    return header + command


class TestAMachO:
    def test_a_thin_file_states_its_own_header(self, tmp_path: Path) -> None:
        pytest.importorskip("macholib")
        target = tmp_path / "thin"
        target.write_bytes(_slice(0x01000007, 2, "/usr/lib/libSystem.B.dylib"))
        line = _line("macho_info", binary.macho_info(str(target)))
        assert line.endswith(
            ": thin, 1 slices: x86_64, executable, 1 load commands, dylibs "
            "/usr/lib/libSystem.B.dylib; entitlements absent"
        )

    def test_each_slice_of_a_fat_file_is_stated(self, tmp_path: Path) -> None:
        pytest.importorskip("macholib")
        slices = [
            (0x01000007, _slice(0x01000007, 2, "/usr/lib/one.dylib")),
            (0x0100000C, _slice(0x0100000C, 6, "/usr/lib/two.dylib")),
        ]
        blob = bytearray(struct.pack(">II", 0xCAFEBABE, len(slices)).ljust(0x3000, b"\0"))
        for index, (cpu, body) in enumerate(slices):
            at = 0x1000 * (index + 1)
            struct.pack_into(">IIIII", blob, 8 + 20 * index, cpu, 0, at, len(body), 12)
            blob[at : at + len(body)] = body
        target = tmp_path / "fat"
        target.write_bytes(bytes(blob))
        line = _line("macho_info", binary.macho_info(str(target)))
        assert "fat, 2 slices: x86_64, executable, 1 load commands, dylibs /usr/lib/one" in line
        assert " | arm64, dylib, 1 load commands, dylibs /usr/lib/two.dylib" in line


class TestAnElf:
    def test_the_interpreter_and_the_libraries_are_stated(self, tmp_path: Path) -> None:
        pytest.importorskip("elftools")
        target = tmp_path / "a.so"
        target.write_bytes(dynamic_elf())
        line = _line("elf_info", binary.elf_info(str(target)))
        assert f"interpreter {INTERP}, needs {LIBRARY}, " in line
        assert line.endswith(f", 6 imports from 1 libraries ({LIBRARY})")

    def test_imports_that_were_not_read_are_not_none(self, tmp_path: Path) -> None:
        """The section headers removed, and no hash table to count the symbols by."""
        blob = bytearray(dynamic_elf())
        struct.pack_into("<Q", blob, 0x28, 0)
        struct.pack_into("<HHH", blob, 0x3A, 0, 0, 0)
        target = tmp_path / "a.so"
        target.write_bytes(bytes(blob))
        line = _line("elf_info", binary.elf_info(str(target)))
        assert f"interpreter {INTERP}, needs {LIBRARY}, no section table, " in line
        assert "imported functions not read (the dynamic table has no hash table" in line
        assert "0 imports" not in line


def test_an_archive_says_how_many_of_its_names_the_entry_holds(tmp_path: Path) -> None:
    target = tmp_path / "a.zip"
    with zipfile.ZipFile(target, "w") as archive:
        for index in range(12):
            archive.writestr(f"{index}.txt", "")
    line = _line("archive_list", binary.archive_list(str(target), limit=5))
    assert ": zip, 12 members (0.txt, " in line
    assert line.endswith("; the entry holds the names of 5 of the 12")
    whole = _line("archive_list", binary.archive_list(str(target)))
    assert "the entry holds" not in whole


def test_a_delay_loaded_library_is_none_the_imports_come_from() -> None:
    answer = {
        "is_dll": False,
        "machine": "0x8664",
        "imports": [],
        "delay_imports": [{"dll": "a.dll", "function": "f"}, {"dll": "b.dll", "function": "g"}],
    }
    line = _line("pe_info", answer)
    assert "0 imports from 0 libraries, 2 delay-loaded (a.dll, b.dll)" in line


def test_an_address_the_scan_left_out_is_named_with_the_reason() -> None:
    line = _line("iocs_from_file", iocs_from_text("connect 4.8.15.16 now"))
    assert line.endswith(
        "none; not listed as addresses: 1 dotted quads (4.8.15.16) because " + FIRST_OCTET_LEFT_OUT
    )
    nothing = _line("iocs_from_file", iocs_from_text("nothing here"))
    assert nothing.endswith(": none")


def test_a_long_list_of_addresses_left_out_says_which_of_them_it_holds() -> None:
    text = " ".join(f"4.8.{n // 250}.{n % 250}" for n in range(1_000))
    line = _line("iocs_from_file", iocs_from_text(text))
    assert "1,000 dotted quads (the first 64: 4.8.0.0, " in line


def test_a_url_s_longer_reading_is_said_to_be_one() -> None:
    line = _line("iocs_from_file", iocs_from_text("http://c2.example/a,/tmp/x"))
    short, longer = "http://c2.example/a, ", "http://c2.example/a,/tmp/x ["
    assert short in line and f"{longer}{URL_MAY_END_EARLIER}]" in line
    assert "1 url" in line and "2 url" not in line


def test_an_interpreter_that_was_cut_says_so() -> None:
    answer = {"bitness": 64, "endianness": "little", "interp": "/a"}
    answer["interp_cut"] = "the first 2 of 9"
    assert "interpreter /a (the first 2 of 9)" in _line("elf_info", answer)


def test_a_format_step_is_declared_only_for_formats_its_tool_reads(tmp_path: Path) -> None:
    """A step that cannot read its sample fails on every one, and reads as evidence lost."""
    formats = {step.id: set(step.formats) for step in default_steps()}
    assert formats["apk_info"] == {"apk"}
    assert not formats["archive_list"] & {"rar", "iso"}
    assert {"zip", "7z", "gz", "bz2", "xz", "jar"} <= formats["archive_list"]
    for name, head in (("a.rar", b"Rar!\x1a\x07\x00"), ("a.iso", b"\0" * 32769 + b"CD001")):
        target = tmp_path / name
        target.write_bytes(head + b"\0" * 64)
        # The zeros a disc image begins with are an empty tar to the reader.
        assert not binary.archive_list(str(target)).get("members")
    dex = tmp_path / "a.dex"
    dex.write_bytes(b"dex\n035\x00" + b"\0" * 64)
    assert "error" in binary.apk_info(str(dex))
