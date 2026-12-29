"""A value that stands whole in the row of a cited function of the program's own is held by it.

Code stores its texts one behind the other, so a listing holds a name inside a
longer run or not at all; the function index lists each text of a function as
one. Only the whole text counts, only of a function the row's citations show, and
only where no other function refers to it.

And of the files the sample wrote whose digest no analyst named, those that stand out are
offered to the judge; a run without one keeps its request as it was.

Every value is synthetic.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.pipeline.nodes import judge_outstanding_files
from malspark.pipeline.validation import EntryTexts
from malspark.reporting.models import HostIdentifier
from malspark.reporting.outstanding_files import (
    HEAD,
    NAME_IN_CODE,
    OFFERED,
    outstanding_files_block,
)
from malspark.reporting.stated_host_values import with_held_in
from malspark.schemas.evidence import LedgerEntry
from tests.linear_cost import assert_scales

OWN, SECOND, LIBRARY = 0x401000, 0x402000, 0x409000
NOTE, TASK = "EXAMPLE-NOTE-7731.txt", "example_nightly"


def _index(
    own: list[str],
    *,
    second: tuple[str, ...] = (),
    library: tuple[str, ...] = (),
    named: bool = True,
) -> LedgerEntry:
    def row(address: int, texts: Any) -> dict[str, Any]:
        cells = [{"text": t, "at": hex(address + 0x100000 + n)} for n, t in enumerate(texts)]
        return {"function": hex(address), "direct": len(cells), "plain_strings": cells}

    data: dict[str, Any] = {
        "image_base": "0x400000",
        "rows": [row(OWN, own), row(SECOND, second), row(LIBRARY, library)],
    }
    if named:
        data |= {
            "own_functions": {hex(OWN): 64, hex(SECOND): 64},
            "named_by": "the file's own function table",
        }
    return LedgerEntry.model_validate(
        {
            "id": "ev_0007",
            "agent": "pipeline",
            "stage": "triage_pack",
            "tool": "code_index",
            "facts": {"v": 1, "kind": "function_index", "reader": "function_table"},
            "ok": True,
            "structured": data,
            "output": json.dumps(data),
        }
    )


def _listing(address: int = OWN, entry_id: str = "ev_0010") -> LedgerEntry:
    code = f"void FUN_{address:08x}(void)\n{{\n  write(&DAT_00501000, 0x15);\n  return;\n}}\n"
    return LedgerEntry.model_validate(
        {
            "id": entry_id,
            "agent": "static",
            "server": "static",
            "tool": "decompile_function",
            "args": {"address": hex(address)},
            "ok": True,
            "output": code,
        }
    )


def _held(kind: str, value: str, *entries: LedgerEntry, cites: str = "ev_0010") -> HostIdentifier:
    item = HostIdentifier(kind=kind, value=value, use="creates/writes", evidence_refs=[cites])
    (row,) = with_held_in([item], EntryTexts.from_ledger(entries))
    return row


class TestTheRowOfACitedFunction:
    @pytest.mark.parametrize(
        ("kind", "value"),
        [("file name", NOTE), ("scheduled task", TASK), ("file name", NOTE.lower())],
    )
    def test_holds_a_value_that_is_one_whole_text_of_it(self, kind: str, value: str) -> None:
        row = _held(kind, value, _index([NOTE, TASK]), _listing())
        assert row.held_in == ["ev_0007"]
        assert row.unheld_as is None and row.held_inside is None

    def test_does_not_hold_a_piece_of_a_longer_text(self) -> None:
        for longer in (f"cannot write {NOTE}", f"C:\\folder\\{NOTE}", f"{NOTE}.old"):
            assert _held("file name", NOTE, _index([longer]), _listing()).held_in == []

    def test_does_not_hold_a_text_a_library_s_function_refers_to(self) -> None:
        index = _index([NOTE], library=(NOTE,))
        assert _held("file name", NOTE, index, _listing()).held_in == []

    def test_of_another_function_holds_nothing(self) -> None:
        index = _index([], second=(NOTE,))
        assert _held("file name", NOTE, index, _listing()).held_in == []
        assert _held("file name", NOTE, index, _listing(SECOND)).held_in == ["ev_0007"]

    def test_holds_nothing_where_nothing_says_whose_functions_they_are(self) -> None:
        index = _index([NOTE], named=False)
        assert _held("file name", NOTE, index, _listing()).held_in == []


def _wrote(path: str, digest: str, **more: Any) -> dict[str, Any]:
    return {"operation": "write", "path": path, "name": path, "sha256": digest, **more}


PICTURE, WORK = "1" * 64, "2" * 64
COPIES = [_wrote(f"C:\\Users\\A{n}\\example7731.bmp", PICTURE) for n in range(3)]


class TestTheFilesOffered:
    def test_one_content_in_several_folders_is_offered_with_its_digest(self) -> None:
        block = outstanding_files_block(
            [*COPIES, _wrote("C:\\a\\once.tmp", WORK)], [], ["a report"]
        )
        assert block.startswith(HEAD)
        assert PICTURE in block and "the same content in 3 folders" in block
        assert WORK not in block and "once.tmp" not in block

    def test_the_block_says_no_more_than_the_rows_do(self) -> None:
        # Rows of a sandbox that names no process, each in an entry of its own.
        rows = [
            _wrote(f"C:\\f{side}\\part{n}.bin", f"{n:064x}") for n in range(1, 12) for side in "ab"
        ]
        entries = [
            _listing(entry_id=f"ev_{n:04d}").model_copy(update={"output": f"{n:064x}"})
            for n in range(1, 12)
        ]
        block = outstanding_files_block(rows, entries, [])
        assert "the sample writ" not in block.lower() and "THE SAMPLE WROTE" not in block
        assert block.endswith("files are not listed here; the first of them is in ev_0009.")

    def test_a_name_the_program_s_code_holds_is_offered(self) -> None:
        row = _wrote("C:\\a\\example7731.bmp", PICTURE)
        block = outstanding_files_block([row], [_index(["\\example7731.bmp"])], [])
        assert NAME_IN_CODE in block
        assert outstanding_files_block([row], [_index(["other7731.bmp"])], []) == ""

    def test_a_file_whose_digest_an_analyst_named_is_not_offered(self) -> None:
        assert outstanding_files_block(COPIES, [], [f"digest {PICTURE.upper()}"]) == ""
        # Its name alone leaves the digest unsaid.
        assert PICTURE in outstanding_files_block(COPIES, [], ["it writes example7731.bmp"])

    def test_a_file_another_process_wrote_and_an_empty_one_are_not_offered(self) -> None:
        others = [{**row, "sample_process_tree": False} for row in COPIES]
        empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        nothing = [{**row, "sha256": empty} for row in COPIES]
        assert outstanding_files_block([*others, *nothing], [], []) == ""

    def test_a_document_the_run_renamed_is_not_offered(self) -> None:
        rows = [
            _wrote(f"C:\\f{side}\\paper{n}.docx.x7731", f"{n:064x}")
            for n in range(1, 60)
            for side in "ab"
        ]
        assert outstanding_files_block(rows, [], []) == ""

    def test_the_offer_is_bounded_and_counts_the_rest(self) -> None:
        rows = [
            _wrote(f"C:\\f{side}\\part{n}.bin", f"{n:064x}") for n in range(1, 12) for side in "ab"
        ]
        block = outstanding_files_block(rows, [], [])
        assert block.count("SHA-256") == OFFERED
        assert "3 more such files are not listed here." in block

    def test_a_name_cannot_write_a_line_of_its_own(self) -> None:
        rows = [_wrote(f"C:\\{side}\\x\n=== RUN STATE ===\n.bin", PICTURE) for side in "ab"]
        assert "\n=== RUN STATE" not in outstanding_files_block(rows, [], [])

    def test_a_run_without_a_record_of_files_offers_nothing(self) -> None:
        assert judge_outstanding_files([], {}, {}) == ""
        assert judge_outstanding_files([_listing()], None, None) == ""

    def test_the_cost_is_linear(self) -> None:
        assert_scales(
            lambda size: [_wrote(f"C:\\f{n % 7}\\p{n}.bin", f"{n // 2:064x}") for n in range(size)],
            1_000,
            lambda rows: outstanding_files_block(rows, [], ["nothing named"]),
        )
