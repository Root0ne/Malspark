"""``entry_denials.value_held`` reads an entry as the citation checks do.

The statement check, the agreement round's cells and the grounds of the verdict name an entry
that "holds" a value. An answer that only repeats what its call asked for holds none, and
neither does the text of a call that failed, but for a reader that says beside it that the
call failed.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.pipeline.validation import EntryTexts
from malspark.reporting.entry_denials import value_held
from malspark.schemas.evidence import LedgerEntry

PATH = r"C:\ProgramData\Qwzx\state.cfg"
LISTING = (
    "void f(void)\n{\n"
    + f'  h = CreateFileW(L"{PATH}",0x40000000,0);\n'.replace("\\", "\\\\")
    + "  if (h == 0) {\n    return;\n  }\n}\n"
)


def _texts(answer: Any, args: dict[str, Any], ok: bool = True) -> EntryTexts:
    output = answer if isinstance(answer, str) else json.dumps(answer)
    entry = LedgerEntry(id="ev_0001", tool="any_tool", args=args, output=output, ok=ok)
    return EntryTexts.from_ledger([entry])


@pytest.mark.parametrize(
    ("answer", "held"),
    [
        (f"No strings matching '{PATH}' found.", False),
        (f"Searching {PATH} ... 0 results", False),
        ({"path": PATH, "matches": []}, False),
        ({"path": PATH, "exists": False}, False),
        ({"path": PATH, "exists": True}, True),
        (f"0x140012a0  {PATH}", True),
        (PATH, True),
        ({"code": LISTING}, True),
        (LISTING, True),
    ],
)
def test_an_answer_to_a_call_that_asked_for_it(answer: Any, held: bool) -> None:
    assert value_held(_texts(answer, {"path": PATH}), "ev_0001", PATH) is held


@pytest.mark.parametrize("args", [{"path": PATH}, {}])
def test_a_failed_call_holds_it_only_for_a_reader_that_says_so(args: dict[str, Any]) -> None:
    texts = _texts(f"timeout while reading {PATH}", args, ok=False)
    assert not value_held(texts, "ev_0001", PATH)
    assert value_held(texts, "ev_0001", PATH, failed=True)


def test_a_number_and_a_host_with_its_port_are_read_the_same_way() -> None:
    asked = {"value": "4919", "peer": "relay.example.net:8443"}
    said = "No immediate 4919 and no connection to relay.example.net:8443 found."
    texts = _texts(said, asked)
    assert not value_held(texts, "ev_0001", "4919")
    assert not value_held(texts, "ev_0001", "relay.example.net:8443")
    found = _texts("0x401000  mov eax, 4919\n0x401010  relay.example.net\n0x401020  8443", asked)
    assert value_held(found, "ev_0001", "4919")
    assert value_held(found, "ev_0001", "relay.example.net:8443")
