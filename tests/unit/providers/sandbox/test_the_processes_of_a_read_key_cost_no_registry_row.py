"""The process ids of the registry rows that only read never push another row out of an answer.

Every row of the registry view names its processes, and most rows only read or
open a key. Where the whole answer is over the limit of the model's copy, the
copy goes without the ids of those rows and says so once (``read_row_pids``),
so it shows at least the rows it would show had they named none. The call's
entry, and the report's rows with it, keep them.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest

from malspark.agents.evidence_recorder import EvidenceRecorder, record_tools
from malspark.agents.mcp_client import MCPLangChainToolkit
from malspark.providers import sandbox_tools
from malspark.providers.sandbox_tools import READ_ROW_PIDS_KEY, sandbox_registry_ops
from malspark.reporting.ledger_projection import dynamic_from_ledger
from malspark.schemas.evidence import LedgerEntry
from malspark.schemas.evidence_spill import EvidenceSpill

KEY = "HKEY_CURRENT_USER\\Software\\Invented"
READERS = 40
READS, WRITES = 60, 20


def _call(api: str, key: str) -> dict[str, Any]:
    return {"api": api, "arguments": [{"name": "FullName", "value": key}]}


def _report() -> dict[str, Any]:
    """Sixty keys that forty processes open, then twenty that the last of them deletes."""
    opened = [_call("RegOpenKeyExW", f"{KEY}\\read{n:03}") for n in range(READS)]
    deleted = [_call("RegDeleteKeyW", f"{KEY}\\gone{n:03}") for n in range(WRITES)]
    processes = [{"pid": 1000 + n, "calls": list(opened)} for n in range(READERS)]
    processes[-1]["calls"] += deleted
    return {"behavior": {"processes": processes}}


WHOLE = sandbox_registry_ops(_report())
# The answer had the rows that only read named no process.
UNNAMED = {
    **WHOLE,
    "registry": [
        row
        if row["operation"] == "delete"
        else {key: held for key, held in row.items() if key != "pids"}
        for row in WHOLE["registry"]
    ],
}
ROOM = len(json.dumps(UNNAMED))


class _Store:
    def __init__(self) -> None:
        self.objects: dict[str, bytes] = {}

    def put(self, sha256: str, blob: bytes, content_type: str) -> str:
        return self.objects.setdefault(sha256, blob) and sha256


def _asked(cap: int, **page: int) -> tuple[dict[str, Any], LedgerEntry, _Store]:
    """What the model reads of a call of the view under ``cap``, with the call's entry."""
    sizer = MCPLangChainToolkit(None, max_output_chars=cap)
    container = SimpleNamespace(
        detonations=[],
        sandbox_report=_report(),
        sandbox_normalised=None,
        get_server_registry=lambda: SimpleNamespace(answer_sizer=lambda: sizer),
    )
    tools = sandbox_tools.sandbox_tools(container)
    (tool,) = [one for one in tools if one.name == "sandbox_registry_ops"]
    store = _Store()
    recorder = EvidenceRecorder("dynamic", spill=EvidenceSpill(store.put))
    (wrapped,) = record_tools([tool], recorder)
    wrapped.invoke(page)
    (entry,) = recorder.entries
    copy: dict[str, Any] = json.loads(entry.output)
    return copy, entry, store


def _keys(rows: list[dict[str, Any]], operation: str = "") -> list[str]:
    return [row["key"] for row in rows if not operation or row["operation"] == operation]


def _cut(cap: int) -> dict[str, Any]:
    """The model's copy of the answer whose read rows name no process."""
    text = MCPLangChainToolkit(None, max_output_chars=cap)._apply_output_guardrail(
        json.dumps(UNNAMED), ("offset", "limit")
    )
    copy: dict[str, Any] = json.loads(text)
    return copy


def test_the_writes_at_the_edge_of_the_room_are_shown() -> None:
    copy, _entry, _store = _asked(ROOM)
    assert _keys(copy["registry"]) == _keys(WHOLE["registry"])
    assert len(_keys(copy["registry"], "delete")) == WRITES
    assert "shortened" not in copy


@pytest.mark.parametrize("cap", range(3000, ROOM + 400, 400))
def test_at_every_limit_the_rows_are_at_least_those_of_rows_that_name_none(cap: int) -> None:
    copy, _entry, _store = _asked(cap)
    fewest = _keys(_cut(cap)["registry"])
    assert 0 < len(fewest) and _keys(copy["registry"])[: len(fewest)] == fewest


def test_the_copy_says_what_it_goes_without_and_a_write_keeps_its_process() -> None:
    copy, _entry, _store = _asked(ROOM)
    assert "offset" in copy[READ_ROW_PIDS_KEY] and "limit" in copy[READ_ROW_PIDS_KEY]
    assert copy["rows_read_only"] == READS and copy["read_by_total"] == READERS
    for row in copy["registry"]:
        if row["operation"] == "delete":
            assert row["pids"] == [str(1000 + READERS - 1)]
        else:
            assert not {"pids", "value"} & set(row)


def test_a_smaller_page_shows_them() -> None:
    copy, _entry, _store = _asked(ROOM, offset=3, limit=2)
    assert copy["registry"] == WHOLE["registry"][3:5]
    assert READ_ROW_PIDS_KEY not in copy


def test_an_answer_within_the_limit_is_given_as_it_is() -> None:
    compact = len(json.dumps(WHOLE, separators=(",", ":")))
    for cap in (compact, 10**6):
        copy, entry, store = _asked(cap)
        assert copy == entry.structured == WHOLE and not store.objects


@pytest.mark.parametrize("cap", [ROOM, 5000], ids=["whole", "cut"])
def test_the_entry_and_the_report_name_the_processes_of_every_row_shown(cap: int) -> None:
    copy, entry, store = _asked(cap)
    shown = len(copy["registry"])
    assert entry.structured is not None and READ_ROW_PIDS_KEY not in entry.structured
    assert entry.structured["registry"] == WHOLE["registry"][:shown]
    dynamic = dynamic_from_ledger([entry])
    assert dynamic is not None
    assert [mod.pids for mod in dynamic.registry_mods] == [
        row["pids"] for row in WHOLE["registry"][:shown]
    ]
    cut = shown < len(WHOLE["registry"])
    assert cut is (cap != ROOM) and entry.truncated is cut
    # What a cut takes is kept whole, the ids included.
    assert [json.loads(blob) for blob in store.objects.values()] == ([WHOLE] if cut else [])
