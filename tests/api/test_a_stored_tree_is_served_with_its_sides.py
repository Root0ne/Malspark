"""The served report document states each process's side, whatever else can be read.

``ReportService.served_document`` gives a stored report's process trees their
sides (``ledger_projection.with_process_sides``) with address rows that need
the job's entries, without any, and where those entries cannot be read. A tree
that cannot be read is served as stored.
"""

from __future__ import annotations

import copy
import uuid
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.services.report_service import ReportService

SAMPLE = "invoice.exe"


def _stored(*ips: dict[str, Any]) -> dict[str, Any]:
    child = {"pid": 30, "ppid": 20, "name": "cmd.exe", "children": []}
    sample = {"pid": 20, "ppid": 10, "name": SAMPLE, "children": [child]}
    return {
        "identity": {"file_name": SAMPLE, "hashes": {"sha256": "a" * 64}},
        "network": {"ips": list(ips)},
        "dynamic": {
            "process_tree": [
                {"pid": 10, "name": "explorer.exe", "marked": True, "children": [sample]}
            ]
        },
    }


async def _served(stored: Any, **execute: Any) -> Any:
    db = MagicMock()
    db.execute = AsyncMock(**execute)
    report = SimpleNamespace(malware_report=stored, job_id=uuid.uuid4())
    return await ReportService(db).served_document(report)


def _no_entries() -> Any:
    found = MagicMock()
    found.scalars.return_value.all.return_value = []
    return found


@pytest.mark.parametrize(
    ("ips", "execute"),
    [
        ((), {"side_effect": AssertionError("no address row needs the entries")}),
        (({"address": "192.0.2.7"},), {"return_value": _no_entries()}),
        (({"address": "192.0.2.7"},), {"side_effect": RuntimeError("no store")}),
    ],
    ids=["no-address-row", "entries-read", "entries-not-read"],
)
@pytest.mark.asyncio
async def test_every_path_serves_the_sides(ips: Any, execute: dict[str, Any]) -> None:
    stored = _stored(*ips)
    before = copy.deepcopy(stored)

    served = await _served(stored, **execute)

    (shell,) = served["dynamic"]["process_tree"]
    (sample,) = shell["children"]
    assert shell["sample_process_tree"] is False
    assert sample["sample_process_tree"] is True
    assert sample["children"][0]["sample_process_tree"] is True
    assert stored == before


@pytest.mark.asyncio
async def test_a_tree_that_cannot_be_read_is_served_as_stored() -> None:
    stored = _stored()
    stored["dynamic"]["process_tree"][0]["children"] = 5
    assert await _served(stored) is stored
