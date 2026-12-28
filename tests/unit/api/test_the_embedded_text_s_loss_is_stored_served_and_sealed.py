"""How much of a cut the embedded text lost is stored in its own column, served back and sealed.

``documents_dropped`` says how many of ``chars_dropped`` were the text's a tool
server embedded beside its own. It is written only where something was cut, 0
is a statement, and a row older than the column does not say: it reads as absent
and digests as it did.

The revision is run on a bare SQLite table and never imports the application.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from importlib import util
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from alembic.operations import Operations
from alembic.runtime.migration import MigrationContext

from app.models.evidence import EvidenceEntry
from app.schemas.evidence import EvidenceEntryResponse
from app.services import ledger_chain
from app.worker.analysis_worker import _evidence_row
from malspark.schemas.evidence import LedgerEntry, build_entry

_REV = (
    Path(__file__).resolve().parents[3]
    / "apps/api/alembic/versions/20261228000000_evidence_entries_say_whose_text_was_cut.py"
)
_WRITTEN = datetime(2026, 12, 28, 12, 0, 0, tzinfo=UTC)


def _dumped(**cut: int) -> dict[str, Any]:
    entry = build_entry(
        entry_id="ev_0001",
        seq=1,
        agent="network",
        tool="overview",
        args={},
        server="capture",
        output="flows: 3",
        started_at=1_700_000_000.0,
        **cut,
    )
    return entry.model_dump(mode="json")


def _row(dump: dict[str, Any]) -> EvidenceEntry:
    return _evidence_row(dump, job_id=uuid.uuid4(), written_at=_WRITTEN)


def _served(row: Any) -> dict[str, Any]:
    row.id = uuid.uuid4()
    return json.loads(EvidenceEntryResponse.model_validate(row).model_dump_json())


@pytest.mark.parametrize(
    ("cut", "total", "beside"),
    [
        ({"documents_dropped": 400}, 400, 400),
        ({"chars_dropped": 90}, 90, 0),
        ({"chars_dropped": 90, "documents_dropped": 400}, 490, 400),
    ],
)
def test_it_comes_back_as_the_entry_carried_it(
    cut: dict[str, int], total: int, beside: int
) -> None:
    dump = _dumped(**cut)
    assert (dump["chars_dropped"], dump["documents_dropped"]) == (total, beside)
    assert LedgerEntry.model_validate_json(json.dumps(dump)).model_dump(mode="json") == dump
    served = _served(_row(dump))
    assert served["documents_dropped"] == beside
    back = LedgerEntry.model_validate({**served, "id": served["entry_id"]})
    assert back.documents_dropped == beside


def test_an_entry_that_lost_nothing_writes_none() -> None:
    dump = _dumped()
    assert "documents_dropped" not in dump
    row = _row(dump)
    assert row.documents_dropped is None
    assert "documents_dropped" not in _served(row)


def test_it_is_sealed_when_stated_and_an_older_row_digests_as_it_did() -> None:
    dump = _dumped(chars_dropped=90)
    older = {name: value for name, value in dump.items() if name != "documents_dropped"}
    assert "documents_dropped" not in ledger_chain.entry_fields(_row(older))
    assert ledger_chain.entry_fields(_row(dump))["documents_dropped"] == 0
    assert ledger_chain.entry_digest(_row(dump)) != ledger_chain.entry_digest(_row(older))


def _load() -> Any:
    spec = util.spec_from_file_location("evidence_say_whose_text_was_cut", _REV)
    assert spec is not None and spec.loader is not None
    module = util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_revision_follows_the_single_head() -> None:
    mod = _load()
    assert mod.revision == "20261228000000"
    assert mod.down_revision == "20261224000000"


def test_an_older_row_does_not_say_and_the_downgrade_takes_the_column_away() -> None:
    engine = sa.create_engine("sqlite://")
    with engine.connect() as conn:
        conn.execute(sa.text("CREATE TABLE evidence_entries (id INTEGER PRIMARY KEY, tool TEXT)"))
        conn.execute(sa.text("INSERT INTO evidence_entries (tool) VALUES ('pe_info')"))
        mod = _load()
        with Operations.context(MigrationContext.configure(conn)):
            mod.upgrade()
            row = conn.execute(sa.text("SELECT documents_dropped FROM evidence_entries"))
            assert tuple(row.one()) == (None,)
            mod.upgrade()
            mod.downgrade()
        columns = {c["name"] for c in sa.inspect(conn).get_columns("evidence_entries")}
        assert "documents_dropped" not in columns
