"""The text embedded beside an answer is stored in its own column, served back and sealed.

``embedded_text`` holds what a tool server embedded beside its own text, and
``output`` that own text alone. It goes into the row ``_evidence_row`` builds,
comes out of the reader as the entry carried it, and is sealed only when set, so
a ledger sealed before the column existed still verifies.

The revision is run on a bare SQLite table and never imports the application.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from importlib import util
from pathlib import Path
from typing import Any

import sqlalchemy as sa
from alembic.operations import Operations
from alembic.runtime.migration import MigrationContext

from app.models.evidence import EvidenceEntry
from app.schemas.evidence import EvidenceEntryResponse
from app.services import ledger_chain
from app.worker.analysis_worker import _evidence_row
from malspark.schemas.evidence import LedgerEntry

_REV = (
    Path(__file__).resolve().parents[3]
    / "apps/api/alembic/versions/20261224000000_evidence_entries_keep_embedded_text_apart.py"
)
TEXT = "[embedded text, file:///r/notes.txt]\nwords"
_WRITTEN = datetime(2026, 12, 24, 12, 0, 0, tzinfo=UTC)


def _entry(seq: int, **extra: Any) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "id": f"ev_{seq:04d}",
        "tool": "decompile_function",
        "agent": "static",
        "args": {"address": "0x401000"},
        "output": "int main(void) { return 0; }",
        "started_at": 1_700_000_000.0 + seq,
        "duration_ms": 12,
        "seq": seq,
    }
    fields.update(extra)
    return LedgerEntry(**fields).model_dump(mode="json")


def _served(row: Any) -> dict[str, Any]:
    row.id = uuid.uuid4()
    return json.loads(EvidenceEntryResponse.model_validate(row).model_dump_json())


def test_it_is_kept_and_served_as_the_entry_carried_it() -> None:
    row = _evidence_row(_entry(1, embedded_text=TEXT), job_id=uuid.uuid4(), written_at=_WRITTEN)
    assert row.embedded_text == TEXT and TEXT not in row.output
    served = _served(row)
    assert served["embedded_text"] == TEXT
    back = LedgerEntry.model_validate({**served, "id": served["entry_id"]})
    assert back.embedded_text == TEXT


def test_an_entry_with_none_dumps_stores_and_serves_none() -> None:
    assert "embedded_text" not in _entry(1)
    row = _evidence_row(_entry(1), job_id=uuid.uuid4(), written_at=_WRITTEN)
    assert row.embedded_text is None
    assert "embedded_text" not in _served(row)


def test_it_is_sealed_when_set_and_not_when_absent() -> None:
    job = uuid.uuid4()
    plain = _evidence_row(_entry(1), job_id=job, written_at=_WRITTEN)
    beside = _evidence_row(_entry(1, embedded_text=TEXT), job_id=job, written_at=_WRITTEN)
    assert "embedded_text" not in ledger_chain.entry_fields(plain)
    assert ledger_chain.entry_fields(beside)["embedded_text"] == TEXT
    assert ledger_chain.entry_digest(plain) != ledger_chain.entry_digest(beside)
    assert "embedded_text" in {c.name for c in EvidenceEntry.__table__.columns}


def test_a_row_with_none_digests_as_it_did_before_the_column() -> None:
    row = {
        "entry_id": "ev_0002",
        "seq": 2,
        "stage": "static",
        "agent": "static",
        "server": "analysis",
        "tool": "strings",
        "ok": True,
        "duration_ms": 12,
        "args": {"path": "a"},
        "output": "x",
        "truncated": False,
        "repeated_of": "ev_0001",
        "started_at": 1.5,
        "created_at": datetime(2026, 11, 12, 12, 0, 0, tzinfo=UTC),
        "facts": {"k": 1},
    }
    # Computed with the module as it stood before the column existed.
    assert (
        ledger_chain.entry_digest(row)
        == "7f52a72e57142e0c7888c3d57eafba253fc343ebd79f73e6f11754ebdd45d893"
    )


def _load() -> Any:
    spec = util.spec_from_file_location("evidence_keep_embedded_text_apart", _REV)
    assert spec is not None and spec.loader is not None
    module = util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_revision_follows_the_single_head() -> None:
    mod = _load()
    assert mod.revision == "20261224000000"
    assert mod.down_revision == "20261223000000"


def test_an_older_row_holds_none_and_the_downgrade_takes_it_away() -> None:
    engine = sa.create_engine("sqlite://")
    with engine.connect() as conn:
        conn.execute(sa.text("CREATE TABLE evidence_entries (id INTEGER PRIMARY KEY, tool TEXT)"))
        conn.execute(sa.text("INSERT INTO evidence_entries (tool) VALUES ('pe_info')"))
        mod = _load()
        with Operations.context(MigrationContext.configure(conn)):
            mod.upgrade()
            row = conn.execute(sa.text("SELECT embedded_text FROM evidence_entries"))
            assert tuple(row.one()) == (None,)
            mod.upgrade()
            mod.downgrade()
        columns = {c["name"] for c in sa.inspect(conn).get_columns("evidence_entries")}
        assert "embedded_text" not in columns
