"""Evidence entries keep the text embedded beside an answer in a column of its own.

``evidence_entries`` gains ``embedded_text``, the field ``malspark.schemas.evidence.LedgerEntry``
carries for the text of the resources a tool server embedded beside its own text: a
nullable text. ``output`` holds the answer's own text alone.

The column is nullable and has no default. A row written before this revision,
or for an answer with nothing embedded beside it, holds none and reads as
absent; the ledger chain's digest seals it only when it holds something, so
every stored digest and chain value stays what it was.

One added nullable column with no default: Postgres changes the catalogue and
rewrites no row, so the only cost is the ACCESS EXCLUSIVE lock, bounded by
``LOCK_TIMEOUT``.

The downgrade drops the column and the texts in it; the entry's other fields
are unchanged.

Revision ID: 20261224000000
Revises: 20261112000000
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261224000000"
down_revision = "20261112000000"
branch_labels = None
depends_on = None

# How long the ALTER waits for its lock before the migration fails instead, so
# a busy table is retried by the operator rather than queueing requests.
LOCK_TIMEOUT = "5s"

COLUMN = "embedded_text"


def _is_postgres() -> bool:
    return op.get_bind().dialect.name == "postgresql"


def _columns() -> set[str]:
    return {c["name"] for c in sa.inspect(op.get_bind()).get_columns("evidence_entries")}


def upgrade() -> None:
    if _is_postgres():
        op.execute(f"SET LOCAL lock_timeout = '{LOCK_TIMEOUT}'")
    if COLUMN not in _columns():
        op.add_column("evidence_entries", sa.Column(COLUMN, sa.Text(), nullable=True))


def downgrade() -> None:
    if _is_postgres():
        op.execute(f"SET LOCAL lock_timeout = '{LOCK_TIMEOUT}'")
    if COLUMN in _columns():
        op.drop_column("evidence_entries", COLUMN)
