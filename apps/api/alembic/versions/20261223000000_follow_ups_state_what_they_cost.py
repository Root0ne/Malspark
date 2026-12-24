"""Follow-ups state what they cost.

``job_follow_ups`` gains ``spent_usd``: what the question's model calls were
charged, in US dollars. A follow-up counts against its job's spend ceiling
together with the run and every follow-up before it; their charges are read from
the job's ``model_usage`` events, which ``core.events.retention_days`` removes,
and from this column once they are gone.

The column is nullable and has no default. A row written before this revision
holds none and is counted from its events while they are stored. No digest reads
it: a follow-up's keyed record covers its question, answer and model.

One added nullable column with no default: Postgres changes the catalogue and
rewrites no row, so the only cost is the ACCESS EXCLUSIVE lock, bounded by
``LOCK_TIMEOUT``.

The downgrade drops the column and what it stated.

Revision ID: 20261223000000
Revises: 20261112000000
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261223000000"
down_revision = "20261112000000"
branch_labels = None
depends_on = None

# How long the ALTER waits for its lock before the migration fails instead, so
# a busy table is retried by the operator rather than queueing requests.
LOCK_TIMEOUT = "5s"

COLUMN = "spent_usd"


def _is_postgres() -> bool:
    return op.get_bind().dialect.name == "postgresql"


def _columns() -> set[str]:
    return {c["name"] for c in sa.inspect(op.get_bind()).get_columns("job_follow_ups")}


def upgrade() -> None:
    if _is_postgres():
        op.execute(f"SET LOCAL lock_timeout = '{LOCK_TIMEOUT}'")
    if COLUMN not in _columns():
        op.add_column("job_follow_ups", sa.Column(COLUMN, sa.Float(), nullable=True))


def downgrade() -> None:
    if _is_postgres():
        op.execute(f"SET LOCAL lock_timeout = '{LOCK_TIMEOUT}'")
    if COLUMN in _columns():
        op.drop_column("job_follow_ups", COLUMN)
