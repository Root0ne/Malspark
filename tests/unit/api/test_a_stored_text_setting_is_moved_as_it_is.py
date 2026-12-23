"""A revision that moves a stored text setting writes the text it found.

SQLite keeps the value as its JSON document and PostgreSQL hands it over
decoded, so a text that itself reads as JSON is where the two could part. Here
the revisions run on SQLite; ``tests/postgres`` runs them on a PostgreSQL.
"""

from __future__ import annotations

import importlib.util
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa

VERSIONS = Path(__file__).resolve().parents[3] / "apps/api/alembic/versions"

SERVERS = "core.mcp.servers"

# The revision, the key it reads, and where the text is afterwards.
MOVES: dict[str, tuple[str, str, Callable[[dict[str, Any]], Any]]] = {
    "server command": (
        "20260905000000_move_generic_mcp_server_overrides",
        "core.static.generic.command",
        lambda after: after[SERVERS]["custom"]["command"],
    ),
    "rule directory": (
        "20260915000000_drop_judgement_layer_settings",
        "core.analysis.sigma_rules_dir",
        lambda after: after[SERVERS]["analysis"]["env"]["MALSPARK_SIGMA_RULES_DIR"],
    ),
    "active team": (
        "20260917000000_rename_colliding_agent_keys",
        "core.agents.profile",
        lambda after: after["core.agents.profile"],
    ),
    "collection": (
        "20260918000000_unify_qdrant_settings",
        "api.qdrant_collection",
        lambda after: after["core.memory.qdrant_collection"],
    ),
    "work directory": (
        "20261026000000_r2_mirror_dir_is_its_work_dir",
        "core.static.r2.mirror_dir",
        lambda after: after["core.static.r2.work_dir"],
    ),
}


def _upgraded(revision: str, before: dict[str, Any]) -> dict[str, Any]:
    from alembic.operations import Operations
    from alembic.runtime.migration import MigrationContext

    spec = importlib.util.spec_from_file_location(
        f"revision_{revision}", VERSIONS / f"{revision}.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    with sa.create_engine("sqlite://").connect() as conn:
        conn.execute(
            sa.text(
                "CREATE TABLE runtime_settings ("
                "key TEXT PRIMARY KEY, value TEXT, is_secret BOOLEAN NOT NULL DEFAULT 0)"
            )
        )
        for key, value in before.items():
            conn.execute(
                sa.text("INSERT INTO runtime_settings (key, value) VALUES (:k, :v)"),
                {"k": key, "v": json.dumps(value)},
            )
        with Operations.context(MigrationContext.configure(conn)):
            module.upgrade()
        rows = conn.execute(sa.text("SELECT key, value FROM runtime_settings"))
        return {key: json.loads(value) for key, value in rows}


@pytest.mark.parametrize("text", ["a-name", "[1]", "true", "123", '"quoted"'])
@pytest.mark.parametrize("move", MOVES)
def test_the_text_arrives_unchanged(move: str, text: str) -> None:
    revision, key, moved = MOVES[move]
    # A stored team whose key is now built in gives the renaming revision work to do.
    before = {key: text, "core.agents.profiles": {"mobile": {"analysts": ["static"]}}}

    assert moved(_upgraded(revision, before)) == text
