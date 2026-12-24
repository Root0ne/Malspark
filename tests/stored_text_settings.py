"""The revisions that move a stored text setting, and texts that read as something else.

Used on SQLite (``tests/unit/api``) and on a PostgreSQL (``tests/postgres``):
the two hand a stored text over differently, and it has to arrive the same.
"""

from __future__ import annotations

import importlib.util
from collections.abc import Callable
from pathlib import Path
from typing import Any

import sqlalchemy as sa

VERSIONS = Path(__file__).resolve().parents[1] / "apps/api/alembic/versions"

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

# The revisions whose downgrade puts the text back under its old key, and that key. The work
# directory is not one: its downgrade writes the earlier release's own folder before the name.
PUT_BACK: dict[str, tuple[str, str]] = {
    **{name: MOVES[name][:2] for name in MOVES if name != "work directory"},
    "check budget": (
        "20261102000000_budgets_leave_the_static_blocks",
        "core.static.yara.timeout_seconds",
    ),
}
# Texts that read as JSON themselves.
JSON_TEXTS = ["7", "null", "true", '["a"]']
# A text beside the floor it gives; ``None`` where it is no finite number and nothing is written.
TIMEOUT_TEXTS = [
    ("900", 900),
    ("900.", 900),
    ("+900", 900),
    (" 900.5 ", 900.5),
    ("9e2", 900),
    ("inf", None),
    ("NaN", None),
    ("1e999", None),
    ("true", None),
    ("[900]", None),
    ("nine hundred", None),
]

STAGES_REVISION = "20260916000000_migrate_profiles_to_stages"
# The global key as the revision that gives a team its stages may find it, and the mode its
# analysis stage gets: a boolean, or the text a later release stored before a downgrade.
PARALLEL_VALUES = [
    (None, "sequential"),
    (True, "parallel"),
    (False, "sequential"),
    ("true", "parallel"),
    ("false", "sequential"),
    ("auto", "sequential"),
]


def a_team_and_the_analyst_mode(parallel: Any) -> dict[str, Any]:
    """The rows that revision reads: a team that lists its analysts alone, and the global key."""
    team = {"core.agents.profiles": {"night_shift": {"analysts": ["static", "network"]}}}
    return team if parallel is None else {**team, "core.llm.parallel_analysts": parallel}


def run(conn: sa.engine.Connection, revision: str, direction: str) -> None:
    """One revision's ``upgrade`` or ``downgrade`` on ``conn``."""
    from alembic.operations import Operations
    from alembic.runtime.migration import MigrationContext

    spec = importlib.util.spec_from_file_location(
        f"revision_{revision}", VERSIONS / f"{revision}.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    with Operations.context(MigrationContext.configure(conn)):
        getattr(module, direction)()


def with_a_renamed_team(key: str, text: str) -> dict[str, Any]:
    """The row, beside a stored team whose key is now built in: the renaming revision's work."""
    return {key: text, "core.agents.profiles": {"mobile": {"analysts": ["static"]}}}
