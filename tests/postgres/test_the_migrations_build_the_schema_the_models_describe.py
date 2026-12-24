"""``alembic upgrade head`` runs from an empty PostgreSQL and builds what the models describe.

About half of the revisions take a path of their own on PostgreSQL, which no
test on SQLite runs. The upgrade is the deployment's own command. Each
statement a revision keeps for PostgreSQL alone (a name ending in ``_PG``) is
also run by itself, since an empty database gives most of them nothing to write.
"""

from __future__ import annotations

import importlib.util
import json
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy.engine import URL
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine, create_async_engine
from sqlalchemy.sql.elements import TextClause

from tests.postgres_database import API, alembic
from tests.stored_text_settings import (
    JSON_TEXTS,
    PARALLEL_VALUES,
    PUT_BACK,
    STAGES_REVISION,
    TIMEOUT_TEXTS,
    a_team_and_the_analyst_mode,
    run,
    with_a_renamed_team,
)

VERSIONS = API / "alembic" / "versions"

# Where the migrated database and the models are known to differ. Every other
# difference fails, and so does an entry here that no longer is one.
KNOWN_DIFFERENCES = {
    # The transcript's timestamps are always written; no revision made them NOT NULL.
    ("modify_nullable", "agent_messages", "created_at"),
    ("modify_nullable", "agent_messages", "updated_at"),
    # The role is a VARCHAR in both; the model names the values it takes.
    ("modify_type", "users", "role"),
    # A unique index in the database, a unique constraint in the model.
    ("remove_index", "analysis_reports", "ix_analysis_reports_job_id"),
    ("add_constraint", "analysis_reports", "job_id"),
    ("remove_index", "api_keys", "ix_api_keys_key_hash"),
    ("add_constraint", "api_keys", "key_hash"),
    # The database's index or unique constraint begins with the model's one column.
    ("remove_index", "agent_messages", "ix_agent_messages_report_id_seq"),
    ("add_index", "agent_messages", "ix_agent_messages_report_id"),
    ("add_index", "evidence_entries", "ix_evidence_entries_job_id"),
    ("add_index", "job_events", "ix_job_events_job_id"),
    # Indexes the models do not declare.
    ("remove_index", "analysis_reports", "ix_analysis_reports_malware_severity"),
    ("remove_index", "analysis_reports", "ix_analysis_reports_malware_verdict"),
    ("remove_index", "job_events", "ix_job_events_ts"),
}


def _postgresql_statements() -> list[Any]:
    found = []
    for path in sorted(VERSIONS.glob("*.py")):
        if "_PG = " not in path.read_text(encoding="utf-8"):
            continue
        spec = importlib.util.spec_from_file_location(f"revision_{path.stem}", path)
        assert spec and spec.loader
        revision = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(revision)
        found += [
            pytest.param(statement, id=f"{path.stem}:{name}")
            for name, statement in vars(revision).items()
            if name.endswith("_PG") and isinstance(statement, TextClause)
        ]
    return found


STATEMENTS = _postgresql_statements()


def test_the_revisions_keep_statements_for_postgresql_alone() -> None:
    assert len(STATEMENTS) > 10, "the statements are no longer found by their name"


def _differences(connection: Any) -> list[Any]:
    from alembic.autogenerate import compare_metadata
    from alembic.runtime.migration import MigrationContext

    import app.models  # noqa: F401 — every table is registered on ``Base``
    from app.database import Base

    context = MigrationContext.configure(connection, opts={"compare_type": True})
    return compare_metadata(context, Base.metadata)


def _named(change: Any) -> tuple[str, str, str]:
    """One difference as its kind, its table and the column, index or constraint it is about."""
    kind, *about = change
    if kind.startswith("modify_"):
        return kind, about[1], about[2]
    if kind.endswith("_constraint"):
        return kind, about[0].table.name, ",".join(about[0].columns.keys())
    if kind.endswith("_table"):
        return kind, about[0].name, ""
    if kind.endswith("_column"):
        return kind, about[1], about[2].name
    return kind, about[0].table.name, str(about[0].name)


@pytest.mark.asyncio
async def test_the_migrated_schema_is_the_one_the_models_describe(engine: AsyncEngine) -> None:
    async with engine.connect() as connection:
        differences = await connection.run_sync(_differences)

    changes = [
        change
        for group in differences
        for change in (group if isinstance(group, list) else [group])
    ]
    assert {_named(change) for change in changes} == KNOWN_DIFFERENCES


@pytest.mark.asyncio
async def test_the_database_stands_at_the_one_head(engine: AsyncEngine) -> None:
    from app.services.migration_state import head_revisions

    async with engine.connect() as connection:
        stamped = (
            await connection.scalars(sa.text("SELECT version_num FROM alembic_version"))
        ).all()
    assert set(stamped) == set(head_revisions()) and len(stamped) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("statement", STATEMENTS)
async def test_each_statement_kept_for_postgresql_writes_a_json_value(
    engine: AsyncEngine, statement: TextClause
) -> None:
    held = "INSERT INTO runtime_settings (key, value, is_secret) VALUES (:k, '\"before\"', false)"
    read = sa.text("SELECT value FROM runtime_settings WHERE key = :k")
    key = "core.of.a.test"
    given = {"k": key, "old": key, "new": key, "v": json.dumps({"now": ["stored", 1]}), "s": True}
    asked = {name: given[name] for name in statement.compile().params}
    text = str(statement)

    async with engine.begin() as connection:
        if text.startswith("UPDATE"):
            await connection.execute(sa.text(held), {"k": key})
        await connection.execute(statement, asked)
        assert await connection.scalar(read, {"k": key}) == {"now": ["stored", 1]}
        if "ON CONFLICT" in text:
            again = asked | {"v": json.dumps("again")}
            await connection.execute(statement, again)
            kept = await connection.scalar(read, {"k": key})
            assert kept == ({"now": ["stored", 1]} if "DO NOTHING" in text else "again")


async def _store(connection: AsyncConnection, rows: dict[str, Any]) -> None:
    for key, value in rows.items():
        await connection.execute(
            sa.text(
                "INSERT INTO runtime_settings (key, value, is_secret) "
                "VALUES (:k, CAST(:v AS JSONB), false)"
            ),
            {"k": key, "v": json.dumps(value)},
        )


async def _stored(connection: AsyncConnection) -> dict[str, Any]:
    rows = await connection.execute(sa.text("SELECT key, value FROM runtime_settings"))
    return {key: value for key, value in rows}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("command", "rules", "collection", "mirror", "team", "team_after"),
    [
        ("a-server", "/rules/sigma", "a_memory", "data/samples/r2", "mobile", "mobile_custom"),
        # Texts that read as JSON themselves.
        ("[1]", "true", "123", "data/samples/null", "true", "true"),
        ('"quoted"', "{}", '"quoted"', "7", "[1]", "[1]"),
    ],
    ids=["plain text", "text that reads as JSON", "text in quotes"],
)
async def test_stored_settings_are_carried_through_the_revisions_that_move_them(
    empty_database: URL,
    command: str,
    rules: str,
    collection: str,
    mirror: str,
    team: str,
    team_after: str,
) -> None:
    """A deployment's rows from before the moves are read, moved and written by the upgrade."""
    alembic(empty_database, "upgrade", "20260904000000")
    before = {
        "core.static.generic.enabled": True,
        "core.static.generic.args": ["--stdio"],
        "core.static.generic.command": command,
        "core.analysis.sigma_rules_dir": rules,
        "api.qdrant_url": "http://qdrant.example:6333",
        "api.qdrant_collection": collection,
        "core.static.r2.mirror_dir": mirror,
    }
    kept = {
        "core.agents.profile": team,
        # A team whose key is now built in, so the revision that renames it has work.
        "core.agents.profiles": {"mobile": {"analysts": ["static"]}},
    }
    engine = create_async_engine(empty_database)
    try:
        async with engine.begin() as connection:
            await _store(connection, before | kept)
        alembic(empty_database, "upgrade", "head")
        async with engine.connect() as connection:
            after = await _stored(connection)
    finally:
        await engine.dispose()

    assert not set(before) & set(after)
    servers = after["core.mcp.servers"]
    moved = servers["custom"]
    assert (moved["enabled"], moved["args"]) == (True, ["--stdio"])
    assert moved["command"] == command
    assert servers["analysis"]["env"]["MALSPARK_SIGMA_RULES_DIR"] == rules
    assert after["core.memory.qdrant.url"] == "http://qdrant.example:6333"
    assert after["core.memory.qdrant.collection"] == collection
    assert after["core.static.r2.work_dir"] == mirror.rsplit("/", 1)[-1]
    assert after["core.agents.profile"] == team_after


@pytest.mark.asyncio
async def test_a_renamed_lead_and_mediator_take_the_active_team_with_them(
    empty_database: URL,
) -> None:
    """The two revisions that rename through an earlier one's code read the active team too."""
    alembic(empty_database, "upgrade", "20260920000000")
    engine = create_async_engine(empty_database)
    try:
        async with engine.begin() as connection:
            await _store(
                connection,
                {
                    "core.agents.definitions": {
                        "lead": {"role": "generic"},
                        "mediator": {"role": "generic"},
                    },
                    "core.agents.profiles": {"team_lead": {"analysts": ["lead", "mediator"]}},
                    "core.agents.profile": "team_lead",
                    "core.llm.agents": {"mediator": {"model": "a-model"}},
                },
            )
        alembic(empty_database, "upgrade", "head")
        async with engine.connect() as connection:
            after = await _stored(connection)
    finally:
        await engine.dispose()

    assert after["core.agents.profile"] == "team_lead_custom"
    assert set(after["core.agents.definitions"]) == {"lead_custom", "mediator_custom"}
    team = after["core.agents.profiles"]["team_lead_custom"]
    assert team["analysts"] == ["lead_custom", "mediator_custom"]
    assert after["core.llm.agents"] == {"mediator_custom": {"model": "a-model"}}


@pytest.mark.asyncio
@pytest.mark.parametrize("text", JSON_TEXTS)
async def test_a_text_that_reads_as_json_is_put_back_by_the_downgrade(
    engine: AsyncEngine, text: str
) -> None:
    for revision, key in PUT_BACK.values():
        async with engine.begin() as connection:
            await connection.execute(sa.text("DELETE FROM runtime_settings"))
            await _store(connection, with_a_renamed_team(key, text))
            await connection.run_sync(run, revision, "upgrade")
            await connection.run_sync(run, revision, "downgrade")
            assert (await _stored(connection))[key] == text, revision


@pytest.mark.asyncio
@pytest.mark.parametrize(("text", "floor"), TIMEOUT_TEXTS)
async def test_a_timeout_stored_as_text_gives_the_same_floor(
    engine: AsyncEngine, text: str, floor: Any
) -> None:
    capa = "core.static.capa.timeout_seconds"
    budget = "core.mcp.breaker.default_call_timeout_seconds"
    async with engine.begin() as connection:
        await connection.execute(sa.text("DELETE FROM runtime_settings"))
        await _store(connection, {capa: text})
        await connection.run_sync(run, "20261102000000_budgets_leave_the_static_blocks", "upgrade")
        after = await _stored(connection)
    assert after == {capa: text} | ({} if floor is None else {budget: floor})


@pytest.mark.asyncio
@pytest.mark.parametrize("text", ["r2-elsewhere", *JSON_TEXTS])
async def test_the_work_directory_goes_back_under_the_earlier_release_s_folder(
    engine: AsyncEngine, text: str
) -> None:
    async with engine.begin() as connection:
        await connection.execute(sa.text("DELETE FROM runtime_settings"))
        await _store(connection, {"core.static.r2.work_dir": text})
        await connection.run_sync(run, "20261026000000_r2_mirror_dir_is_its_work_dir", "downgrade")
        after = await _stored(connection)
    assert after["core.static.r2.mirror_dir"] == f"data/samples/{text}"


@pytest.mark.asyncio
@pytest.mark.parametrize(("parallel", "mode"), PARALLEL_VALUES)
async def test_a_team_gets_its_stages_whatever_form_the_analyst_mode_is_stored_in(
    engine: AsyncEngine, parallel: Any, mode: str
) -> None:
    rows = a_team_and_the_analyst_mode(parallel)
    async with engine.begin() as connection:
        await connection.execute(sa.text("DELETE FROM runtime_settings"))
        await _store(connection, rows)
        await connection.run_sync(run, STAGES_REVISION, "upgrade")
        after = await _stored(connection)
        await connection.run_sync(run, STAGES_REVISION, "downgrade")
        assert await _stored(connection) == rows
    team = after["core.agents.profiles"]["night_shift"]
    assert team["derived_from_analysts"] is True
    assert team["stages"][0]["mode"] == mode
    assert after.get("core.llm.parallel_analysts") == parallel
