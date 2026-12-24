"""A revision that moves a stored text setting writes the text it found.

SQLite keeps the value as its JSON document and PostgreSQL hands it over
decoded, so a text that itself reads as JSON is where the two could part. Here
the revisions run on SQLite; ``tests/postgres`` runs them on a PostgreSQL.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
import sqlalchemy as sa
from tests.stored_text_settings import (
    JSON_TEXTS,
    MOVES,
    PARALLEL_VALUES,
    PUT_BACK,
    STAGES_REVISION,
    a_team_and_the_analyst_mode,
    run,
    with_a_renamed_team,
)


def _after(revision: str, before: dict[str, Any], *directions: str) -> dict[str, Any]:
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
        for direction in directions:
            run(conn, revision, direction)
        rows = conn.execute(sa.text("SELECT key, value FROM runtime_settings"))
        return {key: json.loads(value) for key, value in rows}


@pytest.mark.parametrize("text", ["a-name", "[1]", "true", "123", '"quoted"'])
@pytest.mark.parametrize("move", MOVES)
def test_the_text_arrives_unchanged(move: str, text: str) -> None:
    revision, key, moved = MOVES[move]

    assert moved(_after(revision, with_a_renamed_team(key, text), "upgrade")) == text


@pytest.mark.parametrize("text", JSON_TEXTS)
@pytest.mark.parametrize("move", PUT_BACK)
def test_the_text_is_put_back_unchanged(move: str, text: str) -> None:
    revision, key = PUT_BACK[move]

    assert _after(revision, with_a_renamed_team(key, text), "upgrade", "downgrade")[key] == text


@pytest.mark.parametrize(("parallel", "mode"), PARALLEL_VALUES)
def test_a_team_gets_its_stages_whatever_form_the_analyst_mode_is_stored_in(
    parallel: Any, mode: str
) -> None:
    rows = a_team_and_the_analyst_mode(parallel)
    after = _after(STAGES_REVISION, rows, "upgrade")
    team = after["core.agents.profiles"]["night_shift"]

    assert team["derived_from_analysts"] is True
    assert team["stages"][0]["mode"] == mode
    assert after.get("core.llm.parallel_analysts") == parallel
    assert _after(STAGES_REVISION, rows, "upgrade", "downgrade") == rows
