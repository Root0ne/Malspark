"""A PostgreSQL database of a test's own, on the server the environment names.

``MALSPARK_TEST_POSTGRES_URL`` is the SQLAlchemy URL of a server account that
may create databases. The platform's own ``DATABASE_URL`` is never read: a
developer's machine has a live one. A test that needs PostgreSQL takes a
database made for it and dropped after it (:func:`throwaway_database`).

Without the variable such a test is skipped, and the skip says why. With
``MALSPARK_REQUIRE_POSTGRES=1`` it fails instead, so a CI job that is there to
run these tests cannot pass by running none of them.
"""

from __future__ import annotations

import os
import subprocess
import sys
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

import pytest
from sqlalchemy.engine import URL, make_url

URL_VARIABLE = "MALSPARK_TEST_POSTGRES_URL"
REQUIRED_VARIABLE = "MALSPARK_REQUIRE_POSTGRES"

API = Path(__file__).resolve().parents[1] / "apps" / "api"


def server_url() -> URL:
    """The server the environment names, or a skip (a failure where one is required)."""
    named = os.environ.get(URL_VARIABLE, "").strip()
    if not named:
        reason = f"needs a PostgreSQL server: {URL_VARIABLE} names none"
        if os.environ.get(REQUIRED_VARIABLE) == "1":
            pytest.fail(f"{reason}, and {REQUIRED_VARIABLE}=1 requires one")
        pytest.skip(reason)
    url = make_url(named)
    assert url.get_backend_name() == "postgresql", f"{URL_VARIABLE} does not name a PostgreSQL"
    return url.set(drivername="postgresql+asyncpg")


def dsn(url: URL) -> str:
    """``url`` as asyncpg itself reads it."""
    return url.set(drivername="postgresql").render_as_string(hide_password=False)


@asynccontextmanager
async def throwaway_database(template: URL | None = None) -> AsyncIterator[URL]:
    """A new database on the server, empty or a copy of ``template``, dropped at the end."""
    import asyncpg

    server = server_url()
    name = f"malspark_test_{uuid.uuid4().hex}"
    copied = f' TEMPLATE "{template.database}"' if template is not None else ""
    admin = await asyncpg.connect(dsn(server), timeout=10)
    try:
        await admin.execute(f'CREATE DATABASE "{name}"{copied}')
        try:
            yield server.set(database=name)
        finally:
            await admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
    finally:
        await admin.close()


def alembic(url: URL, *arguments: str) -> str:
    """``alembic <arguments>`` against ``url`` as the deployment's migration step runs it."""
    ran = subprocess.run(
        [sys.executable, "-m", "alembic", *arguments],
        cwd=API,
        env={**os.environ, "DATABASE_URL": url.render_as_string(hide_password=False)},
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert ran.returncode == 0, f"alembic {' '.join(arguments)} failed:\n{ran.stderr[-4000:]}"
    return ran.stdout
