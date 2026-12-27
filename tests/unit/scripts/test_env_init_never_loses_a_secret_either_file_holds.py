"""``env init`` generates a secret only where neither file holds one, and keeps what it replaces.

A value that is empty or still a placeholder holds nothing. One found in
bootstrap.env, on its own or inside a URL, is taken into docker/.env and the
derived values follow it. A file that would lose a line is copied beside itself
first, owner-only and under a name git ignores.
"""

from __future__ import annotations

import importlib.util
import itertools
import os
import shutil
import subprocess
import sys
import urllib.parse
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from sqlalchemy.engine import make_url

from tests.credential_shapes import lowercase_body, password

ROOT = Path(__file__).resolve().parents[3]


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "malspark_dev_keeps_under_test", ROOT / "scripts" / "dev" / "malspark_dev.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


dev = _load()
KEY = lowercase_body(43) + "="
WORD = password(20)
OTHER = password(20, variant=1)


@pytest.fixture
def checkout(tmp_path: Path) -> Path:
    for path in ("docker/.env.example", "docker/docker-compose.yml", "bootstrap.env.example"):
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / path, tmp_path / path)
    return tmp_path


def _write(root: Path, name: str, **values: str) -> str:
    text = "".join(f"{key}={value}\n" for key, value in values.items())
    (root / name).write_text(text, encoding="utf-8", newline="\n")
    return text


def _docker(root: Path) -> dict[str, str]:
    return dev.read_env(root / "docker" / ".env")


def _boot(root: Path) -> dict[str, str]:
    return dev.read_env(root / "bootstrap.env")


def _copies(root: Path, name: str) -> list[Path]:
    path = root / name
    return sorted(path.parent.glob(f"{path.name}.before-env-init*"))


class TestASecretOnlyBootstrapEnvHolds:
    def _bootstrap(self, root: Path) -> str:
        return _write(
            root,
            "bootstrap.env",
            DATABASE_URL=f"postgresql+asyncpg://malspark:{WORD}@127.0.0.1:5432/malspark",
            REDIS_URL=f"redis://:{OTHER}@127.0.0.1:6379/0",
            MINIO_ACCESS_KEY="minioadmin",
            MINIO_SECRET_KEY=password(20, variant=2),
            SETTINGS_ENCRYPTION_KEY=KEY,
            JWT_SECRET_KEY=lowercase_body(64),
        )

    def test_a_new_docker_env_takes_every_one_of_them(
        self, checkout: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        self._bootstrap(checkout)
        before = _boot(checkout)
        assert dev.env_init(checkout, {}) == 0

        docker = _docker(checkout)
        assert docker["SETTINGS_ENCRYPTION_KEY"] == KEY
        assert docker["JWT_SECRET_KEY"] == before["JWT_SECRET_KEY"]
        assert docker["POSTGRES_PASSWORD"] == WORD and docker["REDIS_PASSWORD"] == OTHER
        assert docker["MINIO_ROOT_USER"] == "minioadmin"
        assert docker["MINIO_ROOT_PASSWORD"] == before["MINIO_SECRET_KEY"]
        after = _boot(checkout)
        assert {key: after[key] for key in before} == before
        said = capsys.readouterr()
        assert "taken from bootstrap.env: " in said.out
        for value in (KEY, WORD, OTHER, before["MINIO_SECRET_KEY"], before["JWT_SECRET_KEY"]):
            assert value not in said.out + said.err

    @pytest.mark.parametrize("held", ["", "<settings-key>"])
    def test_a_forced_run_takes_it_for_an_empty_or_placeholder_value(
        self, checkout: Path, held: str
    ) -> None:
        assert dev.env_init(checkout, {}) == 0
        docker = {**_docker(checkout), "SETTINGS_ENCRYPTION_KEY": held}
        _write(checkout, "docker/.env", **docker)
        _write(checkout, "bootstrap.env", **{**_boot(checkout), "SETTINGS_ENCRYPTION_KEY": KEY})

        assert dev.env_init(checkout, {}, force=True) == 0
        assert _docker(checkout)["SETTINGS_ENCRYPTION_KEY"] == KEY
        assert _boot(checkout)["SETTINGS_ENCRYPTION_KEY"] == KEY

    def test_a_password_the_url_writes_quoted_or_raw_is_read_as_the_api_reads_it(
        self, checkout: Path
    ) -> None:
        plain = WORD + "/#%"
        for written in (urllib.parse.quote(plain, safe=""), WORD + "/#%25"):
            (checkout / "docker" / ".env").unlink(missing_ok=True)
            _write(
                checkout,
                "bootstrap.env",
                DATABASE_URL=f"'postgresql+asyncpg://malspark:{written}@127.0.0.1:5432/malspark'",
            )
            assert dev.env_init(checkout, {}) == 0
            assert _docker(checkout)["POSTGRES_PASSWORD"] == plain

    def test_a_secret_under_docker_env_s_own_name_counts_too(self, checkout: Path) -> None:
        _write(checkout, "bootstrap.env", QDRANT_API_KEY=WORD)
        assert dev.env_init(checkout, {}) == 0
        assert _docker(checkout)["QDRANT_API_KEY"] == WORD

    @pytest.mark.parametrize("database", ["cases", "my%20cases"])
    def test_the_url_s_user_and_database_come_with_its_password(
        self, checkout: Path, capsys: pytest.CaptureFixture[str], database: str
    ) -> None:
        url = f"postgresql+asyncpg://ops%40site:{WORD}@127.0.0.1:5432/{database}"
        _write(checkout, "bootstrap.env", DATABASE_URL=url)
        assert dev.env_init(checkout, {}) == 0
        docker = _docker(checkout)
        assert (docker["POSTGRES_USER"], docker["POSTGRES_DB"]) == ("ops@site", database)
        assert _boot(checkout)["DATABASE_URL"] == url
        line = next(ln for ln in capsys.readouterr().out.splitlines() if "taken from" in ln)
        assert "POSTGRES_DB" in line and "POSTGRES_USER" in line and "ops" not in line

    @pytest.mark.parametrize("asked", [False, True], ids=["in the url", "in its query"])
    @pytest.mark.parametrize("held", [None, ""], ids=["taken from the url", "generated"])
    def test_a_redis_url_derived_again_keeps_its_user(
        self, checkout: Path, asked: bool, held: str | None
    ) -> None:
        user, word = "ops%40site", OTHER if held is None else held
        login = f"{user}:{word}@"
        host = "127.0.0.1:6379/0"
        url = (
            f"redis://{host}?username={user}&password={word}" if asked else f"redis://{login}{host}"
        )
        _write(checkout, "bootstrap.env", REDIS_URL=url)
        assert dev.env_init(checkout, {}, force=True) == 0

        written = urllib.parse.urlsplit(_boot(checkout)["REDIS_URL"])
        assert written.username == user
        assert written.password == _docker(checkout)["REDIS_PASSWORD"]
        assert held is not None or written.password == word

    @pytest.mark.parametrize("held", [{"POSTGRES_USER": "app"}, {"POSTGRES_PASSWORD": OTHER}])
    def test_a_user_or_a_password_docker_env_holds_is_not_mixed_with_the_url_s(
        self, checkout: Path, held: dict[str, str]
    ) -> None:
        url = f"postgresql+asyncpg://ops:{WORD}@127.0.0.1:5432/cases"
        _write(checkout, "docker/.env", **held)
        _write(checkout, "bootstrap.env", DATABASE_URL=url)
        stopped = "POSTGRES_USER" in held
        assert dev.env_init(checkout, {}, force=True) == (1 if stopped else 0)
        login = {key: v for key, v in _docker(checkout).items() if key.startswith("POSTGRES_")}
        assert login == held
        assert _boot(checkout)["DATABASE_URL"] == url

    def test_an_example_s_values_are_none(self, checkout: Path) -> None:
        shutil.copy(checkout / "bootstrap.env.example", checkout / "bootstrap.env")
        assert dev.env_init(checkout, {}) == 0
        docker = _docker(checkout)
        assert docker["MINIO_ROOT_USER"] == "malspark"
        assert "<" not in docker["POSTGRES_PASSWORD"]

    def test_one_docker_env_cannot_hold_stops_the_run_and_changes_nothing(
        self, checkout: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        awkward = "it's" + "$" + WORD
        text = _write(checkout, "bootstrap.env", JWT_SECRET_KEY=f'"{awkward}"')
        assert dev.env_init(checkout, {}) == 1
        assert (checkout / "bootstrap.env").read_text(encoding="utf-8") == text
        assert not (checkout / "docker" / ".env").exists()
        said = capsys.readouterr()
        assert "nothing written" in said.err and "JWT_SECRET_KEY" in said.err
        assert WORD not in said.err + said.out

    def test_the_advice_says_the_value_is_taken_not_generated(
        self, checkout: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert dev.env_init(checkout, {}) == 0
        _write(checkout, "docker/.env", **{**_docker(checkout), "SETTINGS_ENCRYPTION_KEY": ""})
        capsys.readouterr()
        assert dev.env_init(checkout, {}) == 0
        quiet = dict(probe=lambda argv: None, in_use=lambda host, port: False)
        report = dev.doctor_report(checkout, {"PATH": ""}, filesystem=lambda p: None, **quiet)
        for text in (capsys.readouterr().out, "\n".join(report)):
            line = next(ln for ln in text.splitlines() if "SETTINGS_ENCRYPTION_KEY" in ln)
            assert line.endswith("run env init --force to take it from bootstrap.env")


NEW, CUR, OLD = "generated", password(20, variant=3), password(20, variant=4)


def _url(user: str = "", word: str = "", name: str = "") -> str:
    login = f"{user}:{word}" if word else user
    return f"DATABASE_URL=postgresql+asyncpg://{login}@127.0.0.1:5432/{name}"


def _db(user: str = "", word: str = "", name: str = "") -> list[str]:
    return [f"POSTGRES_USER={user}", f"POSTGRES_PASSWORD={word}", f"POSTGRES_DB={name}"]


def _root(user: str, word: str) -> list[str]:
    return [f"MINIO_ROOT_USER={user}", f"MINIO_ROOT_PASSWORD={word}"]


def _keys(user: str, word: str) -> list[str]:
    return [f"MINIO_ACCESS_KEY={user}", f"MINIO_SECRET_KEY={word}"]


KEY_LINE = "SETTINGS_ENCRYPTION_KEY="
EXAMPLE_URL = _url("malspark", "<postgres-password>", "malspark")
PG, STORE, FERNET, CACHE = "postgres", "minio", "settings key", "redis"
# The own-name warning, which no other line shares.
OVERRIDES = "is not docker/.env's"
# What docker/.env holds, what bootstrap.env holds, which login or key it is
# about, and the outcome: the whole login both files hold afterwards and the
# names said to be taken, or, for a stop, the names it says.
STATES = {
    "neither holds a key": ([], [], FERNET, (NEW,), ""),
    "only bootstrap.env holds the key": ([], [KEY_LINE + CUR], FERNET, (CUR,), KEY_LINE),
    "both hold one": ([KEY_LINE + CUR], [KEY_LINE + CUR], FERNET, (CUR,), ""),
    "an earlier key in docker/.env, the current one in bootstrap.env": (
        [KEY_LINE + OLD, KEY_LINE],
        [KEY_LINE + CUR],
        FERNET,
        (CUR,),
        KEY_LINE,
    ),
    "a key only on an earlier line of docker/.env": (
        [KEY_LINE + OLD, KEY_LINE],
        [],
        FERNET,
        None,
        "docker/.env SETTINGS_ENCRYPTION_KEY: the last line gives no value and",
    ),
    "a key only on an earlier line of bootstrap.env": (
        [],
        [KEY_LINE + OLD, KEY_LINE],
        FERNET,
        None,
        "bootstrap.env SETTINGS_ENCRYPTION_KEY: the last line gives no value and",
    ),
    "the last of two keys": ([KEY_LINE + OLD, KEY_LINE + CUR], [], FERNET, (CUR,), ""),
    "no database login": ([], [EXAMPLE_URL], PG, ("malspark", NEW, "malspark"), ""),
    "a user of one's own beside the example": (
        ["POSTGRES_USER=app"],
        [EXAMPLE_URL],
        PG,
        ("app", NEW, "malspark"),
        "",
    ),
    "a whole login in the URL": (
        [],
        [_url("ops", CUR, "cases")],
        PG,
        ("ops", CUR, "cases"),
        "POSTGRES_DB, POSTGRES_PASSWORD, POSTGRES_USER",
    ),
    "a URL with the default names": (
        [],
        [_url("malspark", CUR, "malspark")],
        PG,
        ("malspark", CUR, "malspark"),
        "POSTGRES_DB, POSTGRES_PASSWORD, POSTGRES_USER",
    ),
    "a URL without a password": (
        [],
        [_url("ops", "", "cases")],
        PG,
        ("ops", NEW, "cases"),
        "POSTGRES_DB, POSTGRES_USER",
    ),
    "an earlier login in docker/.env, the current one in the URL": (
        [*_db("old", OLD, "olddb"), *_db()],
        [_url("ops", CUR, "cases")],
        PG,
        ("ops", CUR, "cases"),
        "POSTGRES_DB, POSTGRES_PASSWORD, POSTGRES_USER",
    ),
    "another user than the URL's": (
        ["POSTGRES_USER=app"],
        [_url("ops", CUR, "cases")],
        PG,
        None,
        "docker/.env POSTGRES_USER and bootstrap.env DATABASE_URL do not agree",
    ),
    "the URL's database only": (
        ["POSTGRES_DB=cases"],
        [_url("ops", CUR, "cases")],
        PG,
        ("ops", CUR, "cases"),
        "POSTGRES_PASSWORD, POSTGRES_USER",
    ),
    "the URL's user only": (
        ["POSTGRES_USER=ops"],
        [_url("ops", CUR, "cases")],
        PG,
        ("ops", CUR, "cases"),
        "POSTGRES_DB, POSTGRES_PASSWORD",
    ),
    "a database the URL does not name": (
        ["POSTGRES_DB=cases"],
        [_url("ops", CUR)],
        PG,
        None,
        "docker/.env POSTGRES_DB and bootstrap.env DATABASE_URL do not agree",
    ),
    "a login only on earlier lines of docker/.env": (
        [*_db("old", OLD, "olddb"), *_db()],
        [],
        PG,
        None,
        "docker/.env POSTGRES_USER: the last line gives no user and an earlier one does",
    ),
    "a whole login only on an earlier line of bootstrap.env": (
        [],
        [_url("old", OLD, "olddb"), "DATABASE_URL="],
        PG,
        None,
        "bootstrap.env DATABASE_URL: the last line gives no user and an earlier one does",
    ),
    "a last URL without the earlier one's password": (
        [],
        [_url("old", OLD, "olddb"), _url("ops", "", "cases")],
        PG,
        None,
        "bootstrap.env DATABASE_URL: the last line gives no password and",
    ),
    "a password beside a URL of another user": (
        [],
        [_url("ops", "", "cases"), *_db("app", CUR)[:2]],
        PG,
        None,
        "bootstrap.env DATABASE_URL and bootstrap.env POSTGRES_USER do not agree",
    ),
    "a login beside the example's URL": (
        [],
        [EXAMPLE_URL, *_db("app", CUR)[:2]],
        PG,
        ("app", CUR, "malspark"),
        "POSTGRES_PASSWORD, POSTGRES_USER",
    ),
    "a database beside a URL with a user only": (
        ["POSTGRES_DB=cases"],
        [_url("ops")],
        PG,
        None,
        "docker/.env POSTGRES_DB and bootstrap.env DATABASE_URL do not agree",
    ),
    "a whole login in docker/.env": (
        _db("app", CUR, "prod"),
        ["DATABASE_URL="],
        PG,
        ("app", CUR, "prod"),
        "",
    ),
    "no store login": ([], ["MINIO_ACCESS_KEY=minioadmin"], STORE, ("malspark", NEW), ""),
    "a store login in bootstrap.env": (
        [],
        _keys("minioadmin", CUR),
        STORE,
        ("minioadmin", CUR),
        "MINIO_ROOT_PASSWORD, MINIO_ROOT_USER",
    ),
    "the same store user": (
        ["MINIO_ROOT_USER=b"],
        _keys("b", CUR),
        STORE,
        ("b", CUR),
        "MINIO_ROOT_PASSWORD",
    ),
    "the same store password": (
        [f"MINIO_ROOT_PASSWORD={CUR}"],
        _keys("b", CUR),
        STORE,
        ("b", CUR),
        "MINIO_ROOT_USER",
    ),
    "another store user": (
        ["MINIO_ROOT_USER=a"],
        _keys("b", CUR),
        STORE,
        None,
        "docker/.env MINIO_ROOT_USER and bootstrap.env MINIO_ACCESS_KEY do not agree",
    ),
    "another store password": (
        [f"MINIO_ROOT_PASSWORD={OLD}"],
        _keys("b", CUR),
        STORE,
        None,
        "docker/.env MINIO_ROOT_PASSWORD and bootstrap.env MINIO_SECRET_KEY do not agree",
    ),
    "a store password beside a user without one": (
        [f"MINIO_ROOT_PASSWORD={CUR}"],
        _keys("b", ""),
        STORE,
        ("b", CUR),
        "MINIO_ROOT_USER",
    ),
    "a store login beside the example's user": (
        [],
        [*_keys("minioadmin", ""), *_root("a", CUR)],
        STORE,
        ("a", CUR),
        "MINIO_ROOT_PASSWORD, MINIO_ROOT_USER",
    ),
    "a store login beside another user": (
        [],
        [*_keys("b", ""), *_root("a", CUR)],
        STORE,
        None,
        "bootstrap.env MINIO_ACCESS_KEY and bootstrap.env MINIO_ROOT_USER do not agree",
    ),
    "a new store user without a secret": (
        [],
        [*_keys("a", OLD), *_keys("b", "")],
        STORE,
        None,
        "bootstrap.env MINIO_SECRET_KEY: the last line gives no password",
    ),
    "a store secret whose user is on an earlier line": (
        [],
        [*_keys("minioadmin", CUR), "MINIO_ACCESS_KEY="],
        STORE,
        None,
        "bootstrap.env MINIO_ACCESS_KEY: the last line gives no user",
    ),
    "a store login only on earlier lines of docker/.env": (
        [*_root("minioadmin", OLD), *_root("", "")],
        [],
        STORE,
        None,
        "docker/.env MINIO_ROOT_USER: the last line gives no user",
    ),
    "a login beside the example's user and another database": (
        [],
        [_url("malspark", "", "cases"), *_db("app", CUR)[:2]],
        PG,
        None,
        "bootstrap.env DATABASE_URL and bootstrap.env POSTGRES_USER do not agree",
    ),
    "the example's user beside another database": (
        ["POSTGRES_USER=malspark"],
        [_url("malspark", "<postgres-password>", "cases")],
        PG,
        ("malspark", NEW, "cases"),
        "POSTGRES_DB",
    ),
    "the example's database beside another user": (
        ["POSTGRES_DB=malspark"],
        [_url("ops", "", "malspark")],
        PG,
        ("ops", NEW, "malspark"),
        "POSTGRES_USER",
    ),
    "one user in docker/.env and under its own name, another in the URL": (
        ["POSTGRES_USER=app"],
        [_url("ops", "", "cases"), *_db("app", CUR)[:2]],
        PG,
        None,
        "docker/.env POSTGRES_USER and bootstrap.env DATABASE_URL do not agree",
    ),
    "a password on an earlier line beside a URL without one": (
        [f"POSTGRES_PASSWORD={OLD}", "POSTGRES_PASSWORD="],
        [_url("ops", "", "cases")],
        PG,
        None,
        "docker/.env POSTGRES_PASSWORD: the last line gives no password",
    ),
    "a URL without a database": (
        [],
        [_url("ops", CUR)],
        PG,
        ("ops", CUR, "ops"),
        "POSTGRES_DB, POSTGRES_PASSWORD, POSTGRES_USER",
    ),
    "a store user on an earlier line beside the current password": (
        ["MINIO_ROOT_USER=a", *_root("", CUR)],
        [],
        STORE,
        None,
        "docker/.env MINIO_ROOT_USER: the last line gives no user",
    ),
    "a store password on an earlier line beside a user without one": (
        [f"MINIO_ROOT_PASSWORD={OLD}", "MINIO_ROOT_PASSWORD="],
        _keys("b", ""),
        STORE,
        None,
        "docker/.env MINIO_ROOT_PASSWORD: the last line gives no password",
    ),
    "a login in the URL's query": (
        [],
        [
            "DATABASE_URL=postgresql+asyncpg://malspark@db.example.com/cases"
            f"?ssl=require&user=ops&password={CUR}"
        ],
        PG,
        ("ops", CUR, "cases"),
        "POSTGRES_DB, POSTGRES_PASSWORD, POSTGRES_USER",
    ),
    "a password in the Redis URL's query": (
        [],
        [f"REDIS_URL=redis://cache.example.com:6380/0?password={CUR}"],
        CACHE,
        (CUR,),
        "REDIS_PASSWORD",
    ),
    "another user than the URL's, whose password docker/.env cannot hold": (
        ["POSTGRES_USER=app"],
        [_url("ops", "it's$" + CUR, "cases")],
        PG,
        None,
        "bootstrap.env DATABASE_URL gives a password docker/.env cannot hold",
    ),
    "a password and a database in the query beside those of the URL": (
        [],
        [_url("ops", OLD, "olddb") + f"?password={CUR}&database=cases"],
        PG,
        ("ops", CUR, "cases"),
        "POSTGRES_DB, POSTGRES_PASSWORD, POSTGRES_USER",
    ),
    "a password docker/.env cannot hold on an earlier line": (
        [],
        [_url("ops", "it's$" + CUR, "cases"), _url("ops", "", "cases")],
        PG,
        None,
        "bootstrap.env DATABASE_URL gives a password docker/.env cannot hold",
    ),
    "a password with a line break": (
        [],
        [_url("ops", CUR + "%0A", "cases")],
        PG,
        None,
        "bootstrap.env DATABASE_URL gives a password docker/.env cannot hold",
    ),
    "a store user of one's own beside the example": (
        ["MINIO_ROOT_USER=a"],
        _keys("minioadmin", ""),
        STORE,
        ("a", NEW),
        "",
    ),
    "values in quotes": (
        ['MINIO_ROOT_USER="b"'],
        _keys("'b'", f"'{CUR}'"),
        STORE,
        ("b", CUR),
        "MINIO_ROOT_PASSWORD",
    ),
    "an exported key": ([], [f"export {KEY_LINE}{CUR}"], FERNET, (CUR,), KEY_LINE),
    "an own name on an earlier line": (
        [],
        [*_db("app", OLD)[:2], "POSTGRES_PASSWORD="],
        PG,
        None,
        "bootstrap.env POSTGRES_PASSWORD: the last line gives no password",
    ),
    "a login in the URL and then the example's URL": (
        [],
        [_url("ops", CUR, "cases"), EXAMPLE_URL],
        PG,
        None,
        "bootstrap.env DATABASE_URL: the last line gives no password",
    ),
}


class TestNothingIsGuessed:
    """Each state either ends in one whole login in both files, or stops with both untouched."""

    def _logins(self, checkout: Path, about: str) -> list[tuple[str, ...]]:
        docker, boot = _docker(checkout), _boot(checkout)
        if about == FERNET:
            return [(env["SETTINGS_ENCRYPTION_KEY"],) for env in (docker, boot)]
        if about == CACHE:
            word = urllib.parse.urlsplit(boot["REDIS_URL"]).password or ""
            return [(docker["REDIS_PASSWORD"],), (word,)]
        if about == STORE:
            return [
                (docker["MINIO_ROOT_USER"], docker["MINIO_ROOT_PASSWORD"]),
                (boot["MINIO_ACCESS_KEY"], boot["MINIO_SECRET_KEY"]),
            ]
        url = make_url(boot["DATABASE_URL"])
        default = "malspark"  # compose's own, where docker/.env sets none
        user, name = (docker.get(key) or default for key in ("POSTGRES_USER", "POSTGRES_DB"))
        return [
            (user, docker["POSTGRES_PASSWORD"], name),
            (url.username or "", str(url.password), url.database or ""),
        ]

    def _write(self, checkout: Path, docker: list[str], boot: list[str]) -> dict[Path, str]:
        texts = {
            checkout / "docker" / ".env": "\n".join([*docker, ""]),
            checkout / "bootstrap.env": "\n".join([*boot, ""]),
        }
        for path, text in texts.items():
            path.write_text(text, encoding="utf-8", newline="\n")
        return texts

    def _settled(self, checkout: Path, about: str, result: tuple[str, ...]) -> None:
        in_docker, in_boot = self._logins(checkout, about)
        assert in_docker == in_boot
        for got, wanted in zip(in_docker, result, strict=True):
            assert (got not in ("", CUR, OLD)) if wanted == NEW else got == wanted

    def _doctor(self, checkout: Path) -> list[str]:
        quiet = dict(probe=lambda argv: None, in_use=lambda host, port: False)
        return list(dev.doctor_report(checkout, {"PATH": ""}, filesystem=lambda p: None, **quiet))

    @pytest.mark.parametrize("state", STATES)
    def test_a_state_is_settled_whole_or_not_at_all(
        self, checkout: Path, capsys: pytest.CaptureFixture[str], state: str
    ) -> None:
        docker, boot, about, result, said = STATES[state]
        texts = self._write(checkout, docker, boot)
        code = dev.env_init(checkout, {}, force=True)
        out, err = capsys.readouterr()
        assert not any(value in out + err for value in (CUR, OLD))
        if result is None:
            assert code == 1 and "nothing written: " in err and said in err
            assert {path: path.read_text("utf-8") for path in texts} == texts
            assert not _copies(checkout, "docker/.env") and not _copies(checkout, "bootstrap.env")
            reason = err.partition("nothing written: ")[2].splitlines()[0]
            assert any(reason in line for line in self._doctor(checkout))
            dev.env_init(checkout, {})
            assert reason in capsys.readouterr().out
            assert {path: path.read_text("utf-8") for path in texts} == texts
            return

        assert code == 0, err
        self._settled(checkout, about, result)
        taken = [ln.partition(": taken from bootstrap.env: ")[2] for ln in out.splitlines()]
        assert [line for line in taken if line] == ([said.rstrip("=")] if said else [])

    def test_a_value_docker_env_cannot_hold_stops_the_preview_and_the_forced_run_alike(
        self, checkout: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert dev.env_init(checkout, {}) == 0
        docker = [f"{k}={v}" for k, v in _docker(checkout).items() if k != "JWT_SECRET_KEY"]
        boot = [f"{k}={v}" for k, v in _boot(checkout).items() if k != "JWT_SECRET_KEY"]
        boot.append(f'JWT_SECRET_KEY="it\'s${CUR}"')
        texts = self._write(checkout, docker, boot)
        capsys.readouterr()
        reason = "bootstrap.env JWT_SECRET_KEY gives a value docker/.env cannot hold"
        assert dev.env_init(checkout, {}) == 0
        assert reason in capsys.readouterr().out
        assert any(reason in line for line in self._doctor(checkout))
        assert dev.env_init(checkout, {}, force=True) == 1
        said = capsys.readouterr().err
        assert f"nothing written: {reason}" in said and CUR not in said
        assert {path: path.read_text("utf-8") for path in texts} == texts

        self._write(checkout, [*docker, f"JWT_SECRET_KEY={OTHER}"], boot)
        assert dev.env_init(checkout, {}, force=True) == 0
        assert "bootstrap.env JWT_SECRET_KEY does not carry" in capsys.readouterr().out

    @pytest.mark.parametrize(
        ("lacks", "key", "url"),
        [
            (
                "POSTGRES_PASSWORD",
                "DATABASE_URL",
                f"postgresql+asyncpg://ops:{CUR}@db.example.com:6543/prod",
            ),
            ("REDIS_PASSWORD", "REDIS_URL", "redis://cache.example.com:6380/0"),
        ],
    )
    def test_the_preview_names_what_a_forced_run_derives_again(
        self, checkout: Path, capsys: pytest.CaptureFixture[str], lacks: str, key: str, url: str
    ) -> None:
        assert dev.env_init(checkout, {}) == 0
        _write(checkout, "docker/.env", **{**_docker(checkout), lacks: ""})
        _write(checkout, "bootstrap.env", **{**_boot(checkout), key: url})
        capsys.readouterr()
        assert dev.env_init(checkout, {}) == 0
        said = capsys.readouterr().out
        assert f"(--force derives {key} again and fills what is empty)" in said
        assert _boot(checkout)[key] == url
        assert dev.env_init(checkout, {}, force=True) == 0
        assert f"derived again from the new docker/.env: {key}\n" in capsys.readouterr().out
        assert "@127.0.0.1:" in _boot(checkout)[key]

    def test_a_name_of_docker_env_s_that_bootstrap_env_sets_otherwise_is_warned_about(
        self, checkout: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert dev.env_init(checkout, {}) == 0
        docker = {**_docker(checkout), "POSTGRES_DB": "cases"}
        url = _url("malspark", docker["POSTGRES_PASSWORD"], "cases").partition("=")[2]
        own = {
            "POSTGRES_USER": "app",
            "POSTGRES_PASSWORD": OLD,
            "POSTGRES_DB": "",
            "QDRANT_API_KEY": docker["QDRANT_API_KEY"],
        }
        boot = {**_boot(checkout), "DATABASE_URL": url, **own}
        _write(checkout, "docker/.env", **docker)
        _write(checkout, "bootstrap.env", **boot)
        wanted = [
            self._not_docker_env_s(name)
            for name in ("POSTGRES_USER", "POSTGRES_PASSWORD", "POSTGRES_DB")
        ]
        capsys.readouterr()
        for force in (False, True):
            assert dev.env_init(checkout, {}, force=force) == 0
            out = capsys.readouterr().out
            for lines in (out.splitlines(), self._doctor(checkout)):
                assert [line for line in lines if OVERRIDES in line] == wanted
            assert OLD not in out
        assert _boot(checkout) == boot

    def _not_docker_env_s(self, name: str) -> str:
        return (
            f"  warn     bootstrap.env {name} {OVERRIDES}, and make dev-up uses bootstrap.env's:"
            " set both to the one in use"
        )

    def test_a_user_and_a_database_docker_env_does_not_set_are_to_be_set_in_both(
        self, checkout: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert dev.env_init(checkout, {}) == 0
        docker = {**_docker(checkout), "POSTGRES_PASSWORD": CUR}
        login = {"POSTGRES_USER": "app", "POSTGRES_PASSWORD": CUR, "POSTGRES_DB": "cases"}
        url = _url("app", CUR, "cases").partition("=")[2]
        _write(checkout, "docker/.env", **docker)
        _write(checkout, "bootstrap.env", **{**_boot(checkout), "DATABASE_URL": url, **login})
        capsys.readouterr()
        assert dev.env_init(checkout, {}) == 0
        wanted = [self._not_docker_env_s(name) for name in ("POSTGRES_USER", "POSTGRES_DB")]
        for lines in (capsys.readouterr().out.splitlines(), self._doctor(checkout)):
            assert [line for line in lines if OVERRIDES in line] == wanted

        _write(checkout, "docker/.env", **{**docker, **login})
        assert dev.env_init(checkout, {}) == 0
        assert "  warn " not in capsys.readouterr().out

    def test_an_empty_key_in_bootstrap_env_is_warned_about_until_a_forced_run_fills_it(
        self, checkout: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert dev.env_init(checkout, {}) == 0
        docker = _docker(checkout)
        empty = {"SETTINGS_ENCRYPTION_KEY": "", "JWT_SECRET_KEY": "<jwt-secret>"}
        _write(checkout, "bootstrap.env", **{**_boot(checkout), **empty})
        capsys.readouterr()
        assert dev.env_init(checkout, {}) == 0
        wanted = [self._not_docker_env_s(name) for name in empty]
        for lines in (capsys.readouterr().out.splitlines(), self._doctor(checkout)):
            assert [line for line in lines if OVERRIDES in line] == wanted

        assert dev.env_init(checkout, {}, force=True) == 0
        assert "  warn " not in capsys.readouterr().out
        assert {name: _boot(checkout)[name] for name in empty} == {
            name: docker[name] for name in empty
        }

    def test_a_login_docker_env_does_not_give_yet_is_no_other_value(
        self, checkout: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert dev.env_init(checkout, {}) == 0
        docker = {**_docker(checkout), "POSTGRES_PASSWORD": "", "JWT_SECRET_KEY": ""}
        own = {"POSTGRES_USER": "app", "POSTGRES_PASSWORD": CUR}
        boot = {**_boot(checkout), "DATABASE_URL": "", "JWT_SECRET_KEY": "", **own}
        _write(checkout, "docker/.env", **docker)
        _write(checkout, "bootstrap.env", **boot)
        capsys.readouterr()
        assert dev.env_init(checkout, {}) == 0
        said = capsys.readouterr().out
        assert "docker/.env POSTGRES_PASSWORD is empty or not set" in said
        assert OVERRIDES not in said + "\n".join(self._doctor(checkout))

        assert dev.env_init(checkout, {}, force=True) == 0
        assert OVERRIDES not in capsys.readouterr().out
        assert {name: _docker(checkout)[name] for name in own} == own

    def test_a_password_in_the_redis_url_s_query_is_no_drift(
        self, checkout: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert dev.env_init(checkout, {}) == 0
        word = _docker(checkout)["REDIS_PASSWORD"]
        for url, drifted in (
            (f"redis://cache.example.com:6380/0?password={word}", False),
            (f"redis://:{OTHER}@cache.example.com:6380/0?password={word}", True),
        ):
            _write(checkout, "bootstrap.env", **{**_boot(checkout), "REDIS_URL": url})
            capsys.readouterr()
            assert dev.env_init(checkout, {}, force=True) == 0
            said = capsys.readouterr().out
            assert ("bootstrap.env REDIS_URL does not carry" in said) is drifted
            assert _boot(checkout)["REDIS_URL"] == url

    def test_what_is_still_the_example_s_is_derived_again(
        self, checkout: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert dev.env_init(checkout, {}) == 0
        docker = {**_docker(checkout), "MINIO_ROOT_USER": "a"}
        _write(checkout, "docker/.env", **docker)
        shutil.copy(checkout / "bootstrap.env.example", checkout / "bootstrap.env")
        capsys.readouterr()
        assert dev.env_init(checkout, {}) == 0
        said = capsys.readouterr().out
        assert "(--force derives DATABASE_URL, MINIO_ACCESS_KEY, REDIS_URL again and" in said
        assert dev.env_init(checkout, {}, force=True) == 0
        assert "  warn " not in capsys.readouterr().out
        assert _boot(checkout)["MINIO_ACCESS_KEY"] == "a"

        # Beside a secret somebody set, the example's user is that login's user.
        boot = {**_boot(checkout), "MINIO_ACCESS_KEY": "minioadmin", "MINIO_SECRET_KEY": OLD}
        _write(checkout, "bootstrap.env", **boot)
        assert dev.env_init(checkout, {}, force=True) == 0
        assert _boot(checkout) == boot
        assert "bootstrap.env MINIO_ACCESS_KEY does not carry" in capsys.readouterr().out

    def test_every_line_says_that_a_forced_run_waits_for_the_stop(
        self, checkout: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # One key stops, one is only missing, and one bootstrap.env value has drifted.
        assert dev.env_init(checkout, {}) == 0
        docker = {**_docker(checkout), "JWT_SECRET_KEY": "", "REDIS_PASSWORD": OTHER}
        boot = {**_boot(checkout), "JWT_SECRET_KEY": "", "SETTINGS_ENCRYPTION_KEY": ""}
        del docker["SETTINGS_ENCRYPTION_KEY"]
        self._write(
            checkout,
            [f"{key}={value}" for key, value in docker.items()] + [KEY_LINE + OLD, KEY_LINE],
            [f"{key}={value}" for key, value in boot.items()],
        )
        capsys.readouterr()
        assert dev.env_init(checkout, {}) == 0
        for lines in (capsys.readouterr().out.splitlines(), self._doctor(checkout)):
            forced = [line for line in lines if "--force" in line]
            assert len(forced) >= 3
            assert all("settled" in line for line in forced)
        assert dev.env_init(checkout, {}, force=True) == 1

    @pytest.mark.parametrize("force", [False, True])
    def test_the_same_password_under_another_name_is_one_warning(
        self, checkout: Path, capsys: pytest.CaptureFixture[str], force: bool
    ) -> None:
        assert dev.env_init(checkout, {}) == 0
        word = _docker(checkout)["POSTGRES_PASSWORD"]
        url = _url("ops", word, "cases").partition("=")[2]
        _write(checkout, "bootstrap.env", **{**_boot(checkout), "DATABASE_URL": url})
        before = _docker(checkout)
        capsys.readouterr()
        assert dev.env_init(checkout, {}, force=force) == 0
        for lines in (capsys.readouterr().out.splitlines(), self._doctor(checkout)):
            (line,) = [ln for ln in lines if "do not agree" in ln]
            assert "DATABASE_URL and docker/.env POSTGRES_USER, POSTGRES_DB" in line
            assert word not in line and "ops" not in line
        assert _docker(checkout) == before and _boot(checkout)["DATABASE_URL"] == url

    @pytest.mark.parametrize(
        ("held", "written", "drifted"),
        [
            (WORD + "/x", WORD + "/x", False),
            (WORD + "/x", WORD + "%2fx", False),
            ("db", WORD, True),
        ],
    )
    def test_a_url_drifts_when_its_password_is_another_however_it_is_written(
        self,
        checkout: Path,
        capsys: pytest.CaptureFixture[str],
        held: str,
        written: str,
        drifted: bool,
    ) -> None:
        assert dev.env_init(checkout, {}) == 0
        url = f"postgresql+asyncpg://malspark:{written}@db.example.com/malspark"
        _write(checkout, "docker/.env", **{**_docker(checkout), "POSTGRES_PASSWORD": held})
        _write(checkout, "bootstrap.env", **{**_boot(checkout), "DATABASE_URL": url})
        capsys.readouterr()
        assert dev.env_init(checkout, {}) == 0
        said = capsys.readouterr().out
        assert ("bootstrap.env DATABASE_URL does not carry" in said) is drifted

    def test_a_url_without_a_database_means_the_one_named_like_its_user(
        self, checkout: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert dev.env_init(checkout, {}) == 0
        word = _docker(checkout)["POSTGRES_PASSWORD"]
        url = _url("malspark", word).partition("=")[2]
        _write(checkout, "bootstrap.env", **{**_boot(checkout), "DATABASE_URL": url})
        capsys.readouterr()
        assert dev.env_init(checkout, {}) == 0
        assert "  warn " not in capsys.readouterr().out


# Every combination of the two files. A line is its text and the parts of the
# login it gives, written down side by side: what stands where is known without
# asking the code. A state is the lines of docker/.env, and those of
# bootstrap.env under the names its processes read and under docker/.env's own.
Line = tuple[str, dict[str, str]]
State = tuple[list[Line], list[Line], list[Line]]
DB = ("POSTGRES_USER", "POSTGRES_PASSWORD", "POSTGRES_DB")
MINIO = ("MINIO_ROOT_USER", "MINIO_ROOT_PASSWORD")
REDIS = ("REDIS_PASSWORD",)
READ_KEYS = ("SETTINGS_ENCRYPTION_KEY", "JWT_SECRET_KEY")
UNREAD_KEYS = ("QDRANT_API_KEY", "GHIDRA_MCP_AUTH_TOKEN")
OWN_NAMES = (*DB, *MINIO, *REDIS, *UNREAD_KEYS)
OF_EXAMPLE = {
    "POSTGRES_USER": "malspark",
    "POSTGRES_DB": "malspark",
    "MINIO_ROOT_USER": "minioadmin",
}
EXAMPLE_TEXT = "\n".join(
    line
    for line in (ROOT / "bootstrap.env.example").read_text(encoding="utf-8").splitlines()
    if not line.startswith("#")
)


def _line(text: str, names: tuple[str, ...] = (), values: tuple[str, ...] = ()) -> Line:
    return text, {name: value for name, value in zip(names, values, strict=True) if value}


def _ways(key: str, name: str, *values: str) -> list[list[Line]]:
    """The lines of one key: absent, blank, each value, and the first one before a blank."""
    lines = [_line(f"{key}={value}", (name,), (value,)) for value in values]
    blank = _line(f"{key}=")
    return [[], [blank], *([line] for line in lines), [lines[0], blank]]


def _own(names: tuple[str, ...], *values: str) -> list[Line]:
    pairs = zip(names, values, strict=True)
    return [_line(f"{name}={value}", (name,), (value,)) for name, value in pairs if value]


def _names_a_url(*login: str, host: str = "127.0.0.1", placeholder: str = "") -> Line:
    """A DATABASE_URL line; one without a database means the one named like its user."""
    user, word, name = login
    text = _url(user, word or placeholder, name).replace("127.0.0.1", host)
    return _line(text, DB, (user, word, name or user))


def _all_of(*choices: list[list[Line]]) -> list[list[Line]]:
    return [[line for lines in chosen for line in lines] for chosen in itertools.product(*choices)]


DB_A, DB_B = ("opsa", CUR, "casesa"), ("opsb", OLD, "casesb")
MINIO_A, MINIO_B = DB_A[:2], DB_B[:2]
BLANK_URL = _line("DATABASE_URL=")
DATABASE_URLS = [
    [],
    [BLANK_URL],
    [_names_a_url("malspark", "", "malspark", placeholder="<postgres-password>")],
    [
        _names_a_url(
            "malspark", "", "malspark", host="db.example.com", placeholder="<postgres-password>"
        )
    ],
    [_names_a_url("opsa", "", "casesa")],
    [_names_a_url(*DB_A)],
    [_names_a_url(*DB_B)],
    [_names_a_url(*DB_A), BLANK_URL],
    [_names_a_url(*DB_A), _names_a_url("opsb", "", "casesb")],
    [_names_a_url("malspark", CUR, "malspark")],
    [_names_a_url("opsa", CUR, "")],
]
REDIS_A, REDIS_B = (
    _line(f"REDIS_URL=redis://:{word}@127.0.0.1:6379/0", REDIS, (word,)) for word in (CUR, OLD)
)
REDIS_URLS = [
    [],
    [_line("REDIS_URL=")],
    [_line("REDIS_URL=redis://127.0.0.1:6379/0")],
    [_line("REDIS_URL=redis://cache.example.com:6380/0")],
    [REDIS_A],
    [REDIS_B],
    [REDIS_A, _line("REDIS_URL=")],
    [REDIS_A, _line("REDIS_URL=redis://127.0.0.1:6379/0")],
]
DATABASE_OWN = [
    [],
    _own(DB, "", CUR, ""),
    _own(DB, "", OLD, ""),
    _own(DB, *DB_A),
    _own(DB, *DB_B),
    _own(DB, "opsa", "", ""),
]
MINIO_KEYS = _all_of(
    _ways("MINIO_ACCESS_KEY", "MINIO_ROOT_USER", "opsa", "opsb", "minioadmin"),
    _ways("MINIO_SECRET_KEY", "MINIO_ROOT_PASSWORD", CUR, OLD),
)
MINIO_OWN = [[], _own(MINIO, *MINIO_A), _own(MINIO, "", CUR), _own(MINIO, "opsb", "")]


def _every(
    names: tuple[str, ...],
    a: tuple[str, ...],
    b: tuple[str, ...],
    read: list[list[Line]],
    own: list[list[Line]],
) -> list[State]:
    each = (_ways(name, name, *values) for name, *values in zip(names, a, b, strict=True))
    return list(itertools.product(_all_of(*each), read, own))


def _single(name: str) -> list[list[Line]]:
    return _ways(name, name, CUR, OLD)


# The two logins the way out is tried with, and every state, of each login.
CHOICES = {DB: (DB_A, DB_B), MINIO: (MINIO_A, MINIO_B)}
EVERY_STATE: dict[tuple[str, ...], list[State]] = {
    DB: _every(DB, DB_A, DB_B, DATABASE_URLS, DATABASE_OWN),
    MINIO: _every(MINIO, MINIO_A, MINIO_B, MINIO_KEYS, MINIO_OWN),
    REDIS: _every(REDIS, (CUR,), (OLD,), REDIS_URLS, _single(*REDIS)),
    **{(key,): _every((key,), (CUR,), (OLD,), _single(key), [[]]) for key in READ_KEYS},
    **{(key,): _every((key,), (CUR,), (OLD,), [[]], _single(key)) for key in UNREAD_KEYS},
}


def _text(lines: list[Line]) -> str:
    return "".join(f"{text}\n" for text, _ in lines)


def _last(lines: list[Line]) -> dict[str, str]:
    """The parts the last line of each key gives."""
    last = {text.partition("=")[0]: parts for text, parts in lines}
    return {name: value for parts in last.values() for name, value in parts.items()}


def _values(state: State) -> set[str]:
    return {value for lines in state for _, parts in lines for value in parts.values()}


def _only_the_example(read: list[Line]) -> bool:
    return all(OF_EXAMPLE.get(name) == value for _, said in read for name, value in said.items())


def _heard(login: tuple[str, ...], state: State) -> list[tuple[str, dict[str, str]]]:
    """The lines of the places that count, each as its file and key and the parts it gives."""
    docker, read, own = state
    if _only_the_example(read):
        read = []
    if _last(read).keys() == {*login}:
        own = []
    files = (("docker/.env", docker), ("bootstrap.env", [*read, *own]))
    return [
        (f"{file} {text.partition('=')[0]}", parts)
        for file, lines in files
        for text, parts in lines
    ]


def _outcome(login: tuple[str, ...], state: State) -> dict[str, str] | None:
    """The parts the files give the login; None where only the operator can say."""
    held = _last(state[0])
    if {*login} - {"POSTGRES_USER", "POSTGRES_DB"} <= held.keys():
        return held
    heard = _heard(login, state)
    result = {}
    for name in login:
        given = {parts[name] for parts in dict(heard).values() if name in parts}
        if len(given) > 1 or (not given and any(name in parts for _, parts in heard)):
            return None
        if given:
            result[name] = given.pop()
    return result


def _ends_the_stop(login: tuple[str, ...], values: tuple[str, ...], state: State) -> bool:
    """Whether the stop ends when each name's last line in docker/.env is given the login in use.

    A name without a line gets one; every other line of both files stays.
    """
    docker, read, own = state
    lines = [text for text, _ in docker]
    for name, value in zip(login, values, strict=True):
        numbers = [n for n, text in enumerate(lines) if text.partition("=")[0] == name]
        at = slice(numbers[-1], numbers[-1] + 1) if numbers else slice(len(lines), None)
        lines[at] = [f"{name}={value}"]
    edited = "".join(f"{text}\n" for text in lines)
    return bool(dev.taken_and_unsettled(edited, _text([*read, *own]), EXAMPLE_TEXT) == ({}, []))


def _user_is_lost(login: tuple[str, ...], state: State, result: dict[str, str]) -> bool:
    """Whether a user some line gives is missing beside a secret docker/.env did not have.

    The example's user is one only where bootstrap.env gives a secret with it.
    """
    docker, read, own = state
    user, secret = login[:2]
    lines = [parts for said in (docker, read, own) for _, parts in said]
    counts = any(secret in parts for _, parts in read)
    return user not in result and any(
        user in parts and (counts or parts[user] != OF_EXAMPLE[user]) for parts in lines
    )


def _reason_is_true(stop: Any, heard: list[tuple[str, dict[str, str]]]) -> bool:
    """Two places that give the part different values, or one only an earlier line of which does."""
    last = dict(heard)
    given = [last[place].get(stop.part) for place in stop.places if place in last]
    if stop.why == dev.DIFFER:
        return len(given) == len(stop.places) == 2 and None not in given and given[0] != given[1]
    return (
        stop.why == dev.EARLIER
        and len(stop.places) == 1
        and any(place in stop.places and stop.part in parts for place, parts in heard)
        and not any(stop.part in parts for parts in last.values())
    )


def _problem(login: tuple[str, ...], state: State) -> str:
    """What is wrong with the decision for a state, or nothing."""
    docker, read, own = state
    bootstrap = _text([*read, *own])
    taken, stops = dev.taken_and_unsettled(_text(docker), bootstrap, EXAMPLE_TEXT)
    wanted, held = _outcome(login, state), _last(docker)
    if not stops:
        secret = login[1] if len(login) > 1 else login[0]
        on_a_line = any(secret in parts for lines in state for _, parts in lines)
        if on_a_line and secret not in {**taken, **held}:
            return "a secret that stands on a line is generated anew"
        settled = {*login} - {"POSTGRES_USER", "POSTGRES_DB"} <= held.keys()
        if len(login) > 1 and not settled and _user_is_lost(login, state, {**taken, **held}):
            return "a user that stands on a line is replaced by a new one"
        if wanted is None:
            return "no stop where the files contradict each other or leave a value behind"
        if taken.keys() & held.keys() or {**taken, **held} != wanted:
            return "the login that results is not the one the files give"
        return ""
    if wanted is not None:
        return "a stop where all that is said fits together"
    if len(stops) != 1 or stops[0].login != login:
        return "a stop about another login"
    if not _reason_is_true(stops[0], _heard(login, state)):
        return "a stop whose reason is not true"
    choices = CHOICES.get(login, ((CUR,), (OLD,)))
    if not all(_ends_the_stop(login, values, state) for values in choices):
        return "a way out that does not end the stop"
    words = dev.stop_in_words(stops[0])
    if f"set {', '.join(login)} in docker/.env" not in words:
        return "a stop that does not say the way out"
    if any(value in words for value in _values(state)):
        return "a value in the message"
    return ""


def _shown(state: State) -> str:
    docker, read, own = ([text for text, _ in lines] for lines in state)
    return f"docker/.env {docker}, bootstrap.env {read + own}"


@pytest.mark.parametrize("login", EVERY_STATE, ids=" ".join)
def test_every_combination_is_settled_by_what_the_files_say_or_stops_truly(
    login: tuple[str, ...],
) -> None:
    states = EVERY_STATE[login]
    wrong = [
        f"{problem}: {_shown(state)}" for state in states if (problem := _problem(login, state))
    ]
    assert not wrong, "\n".join([f"{len(wrong)} of {len(states)} states", *wrong[:20]])


# Steps that share no factor with the table's sizes, so every column varies.
STEPS = {DB: 97, MINIO: 71}
SAMPLE = [
    pytest.param(login, state, id=f"{login[0]}-{number}")
    for login, states in EVERY_STATE.items()
    for number, state in enumerate(states[:: STEPS.get(login, 13)])
]


def _in_both(checkout: Path) -> dict[str, tuple[object, object]]:
    """What docker/.env holds and what bootstrap.env says of it, under the latter's keys."""
    docker, boot = _docker(checkout), _boot(checkout)
    url = make_url(boot["DATABASE_URL"])
    user, name = (docker.get(key) or "malspark" for key in ("POSTGRES_USER", "POSTGRES_DB"))
    defaults = {"POSTGRES_USER": "malspark", "POSTGRES_DB": "malspark"}
    own = {name: defaults.get(name, "") for name in OWN_NAMES if name in boot}
    return {
        "DATABASE_URL": (
            (user, docker["POSTGRES_PASSWORD"], name),
            (url.username, url.password, url.database or url.username),
        ),
        "REDIS_URL": (
            docker["REDIS_PASSWORD"],
            urllib.parse.urlsplit(boot["REDIS_URL"]).password,
        ),
        "MINIO_ACCESS_KEY": (docker["MINIO_ROOT_USER"], boot["MINIO_ACCESS_KEY"]),
        "MINIO_SECRET_KEY": (docker["MINIO_ROOT_PASSWORD"], boot["MINIO_SECRET_KEY"]),
        **{key: (docker[key], boot[key]) for key in READ_KEYS},
        **{key: (docker.get(key) or none, boot[key] or none) for key, none in own.items()},
    }


@pytest.mark.parametrize(("login", "state"), SAMPLE)
def test_a_forced_run_does_to_the_files_what_was_decided(
    checkout: Path, capsys: pytest.CaptureFixture[str], login: tuple[str, ...], state: State
) -> None:
    docker, read, own = state
    texts = {
        checkout / "docker" / ".env": _text(docker),
        checkout / "bootstrap.env": _text([*read, *own]),
    }
    for path, text in texts.items():
        path.write_text(text, encoding="utf-8", newline="\n")
    code = dev.env_init(checkout, {}, force=True)
    out, err = capsys.readouterr()
    copies = [*_copies(checkout, "docker/.env"), *_copies(checkout, "bootstrap.env")]
    wanted = _outcome(login, state)
    if wanted is None:
        assert code == 1 and "nothing written: " in err, _shown(state)
        assert {path: path.read_text("utf-8") for path in texts} == texts and not copies
        return

    assert code == 0, err
    now = _docker(checkout)
    assert {name: now[name] for name in wanted} == wanted, _shown(state)
    for name in {*login} - {"POSTGRES_USER", "POSTGRES_DB"} - wanted.keys():
        assert now[name] and now[name] not in _values(state), _shown(state)
    warned = [line for line in out.splitlines() if line.startswith("  warn ")]
    for key, (in_docker, in_bootstrap) in _in_both(checkout).items():
        named = any(f"bootstrap.env {key} " in line for line in warned)
        assert in_docker == in_bootstrap or named, _shown(state)
    # The example's own names say nothing alone, and its comments are no copy of a value.
    said = (docker, [] if _only_the_example(read) else read, own)
    kept = [
        line
        for path in (*texts, *copies)
        for line in path.read_text("utf-8").splitlines()
        if not line.startswith("#")
    ]
    for value in _values(said):
        assert any(value in line for line in kept), _shown(state)


@pytest.mark.parametrize("start", ["1234/", "1234@", "[", "1234["])
def test_no_part_of_a_hand_written_url_is_printed(
    checkout: Path, capsys: pytest.CaptureFixture[str], start: str
) -> None:
    assert dev.env_init(checkout, {}) == 0
    url = _url("ops", start + WORD, "cases").partition("=")[2]
    _write(checkout, "bootstrap.env", **{**_boot(checkout), "DATABASE_URL": url})
    capsys.readouterr()
    assert dev.env_init(checkout, {}, force=True) == 0
    said = "".join(capsys.readouterr())
    assert "wrote    bootstrap.env (database URL kept as written)" in said
    assert not any(part in said for part in ("1234", WORD, "ops"))
    assert _boot(checkout)["DATABASE_URL"] == url


class TestAFileThatWouldLoseSomethingIsCopiedFirst:
    def test_a_replaced_value_is_kept_in_the_copy_the_message_names(
        self, checkout: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        text = _write(
            checkout, "bootstrap.env", DATABASE_URL=f"postgresql://app:{WORD}@db.example.com/prod"
        )
        assert dev.env_init(checkout, {}) == 0
        (copy,) = _copies(checkout, "bootstrap.env")
        assert copy.read_text(encoding="utf-8") == text
        if os.name == "posix":
            assert copy.stat().st_mode & 0o777 == 0o600
        out = capsys.readouterr().out
        assert copy.name in out and WORD not in out

    def test_an_earlier_line_and_a_comment_count_as_something(self, checkout: Path) -> None:
        assert dev.env_init(checkout, {}) == 0
        path = checkout / "docker" / ".env"
        text = f"# the key before: {OTHER}\nREDIS_PASSWORD={WORD}\n" + path.read_text("utf-8")
        path.write_text(text, encoding="utf-8", newline="\n")
        assert dev.env_init(checkout, {}, force=True) == 0
        (copy,) = _copies(checkout, "docker/.env")
        assert copy.read_text(encoding="utf-8") == text

    def test_a_second_copy_never_replaces_the_first(self, checkout: Path) -> None:
        for word in (WORD, OTHER):
            assert dev.env_init(checkout, {}, force=True) == 0
            with (checkout / "bootstrap.env").open("a", encoding="utf-8") as env:
                env.write(f"# {word}\n")
        assert dev.env_init(checkout, {}, force=True) == 0
        held = [copy.read_text(encoding="utf-8") for copy in _copies(checkout, "bootstrap.env")]
        assert len(held) == 2
        assert any(WORD in text for text in held) and any(OTHER in text for text in held)

    def test_nothing_lost_leaves_no_copy(self, checkout: Path) -> None:
        assert dev.env_init(checkout, {}) == 0
        assert dev.env_init(checkout, {}, force=True) == 0
        assert not _copies(checkout, "docker/.env") and not _copies(checkout, "bootstrap.env")

    def test_a_copy_that_cannot_be_written_stops_the_run(
        self, checkout: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        text = _write(checkout, "bootstrap.env", REDIS_URL=f"redis://:{WORD}@h:1/0")

        def refusing(*args: object, **kwargs: object) -> int:
            raise OSError("read-only")

        monkeypatch.setattr(dev.os, "open", refusing)
        assert dev.env_init(checkout, {}) == 1
        assert (checkout / "bootstrap.env").read_text(encoding="utf-8") == text
        assert not (checkout / "docker" / ".env").exists()
        assert "nothing written" in capsys.readouterr().err


class TestAnExportedAssignment:
    @pytest.mark.parametrize("form", ["export {}={}", "export\t{}={}", "{} = {}"])
    def test_a_forced_run_keeps_the_line_as_written(self, checkout: Path, form: str) -> None:
        assert dev.env_init(checkout, {}) == 0
        before = _docker(checkout)
        lines = [form.format(key, dev.env_quote(value)) for key, value in before.items()]
        (checkout / "docker" / ".env").write_text("\n".join(lines) + "\n", encoding="utf-8")
        assert _docker(checkout) == before

        assert dev.env_init(checkout, {}, force=True) == 0
        assert _docker(checkout) == before
        written = (checkout / "docker" / ".env").read_text(encoding="utf-8").splitlines()
        assert set(lines) <= set(written)

    def test_a_value_filled_in_keeps_the_line_s_export(self, checkout: Path) -> None:
        assert dev.env_init(checkout, {}) == 0
        path = checkout / "docker" / ".env"
        text = "\n".join(
            f"export {k}={v}" for k, v in _docker(checkout).items() if k[:5] != "REDIS"
        )
        path.write_text(text + "\nexport REDIS_PASSWORD=\n", encoding="utf-8")
        assert dev.env_init(checkout, {}, force=True) == 0
        assert f"export REDIS_PASSWORD={_docker(checkout)['REDIS_PASSWORD']}" in path.read_text(
            encoding="utf-8"
        )
        assert _docker(checkout)["REDIS_PASSWORD"]


@pytest.mark.parametrize(
    ("path", "ignored"),
    [
        ("docker/.env.before-env-init-20260101T000000Z", True),
        ("bootstrap.env.before-env-init-20260101T000000Z", True),
        ("docker/.env.before-malspark", True),
        (".env.bak", True),
        ("bootstrap.env.old", True),
        ("docker/.env.example", False),
        ("apps/web/.env.example", False),
        ("bootstrap.env.example", False),
        ("docker/.env.template", False),
    ],
)
def test_git_ignores_every_copy_of_an_env_file_and_no_example(path: str, ignored: bool) -> None:
    done = subprocess.run(
        ["git", "-C", str(ROOT), "check-ignore", "-q", "--no-index", path], check=False
    )
    assert done.returncode == (0 if ignored else 1)


def test_no_tracked_file_is_ignored_by_the_env_rules() -> None:
    listed = subprocess.run(
        ["git", "-C", str(ROOT), "ls-files", "-ci", "--exclude-standard"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.splitlines()
    assert not [path for path in listed if ".env" in path]
