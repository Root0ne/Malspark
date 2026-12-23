"""``env init`` generates a secret only where neither file holds one, and keeps what it replaces.

A value that is empty or still a placeholder holds nothing. One found in
bootstrap.env, on its own or inside a URL, is taken into docker/.env and the
derived values follow it. A file that would lose a line is copied beside itself
first, owner-only and under a name git ignores.
"""

from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
import sys
import urllib.parse
from pathlib import Path
from types import ModuleType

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
PG, STORE, FERNET = "postgres", "minio", "settings key"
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
        "docker/.env SETTINGS_ENCRYPTION_KEY:",
    ),
    "a key only on an earlier line of bootstrap.env": (
        [],
        [KEY_LINE + OLD, KEY_LINE],
        FERNET,
        None,
        "bootstrap.env SETTINGS_ENCRYPTION_KEY:",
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
        "and POSTGRES_USER does not agree with bootstrap.env (DATABASE_URL)",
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
        "and POSTGRES_DB does not agree with bootstrap.env (DATABASE_URL)",
    ),
    "a login only on earlier lines of docker/.env": (
        [*_db("old", OLD, "olddb"), *_db()],
        [],
        PG,
        None,
        "docker/.env POSTGRES_USER, POSTGRES_PASSWORD, POSTGRES_DB:",
    ),
    "a whole login only on an earlier line of bootstrap.env": (
        [],
        [_url("old", OLD, "olddb"), "DATABASE_URL="],
        PG,
        None,
        "bootstrap.env DATABASE_URL:",
    ),
    "a last URL without the earlier one's password": (
        [],
        [_url("old", OLD, "olddb"), _url("ops", "", "cases")],
        PG,
        None,
        "bootstrap.env DATABASE_URL:",
    ),
    "a password beside a URL of another user": (
        [],
        [_url("ops", "", "cases"), *_db("app", CUR)[:2]],
        PG,
        None,
        "and POSTGRES_USER does not agree with bootstrap.env (DATABASE_URL)",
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
        "and MINIO_ROOT_USER does not agree with bootstrap.env (MINIO_ACCESS_KEY,",
    ),
    "another store password": (
        [f"MINIO_ROOT_PASSWORD={OLD}"],
        _keys("b", CUR),
        STORE,
        None,
        "and MINIO_ROOT_PASSWORD does not agree with bootstrap.env (MINIO_ACCESS_KEY,",
    ),
    "a new store user without a secret": (
        [],
        [*_keys("a", OLD), *_keys("b", "")],
        STORE,
        None,
        "bootstrap.env MINIO_SECRET_KEY:",
    ),
    "a store secret whose user is on an earlier line": (
        [],
        [*_keys("minioadmin", CUR), "MINIO_ACCESS_KEY="],
        STORE,
        None,
        "bootstrap.env MINIO_ACCESS_KEY:",
    ),
    "a store login only on earlier lines of docker/.env": (
        [*_root("minioadmin", OLD), *_root("", "")],
        [],
        STORE,
        None,
        "docker/.env MINIO_ROOT_USER, MINIO_ROOT_PASSWORD:",
    ),
}


class TestNothingIsGuessed:
    """Each state either ends in one whole login in both files, or stops with both untouched."""

    def _logins(self, checkout: Path, about: str) -> list[tuple[str, ...]]:
        docker, boot = _docker(checkout), _boot(checkout)
        if about == FERNET:
            return [(env["SETTINGS_ENCRYPTION_KEY"],) for env in (docker, boot)]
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

    @pytest.mark.parametrize("state", STATES)
    def test_a_state_is_settled_whole_or_not_at_all(
        self, checkout: Path, capsys: pytest.CaptureFixture[str], state: str
    ) -> None:
        docker, boot, about, result, said = STATES[state]
        texts = {}
        for name, lines in (("docker/.env", docker), ("bootstrap.env", boot)):
            texts[checkout / name] = text = "\n".join([*lines, ""])
            (checkout / name).write_text(text, encoding="utf-8", newline="\n")

        code = dev.env_init(checkout, {}, force=True)
        out, err = capsys.readouterr()
        assert not any(value in out + err for value in (CUR, OLD))
        if result is None:
            assert code == 1 and "nothing written: " in err and said in err
            assert {path: path.read_text("utf-8") for path in texts} == texts
            assert not _copies(checkout, "docker/.env") and not _copies(checkout, "bootstrap.env")
            quiet = dict(probe=lambda argv: None, in_use=lambda host, port: False)
            report = dev.doctor_report(checkout, {"PATH": ""}, filesystem=lambda p: None, **quiet)
            reason = err.partition("nothing written: ")[2].splitlines()[0]
            assert any(line.endswith(reason) for line in report)
            dev.env_init(checkout, {})
            assert reason in capsys.readouterr().out
            assert {path: path.read_text("utf-8") for path in texts} == texts
            return

        assert code == 0, err
        in_docker, in_boot = self._logins(checkout, about)
        assert in_docker == in_boot
        for got, wanted in zip(in_docker, result, strict=True):
            assert (got not in ("", CUR, OLD)) if wanted == NEW else got == wanted
        taken = [ln.partition(": taken from bootstrap.env: ")[2] for ln in out.splitlines()]
        assert [line for line in taken if line] == ([said.rstrip("=")] if said else [])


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
