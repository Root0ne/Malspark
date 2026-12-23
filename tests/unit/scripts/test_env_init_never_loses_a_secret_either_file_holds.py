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
        assert dev.env_init(checkout, {}, force=True) == 0
        docker = _docker(checkout)
        assert docker.get("POSTGRES_USER") == held.get("POSTGRES_USER")
        assert "POSTGRES_DB" not in docker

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


class TestASecretWhoseLastLineIsEmpty:
    def test_docker_env_s_earlier_line_is_used_and_said(
        self, checkout: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert dev.env_init(checkout, {}) == 0
        path = checkout / "docker" / ".env"
        lines = [ln for ln in path.read_text("utf-8").splitlines() if "SETTINGS_ENC" not in ln]
        names = [f"SETTINGS_ENCRYPTION_KEY={value}" for value in (OTHER, KEY, "")]
        path.write_text("\n".join([*names[:2], *lines, names[2]]) + "\n", encoding="utf-8")
        capsys.readouterr()

        assert dev.env_init(checkout, {}) == 0
        quiet = dict(probe=lambda argv: None, in_use=lambda host, port: False)
        report = dev.doctor_report(checkout, {"PATH": ""}, filesystem=lambda p: None, **quiet)
        for text in (capsys.readouterr().out, "\n".join(report)):
            line = next(ln for ln in text.splitlines() if "docker/.env SETTINGS_ENC" in ln)
            assert line.endswith("run env init --force to use the value on its earlier line")

        assert dev.env_init(checkout, {}, force=True) == 0
        assert _docker(checkout)["SETTINGS_ENCRYPTION_KEY"] == KEY
        out = capsys.readouterr().out
        assert "(generated: none)" in out and KEY not in out
        assert "docker/.env: the last line holds no value for SETTINGS_ENCRYPTION_KEY" in out

    def test_bootstrap_env_s_earlier_line_is_taken_and_said(
        self, checkout: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        url = f"postgresql+asyncpg://ops:{WORD}@127.0.0.1:5432/cases"
        text = f"JWT_SECRET_KEY={KEY}\nDATABASE_URL={url}\nJWT_SECRET_KEY=\nDATABASE_URL=\n"
        (checkout / "bootstrap.env").write_text(text, encoding="utf-8")
        assert dev.env_init(checkout, {}) == 0
        docker, after = _docker(checkout), _boot(checkout)
        assert docker["JWT_SECRET_KEY"] == after["JWT_SECRET_KEY"] == KEY
        assert docker["POSTGRES_PASSWORD"] == WORD and after["DATABASE_URL"] == url
        out = capsys.readouterr().out
        assert "bootstrap.env: the last line holds no value for DATABASE_URL, JWT_SECRET" in out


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
