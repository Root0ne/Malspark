"""``malspark_dev.py up`` keeps a host-only address of bootstrap.env out of the containers.

bootstrap.env is written for processes on the host. The entry reads it before
compose does, and a value there wins over docker/.env's, so a loopback address
would reach the containers, where it names the container itself. A shell that
sourced the file holds the same address. No docker is run: the commands are
built and read.
"""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

from app.services.audit_anchor import bootstrap_findings

ROOT = Path(__file__).resolve().parents[3]
NAME = "AUDIT_ANCHOR_DATABASE_URL"
KIND = "AUDIT_ANCHOR"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "malspark_dev_addresses_under_test", ROOT / "scripts" / "dev" / "malspark_dev.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


dev = _load()


def _url(host: str) -> str:
    return f"postgresql+asyncpg://anchor:{'p' * 8}@{host}/malspark"


def _context(tmp_path: Path, bootstrap: str, docker_env: str = "", **environ: str) -> object:
    (tmp_path / "docker").mkdir()
    (tmp_path / "bootstrap.env").write_text(bootstrap)
    (tmp_path / "docker" / ".env").write_text(docker_env)
    return dev.Context(root=tmp_path, environ=environ, system="Linux")


def _in_the_containers(ctx: object, command: str = "up") -> dict[str, str]:
    """What compose reads for the anchor: the command's environment over docker/.env."""
    (step,) = dev.stack_plan(command, ctx)
    handed = {
        **dev.read_env(ctx.root / "docker" / ".env"),  # type: ignore[attr-defined]
        **dev.step_environ(step, ctx.environ),  # type: ignore[attr-defined]
    }
    return {name: handed.get(name, "") for name in (KIND, NAME)}


def _start_up_problems(handed: dict[str, str]) -> list[str]:
    """What the API and the worker refuse to start on."""
    problems, _ = bootstrap_findings(
        SimpleNamespace(audit_anchor=handed[KIND], audit_anchor_database_url=handed[NAME])
    )
    return problems


@pytest.mark.parametrize(
    "host",
    [
        "127.0.0.1:5432",
        "127.0.0.2",
        "127.1:5432",
        "2130706433",
        "localhost:5432",
        "LOCALHOST",
        "localhost.:5432",
        "[::1]:5432",
        "[0:0:0:0:0:0:0:1]:5432",
        "[::ffff:127.0.0.1]:5432",
    ],
)
def test_a_loopback_address_is_kept_back_and_said(
    tmp_path: Path, host: str, capsys: pytest.CaptureFixture[str]
) -> None:
    ctx = _context(tmp_path, f"{NAME}={_url(host)}\n")
    for command in ("up", "down", "logs"):
        assert _in_the_containers(ctx, command) == {KIND: "", NAME: ""}
    dev.warn_host_only_addresses(ctx)
    said = capsys.readouterr().err
    assert f"{NAME} in bootstrap.env" in said and "docker/.env" in said
    assert "pppppppp" not in said


@pytest.mark.parametrize("kind", ["database", " Database "])
def test_the_kind_that_needs_the_address_is_kept_back_with_it(
    tmp_path: Path, kind: str, capsys: pytest.CaptureFixture[str]
) -> None:
    ctx = _context(tmp_path, f"{NAME}={_url('127.0.0.1:5432')}\n{KIND}='{kind}'\n")
    handed = _in_the_containers(ctx)
    assert handed == {KIND: "", NAME: ""}
    assert _start_up_problems(handed) == []
    dev.warn_host_only_addresses(ctx)
    said = capsys.readouterr().err
    assert f"{KIND}=database" in said and NAME in said
    assert "the audit chain is kept and its head is anchored nowhere outside the database" in said


def test_a_kind_docker_env_asks_for_without_an_address_is_still_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ctx = _context(tmp_path, f"{NAME}={_url('localhost')}\n{KIND}=database\n", f"{KIND}=database\n")
    handed = _in_the_containers(ctx)
    assert handed == {KIND: "database", NAME: ""}
    assert _start_up_problems(handed) == [f"{KIND} is database but {NAME} is not set"]
    dev.warn_host_only_addresses(ctx)
    said = capsys.readouterr().err
    assert "will not start" in said and "is kept" not in said


def test_a_kind_that_needs_no_address_is_handed_on(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ctx = _context(tmp_path, f"{NAME}={_url('localhost')}\n{KIND}=object_store\n")
    assert _in_the_containers(ctx) == {KIND: "object_store", NAME: ""}
    dev.warn_host_only_addresses(ctx)
    said = capsys.readouterr().err
    assert f"{KIND}=object_store holds" in said and "nowhere" not in said


def test_an_address_of_the_shell_gives_way_to_docker_env_s_and_is_said(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ctx = _context(
        tmp_path, "", f"{NAME}={_url('postgres:5432')}\n", **{NAME: _url("127.0.0.1:5432")}
    )
    assert _in_the_containers(ctx)[NAME] == _url("postgres:5432")
    (step,) = dev.stack_plan("docker-up", ctx)
    assert NAME not in dev.step_environ(step, ctx.environ)
    assert NAME in dev.describe(step, tmp_path)
    dev.warn_host_only_addresses(ctx)
    said = capsys.readouterr().err
    assert f"{NAME} in the shell's environment" in said and "docker/.env's own" in said


def test_a_shell_that_sourced_the_file_starts_the_containers_without_an_anchor(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    values = {NAME: _url("127.0.0.1:5432"), KIND: "database"}
    ctx = _context(tmp_path, "".join(f"{k}={v}\n" for k, v in values.items()), **values)
    assert _in_the_containers(ctx) == {KIND: "", NAME: ""}
    dev.warn_host_only_addresses(ctx)
    assert "nowhere outside" in capsys.readouterr().err


def test_an_address_of_the_shell_a_container_can_reach_stands(tmp_path: Path) -> None:
    ctx = _context(
        tmp_path,
        f"{NAME}={_url('127.0.0.1')}\n{KIND}=database\n",
        **{NAME: _url("db.example.org")},
    )
    assert _in_the_containers(ctx) == {KIND: "database", NAME: _url("db.example.org")}


def test_docker_env_s_own_address_stands_and_nothing_is_said_of_the_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ctx = _context(
        tmp_path, f"{NAME}={_url('127.0.0.1:5432')}\n", f"{NAME}={_url('postgres:5432')}\n"
    )
    (step,) = dev.stack_plan("up", ctx)
    assert NAME not in step.env
    dev.warn_host_only_addresses(ctx)
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize(
    "url",
    [
        f"postgresql://a:{'p' * 8}@127.0.0.1/m?application_name=x@y",
        "postgresql://127.0.0.1/m?application_name=x@y",
        "postgresql://a:p@p@localhost/m",
        "postgresql://a:p?p@localhost/m",
        "postgresql://localhost?sslmode=disable",
    ],
)
def test_the_host_is_found_whatever_stands_around_it(url: str) -> None:
    assert dev.host_only({NAME: url}) == [NAME]


@pytest.mark.parametrize(
    "host",
    [
        "db.example.org:5432",
        "localhost.example.org",
        "127.example",
        "host.docker.internal:5432",
        "10.0.0.127",
        "[fd00::1]:5432",
        "db.example.org/m?application_name=x@localhost",
    ],
)
def test_an_address_a_container_can_reach_is_handed_on(tmp_path: Path, host: str) -> None:
    (step,) = dev.stack_plan("up", _context(tmp_path, f"{NAME}={_url(host)}\n"))
    assert step.env[NAME] == _url(host)


def test_a_command_on_the_host_reads_the_address(tmp_path: Path) -> None:
    (step,) = dev.stack_plan("migrate", _context(tmp_path, f"{NAME}={_url('127.0.0.1')}\n"))
    assert step.env[NAME] == _url("127.0.0.1")


def test_every_address_both_files_name_is_one_of_these() -> None:
    """A URL that bootstrap.env.example sets and compose reads as it is, is held above."""
    compose = (ROOT / "docker" / "docker-compose.yml").read_text(encoding="utf-8")
    example = (ROOT / "bootstrap.env.example").read_text(encoding="utf-8")
    read = set(re.findall(r"\$\{([A-Z0-9_]+)", compose))
    urls = set(re.findall(r"^#? ?([A-Z0-9_]+)=[a-z+]+://", example, re.MULTILINE))
    assert urls & read == set(dev.CONTAINER_ADDRESSES)
