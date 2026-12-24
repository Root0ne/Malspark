"""``malspark_dev.py up`` keeps a host-only address of bootstrap.env out of the containers.

bootstrap.env is written for processes on the host. The entry reads it before
compose does, and a value there wins over docker/.env's, so a loopback address
would reach the containers, where it names the container itself. No docker is
run: the commands are built and read.
"""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[3]
NAME = "AUDIT_ANCHOR_DATABASE_URL"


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


@pytest.mark.parametrize("host", ["127.0.0.1:5432", "127.0.0.2", "localhost:5432", "[::1]:5432"])
def test_a_loopback_address_is_kept_back_and_said(
    tmp_path: Path, host: str, capsys: pytest.CaptureFixture[str]
) -> None:
    ctx = _context(tmp_path, f"{NAME}={_url(host)}\nAUDIT_ANCHOR=database\n")
    for command in ("up", "down", "logs"):
        (step,) = dev.stack_plan(command, ctx)
        assert NAME not in step.env and step.env["AUDIT_ANCHOR"] == "database"
    dev.warn_host_only_addresses(ctx)
    said = capsys.readouterr().err
    assert NAME in said and "docker/.env" in said
    assert "pppppppp" not in said


def test_docker_env_s_own_address_stands_and_nothing_is_said(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ctx = _context(
        tmp_path, f"{NAME}={_url('127.0.0.1:5432')}\n", f"{NAME}={_url('postgres:5432')}\n"
    )
    (step,) = dev.stack_plan("up", ctx)
    assert NAME not in step.env
    dev.warn_host_only_addresses(ctx)
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize("host", ["db.example.org:5432", "localhost.example.org", "127.example"])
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
