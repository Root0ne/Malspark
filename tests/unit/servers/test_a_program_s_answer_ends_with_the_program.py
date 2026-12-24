"""A one-program server's call ends when its program does, and takes what it started along.

The program's exit is the end of its answer: a process it left behind neither
holds the answer back nor, in the program's own group, goes on running. Where one
outside the group still held the output open, the answer says so.
"""

from __future__ import annotations

import asyncio
import contextlib
import importlib.util
import os
import signal
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from tests.unit._process_table import running

pytestmark = pytest.mark.posix

SHARED = Path(__file__).resolve().parents[3] / "services" / "cli-sidecar" / "cli_sidecar.py"


@pytest.fixture
def sidecar(monkeypatch: pytest.MonkeyPatch) -> Any:
    spec = importlib.util.spec_from_file_location("cli_sidecar_ends", SHARED)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, "cli_sidecar_ends", module)
    spec.loader.exec_module(module)
    monkeypatch.delenv(module.TIMEOUT_ENV, raising=False)
    return module


@pytest.fixture
def left(tmp_path: Path) -> Iterator[Path]:
    """The file a script writes its background child's pid to; the child is gone afterwards."""
    held = tmp_path / "left"
    yield held
    if held.exists():
        with contextlib.suppress(ProcessLookupError, ValueError):
            os.kill(int(held.read_text()), signal.SIGKILL)


def _apart(left: Path) -> str:
    """The lines that leave a child running in a session of its own, its pid in ``left``.

    The interpreter starts the session: not every system has a program for it.
    The script goes on once the child is out of its group.
    """
    child = (
        "import os, sys, time; os.setsid(); "
        "open(sys.argv[1], 'w').write(str(os.getpid())); time.sleep(60)"
    )
    return (
        f'"{sys.executable}" -c "{child}" "{left}" &\n'
        f'while [ ! -s "{left}" ]; do sleep 0.05; done\n'
    )


def _run(sidecar: Any, tmp_path: Path, body: str) -> tuple[Any, float]:
    script = tmp_path / "program.sh"
    script.write_text(body, encoding="utf-8")
    program = sidecar.Program("program", ("/bin/sh", str(script)), "none")
    began = time.monotonic()
    ran = asyncio.run(asyncio.wait_for(sidecar.run(program, []), 30))
    return ran, time.monotonic() - began


def test_a_background_child_is_killed_with_the_answer_kept(
    sidecar: Any, tmp_path: Path, left: Path
) -> None:
    ran, took = _run(sidecar, tmp_path, f"sleep 60 &\necho $! > {left}\necho answer\nexit 3\n")
    assert (ran.returncode, ran.stdout) == (3, b"answer\n")
    assert took < 20
    pid, deadline = int(left.read_text()), time.monotonic() + 5
    while running(pid) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not running(pid)


def test_one_in_a_session_of_its_own_does_not_hold_the_answer_back(
    sidecar: Any, tmp_path: Path, left: Path
) -> None:
    ran, took = _run(sidecar, tmp_path, f"{_apart(left)}echo answer\n")
    assert (ran.returncode, ran.stdout) == (0, b"answer\n")
    assert took < 20
    assert ran.held_open is True


@pytest.mark.parametrize("fails", [False, True], ids=["answers", "fails"])
def test_the_answer_says_that_its_output_was_still_open(
    sidecar: Any, tmp_path: Path, left: Path, fails: bool
) -> None:
    script = tmp_path / "program.sh"
    script.write_text(f"{_apart(left)}echo a\n", "utf-8")
    program = sidecar.Program("program", ("/bin/sh", str(script)), "none")

    async def work() -> dict[str, Any]:
        ran = await sidecar.run(program, [])
        if fails:
            return {"document": sidecar.json_document(ran.stdout.decode(), "program")}
        return {"text": ran.stdout.decode()}

    async def quiet() -> dict[str, Any]:
        return {"text": "another call"}

    async def both() -> list[dict[str, Any]]:
        return list(
            await asyncio.gather(sidecar.answering("look", work), sidecar.answering("look", quiet))
        )

    answer, other = asyncio.run(asyncio.wait_for(both(), 30))

    assert ("error" in answer) is fails
    assert "kept its output open" in answer["output_warning"]
    assert "what it wrote after that is not in this answer" in answer["output_warning"]
    assert other == {"text": "another call"}


def test_a_long_answer_arrives_whole(sidecar: Any, tmp_path: Path, left: Path) -> None:
    body = "i=0\nwhile [ $i -lt 20000 ]; do echo 0123456789; i=$((i+1)); done\n"
    ran, _took = _run(sidecar, tmp_path, body)
    assert ran.stdout == b"0123456789\n" * 20000
    assert ran.held_open is False


def test_a_program_that_closed_its_output_is_still_waited_for(
    sidecar: Any, tmp_path: Path, left: Path
) -> None:
    ran, _took = _run(sidecar, tmp_path, "echo answer\nexec >&- 2>&-\nsleep 1\nexit 4\n")
    assert (ran.returncode, ran.stdout) == (4, b"answer\n")
